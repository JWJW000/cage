"""Vite preview server & headless Chromium (Playwright) helper for ?demo=1 UI verification."""

import glob
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import time
import urllib.request

from e2e.lib.env import PROXY_ENV_VARS, REPO_ROOT, find_free_port


def _find_cached_chromium_executable() -> str:
    cache_root = Path.home() / "Library" / "Caches" / "ms-playwright"
    patterns = [
        str(cache_root / "chromium_headless_shell-*" / "chrome-headless-shell-mac-arm64" / "chrome-headless-shell"),
        str(cache_root / "chromium-*" / "chrome-mac-arm64" / "Google Chrome for Testing.app" / "Contents" / "MacOS" / "Google Chrome for Testing"),
        str(cache_root / "chromium-*" / "chrome-mac-arm64" / "Chromium.app" / "Contents" / "MacOS" / "Chromium"),
    ]
    for pat in patterns:
        matches = sorted(glob.glob(pat), reverse=True)
        for m in matches:
            if os.path.isfile(m) and os.access(m, os.X_OK):
                return m
    return ""


class PreviewBrowserSession:
    """Starts `pnpm --dir apps/desktop preview` and drives headless Chromium via Playwright."""

    def __init__(self):
        self.port = find_free_port()
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._demo_dist_dir = None
        self._proc = None
        self._pw = None
        self._browser = None
        self.console_errors = []
        self.page_errors = []

    def __enter__(self):
        desktop_dir = REPO_ROOT / "apps" / "desktop"
        dist_index = desktop_dir / "dist" / "index.html"
        if not dist_index.is_file():
            raise RuntimeError(f"apps/desktop/dist/index.html missing at {dist_index}")

        env = os.environ.copy()
        for pk in PROXY_ENV_VARS:
            env.pop(pk, None)
        env["NO_PROXY"] = "*"
        env["no_proxy"] = "*"

        # Build an isolated VITE_DEMO_MODE=1 preview bundle in a temp directory so
        # production apps/desktop/dist remains 100% demo-free while Tier 2 exercises ?demo=1.
        tmp_parent = os.environ.get("E2E_TMP_ROOT") or None
        self._demo_dist_dir = tempfile.mkdtemp(prefix="bastion-demo-dist-", dir=tmp_parent)
        build_env = env.copy()
        build_env["VITE_DEMO_MODE"] = "1"
        try:
            build_res = subprocess.run(
                [
                    "pnpm",
                    "--dir",
                    str(desktop_dir),
                    "exec",
                    "vite",
                    "build",
                    "--outDir",
                    self._demo_dist_dir,
                    "--emptyOutDir",
                ],
                env=build_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=60,
                check=False,
            )
            if build_res.returncode != 0:
                raise RuntimeError(
                    f"demo vite build failed ({build_res.returncode}): {build_res.stderr or build_res.stdout}"
                )

            self._proc = subprocess.Popen(
                [
                    "pnpm",
                    "--dir",
                    str(desktop_dir),
                    "preview",
                    "--outDir",
                    self._demo_dist_dir,
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(self.port),
                    "--strictPort",
                ],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )

            # Wait for preview server readiness using ProxyHandler({}) (direct-first.md)
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            deadline = time.monotonic() + 15.0
            last_err = None
            while time.monotonic() < deadline:
                if self._proc.poll() is not None:
                    stderr = (
                        self._proc.stderr.read().decode("utf-8", errors="replace")
                        if self._proc.stderr
                        else ""
                    )
                    raise RuntimeError(
                        f"vite preview exited prematurely ({self._proc.returncode}): {stderr}"
                    )
                try:
                    with opener.open(f"{self.base_url}/", timeout=1.0) as resp:
                        if resp.status == 200:
                            break
                except Exception as exc:  # noqa: BLE001
                    last_err = exc
                    time.sleep(0.15)
            else:
                raise RuntimeError(f"vite preview failed to start on {self.base_url}: {last_err}")

            from playwright.sync_api import sync_playwright

            self._pw = sync_playwright().start()
            launch_kwargs = {"headless": True}
            try:
                self._browser = self._pw.chromium.launch(**launch_kwargs)
            except Exception:
                exe = _find_cached_chromium_executable()
                if not exe:
                    raise
                self._browser = self._pw.chromium.launch(executable_path=exe, **launch_kwargs)
            return self
        except Exception:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, exc_type, exc, tb):
        if self._browser:
            try:
                self._browser.close()
            except Exception:
                pass
            self._browser = None
        if self._pw:
            try:
                self._pw.stop()
            except Exception:
                pass
            self._pw = None
        if self._proc and self._proc.poll() is None:
            try:
                os.killpg(os.getpgid(self._proc.pid), signal.SIGTERM)
                self._proc.wait(timeout=3.0)
            except Exception:
                try:
                    os.killpg(os.getpgid(self._proc.pid), signal.SIGKILL)
                except Exception:
                    pass
        self._proc = None
        if self._demo_dist_dir:
            shutil.rmtree(self._demo_dist_dir, ignore_errors=True)
            self._demo_dist_dir = None

    def open_page(self, query: str = "?demo=1", viewport: dict = None, accept_downloads: bool = True):
        vp = viewport or {"width": 1280, "height": 800}
        context = self._browser.new_context(viewport=vp, accept_downloads=accept_downloads)
        page = context.new_page()
        page.on(
            "console",
            lambda msg: self.console_errors.append(msg.text) if msg.type == "error" else None,
        )
        page.on("pageerror", lambda err: self.page_errors.append(str(err)))
        url = f"{self.base_url}/{query}" if query.startswith("?") else f"{self.base_url}/{query.lstrip('/')}"
        page.goto(url, wait_until="networkidle", timeout=15000)
        page.wait_for_timeout(250)
        return context, page

    def reset_errors(self):
        self.console_errors.clear()
        self.page_errors.clear()

    @staticmethod
    def has_horizontal_overflow(page) -> bool:
        return bool(
            page.evaluate(
                "() => document.documentElement.scrollWidth > document.documentElement.clientWidth"
            )
        )
