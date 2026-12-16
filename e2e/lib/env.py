"""Process, HOME, PATH, and Bastion CLI isolation helpers."""

from dataclasses import dataclass
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from typing import Optional
import unittest


REPO_ROOT = Path(__file__).resolve().parents[2]
E2E_ROOT = REPO_ROOT / "e2e"
PROXY_ENV_VARS = (
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
)


@dataclass
class CmdResult:
    returncode: int
    stdout: str
    stderr: str
    elapsed_ms: float
    cmd: list

    def json(self):
        return json.loads(self.stdout)


def get_tmp_root() -> Path:
    env_root = os.environ.get("E2E_TMP_ROOT")
    p = Path(env_root) if env_root else (E2E_ROOT / ".tmp")
    p.mkdir(parents=True, exist_ok=True)
    return Path(os.path.realpath(str(p)))


def _cargo_metadata_target_dir() -> Optional[Path]:
    if shutil.which("cargo") is None:
        return None
    try:
        proc = subprocess.run(
            ["cargo", "metadata", "--no-deps", "--format-version", "1"],
            cwd=str(REPO_ROOT),
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=15.0,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout:
            return None
        target_dir = json.loads(proc.stdout).get("target_directory")
        return Path(target_dir) if target_dir else None
    except Exception:
        return None


def resolve_bastion_bin() -> str:
    explicit = os.environ.get("BASTION_BIN")
    if explicit:
        if os.path.isfile(explicit) and os.access(explicit, os.X_OK):
            return os.path.realpath(explicit)
        raise RuntimeError(f"BASTION_BIN is not executable: {explicit}")

    candidates = [
        REPO_ROOT / "target" / "release" / "bastion",
        REPO_ROOT / "target" / "debug" / "bastion",
    ]
    cargo_target = os.environ.get("CARGO_TARGET_DIR")
    if cargo_target:
        candidates.extend([
            Path(cargo_target) / "release" / "bastion",
            Path(cargo_target) / "debug" / "bastion",
        ])

    existing = [p for p in candidates if p.is_file() and os.access(str(p), os.X_OK)]
    if not existing:
        meta_target = _cargo_metadata_target_dir()
        if meta_target:
            meta_candidates = [
                meta_target / "release" / "bastion",
                meta_target / "debug" / "bastion",
            ]
            existing = [p for p in meta_candidates if p.is_file() and os.access(str(p), os.X_OK)]

    if existing:
        existing.sort(key=lambda p: p.stat().st_mtime, reverse=True)
        return os.path.realpath(str(existing[0]))

    if os.environ.get("BASTION_STRICT_LOCAL") != "1":
        on_path = shutil.which("bastion")
        if on_path:
            return on_path

    raise RuntimeError("bastion binary not found; set BASTION_BIN or build bastion-cli")


def clean_env(home_dir: Path, *, env_extra: dict = None) -> dict:
    env = {}
    for k in ("LANG", "LC_ALL", "LC_CTYPE", "TMPDIR"):
        if k in os.environ:
            env[k] = os.environ[k]
    env.setdefault("LANG", "en_US.UTF-8")
    env["TERM"] = "xterm-256color"
    env["USER"] = "bastion-e2e"
    env["HOME"] = os.path.realpath(str(home_dir))
    env["NO_PROXY"] = "*"
    env["no_proxy"] = "*"

    base_path = [
        os.path.dirname(resolve_bastion_bin()),
        "/opt/homebrew/bin",
        "/usr/local/bin",
        "/usr/bin",
        "/bin",
        "/usr/sbin",
        "/sbin",
    ]
    py_dir = os.path.dirname(sys.executable)
    if py_dir and py_dir not in base_path:
        base_path.insert(0, py_dir)
    env["PATH"] = os.pathsep.join(base_path)

    if env_extra:
        for k, v in env_extra.items():
            if v is None:
                env.pop(k, None)
            else:
                env[k] = str(v)

    for pk in PROXY_ENV_VARS:
        env.pop(pk, None)

    return env


def run_bastion(
    args: list,
    *,
    home: Path,
    env_extra: dict = None,
    timeout: float = 30.0,
) -> CmdResult:
    binary = resolve_bastion_bin()
    cmd = [binary] + list(args)
    env = clean_env(home, env_extra=env_extra)
    t0 = time.monotonic()
    proc = subprocess.run(
        cmd,
        cwd=str(home),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )
    elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
    return CmdResult(
        returncode=proc.returncode,
        stdout=proc.stdout,
        stderr=proc.stderr,
        elapsed_ms=elapsed_ms,
        cmd=cmd,
    )


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class IsolatedE2ETestCase(unittest.TestCase):
    """Base TestCase providing isolated canonical HOME and automatic cleanup."""

    def setUp(self):
        self._tmp_root = get_tmp_root()
        self._sandbox = Path(
            os.path.realpath(tempfile.mkdtemp(prefix="e2e_home_", dir=str(self._tmp_root)))
        )
        self.home = self._sandbox / "home"
        self.home.mkdir(parents=True, exist_ok=True)
        self._procs = []

    def tearDown(self):
        for proc in self._procs:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3.0)
                except Exception:
                    proc.kill()
        shutil.rmtree(self._sandbox, ignore_errors=True)
        tmp_parent = E2E_ROOT / ".tmp"
        if tmp_parent.is_dir():
            try:
                tmp_parent.rmdir()
            except OSError:
                pass

    def bastion(self, args: list, **kwargs) -> CmdResult:
        home = kwargs.pop("home", self.home)
        return run_bastion(args, home=home, **kwargs)

    def spawn_bastion(self, args: list, *, env_extra: dict = None) -> subprocess.Popen:
        binary = resolve_bastion_bin()
        env = clean_env(self.home, env_extra=env_extra)
        proc = subprocess.Popen(
            [binary] + list(args),
            cwd=str(self.home),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self._procs.append(proc)
        return proc
