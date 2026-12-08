"""Tier 1: Core Workbench CLI, Packaging Lint, Clean UI Copy & Desktop Smoke."""

import os
from pathlib import Path
import re
import subprocess
import unittest

from e2e.lib.browser import PreviewBrowserSession
from e2e.lib.env import IsolatedE2ETestCase, REPO_ROOT


def _init_repo_with_commit(tc: IsolatedE2ETestCase, name: str = "repo") -> Path:
    ws = tc.make_git_workspace(name)
    (ws / "src").mkdir(exist_ok=True)
    (ws / "src" / "app.ts").write_text("export const version = 1;\n", encoding="utf-8")
    (ws / ".env").write_text("APP_ENV=dev\n", encoding="utf-8")
    (ws / ".gitignore").write_text(".env\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(ws), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(ws), "commit", "-q", "-m", "init"], check=True)
    return ws


class Tier1WorkbenchCoreTests(IsolatedE2ETestCase):
    def test_status_repo_pin_unpin_and_dispatch_core(self):
        repo = _init_repo_with_commit(self, "core_repo")

        pin = self.cage(["repo", "pin", str(repo), "--json"])
        self.assertEqual(pin.returncode, 0, pin.stderr)
        self.assertIn(str(repo), pin.json())

        status = self.cage(["status", "--json"], cwd=repo)
        self.assertEqual(status.returncode, 0, status.stderr)
        snap = status.json()
        self.assertGreaterEqual(snap["worktrees"]["total_repos"], 1)

        disp = self.cage(
            [
                "dispatch",
                "Build login page",
                "--repo",
                str(repo),
                "--agent",
                "claude",
                "--port",
                "--no-launch",
                "--json",
            ]
        )
        self.assertEqual(disp.returncode, 0, disp.stderr)
        data = disp.json()
        self.assertTrue(data["ok"])
        self.assertEqual(data["worktree"]["branch"], "agent/build-login-page")
        self.assertTrue(os.path.isdir(data["worktree"]["worktree_path"]))
        self.assertIsNotNone(data["worktree"]["allocated_port"])
        self.assertIsNotNone(data["checkpoint_id"])

        unpin = self.cage(["repo", "unpin", str(repo), "--json"])
        self.assertEqual(unpin.returncode, 0, unpin.stderr)
        self.assertNotIn(str(repo), unpin.json())

    def test_checkpoint_guard_gate_and_completions(self):
        repo = _init_repo_with_commit(self, "ckpt_repo")
        (repo / "src" / "app.ts").write_text("export const version = 2;\n", encoding="utf-8")

        c1 = self.cage(["checkpoint", "create", str(repo), "--label", "v2", "--json"])
        self.assertEqual(c1.returncode, 0, c1.stderr)
        ckpt_id = c1.json()["checkpoint"]["id"]

        (repo / "src" / "app.ts").write_text("export const version = 99;\n", encoding="utf-8")
        rest = self.cage(["checkpoint", "restore", ckpt_id, "--path", str(repo), "--json"])
        self.assertEqual(rest.returncode, 0, rest.stderr)
        self.assertIn("version = 2", (repo / "src" / "app.ts").read_text(encoding="utf-8"))

        blk = self.cage(["guard", "check", "rm -rf /", "--json"])
        self.assertEqual(blk.returncode, 2)
        self.assertEqual(blk.json()["decision"], "block")

        gate = self.cage(["gate", "pre-commit", str(repo), "--json"])
        self.assertEqual(gate.returncode, 0, gate.stderr)
        self.assertTrue(gate.json()["passed"])

        comp = self.cage(["completions", "zsh"])
        self.assertEqual(comp.returncode, 0)
        self.assertIn("cage", comp.stdout)

    def test_packaging_scripts_syntax(self):
        for rb in ("packaging/homebrew/cage.rb", "packaging/homebrew/Casks/cage.rb"):
            res = subprocess.run(["ruby", "-c", str(REPO_ROOT / rb)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
        sh = subprocess.run(["sh", "-n", str(REPO_ROOT / "packaging/install.sh")], capture_output=True, text=True)
        self.assertEqual(sh.returncode, 0, sh.stderr)

    def test_desktop_ui_copy_restraint_and_render(self):
        # Verify restrained UI copy across all TSX source files
        banned_phrases = ("0600 权限", "LaunchAgent", "SHA256", "零内核扩展", "本地离线绝不上传")
        src_root = REPO_ROOT / "apps" / "desktop" / "src"
        for tsx in src_root.rglob("*.tsx"):
            txt = tsx.read_text(encoding="utf-8")
            for phrase in banned_phrases:
                self.assertNotIn(phrase, txt, f"Banned jargon {phrase!r} in {tsx}")
            # Reject bilingual/explanatory parenthetical labels inside JSX text nodes
            self.assertIsNone(
                re.search(r">[^<{]*（[^）]{2,}）[^<]*<", txt),
                f"Parenthetical explanation found in JSX of {tsx}",
            )

        with PreviewBrowserSession() as browser:
            ctx, page = browser.open_page("?demo=1", viewport={"width": 1240, "height": 780})
            try:
                page.wait_for_selector(".wb-shell", timeout=5000)
                self.assertFalse(browser.has_horizontal_overflow(page))
                self.assertEqual(browser.console_errors, [])
                self.assertEqual(browser.page_errors, [])
                body = page.inner_text("body")
                self.assertIn("新建任务", body)
                self.assertIn("审核并合入", body)
                self.assertIn("对比冲突", body)
            finally:
                ctx.close()

            ctx2, pop = browser.open_page("?view=popover&demo=1", viewport={"width": 360, "height": 480})
            try:
                pop.wait_for_selector(".popover-shell", timeout=5000)
                self.assertFalse(browser.has_horizontal_overflow(pop))
                self.assertEqual(browser.console_errors, [])
                self.assertEqual(browser.page_errors, [])
                self.assertIn("打开工作台", pop.inner_text("body"))
            finally:
                ctx2.close()


if __name__ == "__main__":
    unittest.main()
