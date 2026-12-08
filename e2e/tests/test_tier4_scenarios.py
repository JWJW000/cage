"""Tier 4: Full Multi-Agent Parallel Workbench End-to-End Scenarios (CLI + Chromium UI)."""

from pathlib import Path
import subprocess
import unittest

from e2e.lib.browser import PreviewBrowserSession
from e2e.lib.env import IsolatedE2ETestCase


class Tier4ScenariosTests(IsolatedE2ETestCase):
    def test_parallel_agents_collision_compare_handoff_land_and_conflict_guard(self):
        repo = self.make_git_workspace("parallel_flow")
        (repo / "src").mkdir()
        (repo / "src" / "auth.ts").write_text("export function login() { return 1; }\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "initial"], check=True)

        # Dispatch two parallel agents into isolated worktrees
        d1 = self.cage(
            ["dispatch", "OAuth PKCE", "--repo", str(repo), "--agent", "claude", "--no-launch", "--json"]
        )
        d2 = self.cage(
            ["dispatch", "Token Retry", "--repo", str(repo), "--agent", "codex", "--no-launch", "--json"]
        )
        self.assertEqual(d1.returncode, 0, d1.stderr)
        self.assertEqual(d2.returncode, 0, d2.stderr)
        wt1 = Path(d1.json()["worktree"]["worktree_path"])
        wt2 = Path(d2.json()["worktree"]["worktree_path"])

        # Both edit src/auth.ts concurrently
        (wt1 / "src" / "auth.ts").write_text("export function login() { return 2; /* pkce */ }\n", encoding="utf-8")
        (wt2 / "src" / "auth.ts").write_text("export function login() { return 3; /* retry */ }\n", encoding="utf-8")

        # Radar detects collision
        radar = self.cage(["wt", "--path", str(repo), "--json"])
        self.assertEqual(radar.returncode, 0, radar.stderr)
        rj = radar.json()
        self.assertEqual(rj["collision_count"], 1)
        self.assertEqual(rj["collisions"][0]["file_path"], "src/auth.ts")

        # Cross-worktree file compare exposes both patches and cross_diff
        cmp_res = self.cage(["wt", "compare", str(wt1), str(wt2), "src/auth.ts", "--json"])
        self.assertEqual(cmp_res.returncode, 0, cmp_res.stderr)
        cj = cmp_res.json()
        self.assertIn("pkce", cj["patch_a"])
        self.assertIn("retry", cj["patch_b"])
        self.assertIn("retry", cj["cross_diff"])

        # Land wt1 into main via squash + cleanup
        land1 = self.cage(
            [
                "wt",
                "land",
                str(wt1),
                "--strategy",
                "squash",
                "-m",
                "feat: oauth pkce",
                "--auto-commit",
                "--cleanup",
                "--delete-branch",
                "--json",
            ]
        )
        self.assertEqual(land1.returncode, 0, land1.stderr)
        self.assertTrue(land1.json()["ok"])
        self.assertIn("pkce", (repo / "src" / "auth.ts").read_text(encoding="utf-8"))

        # wt2 now conflicts with main; landing must fail safely with exit 2 and keep main clean
        c2 = self.cage(["wt", "commit", str(wt2), "-m", "fix retry", "--all", "--json"])
        self.assertEqual(c2.returncode, 0, c2.stderr)
        land2 = self.cage(["wt", "land", str(wt2), "--strategy", "squash", "--json"])
        self.assertEqual(land2.returncode, 2)
        l2 = land2.json()
        self.assertFalse(l2["ok"])
        self.assertIn("src/auth.ts", l2["conflicting_files"])
        st = subprocess.check_output(["git", "-C", str(repo), "status", "--porcelain"], text=True)
        self.assertEqual(st.strip(), "")

    def test_desktop_workbench_interactive_user_journey(self):
        with PreviewBrowserSession() as browser:
            ctx, page = browser.open_page("?demo=1", viewport={"width": 1280, "height": 820})
            try:
                page.wait_for_selector(".wb-shell", timeout=5000)

                # 1. Approve pending request from floating approval strip
                page.get_by_role("button", name="放行").click()
                page.wait_for_timeout(150)

                # 2. Open Conflict Compare modal on colliding file
                page.get_by_role("button", name="对比冲突").first.click()
                page.wait_for_selector(".compare-grid", timeout=4000)
                page.get_by_role("tab", name="交叉差异").click()
                page.wait_for_selector(".compare-single", timeout=3000)
                page.keyboard.press("Escape")
                page.wait_for_timeout(120)

                # 3. Switch to Sessions & Handoff tab and copy handoff context
                page.get_by_role("tab", name="会话与接力").click()
                page.wait_for_timeout(120)
                page.get_by_role("button", name="复制上下文").click()
                page.wait_for_timeout(120)

                # 4. Switch to Checkpoints tab and create a new manual checkpoint
                page.get_by_role("tab", name="快照与回滚").click()
                page.wait_for_timeout(150)
                page.get_by_role("button", name="新建快照").click()
                page.wait_for_timeout(150)

                # 5. Open Dispatch modal, create a new parallel task
                page.get_by_role("button", name="新建任务", exact=True).click()
                page.wait_for_selector(".modal-card", timeout=4000)
                page.locator('input[placeholder*="OAuth"]').fill("Refactor session store")
                page.get_by_role("button", name="创建并启动").click()
                page.wait_for_timeout(200)
                self.assertIn("agent/refactor-session-store", page.inner_text(".wb-rail"))

                # 6. Select agent/oauth-pkce (with 3 commits & dirty files), open Land Drawer and confirm land
                page.locator(".rail-wt-item", has_text="agent/oauth-pkce").click()
                page.wait_for_timeout(150)
                page.get_by_role("button", name="审核并合入").click()
                page.wait_for_selector(".drawer-panel", timeout=4000)
                page.get_by_role("button", name="确认合入").click()
                page.wait_for_timeout(200)

                # 7. Open Settings Drawer and toggle theme
                page.get_by_role("button", name="设置").click()
                page.wait_for_selector(".drawer-panel", timeout=4000)
                page.get_by_role("tab", name="浅色").click()
                page.wait_for_timeout(100)
                self.assertEqual(page.evaluate("() => document.documentElement.dataset.theme"), "light")
                page.keyboard.press("Escape")

                self.assertFalse(browser.has_horizontal_overflow(page))
                self.assertEqual(browser.console_errors, [])
                self.assertEqual(browser.page_errors, [])
            finally:
                ctx.close()


if __name__ == "__main__":
    unittest.main()
