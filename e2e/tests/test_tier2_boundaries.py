"""Tier 2: Boundary Conditions & Error Handling for Workbench Operations."""

from pathlib import Path
import subprocess
import unittest

from e2e.lib.env import IsolatedE2ETestCase


def _init_repo(tc: IsolatedE2ETestCase, name: str) -> Path:
    ws = tc.make_git_workspace(name)
    (ws / "main.rs").write_text("fn main() {}\n", encoding="utf-8")
    (ws / ".env").write_text("PORT=3000\nLOCAL_DEV=1\n", encoding="utf-8")
    (ws / ".gitignore").write_text(".env\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(ws), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(ws), "commit", "-q", "-m", "init"], check=True)
    return ws


class Tier2BoundaryTests(IsolatedE2ETestCase):
    def test_land_blocks_on_dirty_main_worktree_and_invalid_strategy(self):
        repo = _init_repo(self, "dirty_main")
        d = self.cage(
            ["dispatch", "Add helper", "--repo", str(repo), "--agent", "none", "--no-launch", "--json"]
        )
        self.assertEqual(d.returncode, 0, d.stderr)
        wt = Path(d.json()["worktree"]["worktree_path"])
        (wt / "helper.rs").write_text("pub fn ok() -> bool { true }\n", encoding="utf-8")
        c = self.cage(["wt", "commit", str(wt), "-m", "add helper", "--all", "--json"])
        self.assertEqual(c.returncode, 0, c.stderr)

        # Invalid strategy fails cleanly
        bad = self.cage(["wt", "land", str(wt), "--strategy", "rebase-magic", "--dry-run", "--json"])
        self.assertNotEqual(bad.returncode, 0)

        # Dirty main blocks dry-run preview without touching main
        (repo / "main.rs").write_text("fn main() { /* dirty */ }\n", encoding="utf-8")
        prev = self.cage(["wt", "land", str(wt), "--dry-run", "--json"])
        self.assertEqual(prev.returncode, 2)
        pj = prev.json()
        self.assertFalse(pj["can_land"])
        self.assertFalse(pj["target_worktree_clean"])

    def test_secret_leak_blocks_commit_and_land(self):
        repo = _init_repo(self, "secret_gate")
        d = self.cage(
            ["dispatch", "Add config", "--repo", str(repo), "--agent", "none", "--no-launch", "--json"]
        )
        self.assertEqual(d.returncode, 0, d.stderr)
        wt = Path(d.json()["worktree"]["worktree_path"])
        fake_key = "sk-" + "proj-" + ("A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8")
        (wt / "config.ts").write_text(f'export const KEY = "{fake_key}";\n', encoding="utf-8")

        c = self.cage(["wt", "commit", str(wt), "-m", "add key", "--all", "--json"])
        self.assertEqual(c.returncode, 2)
        self.assertFalse(c.json()["ok"])

        prev = self.cage(["wt", "land", str(wt), "--dry-run", "--json"])
        self.assertEqual(prev.returncode, 2)
        self.assertGreater(len(prev.json()["secret_findings"]), 0)

    def test_discard_preserves_gitignored_env_and_creates_safety_checkpoint(self):
        repo = _init_repo(self, "discard_env")
        d = self.cage(
            ["dispatch", "Try edit", "--repo", str(repo), "--agent", "none", "--no-launch", "--json"]
        )
        wt = Path(d.json()["worktree"]["worktree_path"])
        (wt / "main.rs").write_text("fn main() { panic!(); }\n", encoding="utf-8")

        disc = self.cage(["wt", "discard", str(wt), "--json"])
        self.assertEqual(disc.returncode, 0, disc.stderr)
        dj = disc.json()
        self.assertTrue(dj["ok"])
        self.assertIsNotNone(dj["safety_checkpoint_id"])
        self.assertTrue((wt / ".env").is_file())
        self.assertNotIn("panic", (wt / "main.rs").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
