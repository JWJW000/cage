"""Tier 3: Pairwise Matrix across Land Strategies, Agents & Sandbox Profiles."""

from pathlib import Path
import subprocess
import unittest

from e2e.lib.env import IsolatedE2ETestCase


def _init_repo(tc: IsolatedE2ETestCase, name: str) -> Path:
    ws = tc.make_git_workspace(name)
    (ws / "README.md").write_text("# demo\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(ws), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(ws), "commit", "-q", "-m", "init"], check=True)
    return ws


class Tier3PairwiseTests(IsolatedE2ETestCase):
    def test_all_three_land_strategies_work_cleanly(self):
        for strategy in ("squash", "merge", "ff-only"):
            with self.subTest(strategy=strategy):
                repo = _init_repo(self, f"strat_{strategy}")
                d = self.cage(
                    [
                        "dispatch",
                        f"Task {strategy}",
                        "--repo",
                        str(repo),
                        "--agent",
                        "none",
                        "--no-launch",
                        "--json",
                    ]
                )
                self.assertEqual(d.returncode, 0, d.stderr)
                wt = Path(d.json()["worktree"]["worktree_path"])
                (wt / f"{strategy}.txt").write_text("ok\n", encoding="utf-8")
                res = self.cage(
                    [
                        "wt",
                        "land",
                        str(wt),
                        "--strategy",
                        strategy,
                        "--auto-commit",
                        "--cleanup",
                        "--delete-branch",
                        "--json",
                    ]
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                rj = res.json()
                self.assertTrue(rj["ok"])
                self.assertEqual(rj["strategy"], strategy)
                self.assertTrue(rj["cleaned_up"])
                self.assertTrue(rj["branch_deleted"])
                self.assertTrue((repo / f"{strategy}.txt").is_file())

    def test_dispatch_and_handoff_across_agents_and_sandboxes(self):
        repo = _init_repo(self, "agents_matrix")
        pairs = [
            ("claude", "workspace", "codex"),
            ("codex", "strict", "gemini"),
            ("gemini", "offline", "opencode"),
        ]
        for idx, (agent, sandbox, handoff_to) in enumerate(pairs):
            with self.subTest(agent=agent, sandbox=sandbox, handoff_to=handoff_to):
                d = self.cage(
                    [
                        "dispatch",
                        f"Pair task {idx}",
                        "--repo",
                        str(repo),
                        "--agent",
                        agent,
                        "--sandbox",
                        sandbox,
                        "--no-launch",
                        "--json",
                    ]
                )
                self.assertEqual(d.returncode, 0, d.stderr)
                dj = d.json()
                self.assertIn(f"--profile {sandbox}", dj["launch_command"])
                wt = dj["worktree"]["worktree_path"]

                ho = self.cage(
                    [
                        "sessions",
                        "handoff",
                        wt,
                        "--worktree",
                        "--to",
                        handoff_to,
                        "--sandbox",
                        sandbox,
                        "--json",
                    ]
                )
                self.assertEqual(ho.returncode, 0, ho.stderr)
                hj = ho.json()
                self.assertTrue(hj["ok"])
                self.assertEqual(hj["target_agent"], handoff_to)
                self.assertTrue(Path(hj["handoff_file"]).is_file())


if __name__ == "__main__":
    unittest.main()
