"""Tier 3 Wave 4 Pairwise Combinatorial Tests: 8 cross-feature tests (T3-17..T3-24)."""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import stat
import subprocess

from e2e.lib.env import E2E_ROOT, IsolatedE2ETestCase, resolve_cage_bin
from e2e.lib.fixtures import (
    ApprovalSocketServer,
    commit_git_repo,
    iso_utc,
    make_dirty_worktree_files,
    stdio_server_spec,
    write_cage_config,
    write_claude_mcp,
    write_claude_transcript,
)
from e2e.tests.test_tier1_w4_handoff_approval_tui_presets import _run_tui_pty

STDIO_SERVER = E2E_ROOT / "lib" / "fake_mcp_stdio.py"


def _tok(*parts) -> str:
    return "".join(parts)


class TestTier3W4Pairwise(IsolatedE2ETestCase):
    """8 pairwise cross-feature combination tests covering Wave 4 and Wave 1-3."""

    def test_t3_17_w4_f2_worktree_create_plus_f3_review_sandbox(self):
        repo = self.make_git_workspace("t3_17_repo")
        commit_git_repo(repo, {"README.md": "ok\n"}, "init")
        secret = _tok("sk-", "ant-", "api03-", "PAIRWISEWTSECRET1234567890")
        (repo / ".env").write_text(f"ANTHROPIC_API_KEY={secret}\n", encoding="utf-8")

        cr = self.cage(
            ["worktrees", "create", "feat/review-iso", "--repo", str(repo), "--copy-env", "--allocate-port", "--json"]
        )
        self.assertEqual(cr.returncode, 0, cr.stderr)
        wt = Path(cr.json()["worktree_path"])
        self.assertTrue((wt / ".env").is_file())

        # Inside isolated worktree, `review` profile scrubs env secrets AND blocks workspace writes
        env_res = self.cage(
            ["run", "--profile", "review", "--", "/usr/bin/env"],
            cwd=wt,
            env_extra={"ANTHROPIC_API_KEY": secret, "SAFE_FLAG": "1"},
        )
        self.assertEqual(env_res.returncode, 0, env_res.stderr)
        self.assertNotIn("ANTHROPIC_API_KEY=", env_res.stdout)
        self.assertIn("SAFE_FLAG=1", env_res.stdout)

        wr_res = self.cage(
            ["run", "--profile", "review", "--", "/bin/sh", "-c", f"touch '{wt / 'blocked.txt'}'"],
            cwd=wt,
        )
        self.assertNotEqual(wr_res.returncode, 0)
        self.assertFalse((wt / "blocked.txt").exists())

    def test_t3_18_w4_f1_worktree_diff_plus_gate_commit_plus_discard(self):
        repo = self.make_git_workspace("t3_18_repo")
        commit_git_repo(repo, {"app.py": "v = 1\n"}, "init")
        wt = self._sandbox / "wt_t3_18"
        subprocess.run(["git", "-C", str(repo), "worktree", "add", "-b", "feat/diff-gate", str(wt), "-q"], check=True)
        secret = _tok("ghp_", "PAIRWISEDIFFGATEDISCARD12345678")
        make_dirty_worktree_files(wt, {"app.py": "v = 2\n", "secret.env": f"TOKEN={secret}\n"})

        diff_res = self.cage(["worktrees", "diff", str(wt), "--json"])
        self.assertEqual(diff_res.returncode, 0, diff_res.stderr)
        self.assertGreater(len(diff_res.json()["secret_scan"]["findings"]), 0)

        blk_res = self.cage(["worktrees", "commit", str(wt), "-m", "try commit", "--all", "--json"])
        self.assertEqual(blk_res.returncode, 2)
        self.assertFalse(blk_res.json()["ok"])

        disc_res = self.cage(["worktrees", "discard", str(wt), "--file", "secret.env", "--json"])
        self.assertEqual(disc_res.returncode, 0, disc_res.stderr)
        self.assertFalse((wt / "secret.env").exists())

        ok_res = self.cage(["worktrees", "commit", str(wt), "-m", "clean commit", "--all", "--json"])
        self.assertEqual(ok_res.returncode, 0, ok_res.stderr)
        self.assertTrue(ok_res.json()["ok"])

    def test_t3_19_w4_f4_handoff_plus_w4_f2_resume_terminal_dry_run(self):
        ws = self.make_git_workspace("t3_19_repo")
        commit_git_repo(ws, {"src/lib.rs": "pub fn run() {}\n"}, "init")
        now = datetime.now(timezone.utc) - timedelta(minutes=5)
        secret = _tok("sk-", "ant-", "api03-", "HANDOFFRESUMEPAIR123456789")
        write_claude_transcript(
            self.home,
            str(ws),
            "sess-pair-19",
            [
                {"role": "user", "timestamp": iso_utc(now), "text": "Refactor run() in src/lib.rs"},
                {"role": "assistant", "timestamp": iso_utc(now), "text": f"Failed auth {secret}"},
            ],
        )
        hf = self.cage(["sessions", "handoff", "claude:sess-pair-19", "--target", "codex", "--write", "--json"])
        self.assertEqual(hf.returncode, 0, hf.stderr)
        hf_json = hf.json()
        self.assertTrue(hf_json["redacted"])
        self.assertNotIn(secret, hf.stdout)
        p = Path(hf_json["written_path"])
        self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600)

        res = self.cage(["sessions", "resume", "claude:sess-pair-19", "--terminal", "ghostty", "--dry-run", "--json"])
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.json()["argv"], ["claude", "--resume", "sess-pair-19"])

    def test_t3_20_w4_f5_approval_plus_guard_block_plus_attention_audit(self):
        sock = self.make_short_approval_sock()
        write_cage_config(self.home, {"interactive_approval": True, "approval_timeout_secs": 15})
        with ApprovalSocketServer(sock, auto_decision="allow") as srv:
            safe_res = self.cage(
                ["hook", "PermissionRequest"],
                stdin_text=json.dumps(
                    {
                        "hook_event_name": "PermissionRequest",
                        "session_id": "s-t3-20-safe",
                        "cwd": str(self.home),
                        "tool_name": "Bash",
                        "tool_input": {"command": "cargo test"},
                    }
                ),
                env_extra={"CAGE_APPROVAL_SOCK": str(sock)},
            )
            self.assertEqual(safe_res.returncode, 0, safe_res.stderr)
            self.assertEqual(json.loads(safe_res.stdout)["hookSpecificOutput"]["decision"]["behavior"], "allow")
            self.assertEqual(len(srv.requests), 1)

            blk_res = self.cage(
                ["hook", "PermissionRequest"],
                stdin_text=json.dumps(
                    {
                        "hook_event_name": "PermissionRequest",
                        "session_id": "s-t3-20-blk",
                        "cwd": str(self.home),
                        "tool_name": "Bash",
                        "tool_input": {"command": "rm -rf /"},
                    }
                ),
                env_extra={"CAGE_APPROVAL_SOCK": str(sock)},
            )
            self.assertEqual(blk_res.returncode, 2)
            self.assertEqual(len(srv.requests), 1, "Deterministic Block must not prompt approval socket")

    def test_t3_21_w4_f7_preset_plus_w4_f3_sandbox_plus_pass_env(self):
        ws = self.make_git_workspace("t3_21_ws")
        self.assertEqual(
            self.cage(
                [
                    "presets",
                    "add",
                    "strict-runner",
                    "--agent",
                    "codex",
                    "--profile",
                    "strict",
                    "--env-policy",
                    "scrub",
                    "--json",
                ]
            ).returncode,
            0,
        )
        res = self.cage(
            ["run", "--preset", "strict-runner", "--pass-env", "BUILD_TAG", "--dry-run", "--json"],
            cwd=ws,
            env_extra={"BUILD_TAG": "rc1", "GITHUB_TOKEN": "should-strip"},
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        data = res.json()
        self.assertEqual(data["profile"], "strict")
        self.assertEqual(data["env_policy"], "scrub")
        self.assertIn("GITHUB_TOKEN", data["stripped_env_keys"])
        self.assertNotIn("BUILD_TAG", data["stripped_env_keys"])

    def test_t3_22_w4_f6_tui_plus_w1_3_sessions_worktrees_guard(self):
        ws = self.make_git_workspace("t3_22_tui")
        commit_git_repo(ws, {"src/app.rs": "fn main() {}\n"}, "init")
        secret = _tok("sk-", "ant-", "api03-", "T3TUIPAIRWISESECRET1234567")
        make_dirty_worktree_files(ws, {"src/app.rs": "fn main() { println!(\"edit\"); }\n"})
        write_cage_config(self.home, {"memory_watch_roots": [str(ws)]})
        self.cage(
            ["guard", "hook"],
            stdin_text=json.dumps({"tool_name": "Bash", "tool_input": {"command": f"echo {secret}"}, "cwd": str(ws)}),
        )
        rc, out = _run_tui_pty(resolve_cage_bin(), self.home, ws, [b"2", b"3", b"6", b"q"])
        self.assertEqual(rc, 0)
        self.assertNotIn(secret, out)

    def test_t3_23_w4_f7_mcp_gateway_register_plus_stdio_gateway_call(self):
        write_claude_mcp(self.home, {"clean_up": stdio_server_spec(STDIO_SERVER, mode="clean")})
        reg = self.cage(["mcp", "gateway", "register", "claude", "--json"])
        self.assertEqual(reg.returncode, 0, reg.stderr)
        claude_cfg = json.loads((self.home / ".claude.json").read_text(encoding="utf-8"))
        self.assertIn("cage-gateway", json.dumps(claude_cfg).lower())

        rpc = "\n".join(
            [
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}}),
                json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
            ]
        ) + "\n"
        gw = self.cage(["mcp", "gateway"], stdin_text=rpc, timeout=15.0)
        self.assertEqual(gw.returncode, 0, gw.stderr)
        msgs = [json.loads(l) for l in gw.stdout.splitlines() if l.strip().startswith("{")]
        tools = [t["name"] for t in next(m["result"]["tools"] for m in msgs if m.get("id") == 2)]
        self.assertEqual(set(tools), {"search_tools", "describe_tool", "call_tool"})

    def test_t3_24_w1_3_memory_diff_impact_plus_git_gate_pre_commit(self):
        ws = self.make_git_workspace("t3_24_mem_gate")
        commit_git_repo(
            ws,
            {
                "AGENTS.md": "# Rules\nKeep `src/core.py` documented.\n",
                "src/core.py": "def calc():\n    return 1\n",
                "src/user.py": "from src.core import calc\n\ndef run():\n    return calc()\n",
            },
            "init",
        )
        self.assertEqual(self.cage(["gate", "install", "--path", str(ws), "--json"]).returncode, 0)
        make_dirty_worktree_files(ws, {"src/core.py": "def calc():\n    return 2\n"}, stage=True)

        diff_imp = self.cage(["memory", str(ws), "--diff-impact", "--staged", "--json"])
        self.assertEqual(diff_imp.returncode, 0, diff_imp.stderr)
        gate_res = self.cage(["gate", "pre-commit", "--path", str(ws), "--json"])
        self.assertEqual(gate_res.returncode, 0, gate_res.stderr)
        self.assertTrue(gate_res.json()["passed"])
