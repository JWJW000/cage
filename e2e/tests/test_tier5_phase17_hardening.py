"""Tier 5 Phase 17 Adversarial & Regression Hardening Suite:
Real Seatbelt .git/commondir/.git/worktrees/.git/modules Persistence Block,
Strict CLI Flag Validation, Cost CSV+JSON Envelope & Bare Non-TTY Fallback,
MCP Server Strict Type Rejection & Full 64-char SHA256, Transcript Export
HTML/MD Escaping & Metadata Redaction, and Packaging/CI Integrity Checks."""

from datetime import datetime, timedelta, timezone
import json
import os
import subprocess
import sys

from e2e.lib.env import IsolatedE2ETestCase, REPO_ROOT
from e2e.lib.fixtures import commit_git_repo, iso_utc


def _tok(*parts: str) -> str:
    return "".join(parts)


class TestTier5Phase17Hardening(IsolatedE2ETestCase):
    """Opaque-box E2E regressions covering Phase 17 P0/P1 fixes across Core, CLI, and Packaging."""

    def test_t5_p17_01_real_seatbelt_blocks_git_commondir_worktrees_and_modules_persistence(self):
        if sys.platform != "darwin":
            return
        ws = self.make_git_workspace("t5_p17_commondir")
        commit_git_repo(ws, {"README.md": "ok\n"}, "init")
        (ws / ".git" / "worktrees" / "w1").mkdir(parents=True, exist_ok=True)
        (ws / ".git" / "modules" / "m1").mkdir(parents=True, exist_ok=True)

        attempts = [
            (".git/commondir", "echo ../.git-alt > .git/commondir"),
            (".git/worktrees/w1/config", "echo '[core]' > .git/worktrees/w1/config"),
            (".git/modules/m1/config", "echo '[core]' > .git/modules/m1/config"),
        ]
        for rel, sh_cmd in attempts:
            res = self.cage(
                ["run", "--profile", "strict", "--", "/bin/sh", "-c", sh_cmd],
                cwd=ws,
            )
            self.assertNotEqual(
                res.returncode,
                0,
                f"Strict Seatbelt MUST kernel-deny writing {rel}: stdout={res.stdout} stderr={res.stderr}",
            )
            self.assertFalse(
                (ws / rel).exists(),
                f"Strict Seatbelt must not allow creating {rel}",
            )

    def test_t5_p17_02_cli_rejects_invalid_flags_and_filters_with_nonzero_exit(self):
        ws = self.make_git_workspace("t5_p17_cli_flags")
        commit_git_repo(ws, {"README.md": "ok\n"}, "init")

        invalid_invocations = [
            ["mcp", "gateway", "--policy", "bogus"],
            ["sessions", "search", "foo", "--agent", "bogus", "--json"],
            ["sessions", "export", "claude:nonexistent", "--format", "pdf", "--json"],
            ["report", "--format", "xml", "--json"],
            ["clean", "--id", "nonexistent-cache-xyz", "--json"],
            ["ci", "check", str(ws), "--skip", "secret", "--json"],
            ["sessions", "handoff", "claude:nonexistent", "--target", "bogus", "--json"],
        ]
        for args in invalid_invocations:
            res = self.cage(args, cwd=ws)
            self.assertNotEqual(
                res.returncode,
                0,
                f"Invalid CLI args {args} must exit non-zero, got 0: stdout={res.stdout}",
            )

    def test_t5_p17_03_cost_export_csv_json_envelope_and_bare_non_tty_fallback(self):
        csv_json = self.cage(["cost", "--export", "csv", "--json"])
        self.assertEqual(csv_json.returncode, 0, csv_json.stderr)
        data = csv_json.json()
        self.assertEqual(data.get("format"), "csv")
        self.assertIsInstance(data.get("content"), str)

        json_json = self.cage(["cost", "--export", "json", "--json"])
        self.assertEqual(json_json.returncode, 0, json_json.stderr)
        parsed = json_json.json()
        self.assertIsInstance(parsed, dict)
        self.assertNotIn("content", parsed)

        bare = self.cage([], stdin_text="")
        self.assertEqual(bare.returncode, 0, f"Bare cage with non-TTY stdin must fall back to status: {bare.stderr}")

    def test_t5_p17_04_mcp_serve_rejects_wrong_arg_types_and_emits_full_64_char_sha(self):
        ws = self.make_git_workspace("t5_p17_mcp_serve")
        commit_git_repo(
            ws,
            {
                "src/app.py": "def run():\n    return 1\n",
                "AGENTS.md": "# Rules\n- Core entry lives in `src/app.py`.\n",
            },
            "init",
        )
        rpc = "\n".join(
            [
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {"protocolVersion": "2024-11-05"},
                    }
                ),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {
                            "name": "run_pre_commit_gate",
                            "arguments": {
                                "project_path": str(ws),
                                "fail_on_broken_memory": "true",
                            },
                        },
                    }
                ),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {
                            "name": "edit_project_memory_line",
                            "arguments": {
                                "project_path": str(ws),
                                "source_path": str(ws / "AGENTS.md"),
                                "line_number": 2,
                                "new_line": "- Updated",
                                "expected_file_sha256": 12345,
                            },
                        },
                    }
                ),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {
                            "name": "verify_project_memory",
                            "arguments": {"project_path": str(ws)},
                        },
                    }
                ),
            ]
        ) + "\n"

        res = self.cage(["mcp", "serve"], stdin_text=rpc, cwd=ws)
        self.assertEqual(res.returncode, 0, res.stderr)
        msgs = {
            m["id"]: m
            for m in (
                json.loads(line)
                for line in res.stdout.splitlines()
                if line.strip().startswith("{")
            )
            if "id" in m
        }
        self.assertTrue(
            "error" in msgs[2] or msgs[2].get("result", {}).get("isError"),
            f"Non-bool fail_on_broken_memory must be rejected: {msgs[2]}",
        )
        self.assertTrue(
            "error" in msgs[3] or msgs[3].get("result", {}).get("isError"),
            f"Non-string expected_file_sha256 must be rejected: {msgs[3]}",
        )
        verify_text = msgs[4]["result"]["content"][0]["text"]
        self.assertRegex(
            verify_text,
            r"sha256=`[0-9a-f]{64}`",
            f"verify_project_memory must emit full 64-char sha256 on verified facts: {verify_text}",
        )

    def test_t5_p17_05_transcript_export_escapes_html_markdown_and_redacts_metadata(self):
        ws = self.make_git_workspace("t5_p17_tr_export")
        proj_dir = self.home / ".claude" / "projects" / "-tmp-p17-export"
        proj_dir.mkdir(parents=True, exist_ok=True)
        secret_tok = _tok("sk-", "ant-", "api03-", "P17ExportMetaSecret1234567890")
        now = iso_utc(datetime.now(timezone.utc) - timedelta(minutes=2))
        entry = {
            "type": "assistant",
            "sessionId": "sess-p17-e2e",
            "cwd": str(ws),
            "timestamp": f"{now} <img src=x onerror=alert(1)>",
            "message": {
                "id": "msg_p17_1",
                "model": f"claude-sonnet-{secret_tok}",
                "content": [
                    {"type": "text", "text": "Finished check."},
                    {"type": "tool_use", "name": f"Tool_{secret_tok}", "input": {}},
                ],
            },
        }
        (proj_dir / "sess-p17-e2e.jsonl").write_text(
            json.dumps(entry) + "\n", encoding="utf-8"
        )

        exp = self.cage(["sessions", "export", "claude:sess-p17-e2e", "--format", "md", "--json"])
        self.assertEqual(exp.returncode, 0, exp.stderr)
        content = exp.json()["content"]
        self.assertNotIn("<img src=x", content, f"HTML injection not escaped in MD export: {content}")
        self.assertIn("&lt;img", content)
        self.assertNotIn(
            secret_tok,
            exp.stdout,
            "Secrets in transcript metadata (model/tools_called) must be redacted on export",
        )

    def test_t5_p17_06_install_sh_and_workflows_enforce_integrity_and_unset_home_guard(self):
        inst = REPO_ROOT / "packaging" / "install.sh"
        res = subprocess.run(
            ["sh", str(inst)],
            capture_output=True,
            text=True,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("Neither CAGE_INSTALL_DIR nor HOME is set", res.stderr)
        self.assertNotIn("unbound variable", res.stderr)

        ci_yml = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        rel_yml = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        self.assertNotIn("|| pnpm install", ci_yml)
        self.assertNotIn("|| pnpm install", rel_yml)
        self.assertIn("draft: true", rel_yml)
        self.assertIn("gh release edit \"$TAG\" --draft=false", rel_yml)
        self.assertIn("sub_once(", rel_yml)
