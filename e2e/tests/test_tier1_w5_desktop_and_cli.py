"""Tier 1 Wave 5 & Wave 6 Coverage: Doctor, Checkpoints, Tool Trace, Context Diet, Repo Policy, Completions, TUI v3, and Desktop Wave 6 UX Studio."""

import json
import os
from pathlib import Path
import stat
import subprocess

from e2e.lib.browser import PreviewBrowserSession
from e2e.lib.env import IsolatedE2ETestCase, resolve_cage_bin
from e2e.lib.fixtures import commit_git_repo
from e2e.tests.test_tier1_r4_r5_packaging_ui_copy import _collect_ui_copy_violations
from e2e.tests.test_tier1_w4_handoff_approval_tui_presets import _run_tui_pty


class TestTier1W5DesktopAndCli(IsolatedE2ETestCase):
    """End-to-end happy-path coverage for Wave 5 & Wave 6 CLI, TUI v3, and Desktop UI."""

    def test_t1_w5_01_cli_doctor_json_and_fix(self):
        cfg_dir = self.home / ".config" / "cage"
        cfg_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(cfg_dir, 0o755)
        ws = self.make_git_workspace("w5_doc_ws")
        (ws / ".cage.toml").write_text('sandbox_profile = "strict"\n', encoding="utf-8")

        res = self.cage(["doctor", "--json"], cwd=ws)
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        self.assertIn("score", data)
        self.assertGreaterEqual(data["score"], 0)
        self.assertLessEqual(data["score"], 100)
        ids = {c["id"] for c in data["checks"]}
        for expected in (
            "DOC-CLI",
            "DOC-CONFIG",
            "DOC-HOOKS",
            "DOC-APPROVAL",
            "DOC-SANDBOX",
            "DOC-GATEWAY",
            "DOC-MCP-PINS",
            "DOC-TRACE",
            "DOC-POLICY",
        ):
            self.assertIn(expected, ids, f"Missing doctor check {expected}")

        fix_res = self.cage(["doctor", "--fix", "--json"])
        self.assertEqual(fix_res.returncode, 0, fix_res.stderr)
        fix_data = json.loads(fix_res.stdout)
        self.assertEqual(stat.S_IMODE(cfg_dir.stat().st_mode), 0o700)
        doc_cfg = next(c for c in fix_data["checks"] if c["id"] == "DOC-CONFIG")
        self.assertEqual(doc_cfg["status"], "ok")

    def test_t1_w5_02_cli_checkpoint_dedup_diff_stat_dry_run_file_restore_prune(self):
        ws = self.make_git_workspace("w5_ckpt_ws")
        commit_git_repo(
            ws,
            {
                "src/a.txt": "alpha v1\n",
                "src/b.txt": "beta v1\n",
            },
            "initial commit",
        )

        # Create baseline checkpoint
        c1 = self.cage(
            ["checkpoint", "create", str(ws), "--label", "baseline", "--json"]
        )
        self.assertEqual(c1.returncode, 0, c1.stderr)
        d1 = json.loads(c1.stdout)
        self.assertTrue(d1["created"])
        self.assertFalse(d1["deduplicated"])
        cp1_id = d1["checkpoint"]["id"]

        # Dedup on identical worktree should reuse latest checkpoint
        c1_dup = self.cage(
            ["checkpoint", "create", str(ws), "--dedup", "--json"]
        )
        self.assertEqual(c1_dup.returncode, 0, c1_dup.stderr)
        d1_dup = json.loads(c1_dup.stdout)
        self.assertTrue(d1_dup["deduplicated"])
        self.assertEqual(d1_dup["checkpoint"]["id"], cp1_id)

        # Modify both files
        (ws / "src/a.txt").write_text("alpha v2 mutated\n", encoding="utf-8")
        (ws / "src/b.txt").write_text("beta v2 mutated\n", encoding="utf-8")

        # Diff --stat & --json
        stat_res = self.cage(
            ["checkpoint", "diff", cp1_id, "--path", str(ws), "--stat"]
        )
        self.assertEqual(stat_res.returncode, 0, stat_res.stderr)
        self.assertIn("src/a.txt", stat_res.stdout)
        self.assertIn("src/b.txt", stat_res.stdout)

        diff_res = self.cage(
            ["checkpoint", "diff", cp1_id, "--path", str(ws), "--json"]
        )
        self.assertEqual(diff_res.returncode, 0, diff_res.stderr)
        diff_data = json.loads(diff_res.stdout)
        self.assertIn("src/a.txt", diff_data["changed_files"])
        self.assertIn("src/b.txt", diff_data["changed_files"])

        # Dry-run restore must leave both files mutated
        dry = self.cage(
            ["checkpoint", "restore", cp1_id, "--path", str(ws), "--dry-run", "--json"]
        )
        self.assertEqual(dry.returncode, 0, dry.stderr)
        dry_data = json.loads(dry.stdout)
        self.assertTrue(dry_data["dry_run"])
        self.assertEqual((ws / "src/a.txt").read_text(encoding="utf-8"), "alpha v2 mutated\n")

        # Single-file restore must restore ONLY src/a.txt and preserve src/b.txt
        part = self.cage(
            [
                "checkpoint",
                "restore",
                cp1_id,
                "--path",
                str(ws),
                "--file",
                "src/a.txt",
                "--json",
            ]
        )
        self.assertEqual(part.returncode, 0, part.stderr)
        part_data = json.loads(part.stdout)
        self.assertTrue(part_data["ok"])
        self.assertIsNotNone(part_data["safety_checkpoint_id"])
        self.assertEqual((ws / "src/a.txt").read_text(encoding="utf-8"), "alpha v1\n")
        self.assertEqual((ws / "src/b.txt").read_text(encoding="utf-8"), "beta v2 mutated\n")

        # Prune down to keep=1
        pr = self.cage(
            ["checkpoint", "prune", "--path", str(ws), "--keep", "1", "--json"]
        )
        self.assertEqual(pr.returncode, 0, pr.stderr)
        pr_data = json.loads(pr.stdout)
        self.assertTrue(pr_data["ok"])
        self.assertEqual(pr_data["kept_count"], 1)

    def test_t1_w5_03_cli_trace_and_multi_agent_post_tool_hooks(self):
        ws = self.make_git_workspace("w5_trace_ws")
        secret_tok = "".join(["sk-", "ant-", "api03-", "TRACEHOOKSECRETKEY1234567890"])

        # 1. Claude PostToolUse (ok)
        p1 = json.dumps(
            {
                "hook_event_name": "PostToolUse",
                "tool_name": "Read",
                "tool_input": {"file_path": "src/main.rs"},
                "tool_response": {"output": f"key={secret_tok}"},
                "cwd": str(ws),
            }
        )
        r1 = self.cage(["hook", "PostToolUse"], stdin_text=p1)
        self.assertEqual(r1.returncode, 0, r1.stderr)

        # 2. Claude PostToolUseFailure (error)
        p2 = json.dumps(
            {
                "hook_event_name": "PostToolUseFailure",
                "tool_name": "Bash",
                "tool_input": {"command": "cargo test"},
                "error": "compilation failed",
                "cwd": str(ws),
            }
        )
        r2 = self.cage(["hook", "PostToolUseFailure"], stdin_text=p2)
        self.assertEqual(r2.returncode, 0, r2.stderr)

        # 3. Cursor afterShellExecution
        p3 = json.dumps(
            {
                "hook_event_name": "afterShellExecution",
                "command": "pnpm test",
                "exit_code": 1,
                "output": "test failed",
                "cwd": str(ws),
            }
        )
        r3 = self.cage(["hook", "afterShellExecution"], stdin_text=p3)
        self.assertEqual(r3.returncode, 0, r3.stderr)

        # 4. Gemini AfterTool
        p4 = json.dumps(
            {
                "hook_event_name": "AfterTool",
                "tool_name": "run_shell_command",
                "tool_input": {"command": "echo ok"},
                "tool_response": {"stdout": "ok"},
                "cwd": str(ws),
            }
        )
        r4 = self.cage(["hook", "AfterTool"], stdin_text=p4)
        self.assertEqual(r4.returncode, 0, r4.stderr)

        tr = self.cage(["trace", "--hours", "1", "--json"])
        self.assertEqual(tr.returncode, 0, tr.stderr)
        data = json.loads(tr.stdout)
        self.assertGreaterEqual(data["total_calls"], 4)
        self.assertGreaterEqual(data["error_calls"], 2)
        # Secret token must be redacted in stored trace
        self.assertNotIn(secret_tok, tr.stdout)

    def test_t1_w5_04_cli_diet_per_agent_and_write_claudeignore(self):
        ws = self.make_git_workspace("w5_diet_ws")
        commit_git_repo(ws, {"README.md": "# diet\n"}, "init")
        (ws / "CLAUDE.md").write_text("# Claude rules\n" + ("rule line\n" * 60), encoding="utf-8")
        (ws / "AGENTS.md").write_text("# Agents rules\n" + ("agent line\n" * 40), encoding="utf-8")
        big_dir = ws / "dist"
        big_dir.mkdir(exist_ok=True)
        (big_dir / "bundle.js").write_bytes(b"a" * (600 * 1024))

        r_all = self.cage(["diet", str(ws), "--json"])
        self.assertEqual(r_all.returncode, 0, r_all.stderr)
        d_all = json.loads(r_all.stdout)
        self.assertGreater(d_all["cold_start_tokens_total"], 0)
        self.assertGreaterEqual(len(d_all["instruction_files"]), 2)
        self.assertGreaterEqual(len(d_all["large_unignored_files"]), 1)
        self.assertIn("by_agent", d_all)
        self.assertGreaterEqual(len(d_all["by_agent"]), 2)

        r_claude = self.cage(["diet", str(ws), "--agent", "claude", "--json"])
        self.assertEqual(r_claude.returncode, 0, r_claude.stderr)
        d_claude = json.loads(r_claude.stdout)
        self.assertGreater(d_claude["instruction_tokens"], 0)

        r_write = self.cage(["diet", str(ws), "--write-claudeignore", "--json"])
        self.assertEqual(r_write.returncode, 0, r_write.stderr)
        ci = ws / ".claudeignore"
        self.assertTrue(ci.exists())
        self.assertIn("dist/", ci.read_text(encoding="utf-8"))

    def test_t1_w5_05_cli_policy_init_trust_revoke_and_guard_check(self):
        ws = self.make_git_workspace("w5_policy_ws")
        commit_git_repo(ws, {"src/lib.rs": "pub fn ok() {}\n"}, "init")

        init_res = self.cage(
            ["policy", "init", str(ws), "--preset", "strict", "--trust", "--json"]
        )
        self.assertEqual(init_res.returncode, 0, init_res.stderr)
        init_data = json.loads(init_res.stdout)
        self.assertTrue(init_data["exists"])
        self.assertEqual(init_data["trust_state"], "trusted")
        self.assertTrue((ws / ".cage.toml").exists())

        # Update .cage.toml with a custom repo-level blocked command pattern and re-verify guard check
        (ws / ".cage.toml").write_text(
            'sandbox_profile = "strict"\nblocked_command_patterns = ["custom-danger-deploy"]\n',
            encoding="utf-8",
        )

        # Tightenings apply even when tampered/untrusted!
        chk = self.cage(
            ["guard", "check", "custom-danger-deploy --prod", "--json"],
            cwd=ws,
        )
        self.assertEqual(chk.returncode, 2, f"Expected exit 2 for blocked command: {chk.stderr}")
        chk_data = json.loads(chk.stdout)
        self.assertEqual(chk_data["decision"], "block")
        self.assertEqual(chk_data["rule_id"], "REPO-POLICY-BLOCK")

        # Trust and then revoke
        tr = self.cage(["policy", "trust", str(ws), "--json"])
        self.assertEqual(tr.returncode, 0, tr.stderr)
        self.assertEqual(json.loads(tr.stdout)["trust_state"], "trusted")

        rev = self.cage(["policy", "revoke", str(ws), "--json"])
        self.assertEqual(rev.returncode, 0, rev.stderr)
        self.assertEqual(json.loads(rev.stdout)["trust_state"], "untrusted")

    def test_t1_w5_06_cli_completions_and_attention_pending(self):
        for shell in ("zsh", "bash", "fish"):
            r = self.cage(["completions", shell])
            self.assertEqual(r.returncode, 0, f"completions {shell} failed: {r.stderr}")
            self.assertGreater(len(r.stdout.strip()), 80)

        sock = self.make_short_approval_sock()
        pend = self.cage(
            ["attention", "pending", "--json"],
            env_extra={"CAGE_APPROVAL_SOCK": str(sock)},
        )
        self.assertEqual(pend.returncode, 0, pend.stderr)
        parsed = json.loads(pend.stdout)
        self.assertIsInstance(parsed, list)

    def test_t1_w5_07_tui_v3_7_tabs_pty_smoke(self):
        ws = self.make_git_workspace("w5_tui7_ws")
        commit_git_repo(ws, {"README.md": "hello\n"}, "init")
        rc, out = _run_tui_pty(
            resolve_cage_bin(),
            self.home,
            ws,
            [b"7", b"6", b"t", b"1", b"q"],
        )
        self.assertEqual(rc, 0, f"cage tui v3 exited non-zero: {rc}")
        for tab in ("Overview", "Sessions", "Worktrees", "Ports", "Cost", "Guard", "Checkpoints"):
            self.assertIn(tab, out, f"TUI v3 missing tab '{tab}'")

    def test_t1_w5_08_desktop_wave6_ui_studio_and_copy_gate(self):
        # 1. Zero clean-ui-copy violations across all frontend & Rust files
        violations = _collect_ui_copy_violations()
        self.assertEqual(violations, [], f"UI copy violations found: {violations[:5]}")

        # 2. Playwright smoke across Wave 6 Desktop views + Popover
        with PreviewBrowserSession() as session:
            # Main app (1060x700 standard desktop size)
            ctx, page = session.open_page("?demo=1", viewport={"width": 1060, "height": 700})
            try:
                # Overview: Loop-Alert banner + Approval expand + Doctor jump card
                ov_body = page.locator("body").inner_text()
                self.assertIn("死循环熔断告警", ov_body)
                self.assertIn("环境体检", ov_body)
                self.assertIn("实时审批", ov_body)
                page.locator("button", has_text="详情").first.click()
                page.wait_for_timeout(120)
                self.assertIn("带原因拒绝", page.locator("body").inner_text())

                # Runtime -> Checkpoints: syntax diff + per-file restore + dry-run confirm
                page.locator("button.nav-item", has_text="运行时").click()
                page.wait_for_timeout(180)
                page.locator("button", has_text="影子快照").first.click()
                page.wait_for_timeout(180)
                page.locator("button", has_text="查看差异").first.click()
                page.wait_for_timeout(180)
                ckpt_body = page.locator("body").inner_text()
                self.assertIn("仅恢复此文件", ckpt_body)
                page.locator("button", has_text="回滚至此").first.click()
                page.wait_for_timeout(180)
                self.assertIn("确认回滚", page.locator("body").inner_text())

                # Guard -> Tool Trace: filters & bloated MCP actions
                page.locator("button.nav-item", has_text="护栏与清理").click()
                page.wait_for_timeout(180)
                page.locator("button", has_text="工具追踪").first.click()
                page.wait_for_timeout(180)
                trace_body = page.locator("body").inner_text()
                self.assertIn("死循环熔断告警", trace_body)
                self.assertIn("最近工具调用", trace_body)

                # Memory -> Sources: Context Diet 3-list + per-agent tabs + .cage.toml Policy
                page.locator("button.nav-item", has_text="项目记忆").click()
                page.wait_for_timeout(220)
                page.locator("button", has_text="记忆源").first.click()
                page.wait_for_timeout(240)
                mem_body = page.locator("body").inner_text()
                self.assertIn("工作区冷启动税分析", mem_body)
                self.assertIn("规范文件", mem_body)
                self.assertIn("重型 MCP", mem_body)
                self.assertIn("大体积文件", mem_body)
                self.assertIn("信任门控仓级策略", mem_body)
                self.assertIn("待授权写入路径", mem_body)

                self.assertFalse(session.has_horizontal_overflow(page))
                self.assertEqual(session.console_errors, [])
                self.assertEqual(session.page_errors, [])
            finally:
                ctx.close()

            # Light theme smoke at 1060x700
            ctx_lt, p_lt = session.open_page(
                "?demo=1&theme=light", viewport={"width": 1060, "height": 700}
            )
            try:
                self.assertEqual(
                    p_lt.evaluate("document.documentElement.dataset.theme"), "light"
                )
                self.assertIn("死循环熔断告警", p_lt.locator("body").inner_text())
                self.assertFalse(session.has_horizontal_overflow(p_lt))
                self.assertEqual(session.console_errors, [])
                self.assertEqual(session.page_errors, [])
            finally:
                ctx_lt.close()

            # Popover: Loop-Alert strip + Quick-Launch Presets
            ctx_pop, p_pop = session.open_page(
                "?demo=1&view=popover", viewport={"width": 360, "height": 580}
            )
            try:
                pop_body = p_pop.locator("body").inner_text()
                self.assertIn("死循环告警", pop_body)
                self.assertIn("沙箱快捷启动", pop_body)
                self.assertFalse(session.has_horizontal_overflow(p_pop))
                self.assertEqual(session.console_errors, [])
                self.assertEqual(session.page_errors, [])
            finally:
                ctx_pop.close()
