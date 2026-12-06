"""Tier 1 Wave 4 Coverage: W4-F4 (Handoff/Resume), W4-F5 (Approval Bridge), W4-F6 (TUI 6-Tab PTY), W4-F7 (Presets/Clean/Gateway/UI Copy)."""

from datetime import datetime, timedelta, timezone
import fcntl
import json
import os
from pathlib import Path
import pty
import select
import stat
import struct
import subprocess
import termios
import time

from e2e.lib.browser import PreviewBrowserSession
from e2e.lib.env import E2E_ROOT, IsolatedE2ETestCase, clean_env, resolve_cage_bin
from e2e.lib.fixtures import (
    ApprovalSocketServer,
    commit_git_repo,
    iso_utc,
    stdio_server_spec,
    write_cage_config,
    write_claude_mcp,
    write_claude_transcript,
    write_codex_transcript,
    write_opencode_transcript,
    write_poisoned_skill,
)
from e2e.tests.test_tier1_r4_r5_packaging_ui_copy import _collect_ui_copy_violations

STDIO_SERVER = E2E_ROOT / "lib" / "fake_mcp_stdio.py"


def _tok(*parts) -> str:
    return "".join(parts)


def _run_tui_pty(cage_bin: str, home: Path, cwd: Path, keys: list, timeout: float = 8.0) -> tuple:
    """Spawn `cage tui` inside a 120x32 PTY, feed keystrokes, return (returncode, decoded_output)."""
    master_fd, slave_fd = pty.openpty()
    fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, struct.pack("HHHH", 32, 120, 0, 0))
    env = clean_env(home)
    proc = subprocess.Popen(
        [cage_bin, "tui"],
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        env=env,
        cwd=str(cwd),
        close_fds=True,
    )
    os.close(slave_fd)
    chunks = []

    def drain(dur: float, *, stop_on_first_chunk: bool = False):
        end = time.monotonic() + dur
        while time.monotonic() < end:
            rem = max(0.01, end - time.monotonic())
            r, _, _ = select.select([master_fd], [], [], min(0.05, rem))
            if r:
                try:
                    data = os.read(master_fd, 4096)
                    if not data:
                        break
                    chunks.append(data)
                    if stop_on_first_chunk:
                        # Allow one short burst for frame completion, then return
                        end = min(end, time.monotonic() + 0.15)
                except OSError:
                    break

    try:
        # Wait for initial TUI frame/raw mode readiness before sending keys
        drain(2.5, stop_on_first_chunk=True)
        for k in keys:
            if proc.poll() is not None:
                break
            os.write(master_fd, k)
            drain(0.15)
        deadline = time.monotonic() + timeout
        while proc.poll() is None and time.monotonic() < deadline:
            r, _, _ = select.select([master_fd], [], [], 0.05)
            if r:
                try:
                    data = os.read(master_fd, 4096)
                    if data:
                        chunks.append(data)
                except OSError:
                    pass
        if proc.poll() is None:
            raise subprocess.TimeoutExpired(proc.args, timeout)
        drain(0.1)
        rc = proc.wait(timeout=1.0)
    except Exception:
        proc.kill()
        proc.wait(timeout=2.0)
        raise
    finally:
        try:
            os.close(master_fd)
        except OSError:
            pass
    return rc, b"".join(chunks).decode("utf-8", errors="replace")


class TestTier1W4HandoffApprovalTuiPresets(IsolatedE2ETestCase):
    """20 happy-path tests (5 each for W4-F4, W4-F5, W4-F6, W4-F7)."""

    # ------------------------------------------------------------------
    # W4-F4: Cross-Agent Session Handoff & Resume (5 tests)
    # ------------------------------------------------------------------

    def test_t1_w4_f4_01_sessions_handoff_generates_redacted_brief(self):
        ws = self.make_git_workspace("f4_hf_ws")
        commit_git_repo(ws, {"src/auth.rs": "pub fn verify() -> bool { true }\n"}, "init auth")
        now = datetime.now(timezone.utc) - timedelta(minutes=5)
        secret = _tok("sk-", "ant-", "api03-", "HANDOFFSECRETKEY1234567890AB")
        write_claude_transcript(
            self.home,
            str(ws),
            "sess-hf-1",
            [
                {"role": "user", "timestamp": iso_utc(now), "text": "Fix JWT verify in src/auth.rs"},
                {
                    "role": "assistant",
                    "timestamp": iso_utc(now),
                    "text": f"Error: invalid key {secret} while editing src/auth.rs",
                    "tools": ["Edit"],
                    "tool_input": {"file_path": str(ws / "src/auth.rs")},
                },
            ],
        )

        res = self.cage(["sessions", "handoff", "claude:sess-hf-1", "--target", "codex", "--json"])
        self.assertEqual(res.returncode, 0, f"sessions handoff failed: {res.stderr}")
        data = res.json()
        self.assertTrue(data["redacted"])
        self.assertEqual(data["target_agent"], "codex")
        self.assertNotIn(secret, res.stdout)
        self.assertNotIn(secret, data["prompt_markdown"])
        self.assertRegex(data["prompt_markdown"], r'<telemetry_context\s+[^>]*>')
        self.assertIn("</telemetry_context>", data["prompt_markdown"])
        self.assertLessEqual(data["char_count"], 6000)

    def test_t1_w4_f4_02_sessions_handoff_write_0600_and_git_exclude(self):
        ws = self.make_git_workspace("f4_write_ws")
        commit_git_repo(ws, {"README.md": "# Handoff\n"}, "init")
        now = datetime.now(timezone.utc) - timedelta(minutes=5)
        write_claude_transcript(
            self.home,
            str(ws),
            "sess-hf-2",
            [{"role": "user", "timestamp": iso_utc(now), "text": "Prepare release checklist"}],
        )

        # Default --write goes to ~/.config/cage/handoffs/<id>.md with 0600 perms
        res_default = self.cage(["sessions", "handoff", "claude:sess-hf-2", "--write", "--json"])
        self.assertEqual(res_default.returncode, 0, f"sessions handoff --write failed: {res_default.stderr}")
        written_default = Path(res_default.json()["written_path"])
        self.assertTrue(written_default.is_file())
        mode = stat.S_IMODE(written_default.stat().st_mode)
        self.assertEqual(mode, 0o600, f"Expected 0600 permissions on handoff file, got {oct(mode)}")

        # Project .cage/handoff.md adds .cage/ to .git/info/exclude
        proj_handoff = ws / ".cage" / "handoff.md"
        res_proj = self.cage(
            ["sessions", "handoff", "claude:sess-hf-2", "--write", str(proj_handoff), "--json"]
        )
        self.assertEqual(res_proj.returncode, 0, f"sessions handoff --write <path> failed: {res_proj.stderr}")
        self.assertTrue(proj_handoff.is_file())
        exclude_txt = (ws / ".git" / "info" / "exclude").read_text(encoding="utf-8")
        self.assertIn(".cage/", exclude_txt)

    def test_t1_w4_f4_03_sessions_resume_dry_run_argv_plans(self):
        ws = self.make_git_workspace("f4_res_ws")
        now = datetime.now(timezone.utc) - timedelta(minutes=5)
        write_claude_transcript(
            self.home,
            str(ws),
            "sess-abc-1",
            [{"role": "user", "timestamp": iso_utc(now), "text": "Claude session"}],
        )
        write_codex_transcript(
            self.home,
            str(ws),
            "sess-xyz-2",
            [{"role": "user", "timestamp": iso_utc(now), "text": "Codex session"}],
        )
        write_opencode_transcript(
            self.home,
            str(ws),
            "sess-oc-3",
            [{"role": "user", "text": "OpenCode session"}],
        )
        expected = [
            ("claude:sess-abc-1", "claude", ["claude", "--resume", "sess-abc-1"]),
            ("codex:sess-xyz-2", "codex", ["codex", "resume", "sess-xyz-2"]),
            ("opencode:sess-oc-3", "opencode", ["opencode", "-s", "sess-oc-3"]),
        ]
        for ref, agent, argv in expected:
            res = self.cage(["sessions", "resume", ref, "--dry-run", "--json"])
            self.assertEqual(res.returncode, 0, f"sessions resume {ref} failed: {res.stderr}")
            data = res.json()
            self.assertTrue(data["supported"])
            self.assertEqual(data["agent_id"], agent)
            self.assertEqual(data["argv"], argv)

    def test_t1_w4_f4_04_demo_overview_session_handoff_and_resume_actions(self):
        with PreviewBrowserSession() as session:
            ctx, page = session.open_page("?demo=1")
            try:
                page.locator("button.nav-item", has_text="总览").click()
                page.wait_for_timeout(150)
                handoff_btn = page.locator("button", has_text="交接").first
                resume_btn = page.locator("button", has_text="继续").first
                self.assertTrue(handoff_btn.is_visible(), "OverviewView missing 交接 button")
                self.assertTrue(resume_btn.is_visible(), "OverviewView missing 继续 button")
                handoff_btn.click()
                page.wait_for_timeout(150)
                body = page.locator("body").inner_text()
                for tok in (
                    "会话交接",
                    "目标 Agent",
                    "已脱敏 ·",
                    "复制提示词",
                    "保存交接文件",
                    "在新终端继续",
                ):
                    self.assertIn(tok, body, f"Handoff drawer missing '{tok}'")
                self.assertEqual(session.console_errors, [])
                self.assertEqual(session.page_errors, [])
            finally:
                ctx.close()

    def test_t1_w4_f4_05_demo_runtime_replay_drawer_handoff_buttons(self):
        with PreviewBrowserSession() as session:
            ctx, page = session.open_page("?demo=1")
            try:
                page.locator("button.nav-item", has_text="运行时").click()
                page.wait_for_timeout(150)
                hist_tab = page.locator("button.seg-option", has_text="历史会话")
                self.assertGreater(hist_tab.count(), 0, "RuntimeView missing 历史会话 tab")
                hist_tab.first.click()
                page.wait_for_timeout(150)
                hit_row = page.locator(".list-row.clickable").first
                self.assertTrue(
                    hit_row.is_visible(),
                    "RuntimeView 历史会话 missing clickable session hit row",
                )
                hit_row.click()
                page.wait_for_timeout(150)
                body = page.locator("body").inner_text()
                self.assertIn("会话回放", body)
                self.assertIn("交接摘要", body)
                self.assertIn("继续会话", body)
                self.assertEqual(session.console_errors, [])
                self.assertEqual(session.page_errors, [])
            finally:
                ctx.close()

    # ------------------------------------------------------------------
    # W4-F5: Interactive Desktop Approval Bridge (5 tests)
    # ------------------------------------------------------------------

    def test_t1_w4_f5_01_approval_bridge_live_allow_roundtrip(self):
        sock = self.make_short_approval_sock()
        write_cage_config(self.home, {"interactive_approval": True, "approval_timeout_secs": 15})
        payload = {
            "hook_event_name": "PermissionRequest",
            "session_id": "sess-app-allow",
            "cwd": str(self.home),
            "tool_name": "Bash",
            "tool_input": {"command": "npm test"},
            "message": "Run npm test",
        }
        with ApprovalSocketServer(sock) as srv:
            env = clean_env(self.home, env_extra={"CAGE_APPROVAL_SOCK": str(sock)})
            proc = subprocess.Popen(
                [resolve_cage_bin(), "hook", "PermissionRequest"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
            )
            proc.stdin.write(json.dumps(payload))
            proc.stdin.close()
            proc.stdin = None
            req = srv.wait_for_request(timeout=5.0)
            self.assertTrue(req.get("request_id"))
            approve_res = self.cage(
                ["attention", "approve", req["request_id"], "--json"],
                env_extra={"CAGE_APPROVAL_SOCK": str(sock)},
            )
            self.assertEqual(approve_res.returncode, 0, f"attention approve failed: {approve_res.stderr}")
            out, err = proc.communicate(timeout=5.0)
            self.assertEqual(proc.returncode, 0, f"hook PermissionRequest failed: {err}")
            decision_json = json.loads(out)
            self.assertEqual(
                decision_json["hookSpecificOutput"]["decision"]["behavior"],
                "allow",
            )

    def test_t1_w4_f5_02_approval_bridge_live_deny_roundtrip(self):
        sock = self.make_short_approval_sock()
        write_cage_config(self.home, {"interactive_approval": True, "approval_timeout_secs": 15})
        payload = {
            "hook_event_name": "PermissionRequest",
            "session_id": "sess-app-deny",
            "cwd": str(self.home),
            "tool_name": "Bash",
            "tool_input": {"command": "npm publish"},
            "message": "Publish package",
        }
        with ApprovalSocketServer(sock) as srv:
            env = clean_env(self.home, env_extra={"CAGE_APPROVAL_SOCK": str(sock)})
            proc = subprocess.Popen(
                [resolve_cage_bin(), "hook", "PermissionRequest"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
            )
            proc.stdin.write(json.dumps(payload))
            proc.stdin.close()
            proc.stdin = None
            req = srv.wait_for_request(timeout=5.0)
            deny_res = self.cage(
                ["attention", "deny", req["request_id"], "--reason", "blocked by developer", "--json"],
                env_extra={"CAGE_APPROVAL_SOCK": str(sock)},
            )
            self.assertEqual(deny_res.returncode, 0, f"attention deny failed: {deny_res.stderr}")
            out, err = proc.communicate(timeout=5.0)
            self.assertEqual(proc.returncode, 0, f"hook PermissionRequest deny failed: {err}")
            decision_json = json.loads(out)
            self.assertEqual(
                decision_json["hookSpecificOutput"]["decision"]["behavior"],
                "deny",
            )
            guard_log = self.home / ".config" / "cage" / "guard-events.jsonl"
            self.assertTrue(guard_log.is_file(), "Denied approval must record a GuardEvent")

    def test_t1_w4_f5_03_approval_bridge_offline_fast_fallback(self):
        sock = self.make_short_approval_sock()
        write_cage_config(self.home, {"interactive_approval": True, "approval_timeout_secs": 30})
        payload = {
            "hook_event_name": "PermissionRequest",
            "session_id": "sess-offline",
            "cwd": str(self.home),
            "tool_name": "Bash",
            "tool_input": {"command": "pytest -q"},
        }
        res = self.cage(
            ["hook", "PermissionRequest"],
            stdin_text=json.dumps(payload),
            env_extra={"CAGE_APPROVAL_SOCK": str(sock)},
        )
        self.assertEqual(res.returncode, 0, f"Offline fallback failed: {res.stderr}")
        self.assertEqual(res.stdout.strip(), "", "Offline fallback must emit empty stdout for terminal fallback")
        self.assertLess(res.elapsed_ms, 3000.0, f"Offline fallback took too long: {res.elapsed_ms}ms")
        attn_log = self.home / ".config" / "cage" / "attention-events.jsonl"
        self.assertTrue(attn_log.is_file())
        records = [
            json.loads(line)
            for line in attn_log.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertTrue(
            any(
                rec.get("event_type") == "approval_wait" and "等待审批" in rec.get("message", "")
                for rec in records
            ),
            f"Expected approval_wait event in {records}",
        )

    def test_t1_w4_f5_04_demo_popover_live_approval_card_allow_and_deny(self):
        with PreviewBrowserSession() as session:
            ctx, page = session.open_page("?demo=1&view=popover", viewport={"width": 360, "height": 520})
            try:
                body = page.locator("body").inner_text()
                self.assertIn("实时审批", body)
                self.assertIn("剩余", body)
                allow_btn = page.locator("button", has_text="放行").first
                self.assertTrue(allow_btn.is_visible())
                allow_btn.click()
                page.wait_for_timeout(150)
                self.assertFalse(session.has_horizontal_overflow(page))
                self.assertEqual(session.console_errors, [])
                self.assertEqual(session.page_errors, [])
            finally:
                ctx.close()

    def test_t1_w4_f5_05_demo_overview_live_approval_card(self):
        with PreviewBrowserSession() as session:
            ctx, page = session.open_page("?demo=1")
            try:
                page.locator("button.nav-item", has_text="总览").click()
                page.wait_for_timeout(150)
                body = page.locator("body").inner_text()
                self.assertIn("实时审批", body)
                deny_btn = page.locator("button", has_text="拒绝").first
                self.assertTrue(deny_btn.is_visible())
                deny_btn.click()
                page.wait_for_timeout(150)
                self.assertEqual(session.console_errors, [])
                self.assertEqual(session.page_errors, [])
            finally:
                ctx.close()

    # ------------------------------------------------------------------
    # W4-F6: cage tui Wave 2-4 Parity (5 tests)
    # ------------------------------------------------------------------

    def test_t1_w4_f6_01_tui_6_tabs_pty_render_and_quit(self):
        ws = self.make_git_workspace("f6_tui_ws")
        rc, out = _run_tui_pty(resolve_cage_bin(), self.home, ws, [b"q"])
        self.assertEqual(rc, 0, f"cage tui quit exited non-zero: {rc}")
        for tab in ("Overview", "Sessions", "Worktrees", "Ports", "Cost", "Guard"):
            self.assertIn(tab, out, f"TUI missing tab '{tab}'")

    def test_t1_w4_f6_02_tui_tab_jump_1_through_6_and_tab_cycle(self):
        ws = self.make_git_workspace("f6_jump_ws")
        rc, out = _run_tui_pty(
            resolve_cage_bin(),
            self.home,
            ws,
            [b"2", b"3", b"4", b"5", b"6", b"\t", b"1", b"q"],
        )
        self.assertEqual(rc, 0)
        self.assertGreater(len(out), 100)

    def test_t1_w4_f6_03_tui_worktrees_diff_modal_key_d(self):
        ws = self.make_git_workspace("f6_diff_ws")
        commit_git_repo(ws, {"main.rs": "fn main() {}\n"}, "init")
        (ws / "main.rs").write_text("fn main() { println!(\"changed\"); }\n", encoding="utf-8")
        write_cage_config(self.home, {"memory_watch_roots": [str(ws)]})
        rc, _out = _run_tui_pty(resolve_cage_bin(), self.home, ws, [b"3", b"d", b"\x1b", b"q"])
        self.assertEqual(rc, 0)

    def test_t1_w4_f6_04_tui_sessions_redacts_secrets_in_pty(self):
        ws = self.make_git_workspace("f6_redact_ws")
        secret = _tok("sk-", "ant-", "api03-", "TUISECRETLEAKTEST1234567890")
        self.cage(
            ["guard", "hook"],
            stdin_text=json.dumps({"tool_name": "Bash", "tool_input": {"command": f"echo {secret}"}, "cwd": str(ws)}),
        )
        rc, out = _run_tui_pty(resolve_cage_bin(), self.home, ws, [b"2", b"6", b"q"])
        self.assertEqual(rc, 0)
        self.assertNotIn(secret, out, "Raw secret leaked in cage tui PTY output")

    def test_t1_w4_f6_05_bare_cage_non_tty_falls_back_to_status(self):
        res = self.cage([])
        self.assertEqual(res.returncode, 0, f"Bare non-TTY cage failed: {res.stderr}")
        self.assertGreater(len(res.stdout.strip()), 20)

    # ------------------------------------------------------------------
    # W4-F7: Launch Presets, Focus Alerts & Parity Polish (5 tests)
    # ------------------------------------------------------------------

    def test_t1_w4_f7_01_presets_add_list_run_remove_lifecycle(self):
        ws = self.make_git_workspace("f7_preset_ws")
        add_res = self.cage(
            [
                "presets",
                "add",
                "audit-pr",
                "--agent",
                "claude",
                "--profile",
                "review",
                "--env-policy",
                "scrub",
                "--terminal",
                "ghostty",
                "--prompt-prefix",
                "Review PR carefully",
                "--json",
            ]
        )
        self.assertEqual(add_res.returncode, 0, f"presets add failed: {add_res.stderr}")

        lst_res = self.cage(["presets", "list", "--json"])
        self.assertEqual(lst_res.returncode, 0, f"presets list failed: {lst_res.stderr}")
        names = [p["name"] for p in lst_res.json()]
        self.assertIn("audit-pr", names)

        run_res = self.cage(["run", "--preset", "audit-pr", "--dry-run", "--json"], cwd=ws)
        self.assertEqual(run_res.returncode, 0, f"run --preset failed: {run_res.stderr}")
        self.assertEqual(run_res.json()["profile"], "review")
        self.assertEqual(run_res.json()["env_policy"], "scrub")

        rem_res = self.cage(["presets", "remove", "audit-pr", "--json"])
        self.assertEqual(rem_res.returncode, 0, f"presets remove failed: {rem_res.stderr}")
        after_names = [p["name"] for p in self.cage(["presets", "list", "--json"]).json()]
        self.assertNotIn("audit-pr", after_names)

    def test_t1_w4_f7_02_clean_dry_run_and_apply(self):
        dry = self.cage(["clean", "--dry-run", "--json"])
        self.assertEqual(dry.returncode, 0, f"cage clean --dry-run failed: {dry.stderr}")
        live = self.cage(["clean", "--all", "--json"])
        self.assertEqual(live.returncode, 0, f"cage clean --all failed: {live.stderr}")

    def test_t1_w4_f7_03_mcp_gateway_register_and_status(self):
        write_claude_mcp(self.home, {"upstream_one": stdio_server_spec(STDIO_SERVER, mode="clean")})
        reg = self.cage(["mcp", "gateway", "register", "claude", "--dry-run", "--json"])
        self.assertEqual(reg.returncode, 0, f"mcp gateway register failed: {reg.stderr}")
        st = self.cage(["mcp", "gateway", "--status", "--json"])
        self.assertEqual(st.returncode, 0)
        self.assertIn("targets", st.json())
        # Verify stdio `cage mcp gateway` still works with no subcommand
        rpc = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}) + "\n"
        gw = self.cage(["mcp", "gateway"], stdin_text=rpc, timeout=15.0)
        self.assertEqual(gw.returncode, 0, gw.stderr)
        self.assertIn("search_tools", gw.stdout)

    def test_t1_w4_f7_04_skills_sync_includes_opencode_and_demo_parity(self):
        write_poisoned_skill(self.home, "oc-skill", agent="claude", body="# OC Skill\n\nSafe.\n")
        sync_res = self.cage(
            ["skills", "sync", "oc-skill", "--targets", "claude,opencode", "--dry-run", "--json"]
        )
        self.assertEqual(sync_res.returncode, 0, f"skills sync opencode failed: {sync_res.stderr}")
        self.assertIn("opencode", sync_res.json()["linked_targets"])

        with PreviewBrowserSession() as session:
            ctx, page = session.open_page("?demo=1")
            try:
                page.locator("button.nav-item", has_text="Agent 与 MCP").click()
                page.wait_for_timeout(150)
                gw_tab = page.locator("button.seg-option", has_text="网关").first
                if gw_tab.count() > 0:
                    gw_tab.click()
                    page.wait_for_timeout(120)
                self.assertIn("一键接入网关", page.locator("body").inner_text())

                skills_tab = page.locator("button.seg-option", has_text="技能").first
                if skills_tab.count() > 0:
                    skills_tab.click()
                    page.wait_for_timeout(120)
                self.assertIn("opencode", page.locator("body").inner_text().lower())

                page.locator("button.nav-item", has_text="护栏与清理").click()
                page.wait_for_timeout(150)
                gc_txt = page.locator("body").inner_text()
                self.assertIn("快捷启动预设", gc_txt)
                self.assertIn("对比范围", gc_txt)
                self.assertIn("工作区信任", gc_txt)
                self.assertEqual(session.console_errors, [])
                self.assertEqual(session.page_errors, [])
            finally:
                ctx.close()

    def test_t1_w4_f7_05_settings_notify_filter_and_clean_ui_copy_zero_violations(self):
        with PreviewBrowserSession() as session:
            ctx, page = session.open_page("?demo=1")
            try:
                page.locator("button.nav-item", has_text="设置与授权").click()
                page.wait_for_timeout(150)
                body = page.locator("body").inner_text()
                for tok in ("默认终端", "桌面端实时审批", "通知过滤", "提示音", "全部", "仅审批", "静音"):
                    self.assertIn(tok, body, f"SettingsView missing '{tok}'")
                self.assertEqual(session.console_errors, [])
                self.assertEqual(session.page_errors, [])
            finally:
                ctx.close()

        self.assertEqual(_collect_ui_copy_violations(), [])
