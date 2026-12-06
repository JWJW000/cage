"""Tier 1 Feature Coverage: R1 (F1 Menu Bar Popover, F2 Attention Alerts, F3 Orphan Cleanup)."""

import json
from pathlib import Path
import time
import unittest

from e2e.lib.browser import PreviewBrowserSession
from e2e.lib.env import (
    REPO_ROOT,
    IsolatedE2ETestCase,
    get_ppid,
    is_pid_alive,
    resolve_cage_bin,
)


def _run_orphan_scan(case: IsolatedE2ETestCase):
    """Invoke orphan scan CLI command (accepts `orphans` or `runtime orphans`)."""
    res = case.cage(["orphans", "--json"])
    if res.returncode != 0 and "unrecognized subcommand" in res.stderr:
        res = case.cage(["runtime", "orphans", "--json"])
    return res


def _run_orphan_cleanup(
    case: IsolatedE2ETestCase,
    pid: int = None,
    pids: list = None,
    dry_run: bool = False,
):
    target_pids = list(pids or [])
    if pid is not None:
        target_pids.append(pid)
    args = ["orphans", "cleanup"]
    for p in target_pids:
        args.extend(["--pid", str(p)])
    if dry_run:
        args.append("--dry-run")
    args.append("--json")
    res = case.cage(args)
    if res.returncode != 0 and "unrecognized subcommand" in res.stderr:
        alt = ["orphans", "--cleanup"]
        for p in target_pids:
            alt.extend(["--pid", str(p)])
        if dry_run:
            alt.append("--dry-run")
        alt.append("--json")
        res = case.cage(alt)
    return res


class TestTier1R1PopoverAttentionOrphans(IsolatedE2ETestCase):
    """F1, F2, F3 happy-path tests (15 tests total, 5 per feature)."""

    # ------------------------------------------------------------------
    # Feature 1: Menu bar popover control center (5 tests)
    # ------------------------------------------------------------------

    def test_t1_f1_01_popover_view_renders_compact_controls(self):
        with PreviewBrowserSession() as session:
            ctx, page = session.open_page("?demo=1&view=popover", viewport={"width": 360, "height": 520})
            try:
                body_text = page.locator("body").inner_text()
                sidebar_count = page.locator("aside.sidebar").count()
                self.assertEqual(sidebar_count, 0, "Popover view must render compact popover UI, not full main sidebar")
                self.assertEqual(session.console_errors, [], f"Console errors: {session.console_errors}")
                self.assertEqual(session.page_errors, [], f"Page errors: {session.page_errors}")
                self.assertTrue(
                    any(tok in body_text for tok in ("打开主窗口", "Open Main", "主窗口")),
                    f"Popover missing 'Open Main Window' control in: {body_text[:400]}",
                )
                self.assertTrue(
                    any(tok in body_text for tok in ("5h", "5 小时", "重置", "今日")),
                    f"Popover missing spend/5h countdown metrics in: {body_text[:400]}",
                )
            finally:
                ctx.close()

    def test_t1_f1_02_status_json_popover_metrics_contract(self):
        res = self.cage(["status", "--json"])
        self.assertEqual(res.returncode, 0, f"cage status failed: {res.stderr}")
        data = res.json()
        for key in ("today_cost_usd", "active_block_5h", "dev_port_count", "audit", "config"):
            self.assertIn(key, data, f"StatusSnapshot missing key: {key}")
        self.assertIsInstance(data["today_cost_usd"], (int, float))
        self.assertIn("status", data["active_block_5h"])
        self.assertIn("reset_in_minutes", data["active_block_5h"])

    def test_t1_f1_03_tauri_config_and_capabilities_define_popover_window(self):
        tauri_conf = json.loads(
            (REPO_ROOT / "apps" / "desktop" / "src-tauri" / "tauri.conf.json").read_text(encoding="utf-8")
        )
        caps = json.loads(
            (REPO_ROOT / "apps" / "desktop" / "src-tauri" / "capabilities" / "default.json").read_text(encoding="utf-8")
        )
        windows = tauri_conf.get("app", {}).get("windows", [])
        popover = next((w for w in windows if w.get("label") == "popover"), None)
        self.assertIsNotNone(popover, "tauri.conf.json must define a 'popover' window")
        self.assertFalse(popover.get("visible", True), "popover window should start hidden (visible: false)")
        self.assertFalse(popover.get("decorations", True), "popover window should have decorations: false")
        self.assertLessEqual(popover.get("width", 999), 460)
        self.assertLessEqual(popover.get("height", 999), 640)
        self.assertIn("popover", caps.get("windows", []), "capabilities/default.json must include 'popover'")

    def test_t1_f1_04_popover_displays_attention_and_orphan_sections_in_demo(self):
        with PreviewBrowserSession() as session:
            ctx, page = session.open_page("?demo=1&view=popover", viewport={"width": 360, "height": 520})
            try:
                self.assertEqual(page.locator("aside.sidebar").count(), 0, "Popover route must not render full sidebar")
                text = page.locator("body").inner_text()
                self.assertTrue(
                    any(k in text for k in ("待处理", "提醒", "审批", "孤儿", "端口")),
                    f"Expected attention/ports/orphan indicators in popover: {text[:400]}",
                )
            finally:
                ctx.close()

    def test_t1_f1_05_popover_interactive_actions_do_not_error(self):
        with PreviewBrowserSession() as session:
            ctx, page = session.open_page("?demo=1&view=popover", viewport={"width": 360, "height": 520})
            try:
                self.assertEqual(page.locator("aside.sidebar").count(), 0, "Popover route must not render full sidebar")
                buttons = page.locator("button")
                self.assertGreater(buttons.count(), 0)
                for idx in range(min(buttons.count(), 4)):
                    btn = buttons.nth(idx)
                    if btn.is_visible() and btn.is_enabled():
                        btn.click(timeout=2000)
                self.assertEqual(session.console_errors, [])
                self.assertEqual(session.page_errors, [])
            finally:
                ctx.close()

    # ------------------------------------------------------------------
    # Feature 2: Instant agent attention alerts (5 tests)
    # ------------------------------------------------------------------

    def test_t1_f2_01_claude_permission_request_hook_records_approval_wait(self):
        payload = {
            "hook_event_name": "PermissionRequest",
            "session_id": "sess-attn-1",
            "cwd": "/tmp/demo-project",
            "tool_name": "Bash",
            "tool_input": {"command": "npm publish"},
            "message": "Claude Code is waiting for approval to run npm publish",
        }
        res = self.cage(["guard", "hook"], stdin_text=json.dumps(payload))
        self.assertEqual(res.returncode, 0, f"PermissionRequest hook failed: {res.stderr}")
        attn_path = self.home / ".config" / "cage" / "attention-events.jsonl"
        self.assertTrue(attn_path.is_file(), f"Missing attention-events.jsonl at {attn_path}")
        records = [json.loads(line) for line in attn_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertTrue(
            any("approval" in str(r.get("event_type", "")).lower() for r in records),
            f"Expected ApprovalWait event in {records}",
        )

    def test_t1_f2_02_stop_hook_records_task_completed(self):
        payload = {
            "hook_event_name": "Stop",
            "session_id": "sess-stop-1",
            "cwd": "/tmp/demo-project",
            "stop_hook_active": True,
        }
        res = self.cage(["guard", "hook"], stdin_text=json.dumps(payload))
        self.assertEqual(res.returncode, 0, f"Stop hook failed: {res.stderr}")
        attn_path = self.home / ".config" / "cage" / "attention-events.jsonl"
        self.assertTrue(attn_path.is_file(), "Stop hook did not create attention-events.jsonl")
        records = [json.loads(line) for line in attn_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertTrue(
            any("completed" in str(r.get("event_type", "")).lower() or "stop" in str(r.get("event_type", "")).lower() for r in records),
            f"Expected TaskCompleted event in {records}",
        )
        for rec in records:
            self.assertTrue(rec.get("id"))
            self.assertTrue(rec.get("timestamp"))

    def test_t1_f2_03_notification_hook_records_attention_event(self):
        payload = {
            "hook_event_name": "Notification",
            "notification_type": "permission_prompt",
            "session_id": "sess-notif-1",
            "cwd": "/tmp/notif-project",
            "message": "Agent needs permission to edit database config",
        }
        res = self.cage(["guard", "hook"], stdin_text=json.dumps(payload))
        self.assertEqual(res.returncode, 0, f"Notification hook failed: {res.stderr}")
        attn_path = self.home / ".config" / "cage" / "attention-events.jsonl"
        self.assertTrue(attn_path.is_file(), "Notification hook did not create attention-events.jsonl")
        lines = [json.loads(l) for l in attn_path.read_text(encoding="utf-8").splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 1)
        self.assertIn("notif-project", json.dumps(lines[-1]))

    def test_t1_f2_04_guard_install_claude_registers_attention_hooks(self):
        bin_path = resolve_cage_bin()
        res = self.cage(["guard", "install", "--agent", "claude", "--bin", bin_path, "--json"])
        self.assertEqual(res.returncode, 0, f"guard install failed: {res.stderr}")
        settings = json.loads((self.home / ".claude" / "settings.json").read_text(encoding="utf-8"))
        hooks = settings.get("hooks", {})
        self.assertIn("PreToolUse", hooks)
        self.assertTrue(
            any(k in hooks for k in ("PermissionRequest", "Notification", "Stop")),
            f"Claude hook install must register attention hooks (PermissionRequest/Notification/Stop), found: {list(hooks.keys())}",
        )

    def test_t1_f2_05_attention_events_query_and_acknowledge_roundtrip(self):
        payload = {
            "hook_event_name": "PermissionRequest",
            "session_id": "sess-ack-1",
            "cwd": "/tmp/ack-project",
            "message": "Approve command",
        }
        self.assertEqual(self.cage(["guard", "hook"], stdin_text=json.dumps(payload)).returncode, 0)
        attn_path = self.home / ".config" / "cage" / "attention-events.jsonl"
        self.assertTrue(attn_path.is_file(), "Missing attention-events.jsonl")
        res = self.cage(["attention", "list", "--json"])
        if res.returncode != 0 and "unrecognized subcommand" in res.stderr:
            res = self.cage(["guard", "attention", "--json"])
        self.assertEqual(res.returncode, 0, f"Expected CLI attention listing command: {res.stderr}")
        events = res.json()
        self.assertIsInstance(events, list)
        self.assertGreaterEqual(len(events), 1)
        evt_id = events[0]["id"]
        ack_res = self.cage(["attention", "ack", evt_id, "--json"])
        if ack_res.returncode != 0 and "unrecognized subcommand" in ack_res.stderr:
            ack_res = self.cage(["attention", "--ack", evt_id, "--json"])
        self.assertEqual(ack_res.returncode, 0, f"Attention ack failed: {ack_res.stderr}")

        # Re-query attention list and verify acknowledged == True
        after_res = self.cage(["attention", "list", "--json"])
        if after_res.returncode != 0 and "unrecognized subcommand" in after_res.stderr:
            after_res = self.cage(["guard", "attention", "--json"])
        self.assertEqual(after_res.returncode, 0, f"Re-querying attention list failed: {after_res.stderr}")
        after_events = after_res.json()
        matched = next((e for e in after_events if e.get("id") == evt_id), None)
        self.assertIsNotNone(matched, f"Acknowledged event {evt_id} missing from attention list: {after_events}")
        self.assertTrue(matched.get("acknowledged"), f"Expected acknowledged=True after ack, got: {matched}")

    # ------------------------------------------------------------------
    # Feature 3: Orphan process detection & cleanup (5 tests)
    # ------------------------------------------------------------------

    def test_t1_f3_01_orphan_scan_detects_reparented_ppid1_process(self):
        pid, nonce = self.spawn_orphan(marker="mcp-server", sleep_secs=90.0)
        self.assertEqual(get_ppid(pid), 1, f"Test orphan PID {pid} was not reparented to PID 1")
        res = _run_orphan_scan(self)
        self.assertEqual(res.returncode, 0, f"Orphan scan command failed: {res.stderr}")
        orphans = res.json()
        self.assertIsInstance(orphans, list)
        pids = [o.get("pid") for o in orphans]
        self.assertIn(pid, pids, f"Orphan scanner missed reparented ppid==1 PID {pid}; found={pids}")

    def test_t1_f3_02_orphan_cleanup_dry_run_preserves_process(self):
        pid, _ = self.spawn_orphan(marker="mcp-server", sleep_secs=90.0)
        res = _run_orphan_cleanup(self, pid=pid, dry_run=True)
        self.assertEqual(res.returncode, 0, f"Orphan cleanup --dry-run failed: {res.stderr}")
        self.assertTrue(is_pid_alive(pid), "Dry-run cleanup must NOT terminate orphan process")

    def test_t1_f3_03_orphan_cleanup_terminates_targeted_orphan(self):
        pid, _ = self.spawn_orphan(marker="mcp-server", sleep_secs=90.0)
        self.assertTrue(is_pid_alive(pid))
        res = _run_orphan_cleanup(self, pid=pid, dry_run=False)
        self.assertEqual(res.returncode, 0, f"Orphan cleanup failed: {res.stderr}")
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline and is_pid_alive(pid):
            time.sleep(0.1)
        self.assertFalse(is_pid_alive(pid), f"Orphan PID {pid} still alive after cleanup")

    def test_t1_f3_04_orphan_cleanup_bulk_removes_multiple_test_orphans(self):
        pid1, _ = self.spawn_orphan(marker="mcp-server", sleep_secs=90.0)
        pid2, _ = self.spawn_orphan(marker="chrome-headless-shell", sleep_secs=90.0)
        self.assertEqual(get_ppid(pid1), 1)
        self.assertEqual(get_ppid(pid2), 1)
        res = _run_orphan_cleanup(self, pids=[pid1, pid2], dry_run=False)
        self.assertEqual(res.returncode, 0, f"Bulk orphan cleanup failed: {res.stderr}")
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline and (is_pid_alive(pid1) or is_pid_alive(pid2)):
            time.sleep(0.1)
        self.assertFalse(is_pid_alive(pid1), f"Bulk cleanup left orphan {pid1} alive")
        self.assertFalse(is_pid_alive(pid2), f"Bulk cleanup left orphan {pid2} alive")

    def test_t1_f3_05_runtime_view_renders_orphan_bulk_cleanup_in_demo(self):
        with PreviewBrowserSession() as session:
            ctx, page = session.open_page("?demo=1")
            try:
                page.locator("button.nav-item", has_text="运行时").click()
                page.wait_for_timeout(150)
                text = page.locator("body").inner_text()
                self.assertIn("AI 进程", text)
                self.assertTrue(
                    any(k in text for k in ("清理孤儿", "孤儿进程", "一键清理")),
                    f"RuntimeView missing bulk orphan cleanup UI in demo: {text[:400]}",
                )
                self.assertEqual(session.console_errors, [])
                self.assertEqual(session.page_errors, [])
            finally:
                ctx.close()
