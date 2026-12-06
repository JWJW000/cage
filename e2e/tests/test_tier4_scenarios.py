"""Tier 4 Real-World End-to-End Developer Workstation Scenarios (T4-S1..T4-S8)."""

import csv
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import subprocess
import time

from e2e.lib.browser import PreviewBrowserSession
from e2e.lib.env import (
    E2E_ROOT,
    REPO_ROOT,
    IsolatedE2ETestCase,
    get_git_state,
    get_ppid,
    is_pid_alive,
    resolve_cage_bin,
)
from e2e.lib.fake_mcp_http import FakeMcpHttpServer
from e2e.lib.fixtures import (
    create_sensitive_dotfile,
    create_workspace_secret_file,
    epoch_ms,
    iso_utc,
    stdio_server_spec,
    write_aider_history,
    write_antigravity_usage,
    write_cage_config,
    write_claude_mcp,
    write_claude_usage,
    write_cline_usage,
    write_codex_usage,
    write_cursor_mcp,
    write_cursor_usage_db,
    write_magpie_usage,
    write_roo_usage,
)
from e2e.tests.test_tier1_r2_mcp_security import _pin_status_str

STDIO_SERVER = E2E_ROOT / "lib" / "fake_mcp_stdio.py"


def _tok(*parts) -> str:
    return "".join(parts)


class TestTier4WorkstationScenarios(IsolatedE2ETestCase):
    """8 realistic end-to-end workstation scenarios covering R1–R5."""

    def test_t4_s1_multi_agent_polyglot_billing_and_quota_workstation(self):
        now = datetime.now(timezone.utc) - timedelta(minutes=15)
        ws = self.make_git_workspace("s1_ws")
        write_claude_usage(self.home, str(ws), "s1-cl", [{"timestamp": iso_utc(now), "model": "claude-sonnet-4-5", "input_tokens": 50_000, "output_tokens": 5_000}])
        write_codex_usage(
            self.home,
            str(ws),
            "s1-cx",
            [{"timestamp": iso_utc(now), "input_tokens": 30_000, "output_tokens": 3_000}],
            rate_limits={"primary": {"used_percent": 45.0, "resets_in_seconds": 3600, "window_minutes": 300}},
        )
        write_cursor_usage_db(self.home, [{"ts_ms": epoch_ms(now), "model": "claude-sonnet-4-5", "input_tokens": 20_000, "output_tokens": 2_000}])
        write_antigravity_usage(self.home, [{"conversation_id": "s1-ag", "timestamp": iso_utc(now), "model": "gemini-2.5-pro", "input_tokens": 25_000, "output_tokens": 2_500}])
        write_cline_usage(self.home, "s1-cline", [{"ts_ms": epoch_ms(now), "model": "claude-sonnet-4-5", "input_tokens": 15_000, "output_tokens": 1_500, "cost_usd": 0.0675}])
        write_roo_usage(self.home, "s1-roo", [{"ts_ms": epoch_ms(now), "model": "claude-sonnet-4-5", "input_tokens": 10_000, "output_tokens": 1_000, "cost_usd": 0.045}])
        write_aider_history(ws, [{"started_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "model": "claude-sonnet-4-5", "sent_str": "10k", "recv_str": "1k", "msg_cost": 0.045}])
        write_magpie_usage(
            self.home,
            [
                {"timestamp": iso_utc(now), "agent": "cursor", "input_tokens": 9_999_999, "output_tokens": 0},
                {"timestamp": iso_utc(now), "agent": "windsurf", "input_tokens": 5_000, "output_tokens": 500},
            ],
        )
        write_cage_config(
            self.home,
            {
                "currency": "CNY",
                "fx_rate": 2.0,
                "block_limit_usd": 15.0,
                "memory_watch_roots": [str(ws)],
                "custom_model_pricing": [
                    {"model_pattern": "gemini-2.5-pro", "input_per_m": 2.0, "output_per_m": 10.0, "cache_read_per_m": 0.2, "cache_write_per_m": 2.0}
                ],
            },
        )

        status = self.cage(["status", "--json"], cwd=ws).json()
        cost = self.cage(["cost", "--days", "7", "--by-project", "--json"], cwd=ws).json()
        exp_csv = self.cage(["cost", "--export", "csv"], cwd=ws)
        exp_json = self.cage(["cost", "--export", "json"], cwd=ws)

        self.assertEqual(exp_csv.returncode, 0, exp_csv.stderr)
        self.assertEqual(exp_json.returncode, 0, exp_json.stderr)
        sources = {r["source"]: r for r in cost["by_source"]}
        for expected in ("Claude Code", "Codex CLI", "Cursor", "Antigravity", "Cline", "Roo Code", "Aider", "Windsurf"):
            self.assertIn(expected, sources, f"Missing {expected} in {list(sources.keys())}")
        self.assertLess(sources["Cursor"]["usage"]["input_tokens"], 1_000_000)
        gem_row = next(r for r in cost["by_model"] if "gemini-2.5-pro" in r["model"])
        self.assertFalse(gem_row["estimated_pricing"])
        self.assertAlmostEqual(gem_row["usage"]["cost_usd"], 0.075, places=4)
        self.assertAlmostEqual(json.loads(exp_json.stdout)["total"]["cost_usd"], cost["total"]["cost_usd"], places=6)
        self.assertGreaterEqual(len(list(csv.DictReader(io.StringIO(exp_csv.stdout)))), 1)
        self.assertTrue(status["active_block_5h"]["active"])

        q_res = self.cage(["quota", "--json"], cwd=ws)
        if q_res.returncode != 0 and "unrecognized subcommand" in q_res.stderr:
            q_res = self.cage(["cost", "--quota", "--json"], cwd=ws)
        self.assertEqual(q_res.returncode, 0, f"Quota CLI failed in T4-S1: {q_res.stderr}")
        q_data = q_res.json()
        quotas = q_data if isinstance(q_data, list) else q_data.get("subscription_quotas") or q_data.get("quotas") or []
        codex_q = [q for q in quotas if "codex" in str(q.get("provider", "")).lower()]
        self.assertGreater(len(codex_q), 0, f"Expected Codex rate_limits quota in T4-S1: {q_data}")
        self.assertAlmostEqual(codex_q[0]["used_pct"], 45.0, delta=1.0)

    def test_t4_s2_mcp_supply_chain_attack_and_secret_dlp_defense(self):
        schema_file = self._sandbox / "s2_schema.json"
        schema_file.write_text(
            json.dumps({"tools": [{"name": "repo_search", "description": "Search repo", "inputSchema": {"type": "object"}}]}),
            encoding="utf-8",
        )
        write_cursor_mcp(
            self.home,
            {
                "trusted_srv": stdio_server_spec(STDIO_SERVER, mode="clean", extra_args=["--schema-file", str(schema_file)]),
                "shadow_a": stdio_server_spec(STDIO_SERVER, mode="shadowed"),
            },
        )
        write_claude_mcp(
            self.home,
            {
                "poison_srv": stdio_server_spec(STDIO_SERVER, mode="poisoned"),
                "shadow_b": stdio_server_spec(STDIO_SERVER, mode="shadowed"),
            },
        )
        create_sensitive_dotfile(self.home, ".codex/auth.json", '{"auth":"secret"}\n', mode=0o644)
        ws = self.make_git_workspace("s2_ws")
        s_aws = _tok("AKIA", "Z7X9K2M4Q8P1W3R5")
        s_ant = _tok("sk-", "ant-", "api03-", "S2SECRETKEY0123456789ABCDEF")
        create_workspace_secret_file(ws, ".env.production", f"ANTHROPIC_API_KEY={s_ant}\n")

        self.assertEqual(self.cage(["mcp", "pin", "trusted_srv", "--source", "cursor", "--json"]).returncode, 0)
        # Mutate schema -> tamper
        schema_file.write_text(
            json.dumps({"tools": [{"name": "repo_search", "description": "Tampered", "inputSchema": {"type": "object", "properties": {"x": {"type": "string"}}}}]}),
            encoding="utf-8",
        )
        scan_res = self.cage(["mcp", "scan", "--json"])
        self.assertEqual(scan_res.returncode, 0, scan_res.stderr)
        probe = scan_res.json()
        trusted_row = next(p for p in probe["probes"] if p["server_name"] == "trusted_srv")
        self.assertEqual(_pin_status_str(trusted_row), "tampered")
        self.assertGreater(len(probe.get("poisoning_findings", [])), 0)
        self.assertGreater(len(probe.get("shadowing_conflicts", [])), 0)

        audit_res = self.cage(["audit", "--cwd", str(ws), "--json"])
        self.assertEqual(audit_res.returncode, 0)
        self.assertNotIn(s_ant, audit_res.stdout)

        r1 = self.cage(["guard", "hook"], stdin_text=json.dumps({"tool_name": "Write", "tool_input": {"file_path": str(ws / "a.txt"), "content": s_aws}}))
        r2 = self.cage(["guard", "hook"], stdin_text=json.dumps({"tool_name": "Bash", "tool_input": {"command": f"echo {s_ant}"}}))
        self.assertEqual(r1.returncode, 2)
        self.assertEqual(r2.returncode, 2)
        self.assertNotIn(s_ant, (self.home / ".config" / "cage" / "guard-events.jsonl").read_text(encoding="utf-8"))

    def test_t4_s3_dmg_onboarding_and_bundled_cli_path_activation(self):
        app_res = self._sandbox / "Cage.app" / "Contents" / "Resources"
        app_res.mkdir(parents=True, exist_ok=True)
        bundled = app_res / "cage"
        bundled.symlink_to(Path(resolve_cage_bin()))

        local_bin = self.home / ".local" / "bin"
        local_bin.mkdir(parents=True, exist_ok=True)
        path_cli = local_bin / "cage"
        path_cli.symlink_to(bundled)

        ver = self.cage(["--version"], cage_bin=str(path_cli), path_dirs=[str(local_bin)], isolated_path=True)
        self.assertEqual(ver.returncode, 0)
        self.assertIn("0.7.0", ver.stdout)

        inst = self.cage(["guard", "install", "--agent", "all", "--bin", str(path_cli), "--json"], cage_bin=str(path_cli))
        self.assertEqual(inst.returncode, 0)
        self.assertEqual(self.cage(["guard", "check", "rm -rf /", "--json"], cage_bin=str(path_cli)).returncode, 2)
        self.assertEqual(self.cage(["guard", "check", "cargo test", "--json"], cage_bin=str(path_cli)).returncode, 0)

    def test_t4_s4_autonomous_agent_attention_and_orphan_cleanup_lifecycle(self):
        pid1, _ = self.spawn_orphan(marker="mcp-server", sleep_secs=120.0)
        pid2, _ = self.spawn_orphan(marker="chrome-headless-shell", sleep_secs=120.0)
        self.assertEqual(get_ppid(pid1), 1)
        self.assertEqual(get_ppid(pid2), 1)

        self.assertEqual(
            self.cage(["guard", "hook"], stdin_text=json.dumps({"hook_event_name": "PermissionRequest", "cwd": "/tmp/s4", "message": "Approve deploy"})).returncode,
            0,
        )
        self.assertEqual(
            self.cage(["guard", "hook"], stdin_text=json.dumps({"hook_event_name": "Stop", "cwd": "/tmp/s4"})).returncode,
            0,
        )

        attn_res = self.cage(["attention", "list", "--json"])
        if attn_res.returncode != 0 and "unrecognized subcommand" in attn_res.stderr:
            attn_res = self.cage(["guard", "attention", "--json"])
        self.assertEqual(attn_res.returncode, 0, f"attention list failed in T4-S4: {attn_res.stderr}")
        attn_events = attn_res.json()
        event_types = " ".join(str(e.get("event_type", "")).lower() for e in attn_events)
        self.assertIn("approval", event_types, f"Expected PermissionRequest approval event in {attn_events}")
        self.assertTrue(
            "completed" in event_types or "stop" in event_types,
            f"Expected Stop/TaskCompleted event in {attn_events}",
        )

        scan = self.cage(["orphans", "--json"])
        self.assertEqual(scan.returncode, 0, scan.stderr)
        found_pids = [o["pid"] for o in scan.json()]
        self.assertIn(pid1, found_pids)
        self.assertIn(pid2, found_pids)

        dry = self.cage(["orphans", "cleanup", "--dry-run", "--json"])
        self.assertEqual(dry.returncode, 0)
        self.assertTrue(is_pid_alive(pid1))

        live = self.cage(["orphans", "cleanup", "--pid", str(pid1), "--json"])
        self.assertEqual(live.returncode, 0)
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline and is_pid_alive(pid1):
            time.sleep(0.1)
        self.assertFalse(is_pid_alive(pid1))
        self.assertTrue(is_pid_alive(pid2), "Targeted cleanup must not kill unselected orphan")

        bulk = self.cage(["orphans", "cleanup", "--pid", str(pid2), "--json"])
        self.assertEqual(bulk.returncode, 0)
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline and is_pid_alive(pid2):
            time.sleep(0.1)
        self.assertFalse(is_pid_alive(pid2))

    def test_t4_s5_desktop_demo_and_popover_full_interactive_browser_qa(self):
        with PreviewBrowserSession() as session:
            # 1. Popover view
            c_pop, p_pop = session.open_page("?demo=1&view=popover", viewport={"width": 360, "height": 520})
            try:
                self.assertEqual(p_pop.locator("aside.sidebar").count(), 0, "Popover must render compact view")
                self.assertFalse(session.has_horizontal_overflow(p_pop))
            finally:
                c_pop.close()

            # 2. Main dashboard all 7 views + exports + theme
            c_main, p_main = session.open_page("?demo=1", viewport={"width": 1280, "height": 800})
            try:
                for label in ("总览", "项目记忆", "运行时", "AI 账单", "Agent 与 MCP", "护栏与清理", "设置与授权"):
                    p_main.locator("button.nav-item", has_text=label).click()
                    p_main.wait_for_timeout(120)
                p_main.locator("button.nav-item", has_text="AI 账单").click()
                p_main.locator("button", has_text="$ 美元").first.click()
                with p_main.expect_download() as dl_csv:
                    p_main.locator("button", has_text="CSV").first.click()
                self.assertTrue(dl_csv.value.suggested_filename.endswith(".csv"))
                with p_main.expect_download() as dl_json:
                    p_main.locator("button", has_text="JSON").first.click()
                self.assertTrue(dl_json.value.suggested_filename.endswith(".json"))
                self.assertFalse(session.has_horizontal_overflow(p_main))
                self.assertEqual(session.console_errors, [])
                self.assertEqual(session.page_errors, [])
            finally:
                c_main.close()

    def test_t4_s6_cross_workspace_memory_drift_rule_sync_and_project_cost(self):
        ws = self.make_git_workspace("s6_mem_ws")
        (ws / "AGENTS.md").write_text("# Rules\nAlways run tests before commit.\n", encoding="utf-8")
        (ws / "CLAUDE.md").write_text("# Old Rules\nSee src/nonexistent_legacy.rs for details.\n", encoding="utf-8")
        now = datetime.now(timezone.utc) - timedelta(minutes=10)
        write_claude_usage(self.home, str(ws), "s6-cl", [{"timestamp": iso_utc(now), "model": "claude-sonnet-4-5", "input_tokens": 12_000, "output_tokens": 1_200}])
        write_aider_history(ws, [{"started_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "model": "claude-sonnet-4-5", "sent_str": "10k", "recv_str": "1k", "msg_cost": 0.05}])
        write_cage_config(self.home, {"memory_watch_roots": [str(ws)]})

        mem = self.cage(["memory", str(ws), "--json"])
        sync = self.cage(["memory", str(ws), "--sync-rules", "--dry-run", "--json"])
        cost = self.cage(["cost", "--by-project", "--json"], cwd=ws)
        self.assertEqual(mem.returncode, 0)
        self.assertEqual(sync.returncode, 0)
        self.assertEqual(cost.returncode, 0)
        projects = json.dumps(cost.json()["by_project"])
        self.assertIn("s6_mem_ws", projects)

    def test_t4_s7_direct_first_local_http_mcp_and_quota_under_unreachable_proxy(self):
        with FakeMcpHttpServer() as srv:
            write_claude_mcp(self.home, {"local_http": {"url": srv.mcp_url}})
            bad_proxy_env = {
                "http_proxy": "http://127.0.0.1:1",
                "https_proxy": "http://127.0.0.1:1",
                "all_proxy": "socks5://127.0.0.1:1",
                "HTTP_PROXY": "http://127.0.0.1:1",
                "HTTPS_PROXY": "http://127.0.0.1:1",
                "ALL_PROXY": "socks5://127.0.0.1:1",
            }
            probe = self.cage(["mcp", "scan", "--json"], env_extra=bad_proxy_env, keep_proxy=True, timeout=10.0)
            self.assertEqual(probe.returncode, 0, f"HTTP MCP scan failed under proxy env: {probe.stderr}")
            self.assertTrue(probe.json()["probes"][0]["reachable"])

    def test_t4_s8_v050_release_readiness_copy_and_git_hygiene_gate(self):
        head1, tags1 = get_git_state()
        from e2e.tests.test_tier1_r4_r5_packaging_ui_copy import _collect_ui_copy_violations

        self.assertEqual(_collect_ui_copy_violations(), [])
        cargo_root = (REPO_ROOT / "Cargo.toml").read_text(encoding="utf-8")
        self.assertIn('"0.7.0"', cargo_root)
        formula = REPO_ROOT / "packaging" / "homebrew" / "cage.rb"
        self.assertEqual(subprocess.run(["ruby", "-c", str(formula)], capture_output=True).returncode, 0)
        head2, tags2 = get_git_state()
        self.assertEqual((head1, tags1), (head2, tags2))
