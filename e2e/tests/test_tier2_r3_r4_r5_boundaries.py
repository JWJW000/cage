"""Tier 2 Boundary & Corner Cases: R3, R4 & R5 (F9..F16, 42 tests total)."""

import csv
from datetime import datetime, timedelta, timezone
import io
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess

from e2e.lib.browser import PreviewBrowserSession
from e2e.lib.env import E2E_ROOT, REPO_ROOT, IsolatedE2ETestCase, resolve_cage_bin
from e2e.lib.fixtures import (
    epoch_ms,
    iso_utc,
    write_aider_history,
    write_alma_usage_db,
    write_cage_config,
    write_claude_usage,
    write_cline_usage,
    write_codex_usage,
)


class TestTier2R3R4R5Boundaries(IsolatedE2ETestCase):
    """42 boundary/error/corner-case tests covering F9..F16."""

    # ------------------------------------------------------------------
    # F9 Boundaries (5)
    # ------------------------------------------------------------------

    def test_t2_f9_01_corrupt_cursor_vscdb_does_not_crash_cost(self):
        vscdb = (
            self.home
            / "Library"
            / "Application Support"
            / "Cursor"
            / "User"
            / "globalStorage"
            / "state.vscdb"
        )
        vscdb.parent.mkdir(parents=True, exist_ok=True)
        vscdb.write_bytes(b"NOT_A_VALID_SQLITE_DB_0000")
        now = datetime.now(timezone.utc) - timedelta(minutes=10)
        write_claude_usage(
            self.home,
            "/tmp/p-ok",
            "s-ok",
            [{"timestamp": iso_utc(now), "model": "claude-sonnet-4-5", "input_tokens": 1000, "output_tokens": 200}],
        )
        res = self.cage(["cost", "--json"])
        self.assertEqual(res.returncode, 0, f"Corrupt Cursor DB crashed cost: {res.stderr}")
        self.assertGreater(res.json()["total"]["input_tokens"], 0)

    def test_t2_f9_02_corrupt_alma_wal_or_missing_aux_table_graceful(self):
        now = datetime.now(timezone.utc) - timedelta(minutes=10)
        db = write_alma_usage_db(
            self.home,
            [{"timestamp": iso_utc(now), "model": "claude-sonnet-4-5", "input_tokens": 5000, "output_tokens": 500}],
        )
        conn = sqlite3.connect(str(db))
        conn.execute("DROP TABLE aux_usage_records")
        conn.commit()
        conn.close()
        (db.parent / "chat_threads.db-wal").write_bytes(b"CORRUPT_WAL_BYTES")
        res = self.cage(["cost", "--json"])
        self.assertEqual(res.returncode, 0, f"Alma missing aux table/bad WAL crashed cost: {res.stderr}")

    def test_t2_f9_03_malformed_cline_ui_messages_skips_bad_record(self):
        now = datetime.now(timezone.utc) - timedelta(minutes=5)
        ui_path = write_cline_usage(
            self.home,
            "t-bad",
            [{"ts_ms": epoch_ms(now), "model": "claude-sonnet-4-5", "input_tokens": 4000, "output_tokens": 400, "cost_usd": 0.018}],
        )
        items = json.loads(ui_path.read_text(encoding="utf-8"))
        items.insert(0, {"ts": epoch_ms(now), "type": "say", "say": "api_req_started", "text": "{broken_inner_json"})
        ui_path.write_text(json.dumps(items), encoding="utf-8")
        res = self.cage(["cost", "--json"])
        self.assertEqual(res.returncode, 0)
        sources = {r["source"]: r for r in res.json().get("by_source", [])}
        self.assertIn("Cline", sources)
        self.assertEqual(sources["Cline"]["usage"]["input_tokens"], 4000)

    def test_t2_f9_04_zero_token_and_missing_cost_aider_blocks_ignored(self):
        ws = self.make_git_workspace("aider_zero")
        (ws / ".aider.chat.history.md").write_text(
            "# aider chat started at 2026-12-01 01:00:00\n\n#### /model claude-sonnet-4-5\n\n> Tokens: 0 sent, 0 received.\n",
            encoding="utf-8",
        )
        write_cage_config(self.home, {"memory_watch_roots": [str(ws)]})
        res = self.cage(["cost", "--json"], cwd=ws)
        self.assertEqual(res.returncode, 0)
        self.assertEqual(res.json()["total"]["cost_usd"], 0.0)

    def test_t2_f9_05_empty_home_cost_returns_zero_without_error(self):
        res = self.cage(["cost", "--json"])
        self.assertEqual(res.returncode, 0)
        report = res.json()
        self.assertEqual(report["files_scanned"], 0)
        self.assertEqual(report["total"]["cost_usd"], 0.0)
        self.assertGreater(len(report["notes"]), 0)

    # ------------------------------------------------------------------
    # F10 Boundaries (5)
    # ------------------------------------------------------------------

    def test_t2_f10_01_expired_5h_block_returns_inactive(self):
        old = datetime.now(timezone.utc) - timedelta(hours=8)
        write_claude_usage(
            self.home,
            "/tmp/p-old",
            "s-old",
            [{"timestamp": iso_utc(old), "model": "claude-sonnet-4-5", "input_tokens": 50_000, "output_tokens": 5_000}],
        )
        b = self.cage(["status", "--json"]).json()["active_block_5h"]
        self.assertFalse(b["active"])
        self.assertEqual(b["reset_in_minutes"], 0)
        self.assertEqual(b["usd_per_hour"], 0.0)

    def test_t2_f10_02_zero_or_negative_block_limit_no_nan_or_inf(self):
        now = datetime.now(timezone.utc) - timedelta(minutes=5)
        write_claude_usage(
            self.home,
            "/tmp/p-lim",
            "s-lim",
            [{"timestamp": iso_utc(now), "model": "claude-sonnet-4-5", "input_tokens": 100_000, "output_tokens": 0}],
        )
        write_cage_config(self.home, {"block_limit_usd": 0.0})
        res = self.cage(["status", "--json"])
        self.assertEqual(res.returncode, 0)
        self.assertNotIn("NaN", res.stdout)
        self.assertNotIn("Infinity", res.stdout)

    def test_t2_f10_03_utc_midnight_boundary_cost_stays_valid(self):
        now = datetime.now(timezone.utc)
        midnight = now.replace(hour=0, minute=1, second=0, microsecond=0)
        before_mid = midnight - timedelta(minutes=15)
        write_claude_usage(
            self.home,
            "/tmp/p-mid",
            "s-mid",
            [
                {"timestamp": iso_utc(before_mid), "model": "claude-sonnet-4-5", "input_tokens": 10_000, "output_tokens": 1_000},
                {"timestamp": iso_utc(midnight + timedelta(minutes=2)), "model": "claude-sonnet-4-5", "input_tokens": 10_000, "output_tokens": 1_000},
            ],
        )
        res = self.cage(["cost", "--days", "7", "--json"])
        self.assertEqual(res.returncode, 0)
        self.assertEqual(res.json()["total"]["input_tokens"], 20_000)

    def test_t2_f10_04_corrupted_codex_rate_limits_omitted_gracefully(self):
        now = datetime.now(timezone.utc) - timedelta(minutes=5)
        write_codex_usage(
            self.home,
            "/tmp/cx-bad",
            "cx-bad-rl",
            [{"timestamp": iso_utc(now), "input_tokens": 5_000, "output_tokens": 500}],
            rate_limits={"unexpected_field": "corrupt"},
        )
        res = self.cage(["status", "--json"])
        self.assertEqual(res.returncode, 0)
        self.assertGreater(res.json()["cost_7d"]["total"]["input_tokens"], 0)

        q_res = self.cage(["quota", "--json"])
        if q_res.returncode != 0 and "unrecognized subcommand" in q_res.stderr:
            q_res = self.cage(["cost", "--quota", "--json"])
        self.assertEqual(q_res.returncode, 0, f"Quota CLI failed on corrupted Codex rate_limits: {q_res.stderr}")
        self.assertNotIn("panicked", q_res.stderr.lower())
        q_data = q_res.json()
        self.assertIsInstance(q_data, (list, dict))

    def test_t2_f10_05_quota_command_under_unreachable_proxy_completes_promptly(self):
        res = self.cage(
            ["quota", "--json"],
            env_extra={"http_proxy": "http://127.0.0.1:1", "https_proxy": "http://127.0.0.1:1"},
            keep_proxy=True,
            timeout=10.0,
        )
        if res.returncode != 0 and "unrecognized subcommand" in res.stderr:
            res = self.cage(
                ["cost", "--quota", "--json"],
                env_extra={"http_proxy": "http://127.0.0.1:1", "https_proxy": "http://127.0.0.1:1"},
                keep_proxy=True,
                timeout=10.0,
            )
        self.assertEqual(res.returncode, 0, f"Quota command hung or failed under unreachable proxy: {res.stderr}")

    # ------------------------------------------------------------------
    # F11 Boundaries (5)
    # ------------------------------------------------------------------

    def test_t2_f11_01_malformed_config_json_falls_back_to_default(self):
        cfg_path = self.home / ".config" / "cage" / "config.json"
        cfg_path.parent.mkdir(parents=True, exist_ok=True)
        cfg_path.write_text("{not valid json", encoding="utf-8")
        res = self.cage(["cost", "--json"])
        self.assertEqual(res.returncode, 0)

    def test_t2_f11_02_zero_cost_override_yields_zero_usd_and_not_estimated(self):
        now = datetime.now(timezone.utc) - timedelta(minutes=10)
        write_claude_usage(
            self.home,
            "/tmp/p-free",
            "s-free",
            [{"timestamp": iso_utc(now), "model": "claude-sonnet-4-5", "input_tokens": 500_000, "output_tokens": 50_000}],
        )
        write_cage_config(
            self.home,
            {
                "custom_model_pricing": [
                    {
                        "model_pattern": "claude-sonnet-4-5",
                        "input_per_m": 0.0,
                        "output_per_m": 0.0,
                        "cache_read_per_m": 0.0,
                        "cache_write_per_m": 0.0,
                    }
                ]
            },
        )
        report = self.cage(["cost", "--days", "7", "--json"]).json()
        self.assertEqual(report["total"]["cost_usd"], 0.0)
        self.assertFalse(report["by_model"][0]["estimated_pricing"])

    def test_t2_f11_03_negative_price_override_sanitized_no_negative_cost(self):
        now = datetime.now(timezone.utc) - timedelta(minutes=10)
        write_claude_usage(
            self.home,
            "/tmp/p-neg",
            "s-neg",
            [{"timestamp": iso_utc(now), "model": "claude-sonnet-4-5", "input_tokens": 100_000, "output_tokens": 10_000}],
        )
        write_cage_config(
            self.home,
            {
                "custom_model_pricing": [
                    {
                        "model_pattern": "claude-sonnet-4-5",
                        "input_per_m": -5.0,
                        "output_per_m": -10.0,
                        "cache_read_per_m": -1.0,
                        "cache_write_per_m": -1.0,
                    }
                ]
            },
        )
        report = self.cage(["cost", "--days", "7", "--json"]).json()
        self.assertGreaterEqual(report["total"]["cost_usd"], 0.0)

    def test_t2_f11_04_overlapping_model_patterns_prefer_exact_match(self):
        now = datetime.now(timezone.utc) - timedelta(minutes=10)
        write_claude_usage(
            self.home,
            "/tmp/p-spec",
            "s-spec",
            [{"timestamp": iso_utc(now), "model": "claude-sonnet-4-5", "input_tokens": 1_000_000, "output_tokens": 0}],
        )
        write_cage_config(
            self.home,
            {
                "custom_model_pricing": [
                    {"model_pattern": "claude-sonnet", "input_per_m": 1.0, "output_per_m": 1.0, "cache_read_per_m": 0.1, "cache_write_per_m": 1.0},
                    {"model_pattern": "claude-sonnet-4-5", "input_per_m": 9.0, "output_per_m": 9.0, "cache_read_per_m": 0.9, "cache_write_per_m": 9.0},
                ]
            },
        )
        report = self.cage(["cost", "--days", "7", "--json"]).json()
        self.assertAlmostEqual(report["total"]["cost_usd"], 9.0, places=4)

    def test_t2_f11_05_case_insensitive_and_vendor_prefixed_override_match(self):
        now = datetime.now(timezone.utc) - timedelta(minutes=10)
        write_claude_usage(
            self.home,
            "/tmp/p-case",
            "s-case",
            [{"timestamp": iso_utc(now), "model": "Anthropic/Claude-Sonnet-4-5", "input_tokens": 1_000_000, "output_tokens": 0}],
        )
        write_cage_config(
            self.home,
            {
                "custom_model_pricing": [
                    {"model_pattern": "claude-sonnet-4-5", "input_per_m": 6.0, "output_per_m": 12.0, "cache_read_per_m": 0.6, "cache_write_per_m": 6.0}
                ]
            },
        )
        report = self.cage(["cost", "--days", "7", "--json"]).json()
        self.assertAlmostEqual(report["total"]["cost_usd"], 6.0, places=4)

    # ------------------------------------------------------------------
    # F12 Boundaries (6)
    # ------------------------------------------------------------------

    def test_t2_f12_01_export_csv_and_json_on_empty_home_valid(self):
        r_csv = self.cage(["cost", "--export", "csv"])
        r_json = self.cage(["cost", "--export", "json"])
        self.assertEqual(r_csv.returncode, 0, f"Empty csv export failed: {r_csv.stderr}")
        self.assertEqual(r_json.returncode, 0, f"Empty json export failed: {r_json.stderr}")
        self.assertGreaterEqual(len(r_csv.stdout.splitlines()), 1)
        self.assertEqual(json.loads(r_json.stdout)["total"]["cost_usd"], 0.0)

    def test_t2_f12_02_csv_export_escapes_commas_and_quotes_in_project_names(self):
        now = datetime.now(timezone.utc) - timedelta(minutes=10)
        write_claude_usage(
            self.home,
            '/tmp/proj, "quoted", name',
            "s-csv-esc",
            [{"timestamp": iso_utc(now), "model": "claude-sonnet-4-5", "input_tokens": 10_000, "output_tokens": 1_000}],
        )
        res = self.cage(["cost", "--export", "csv"])
        self.assertEqual(res.returncode, 0, f"CSV export failed: {res.stderr}")
        rows = list(csv.reader(io.StringIO(res.stdout)))
        self.assertGreaterEqual(len(rows), 2)
        col_count = len(rows[0])
        for row in rows:
            if row:
                self.assertEqual(len(row), col_count, f"Malformed CSV escaping broke column count: {row}")

    def test_t2_f12_03_export_unwritable_output_path_exits_nonzero(self):
        blocker = self._sandbox / "not_a_dir"
        blocker.write_text("file-blocker\n", encoding="utf-8")
        bad_path = blocker / "nested" / "out.csv"
        res = self.cage(["cost", "--export", "csv", "--output", str(bad_path)])
        self.assertNotIn("unrecognized subcommand", res.stderr.lower())
        self.assertNotIn("unexpected argument", res.stderr.lower())
        self.assertNotEqual(res.returncode, 0, "Expected non-zero exit for unwritable --output path")

    def test_t2_f12_04_export_invalid_format_exits_nonzero(self):
        res = self.cage(["cost", "--export", "xml"])
        self.assertNotIn("unrecognized subcommand", res.stderr.lower())
        self.assertNotIn("unexpected argument", res.stderr.lower())
        self.assertNotEqual(res.returncode, 0, "Invalid export format must exit non-zero")

    def test_t2_f12_05_large_token_counts_no_integer_overflow(self):
        now = datetime.now(timezone.utc) - timedelta(minutes=10)
        write_claude_usage(
            self.home,
            "/tmp/p-big",
            "s-big",
            [{"timestamp": iso_utc(now), "model": "claude-sonnet-4-5", "input_tokens": 10_000_000_000, "output_tokens": 2_000_000_000}],
        )
        res = self.cage(["cost", "--export", "json"])
        self.assertEqual(res.returncode, 0, f"Large token export failed: {res.stderr}")
        data = json.loads(res.stdout)
        self.assertEqual(data["total"]["input_tokens"], 10_000_000_000)

    def test_t2_f12_06_demo_all_history_export_csv_and_json_no_nan(self):
        with PreviewBrowserSession() as session:
            ctx, page = session.open_page("?demo=1")
            try:
                page.locator("button.nav-item", has_text="AI 账单").click()
                page.wait_for_timeout(120)
                page.locator("button", has_text="全部历史").first.click()
                page.wait_for_timeout(150)
                with page.expect_download() as dl_info:
                    page.locator("button", has_text="CSV").first.click()
                csv_txt = dl_info.value.path().read_text(encoding="utf-8")
                self.assertNotIn("NaN", csv_txt)
                self.assertNotIn("undefined", csv_txt)
            finally:
                ctx.close()

    # ------------------------------------------------------------------
    # F13 Boundaries (5)
    # ------------------------------------------------------------------

    def test_t2_f13_01_runner_without_cage_bin_exits_nonzero(self):
        res = subprocess.run(
            ["bash", str(E2E_ROOT / "run_e2e.sh"), "--dry-run"],
            env={
                "PATH": "/usr/bin:/bin",
                "HOME": str(self.home),
                "CAGE_BIN": "/nonexistent/cage",
            },
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 2)

    def test_t2_f13_02_stale_symlink_in_local_bin_replaceable(self):
        local_bin = self.home / ".local" / "bin"
        local_bin.mkdir(parents=True, exist_ok=True)
        link = local_bin / "cage"
        link.symlink_to("/nonexistent/stale/cage")
        self.assertTrue(os.path.lexists(link))
        link.unlink()
        link.symlink_to(resolve_cage_bin())
        res = self.cage(["--version"], cage_bin=str(link))
        self.assertEqual(res.returncode, 0)

    def test_t2_f13_03_system_rs_rejects_volumes_dmg_autostart(self):
        sys_rs = (REPO_ROOT / "crates" / "cage-core" / "src" / "system.rs").read_text(encoding="utf-8")
        self.assertIn("/Volumes/", sys_rs, "system.rs must block autostart from mounted DMG /Volumes/ path")

    def test_t2_f13_04_install_sh_covers_arm64_x86_64_and_linux(self):
        txt = (REPO_ROOT / "packaging" / "install.sh").read_text(encoding="utf-8")
        for triple in ("aarch64-apple-darwin", "x86_64-apple-darwin", "x86_64-unknown-linux-gnu"):
            self.assertIn(triple, txt)

    def test_t2_f13_05_guard_install_unknown_agent_returns_nonzero(self):
        res = self.cage(["guard", "install", "--agent", "unknown-agent-xyz", "--json"])
        self.assertNotEqual(res.returncode, 0)

    # ------------------------------------------------------------------
    # F14 Boundaries (5)
    # ------------------------------------------------------------------

    def test_t2_f14_01_no_stale_0_1_0_or_0_4_x_in_packaging_and_manifests(self):
        for rel in (
            "Cargo.toml",
            "apps/desktop/package.json",
            "apps/desktop/src-tauri/Cargo.toml",
            "apps/desktop/src-tauri/tauri.conf.json",
            "packaging/homebrew/cage.rb",
        ):
            txt = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertNotIn('"0.1.0"', txt, f"Stale 0.1.0 in {rel}")
            self.assertNotIn('"0.4.1"', txt, f"Stale 0.4.1 in {rel}")

    def test_t2_f14_02_readme_contains_zero_dead_local_markdown_links(self):
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        for m in re.finditer(r"\[[^\]]+\]\(([^)#]+)\)", readme):
            target = m.group(1).strip()
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            resolved = REPO_ROOT / target
            self.assertTrue(resolved.exists(), f"Dead relative link in README.md: {target}")

    def test_t2_f14_03_cargo_workspace_and_desktop_versions_synchronized(self):
        root = (REPO_ROOT / "Cargo.toml").read_text(encoding="utf-8")
        desk = (REPO_ROOT / "apps" / "desktop" / "src-tauri" / "Cargo.toml").read_text(encoding="utf-8")
        m1 = re.search(r'version\s*=\s*"([^"]+)"', root)
        m2 = re.search(r'version\s*=\s*"([^"]+)"', desk)
        self.assertIsNotNone(m1)
        self.assertIsNotNone(m2)
        self.assertEqual(m1.group(1), m2.group(1))

    def test_t2_f14_04_release_yml_valid_yaml_and_consistent_assets(self):
        wf_path = REPO_ROOT / ".github" / "workflows" / "release.yml"
        rc = subprocess.run(
            ["ruby", "-e", f"require 'yaml'; YAML.load_file({json.dumps(str(wf_path))})"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(rc.returncode, 0, f"Invalid YAML in release.yml: {rc.stderr}")
        txt = wf_path.read_text(encoding="utf-8")
        self.assertIn("macos-arm64.dmg", txt)
        self.assertIn("macos-arm64.app.tar.gz", txt)

    def test_t2_f14_05_tauri_conf_valid_json_and_popover_bounded(self):
        conf = json.loads(
            (REPO_ROOT / "apps" / "desktop" / "src-tauri" / "tauri.conf.json").read_text(encoding="utf-8")
        )
        windows = conf.get("app", {}).get("windows", [])
        pop = next((w for w in windows if w.get("label") == "popover"), None)
        self.assertIsNotNone(pop, "tauri.conf.json missing popover window")
        self.assertLessEqual(pop["width"], 450)
        self.assertLessEqual(pop["height"], 600)

    # ------------------------------------------------------------------
    # F15 Boundaries (6)
    # ------------------------------------------------------------------

    def test_t2_f15_01_unknown_view_query_param_graceful_zero_errors(self):
        with PreviewBrowserSession() as session:
            ctx, page = session.open_page("?demo=1&view=nonexistent_xyz")
            try:
                self.assertGreater(len(page.locator("body").inner_text().strip()), 20)
                self.assertEqual(session.console_errors, [])
                self.assertEqual(session.page_errors, [])
            finally:
                ctx.close()

    def test_t2_f15_02_compact_desktop_min_viewport_840x580_no_overflow(self):
        with PreviewBrowserSession() as session:
            ctx, page = session.open_page("?demo=1", viewport={"width": 840, "height": 580})
            try:
                self.assertFalse(session.has_horizontal_overflow(page))
                self.assertEqual(session.console_errors, [])
                self.assertEqual(session.page_errors, [])
            finally:
                ctx.close()

    def test_t2_f15_03_rapid_tab_switching_and_empty_command_palette_search(self):
        with PreviewBrowserSession() as session:
            ctx, page = session.open_page("?demo=1")
            try:
                for label in ("总览", "AI 账单", "Agent 与 MCP", "护栏与清理", "设置与授权", "运行时", "项目记忆"):
                    page.locator("button.nav-item", has_text=label).click()
                cmd_btn = page.locator(".cmd-trigger").first
                if cmd_btn.count() > 0:
                    cmd_btn.click()
                    inp = page.locator("input").last
                    inp.fill("zzzz_no_match_999")
                    page.wait_for_timeout(120)
                    self.assertIn("未找到", page.locator("body").inner_text())
                    page.keyboard.press("Escape")
                self.assertEqual(session.console_errors, [])
                self.assertEqual(session.page_errors, [])
            finally:
                ctx.close()

    def test_t2_f15_04_popover_component_source_passes_clean_ui_copy(self):
        pop_path = REPO_ROOT / "apps" / "desktop" / "src" / "views" / "MenuBarPopover.tsx"
        self.assertTrue(pop_path.is_file(), f"MenuBarPopover.tsx missing at {pop_path}")
        txt = pop_path.read_text(encoding="utf-8")
        for banned in ("0600", "LaunchAgent", "SHA256", "零遥测", "本地离线"):
            self.assertNotIn(banned, txt)

    def test_t2_f15_05_demo_actions_never_throw_tauri_invoke_errors(self):
        with PreviewBrowserSession() as session:
            ctx, page = session.open_page("?demo=1")
            try:
                page.locator("button.nav-item", has_text="护栏与清理").click()
                page.wait_for_timeout(100)
                check_btn = page.locator("button", has_text="立即检测").first
                self.assertGreater(check_btn.count(), 0, "Expected '立即检测' button in GuardCleanerView")
                self.assertTrue(check_btn.is_visible(), "Expected '立即检测' button to be visible")
                check_btn.click()
                page.wait_for_timeout(100)
                page.locator("button.nav-item", has_text="设置与授权").click()
                page.wait_for_timeout(100)
                upd_btn = page.locator("button", has_text="检查更新").first
                self.assertGreater(upd_btn.count(), 0, "Expected '检查更新' button in SettingsView")
                self.assertTrue(upd_btn.is_visible(), "Expected '检查更新' button to be visible")
                upd_btn.click()
                page.wait_for_timeout(100)
                self.assertEqual(session.console_errors, [])
                self.assertEqual(session.page_errors, [])
            finally:
                ctx.close()

    def test_t2_f15_06_demo_billing_and_settings_zero_nan_or_infinity(self):
        with PreviewBrowserSession() as session:
            ctx, page = session.open_page("?demo=1")
            try:
                for label in ("总览", "AI 账单", "设置与授权"):
                    page.locator("button.nav-item", has_text=label).click()
                    page.wait_for_timeout(100)
                    txt = page.locator("body").inner_text()
                    self.assertNotIn("NaN", txt)
                    self.assertNotIn("Infinity", txt)
            finally:
                ctx.close()

    # ------------------------------------------------------------------
    # F16 Boundaries (5)
    # ------------------------------------------------------------------

    def test_t2_f16_01_runner_invalid_tier_exits_2(self):
        res = subprocess.run(
            ["bash", str(E2E_ROOT / "run_e2e.sh"), "--tier", "99", "--dry-run"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 2)

    def test_t2_f16_02_runner_strict_local_respects_env(self):
        res = subprocess.run(
            ["bash", str(E2E_ROOT / "run_e2e.sh"), "--tier", "1", "--strict-local", "--dry-run"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, f"--strict-local --dry-run failed: {res.stderr}")
        self.assertIn("Dry-run discovered", res.stdout)
        self.assertIn("target/", res.stdout)

    def test_t2_f16_03_runner_explicit_bad_cage_bin_exits_2(self):
        env = os.environ.copy()
        env["CAGE_BIN"] = "/nonexistent/does_not_exist_cage"
        res = subprocess.run(
            ["bash", str(E2E_ROOT / "run_e2e.sh"), "--dry-run"],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 2)

    def test_t2_f16_04_runner_dry_run_writes_valid_json_report(self):
        rpt = self._sandbox / "dry_report.json"
        res = subprocess.run(
            ["bash", str(E2E_ROOT / "run_e2e.sh"), "--tier", "1", "--dry-run", "--json-report", str(rpt)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, f"Dry run json-report failed: {res.stderr}")
        data = json.loads(rpt.read_text(encoding="utf-8"))
        self.assertTrue(data["dry_run"])
        self.assertGreaterEqual(data["total_discovered"], 80)

    def test_t2_f16_05_isolated_homes_do_not_cross_contaminate(self):
        h2 = self.make_extra_home("second")
        write_cage_config(self.home, {"monthly_budget_usd": 123.0})
        write_cage_config(h2, {"monthly_budget_usd": 456.0})
        s1 = self.cage(["status", "--json"], home=self.home).json()
        s2 = self.cage(["status", "--json"], home=h2).json()
        self.assertEqual(s1["config"]["monthly_budget_usd"], 123.0)
        self.assertEqual(s2["config"]["monthly_budget_usd"], 456.0)
