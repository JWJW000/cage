"""Tier 1 Feature Coverage: R3 (F9 Billing Parsers, F10 Quota, F11 Pricing, F12 Export)."""

import csv
from datetime import datetime, timedelta, timezone
import io
import json

from e2e.lib.browser import PreviewBrowserSession
from e2e.lib.env import IsolatedE2ETestCase
from e2e.lib.fake_mcp_http import FakeMcpHttpServer
from e2e.lib.fixtures import (
    epoch_ms,
    iso_utc,
    write_aider_history,
    write_antigravity_usage,
    write_cage_config,
    write_claude_usage,
    write_cline_usage,
    write_codex_usage,
    write_cursor_usage_db,
    write_magpie_usage,
    write_roo_usage,
)


def _export_cost(case: IsolatedE2ETestCase, fmt: str, extra_args: list = None):
    args = ["cost", "--export", fmt]
    if extra_args:
        args.extend(extra_args)
    return case.cage(args)


def _fetch_quotas(case: IsolatedE2ETestCase, extra_env: dict = None, keep_proxy: bool = False):
    res = case.cage(["quota", "--json"], env_extra=extra_env, keep_proxy=keep_proxy)
    if res.returncode != 0 and "unrecognized subcommand" in res.stderr:
        res = case.cage(["cost", "--quota", "--json"], env_extra=extra_env, keep_proxy=keep_proxy)
    if res.returncode != 0 and ("unrecognized" in res.stderr or "unexpected argument" in res.stderr):
        res = case.cage(["status", "--json"], env_extra=extra_env, keep_proxy=keep_proxy)
    return res


class TestTier1R3BillingQuotaExport(IsolatedE2ETestCase):
    """F9 (7), F10 (5), F11 (6), F12 (6) happy-path tests (24 tests total)."""

    # ------------------------------------------------------------------
    # Feature 9: Expanded offline billing parsers (7 tests)
    # ------------------------------------------------------------------

    def test_t1_f9_01_cursor_state_vscdb_native_parsing(self):
        now = datetime.now(timezone.utc) - timedelta(minutes=20)
        write_cursor_usage_db(
            self.home,
            [
                {
                    "ts_ms": epoch_ms(now),
                    "model": "claude-sonnet-4-5",
                    "input_tokens": 100_000,
                    "output_tokens": 10_000,
                    "cache_read_tokens": 50_000,
                    "cache_write_tokens": 0,
                }
            ],
        )
        res = self.cage(["cost", "--days", "30", "--json"])
        self.assertEqual(res.returncode, 0, f"cage cost failed: {res.stderr}")
        report = res.json()
        sources = {r["source"]: r for r in report.get("by_source", [])}
        self.assertIn("Cursor", sources, f"Expected Cursor in by_source: {list(sources.keys())}")
        self.assertGreater(sources["Cursor"]["usage"]["cost_usd"], 0.0)

    def test_t1_f9_02_antigravity_native_parsing(self):
        now = datetime.now(timezone.utc) - timedelta(minutes=30)
        write_antigravity_usage(
            self.home,
            [
                {
                    "conversation_id": "ag-t1-1",
                    "timestamp": iso_utc(now),
                    "model": "gemini-2.5-pro",
                    "input_tokens": 80_000,
                    "output_tokens": 12_000,
                    "step_count": 5,
                }
            ],
        )
        res = self.cage(["cost", "--days", "30", "--json"])
        self.assertEqual(res.returncode, 0, f"cage cost failed: {res.stderr}")
        report = res.json()
        sources = {r["source"]: r for r in report.get("by_source", [])}
        self.assertIn("Antigravity", sources, f"Expected Antigravity in by_source: {list(sources.keys())}")
        ag_usage = sources["Antigravity"]["usage"]
        self.assertGreater(ag_usage["input_tokens"] + ag_usage["output_tokens"], 0)
        self.assertGreater(ag_usage["cost_usd"], 0.0)
        self.assertGreaterEqual(report.get("files_scanned", 0), 1)

    def test_t1_f9_03_cline_ui_messages_parsing(self):
        now = datetime.now(timezone.utc) - timedelta(minutes=15)
        write_cline_usage(
            self.home,
            "task-cline-1",
            [
                {
                    "ts_ms": epoch_ms(now),
                    "model": "claude-sonnet-4-5",
                    "input_tokens": 20_000,
                    "output_tokens": 4_000,
                    "cache_write_tokens": 5_000,
                    "cache_read_tokens": 10_000,
                    "cost_usd": 0.14175,
                }
            ],
        )
        res = self.cage(["cost", "--days", "30", "--json"])
        self.assertEqual(res.returncode, 0)
        report = res.json()
        sources = {r["source"]: r for r in report.get("by_source", [])}
        self.assertIn("Cline", sources, f"Expected Cline in by_source: {list(sources.keys())}")
        self.assertEqual(sources["Cline"]["usage"]["input_tokens"], 20_000)
        self.assertEqual(sources["Cline"]["usage"]["output_tokens"], 4_000)

    def test_t1_f9_04_roo_code_ui_messages_parsing(self):
        now = datetime.now(timezone.utc) - timedelta(minutes=10)
        write_roo_usage(
            self.home,
            "task-roo-1",
            [
                {
                    "ts_ms": epoch_ms(now),
                    "model": "claude-sonnet-4-5",
                    "input_tokens": 15_000,
                    "output_tokens": 3_000,
                    "cache_write_tokens": 0,
                    "cache_read_tokens": 5_000,
                    "cost_usd": 0.0915,
                }
            ],
        )
        res = self.cage(["cost", "--days", "30", "--json"])
        self.assertEqual(res.returncode, 0)
        sources = {r["source"]: r for r in res.json().get("by_source", [])}
        self.assertIn("Roo Code", sources, f"Expected Roo Code in by_source: {list(sources.keys())}")
        self.assertEqual(sources["Roo Code"]["usage"]["input_tokens"], 15_000)

    def test_t1_f9_05_aider_history_markdown_parsing(self):
        ws = self.make_git_workspace("aider_repo")
        now_local = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        write_aider_history(
            ws,
            [
                {
                    "started_at": now_local,
                    "model": "claude-sonnet-4-5",
                    "sent_str": "12k",
                    "recv_str": "1.5k",
                    "msg_cost": 0.0585,
                    "sess_cost": 0.0585,
                }
            ],
        )
        write_cage_config(self.home, {"memory_watch_roots": [str(ws)]})
        res = self.cage(["cost", "--days", "30", "--json"], cwd=ws)
        self.assertEqual(res.returncode, 0)
        sources = {r["source"]: r for r in res.json().get("by_source", [])}
        self.assertIn("Aider", sources, f"Expected Aider in by_source: {list(sources.keys())}")
        self.assertGreater(sources["Aider"]["usage"]["cost_usd"], 0.0)

    def test_t1_f9_06_magpie_deduplication_across_all_5_new_native_parsers(self):
        now = datetime.now(timezone.utc) - timedelta(minutes=25)
        ws = self.make_git_workspace("dedup_aider")
        write_cage_config(self.home, {"memory_watch_roots": [str(ws)]})

        write_cursor_usage_db(self.home, [{"ts_ms": epoch_ms(now), "model": "claude-sonnet-4-5", "input_tokens": 1000, "output_tokens": 500}])
        write_antigravity_usage(self.home, [{"conversation_id": "ag-d1", "timestamp": iso_utc(now), "model": "gemini-2.5-pro", "input_tokens": 1000, "output_tokens": 500}])
        write_cline_usage(self.home, "cl-d1", [{"ts_ms": epoch_ms(now), "model": "claude-sonnet-4-5", "input_tokens": 1000, "output_tokens": 500, "cost_usd": 0.0105}])
        write_roo_usage(self.home, "roo-d1", [{"ts_ms": epoch_ms(now), "model": "claude-sonnet-4-5", "input_tokens": 1000, "output_tokens": 500, "cost_usd": 0.0105}])
        write_aider_history(ws, [{"started_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "model": "claude-sonnet-4-5", "sent_str": "1k", "recv_str": "500", "msg_cost": 0.0105}])

        # Overlapping Magpie rows for all 5 native sources + 1 unique Windsurf fallback
        write_magpie_usage(
            self.home,
            [
                {"timestamp": iso_utc(now), "agent": "cursor", "input_tokens": 999999, "output_tokens": 999999},
                {"timestamp": iso_utc(now), "agent": "antigravity", "input_tokens": 999999, "output_tokens": 999999},
                {"timestamp": iso_utc(now), "agent": "cline", "input_tokens": 999999, "output_tokens": 999999},
                {"timestamp": iso_utc(now), "agent": "roo", "input_tokens": 999999, "output_tokens": 999999},
                {"timestamp": iso_utc(now), "agent": "aider", "input_tokens": 999999, "output_tokens": 999999},
                {"timestamp": iso_utc(now), "agent": "windsurf", "input_tokens": 2000, "output_tokens": 400},
            ],
        )

        res = self.cage(["cost", "--days", "30", "--json"], cwd=ws)
        self.assertEqual(res.returncode, 0)
        sources = {r["source"]: r for r in res.json().get("by_source", [])}
        for name in ("Cursor", "Antigravity", "Cline", "Roo Code", "Aider", "Windsurf"):
            self.assertIn(name, sources, f"Missing {name} in {list(sources.keys())}")
        for native in ("Cursor", "Antigravity", "Cline", "Roo Code", "Aider"):
            self.assertLess(
                sources[native]["usage"]["input_tokens"],
                500_000,
                f"Magpie fallback double-counted native source {native}",
            )

    def test_t1_f9_07_multi_window_days_filtering_monotonic(self):
        now = datetime.now(timezone.utc)
        write_cline_usage(
            self.home,
            "cl-recent",
            [{"ts_ms": epoch_ms(now - timedelta(hours=2)), "model": "claude-sonnet-4-5", "input_tokens": 10_000, "output_tokens": 1_000, "cost_usd": 0.045}],
        )
        write_cline_usage(
            self.home,
            "cl-15d",
            [{"ts_ms": epoch_ms(now - timedelta(days=15)), "model": "claude-sonnet-4-5", "input_tokens": 20_000, "output_tokens": 2_000, "cost_usd": 0.090}],
        )
        write_cline_usage(
            self.home,
            "cl-60d",
            [{"ts_ms": epoch_ms(now - timedelta(days=60)), "model": "claude-sonnet-4-5", "input_tokens": 30_000, "output_tokens": 3_000, "cost_usd": 0.135}],
        )
        c7 = self.cage(["cost", "--days", "7", "--json"]).json()["total"]["input_tokens"]
        c30 = self.cage(["cost", "--days", "30", "--json"]).json()["total"]["input_tokens"]
        call = self.cage(["cost", "--all", "--json"]).json()["total"]["input_tokens"]
        self.assertGreater(c7, 0)
        self.assertGreater(c30, c7)
        self.assertGreater(call, c30)

    # ------------------------------------------------------------------
    # Feature 10: Subscription live quota & reset countdown (5 tests)
    # ------------------------------------------------------------------

    def test_t1_f10_01_active_5h_block_rolling_countdown_and_burn_rate(self):
        now = datetime.now(timezone.utc) - timedelta(minutes=10)
        write_claude_usage(
            self.home,
            "/tmp/p1",
            "s-5h",
            [{"timestamp": iso_utc(now), "model": "claude-sonnet-4-5", "input_tokens": 500_000, "output_tokens": 50_000}],
        )
        res = self.cage(["status", "--json"])
        self.assertEqual(res.returncode, 0)
        b = res.json()["active_block_5h"]
        self.assertTrue(b["active"])
        self.assertGreaterEqual(b["reset_in_minutes"], 0)
        self.assertLessEqual(b["reset_in_minutes"], 300)
        self.assertGreater(b["usd_per_hour"], 0.0)
        self.assertGreaterEqual(b["projected_usd"], b["cost_usd"])

    def test_t1_f10_02_codex_rate_limits_subscription_quota_extraction(self):
        now = datetime.now(timezone.utc) - timedelta(minutes=5)
        write_codex_usage(
            self.home,
            "/tmp/codex-proj",
            "cx-rl-1",
            [{"timestamp": iso_utc(now), "input_tokens": 10_000, "output_tokens": 2_000}],
            rate_limits={
                "primary": {"used_percent": 35.0, "resets_in_seconds": 7200, "window_minutes": 300},
                "secondary": {"used_percent": 18.0, "resets_in_seconds": 86400, "window_minutes": 10080},
            },
        )
        res = _fetch_quotas(self)
        self.assertEqual(res.returncode, 0, f"Quota fetch failed: {res.stderr}")
        data = res.json()
        quotas = data if isinstance(data, list) else data.get("subscription_quotas") or data.get("quotas") or []
        self.assertGreater(len(quotas), 0, f"Expected extracted Codex SubscriptionQuota items, got: {data}")
        codex_q = [q for q in quotas if "codex" in str(q.get("provider", "")).lower()]
        self.assertGreater(len(codex_q), 0, f"Expected Codex quota in {quotas}")
        self.assertAlmostEqual(codex_q[0]["used_pct"], 35.0, delta=1.0)
        self.assertAlmostEqual(codex_q[0]["remaining_pct"], 65.0, delta=1.0)

    def test_t1_f10_03_block_threshold_statuses_ok_warning_exceeds(self):
        # Place $3.00 event 4h ago so elapsed >= 240m and remaining < 60m -> projected_usd in [$3.00, $3.75)
        now = datetime.now(timezone.utc) - timedelta(hours=4)
        # 1M input @ $3 + 0M output = $3.00 on claude-sonnet-4-5
        write_claude_usage(
            self.home,
            "/tmp/p-thresh",
            "s-thresh",
            [{"timestamp": iso_utc(now), "model": "claude-sonnet-4-5", "input_tokens": 1_000_000, "output_tokens": 0}],
        )
        # limit=50.0 -> 6% ok; limit=4.0 -> 75% (projected < 4.0) warning; limit=3.1 -> 96.8% exceeds
        write_cage_config(self.home, {"block_limit_usd": 50.0})
        self.assertEqual(self.cage(["status", "--json"]).json()["active_block_5h"]["status"], "ok")

        write_cage_config(self.home, {"block_limit_usd": 4.0})
        self.assertEqual(self.cage(["status", "--json"]).json()["active_block_5h"]["status"], "warning")

        write_cage_config(self.home, {"block_limit_usd": 3.1})
        self.assertEqual(self.cage(["status", "--json"]).json()["active_block_5h"]["status"], "exceeds")

    def test_t1_f10_04_offline_quota_fallback_without_network(self):
        now = datetime.now(timezone.utc) - timedelta(minutes=5)
        write_claude_usage(
            self.home,
            "/tmp/p-off",
            "s-off",
            [{"timestamp": iso_utc(now), "model": "claude-sonnet-4-5", "input_tokens": 100_000, "output_tokens": 10_000}],
        )
        write_codex_usage(
            self.home,
            "/tmp/p-off-cx",
            "cx-off",
            [{"timestamp": iso_utc(now), "input_tokens": 15_000, "output_tokens": 1_500}],
            rate_limits={"primary": {"used_percent": 22.0, "resets_in_seconds": 5400, "window_minutes": 300}},
        )
        res = _fetch_quotas(
            self,
            extra_env={"http_proxy": "http://127.0.0.1:1", "https_proxy": "http://127.0.0.1:1"},
            keep_proxy=True,
        )
        self.assertEqual(res.returncode, 0, f"Offline quota check failed: {res.stderr}")
        data = res.json()
        quotas = data if isinstance(data, list) else data.get("subscription_quotas") or data.get("quotas") or []
        self.assertIsInstance(quotas, list)
        self.assertGreater(len(quotas), 0, f"Expected at least one local/Codex quota entry, got: {data}")

    def test_t1_f10_05_billing_view_and_popover_render_subscription_quotas_in_demo(self):
        with PreviewBrowserSession() as session:
            ctx, page = session.open_page("?demo=1")
            try:
                page.locator("button.nav-item", has_text="AI 账单").click()
                page.wait_for_timeout(150)
                text = page.locator("body").inner_text()
                self.assertTrue(
                    any(k in text for k in ("订阅额度", "配额", "重置", "5h")),
                    f"BillingView missing subscription quota / reset UI in demo: {text[:400]}",
                )
                self.assertEqual(session.console_errors, [])
                self.assertEqual(session.page_errors, [])
            finally:
                ctx.close()

    # ------------------------------------------------------------------
    # Feature 11: Custom model pricing overrides (6 tests)
    # ------------------------------------------------------------------

    def test_t1_f11_01_exact_model_pricing_override_applies(self):
        now = datetime.now(timezone.utc) - timedelta(minutes=15)
        write_claude_usage(
            self.home,
            "/tmp/p-ov1",
            "s-ov1",
            [{"timestamp": iso_utc(now), "model": "claude-sonnet-4-5", "input_tokens": 1_000_000, "output_tokens": 1_000_000}],
        )
        write_cage_config(
            self.home,
            {
                "custom_model_pricing": [
                    {
                        "model_pattern": "claude-sonnet-4-5",
                        "input_per_m": 10.0,
                        "output_per_m": 50.0,
                        "cache_read_per_m": 1.0,
                        "cache_write_per_m": 12.5,
                    }
                ]
            },
        )
        report = self.cage(["cost", "--days", "7", "--json"]).json()
        self.assertAlmostEqual(report["total"]["cost_usd"], 60.0, places=4)
        row = next(r for r in report["by_model"] if "claude-sonnet-4-5" in r["model"])
        self.assertFalse(row["estimated_pricing"])

    def test_t1_f11_02_custom_relay_model_clears_estimated_pricing(self):
        now = datetime.now(timezone.utc) - timedelta(minutes=15)
        write_claude_usage(
            self.home,
            "/tmp/p-ov2",
            "s-ov2",
            [{"timestamp": iso_utc(now), "model": "my-custom-finetune-v1", "input_tokens": 1_000_000, "output_tokens": 0}],
        )
        write_cage_config(
            self.home,
            {
                "custom_model_pricing": [
                    {
                        "model_pattern": "my-custom-finetune-v1",
                        "input_per_m": 2.5,
                        "output_per_m": 7.5,
                        "cache_read_per_m": 0.25,
                        "cache_write_per_m": 3.0,
                    }
                ]
            },
        )
        report = self.cage(["cost", "--days", "7", "--json"]).json()
        self.assertAlmostEqual(report["total"]["cost_usd"], 2.5, places=4)
        row = report["by_model"][0]
        self.assertFalse(row["estimated_pricing"], "Custom override should set estimated_pricing = false")

    def test_t1_f11_03_prefix_or_relay_normalized_model_matching(self):
        now = datetime.now(timezone.utc) - timedelta(minutes=15)
        write_claude_usage(
            self.home,
            "/tmp/p-ov3",
            "s-ov3",
            [{"timestamp": iso_utc(now), "model": "newapi-relay/deepseek-r1", "input_tokens": 1_000_000, "output_tokens": 0}],
        )
        write_cage_config(
            self.home,
            {
                "custom_model_pricing": [
                    {
                        "model_pattern": "deepseek-r1",
                        "input_per_m": 4.2,
                        "output_per_m": 8.4,
                        "cache_read_per_m": 0.42,
                        "cache_write_per_m": 4.2,
                    }
                ]
            },
        )
        report = self.cage(["cost", "--days", "7", "--json"]).json()
        self.assertAlmostEqual(report["total"]["cost_usd"], 4.2, places=4)

    def test_t1_f11_04_override_interacts_with_disable_cache_discount(self):
        now = datetime.now(timezone.utc) - timedelta(minutes=15)
        write_claude_usage(
            self.home,
            "/tmp/p-ov4",
            "s-ov4",
            [{"timestamp": iso_utc(now), "model": "claude-sonnet-4-5", "input_tokens": 0, "cache_read_tokens": 1_000_000, "output_tokens": 0}],
        )
        write_cage_config(
            self.home,
            {
                "disable_cache_discount": True,
                "custom_model_pricing": [
                    {
                        "model_pattern": "claude-sonnet-4-5",
                        "input_per_m": 8.0,
                        "output_per_m": 16.0,
                        "cache_read_per_m": 0.8,
                        "cache_write_per_m": 10.0,
                    }
                ],
            },
        )
        report = self.cage(["cost", "--days", "7", "--json"]).json()
        self.assertAlmostEqual(report["total"]["cost_usd"], 8.0, places=4)
        self.assertAlmostEqual(report["total"]["no_cache_penalty_usd"], 7.2, places=4)

    def test_t1_f11_05_override_flows_into_status_and_active_5h_block(self):
        now = datetime.now(timezone.utc) - timedelta(minutes=10)
        write_claude_usage(
            self.home,
            "/tmp/p-ov5",
            "s-ov5",
            [{"timestamp": iso_utc(now), "model": "claude-sonnet-4-5", "input_tokens": 1_000_000, "output_tokens": 0}],
        )
        write_cage_config(
            self.home,
            {
                "custom_model_pricing": [
                    {
                        "model_pattern": "claude-sonnet-4-5",
                        "input_per_m": 12.0,
                        "output_per_m": 24.0,
                        "cache_read_per_m": 1.2,
                        "cache_write_per_m": 15.0,
                    }
                ]
            },
        )
        snap = self.cage(["status", "--json"]).json()
        self.assertAlmostEqual(snap["today_cost_usd"], 12.0, places=4)
        self.assertAlmostEqual(snap["active_block_5h"]["cost_usd"], 12.0, places=4)

    def test_t1_f11_06_legacy_v041_config_without_custom_pricing_loads_cleanly(self):
        write_cage_config(
            self.home,
            {
                "currency": "USD",
                "fx_rate": 1.0,
                "group_multiplier": 1.0,
                "monthly_budget_usd": 100.0,
                "block_limit_usd": 20.0,
            },
        )
        res = self.cage(["cost", "--json"])
        self.assertEqual(res.returncode, 0, f"Legacy config failed: {res.stderr}")

    # ------------------------------------------------------------------
    # Feature 12: Billing data export (CSV & JSON) (6 tests)
    # ------------------------------------------------------------------

    def test_t1_f12_01_cli_json_export_matches_cost_json(self):
        now = datetime.now(timezone.utc) - timedelta(minutes=10)
        write_claude_usage(
            self.home,
            "/tmp/p-exp1",
            "s-exp1",
            [{"timestamp": iso_utc(now), "model": "claude-sonnet-4-5", "input_tokens": 50_000, "output_tokens": 5_000}],
        )
        exp = _export_cost(self, "json")
        self.assertEqual(exp.returncode, 0, f"cost --export json failed: {exp.stderr}")
        exported = json.loads(exp.stdout)
        direct = self.cage(["cost", "--json"]).json()
        self.assertAlmostEqual(exported["total"]["cost_usd"], direct["total"]["cost_usd"], places=6)
        self.assertEqual(len(exported["by_source"]), len(direct["by_source"]))

    def test_t1_f12_02_cli_csv_export_parses_with_valid_headers_and_rows(self):
        now = datetime.now(timezone.utc) - timedelta(minutes=10)
        write_claude_usage(
            self.home,
            "/tmp/p-exp2",
            "s-exp2",
            [{"timestamp": iso_utc(now), "model": "claude-sonnet-4-5", "input_tokens": 100_000, "output_tokens": 10_000}],
        )
        exp = _export_cost(self, "csv")
        self.assertEqual(exp.returncode, 0, f"cost --export csv failed: {exp.stderr}")
        reader = csv.DictReader(io.StringIO(exp.stdout))
        rows = list(reader)
        self.assertGreaterEqual(len(rows), 1, f"Expected >= 1 CSV row, got stdout: {exp.stdout}")
        self.assertIn("cost_usd", reader.fieldnames or [])

    def test_t1_f12_03_cli_export_writes_output_file_and_respects_days_window(self):
        now = datetime.now(timezone.utc)
        write_cline_usage(
            self.home,
            "cl-exp-recent",
            [{"ts_ms": epoch_ms(now - timedelta(hours=1)), "model": "claude-sonnet-4-5", "input_tokens": 10_000, "output_tokens": 1_000, "cost_usd": 0.045}],
        )
        write_cline_usage(
            self.home,
            "cl-exp-old",
            [{"ts_ms": epoch_ms(now - timedelta(days=45)), "model": "claude-sonnet-4-5", "input_tokens": 20_000, "output_tokens": 2_000, "cost_usd": 0.090}],
        )
        out_7d = self._sandbox / "billing_7d.json"
        out_all = self._sandbox / "billing_all.json"
        r1 = _export_cost(self, "json", ["--days", "7", "--output", str(out_7d)])
        r2 = _export_cost(self, "json", ["--all", "--output", str(out_all)])
        self.assertEqual(r1.returncode, 0, f"export --output 7d failed: {r1.stderr}")
        self.assertEqual(r2.returncode, 0, f"export --output all failed: {r2.stderr}")
        d7 = json.loads(out_7d.read_text(encoding="utf-8"))
        dall = json.loads(out_all.read_text(encoding="utf-8"))
        self.assertGreater(dall["total"]["input_tokens"], d7["total"]["input_tokens"])

    def test_t1_f12_04_export_reflects_custom_model_pricing(self):
        now = datetime.now(timezone.utc) - timedelta(minutes=10)
        write_claude_usage(
            self.home,
            "/tmp/p-exp4",
            "s-exp4",
            [{"timestamp": iso_utc(now), "model": "claude-sonnet-4-5", "input_tokens": 1_000_000, "output_tokens": 0}],
        )
        write_cage_config(
            self.home,
            {
                "custom_model_pricing": [
                    {
                        "model_pattern": "claude-sonnet-4-5",
                        "input_per_m": 7.5,
                        "output_per_m": 15.0,
                        "cache_read_per_m": 0.75,
                        "cache_write_per_m": 9.0,
                    }
                ]
            },
        )
        exp = _export_cost(self, "json")
        self.assertEqual(exp.returncode, 0, f"cost --export json failed: {exp.stderr}")
        self.assertAlmostEqual(json.loads(exp.stdout)["total"]["cost_usd"], 7.5, places=4)

    def test_t1_f12_05_demo_billing_view_triggers_valid_csv_and_json_downloads(self):
        with PreviewBrowserSession() as session:
            ctx, page = session.open_page("?demo=1")
            try:
                page.locator("button.nav-item", has_text="AI 账单").click()
                page.wait_for_timeout(150)

                with page.expect_download() as dl_csv_info:
                    page.locator("button", has_text="CSV").first.click()
                dl_csv = dl_csv_info.value
                self.assertTrue(dl_csv.suggested_filename.endswith(".csv"))
                csv_text = dl_csv.path().read_text(encoding="utf-8")
                self.assertIn("date,", csv_text)
                self.assertGreater(len(list(csv.DictReader(io.StringIO(csv_text)))), 0)

                with page.expect_download() as dl_json_info:
                    page.locator("button", has_text="JSON").first.click()
                dl_json = dl_json_info.value
                self.assertTrue(dl_json.suggested_filename.endswith(".json"))
                parsed = json.loads(dl_json.path().read_text(encoding="utf-8"))
                self.assertIn("total", parsed)
            finally:
                ctx.close()

    def test_t1_f12_06_billing_view_by_project_and_sessions_not_arbitrarily_capped(self):
        with PreviewBrowserSession() as session:
            ctx, page = session.open_page("?demo=1")
            try:
                page.locator("button.nav-item", has_text="AI 账单").click()
                page.wait_for_timeout(150)
                page.locator("button", has_text="按项目").first.click()
                page.wait_for_timeout(150)
                # Ensure all projects/sessions or expand toggle is available without hard 8/12 truncation hiding items
                view_src = (
                    self.home / ""  # unused
                )
                del view_src
                from e2e.lib.env import REPO_ROOT

                tsx = (REPO_ROOT / "apps" / "desktop" / "src" / "views" / "BillingView.tsx").read_text(encoding="utf-8")
                self.assertNotIn(".slice(0, 8)", tsx, "BillingView still hard-caps project breakdown with .slice(0, 8)")
                self.assertNotIn(".slice(0, 12)", tsx, "BillingView still hard-caps sessions with .slice(0, 12)")
            finally:
                ctx.close()
