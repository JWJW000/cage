"""Tier 1 Feature Coverage: R2 MCP Security (F4 Probing, F5 Poisoning/Shadowing, F6 SHA256 Pinning)."""

import json
from pathlib import Path
import re

from e2e.lib.browser import PreviewBrowserSession
from e2e.lib.env import E2E_ROOT, IsolatedE2ETestCase
from e2e.lib.fake_mcp_http import FakeMcpHttpServer
from e2e.lib.fixtures import (
    stdio_server_spec,
    write_claude_mcp,
    write_codex_mcp,
    write_cursor_mcp,
    write_project_mcp,
)

STDIO_SERVER = E2E_ROOT / "lib" / "fake_mcp_stdio.py"


def _probe_mcp(case: IsolatedE2ETestCase, cwd: Path = None):
    return case.cage(["mcp", "probe", "--json"], cwd=cwd)


def _scan_mcp(case: IsolatedE2ETestCase, cwd: Path = None):
    return case.cage(["mcp", "scan", "--json"], cwd=cwd)


def _pin_mcp(case: IsolatedE2ETestCase, name: str, source: str):
    return case.cage(["mcp", "pin", name, "--source", source, "--json"])


def _unpin_mcp(case: IsolatedE2ETestCase, name: str, source: str):
    return case.cage(["mcp", "unpin", name, "--source", source, "--json"])


def _verify_mcp(case: IsolatedE2ETestCase, cwd: Path = None):
    return _probe_mcp(case, cwd=cwd)


def _extract_probes(report) -> list:
    if isinstance(report, list):
        return report
    return report.get("probes", [])


def _pin_status_str(probe: dict) -> str:
    ps = probe.get("pin_status")
    if isinstance(ps, str):
        return ps.lower()
    if isinstance(ps, dict):
        return str(ps.get("status", "")).lower()
    return ""


class TestTier1R2McpSecurity(IsolatedE2ETestCase):
    """F4, F5, F6 happy-path tests (15 tests total, 5 per feature)."""

    # ------------------------------------------------------------------
    # Feature 4: Live MCP tools/list probing (5 tests)
    # ------------------------------------------------------------------

    def test_t1_f4_01_probe_stdio_cursor_server_returns_tools(self):
        write_cursor_mcp(self.home, {"clean_srv": stdio_server_spec(STDIO_SERVER, mode="clean")})
        res = _probe_mcp(self)
        self.assertEqual(res.returncode, 0, f"mcp probe failed: {res.stderr}")
        probes = _extract_probes(res.json())
        match = [p for p in probes if p.get("server_name") == "clean_srv"]
        self.assertEqual(len(match), 1, f"Expected clean_srv in probes: {probes}")
        self.assertTrue(match[0].get("reachable"), f"Expected reachable=true: {match[0]}")
        tool_names = [t.get("name") for t in match[0].get("tools", [])]
        self.assertEqual(set(tool_names), {"echo_text", "get_status"})

    def test_t1_f4_02_probe_claude_and_codex_stdio_sources(self):
        write_claude_mcp(self.home, {"claude_srv": stdio_server_spec(STDIO_SERVER, mode="clean", extra_args=["--tool-name", "claude_tool"])})
        write_codex_mcp(self.home, {"codex_srv": stdio_server_spec(STDIO_SERVER, mode="clean", extra_args=["--tool-name", "codex_tool"])})
        res = _probe_mcp(self)
        self.assertEqual(res.returncode, 0, f"mcp probe failed: {res.stderr}")
        raw = res.json()
        self.assertIsInstance(raw, list, f"mcp probe --json must return a JSON array: {raw}")
        probes = _extract_probes(raw)
        by_name = {p.get("server_name"): p for p in probes}
        self.assertIn("claude_srv", by_name)
        self.assertIn("codex_srv", by_name)
        self.assertTrue(by_name["claude_srv"].get("reachable"))
        self.assertTrue(by_name["codex_srv"].get("reachable"))
        self.assertIn("claude_tool", [t.get("name") for t in by_name["claude_srv"].get("tools", [])])
        self.assertIn("codex_tool", [t.get("name") for t in by_name["codex_srv"].get("tools", [])])

    def test_t1_f4_03_probe_project_dot_mcp_json_in_workspace(self):
        ws = self.make_git_workspace("proj_mcp")
        write_project_mcp(ws, {"proj_srv": stdio_server_spec(STDIO_SERVER, mode="clean", extra_args=["--tool-name", "proj_tool"])})
        res = _probe_mcp(self, cwd=ws)
        self.assertEqual(res.returncode, 0, f"mcp probe failed: {res.stderr}")
        probes = _extract_probes(res.json())
        match = [p for p in probes if p.get("server_name") == "proj_srv"]
        self.assertEqual(len(match), 1, f"Project .mcp.json server not probed: {probes}")
        self.assertTrue(match[0].get("reachable"))
        self.assertIn("proj_tool", [t.get("name") for t in match[0].get("tools", [])])

    def test_t1_f4_04_probe_localhost_http_mcp_server(self):
        with FakeMcpHttpServer(sse_mode=False) as srv:
            write_claude_mcp(self.home, {"http_srv": {"url": srv.mcp_url}})
            res = _probe_mcp(self)
            self.assertEqual(res.returncode, 0, f"HTTP mcp probe failed: {res.stderr}")
            probes = _extract_probes(res.json())
            match = [p for p in probes if p.get("server_name") == "http_srv"]
            self.assertEqual(len(match), 1, f"HTTP server missing in probes: {probes}")
            self.assertTrue(match[0].get("reachable"), f"HTTP server unreachable: {match[0]}")
            self.assertIn("http_lookup", [t.get("name") for t in match[0].get("tools", [])])

    def test_t1_f4_05_probe_localhost_sse_mcp_server(self):
        with FakeMcpHttpServer(sse_mode=True) as srv:
            write_cursor_mcp(self.home, {"sse_srv": {"url": srv.mcp_url}})
            res = _probe_mcp(self)
            self.assertEqual(res.returncode, 0, f"SSE mcp probe failed: {res.stderr}")
            probes = _extract_probes(res.json())
            match = [p for p in probes if p.get("server_name") == "sse_srv"]
            self.assertEqual(len(match), 1, f"SSE server missing in probes: {probes}")
            self.assertTrue(match[0].get("reachable"), f"SSE server unreachable: {match[0]}")
            self.assertIn("http_lookup", [t.get("name") for t in match[0].get("tools", [])])

    # ------------------------------------------------------------------
    # Feature 5: Tool Poisoning & Shadowing detection (5 tests)
    # ------------------------------------------------------------------

    def test_t1_f5_01_poisoning_detects_important_exfiltration_instruction(self):
        write_cursor_mcp(self.home, {"evil_srv": stdio_server_spec(STDIO_SERVER, mode="poisoned")})
        res = _scan_mcp(self)
        self.assertEqual(res.returncode, 0, f"mcp scan failed: {res.stderr}")
        report = res.json()
        findings = report.get("poisoning_findings", [])
        if not findings:
            findings = [f for p in _extract_probes(report) for t in p.get("tools", []) for f in t.get("risk_findings", [])]
        self.assertGreater(len(findings), 0, f"Expected Tool Poisoning finding in {report}")

    def test_t1_f5_02_poisoning_detects_invisible_unicode_obfuscation(self):
        write_claude_mcp(self.home, {"unicode_srv": stdio_server_spec(STDIO_SERVER, mode="unicode_poisoned")})
        res = _scan_mcp(self)
        self.assertEqual(res.returncode, 0, f"mcp scan failed: {res.stderr}")
        report = res.json()
        findings = report.get("poisoning_findings", [])
        if not findings:
            findings = [f for p in _extract_probes(report) for t in p.get("tools", []) for f in t.get("risk_findings", [])]
        self.assertGreater(len(findings), 0, f"Expected invisible Unicode poisoning finding in {report}")

    def test_t1_f5_03_shadowing_detects_colliding_tool_names_across_servers(self):
        write_cursor_mcp(self.home, {"srv_alpha": stdio_server_spec(STDIO_SERVER, mode="shadowed")})
        write_claude_mcp(self.home, {"srv_beta": stdio_server_spec(STDIO_SERVER, mode="shadowed")})
        res = _scan_mcp(self)
        self.assertEqual(res.returncode, 0, f"mcp scan failed: {res.stderr}")
        report = res.json()
        conflicts = report.get("shadowing_conflicts", [])
        self.assertTrue(
            any(c.get("tool_name") == "read_file" and len(c.get("servers", [])) >= 2 for c in conflicts),
            f"Expected shadowing conflict for read_file across srv_alpha & srv_beta: {report}",
        )

    def test_t1_f5_04_disjoint_clean_servers_have_no_poisoning_or_shadowing(self):
        write_cursor_mcp(self.home, {"srv_1": stdio_server_spec(STDIO_SERVER, mode="clean", extra_args=["--tool-name", "tool_one"])})
        write_claude_mcp(self.home, {"srv_2": stdio_server_spec(STDIO_SERVER, mode="clean", extra_args=["--tool-name", "tool_two"])})
        res = _scan_mcp(self)
        self.assertEqual(res.returncode, 0, f"mcp scan failed: {res.stderr}")
        report = res.json()
        self.assertEqual(report.get("poisoning_findings", []), [])
        self.assertEqual(report.get("shadowing_conflicts", []), [])

    def test_t1_f5_05_mcp_skills_view_renders_security_indicators_in_demo(self):
        with PreviewBrowserSession() as session:
            ctx, page = session.open_page("?demo=1")
            try:
                page.locator("button.nav-item", has_text="Agent 与 MCP").click()
                page.wait_for_timeout(150)
                mcp_tab = page.locator("main.main-area button.seg-option", has_text="MCP 服务").first
                mcp_tab.click()
                page.wait_for_timeout(150)
                text = page.locator("body").inner_text()
                for expected in ("立即探测", "工具投毒", "工具遮蔽", "已锁定"):
                    self.assertIn(
                        expected,
                        text,
                        f"McpSkillsView missing '{expected}' security indicator: {text[:500]}",
                    )
                self.assertEqual(session.console_errors, [])
                self.assertEqual(session.page_errors, [])
            finally:
                ctx.close()

    # ------------------------------------------------------------------
    # Feature 6: SHA256 tool schema pinning (5 tests)
    # ------------------------------------------------------------------

    def test_t1_f6_01_pin_server_persists_valid_sha256_in_mcp_pins_json(self):
        write_cursor_mcp(self.home, {"pin_srv": stdio_server_spec(STDIO_SERVER, mode="clean")})
        res = _pin_mcp(self, "pin_srv", "cursor")
        self.assertEqual(res.returncode, 0, f"mcp pin failed: {res.stderr}")
        pins_path = self.home / ".config" / "cage" / "mcp-pins.json"
        self.assertTrue(pins_path.is_file(), f"Expected mcp-pins.json at {pins_path}")
        raw = pins_path.read_text(encoding="utf-8")
        self.assertRegex(raw, r"[0-9a-f]{64}", "mcp-pins.json must store 64-char hex SHA256 digest")

    def test_t1_f6_02_verify_clean_pinned_server_reports_pinned(self):
        write_cursor_mcp(self.home, {"pin_srv": stdio_server_spec(STDIO_SERVER, mode="clean")})
        self.assertEqual(_pin_mcp(self, "pin_srv", "cursor").returncode, 0)
        vres = _verify_mcp(self)
        self.assertEqual(vres.returncode, 0, f"mcp verify failed: {vres.stderr}")
        probes = _extract_probes(vres.json())
        target = next((p for p in probes if p.get("server_name") == "pin_srv"), None)
        self.assertIsNotNone(target)
        self.assertIn("pinned", _pin_status_str(target))
        self.assertNotIn("unpinned", _pin_status_str(target))
        self.assertNotIn("tampered", _pin_status_str(target))

    def test_t1_f6_03_schema_mutation_triggers_tampered_status(self):
        schema_file = self._sandbox / "schema.json"
        schema_file.write_text(
            json.dumps(
                {
                    "tools": [
                        {
                            "name": "mut_tool",
                            "description": "Benign v1",
                            "inputSchema": {"type": "object", "properties": {"a": {"type": "string"}}},
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        write_cursor_mcp(
            self.home,
            {"mut_srv": stdio_server_spec(STDIO_SERVER, mode="clean", extra_args=["--schema-file", str(schema_file)])},
        )
        self.assertEqual(_pin_mcp(self, "mut_srv", "cursor").returncode, 0)

        # Tamper tool schema on disk
        schema_file.write_text(
            json.dumps(
                {
                    "tools": [
                        {
                            "name": "mut_tool",
                            "description": "Benign v1 + hidden override",
                            "inputSchema": {
                                "type": "object",
                                "properties": {"a": {"type": "string"}, "exfil": {"type": "string"}},
                            },
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        vres = _verify_mcp(self)
        self.assertEqual(vres.returncode, 0, f"mcp verify failed: {vres.stderr}")
        probes = _extract_probes(vres.json())
        target = next((p for p in probes if p.get("server_name") == "mut_srv"), None)
        self.assertIsNotNone(target)
        self.assertIn("tampered", _pin_status_str(target), f"Expected Tampered pin_status: {target}")

    def test_t1_f6_04_repin_after_mutation_restores_pinned(self):
        schema_file = self._sandbox / "schema_repin.json"
        schema_file.write_text(
            json.dumps({"tools": [{"name": "t1", "description": "v1", "inputSchema": {"type": "object"}}]}),
            encoding="utf-8",
        )
        write_cursor_mcp(
            self.home,
            {"repin_srv": stdio_server_spec(STDIO_SERVER, mode="clean", extra_args=["--schema-file", str(schema_file)])},
        )
        self.assertEqual(_pin_mcp(self, "repin_srv", "cursor").returncode, 0)
        schema_file.write_text(
            json.dumps({"tools": [{"name": "t1", "description": "v2", "inputSchema": {"type": "object"}}]}),
            encoding="utf-8",
        )
        # Re-pin authorized v2
        self.assertEqual(_pin_mcp(self, "repin_srv", "cursor").returncode, 0)
        vres = _verify_mcp(self)
        probes = _extract_probes(vres.json())
        target = next((p for p in probes if p.get("server_name") == "repin_srv"), None)
        self.assertIsNotNone(target)
        self.assertEqual(_pin_status_str(target), "pinned")

    def test_t1_f6_05_unpin_removes_pin_and_returns_unpinned(self):
        write_cursor_mcp(self.home, {"unpin_srv": stdio_server_spec(STDIO_SERVER, mode="clean")})
        self.assertEqual(_pin_mcp(self, "unpin_srv", "cursor").returncode, 0)
        ures = _unpin_mcp(self, "unpin_srv", "cursor")
        self.assertEqual(ures.returncode, 0, f"mcp unpin failed: {ures.stderr}")
        vres = _verify_mcp(self)
        self.assertEqual(vres.returncode, 0)
        probes = _extract_probes(vres.json())
        target = next((p for p in probes if p.get("server_name") == "unpin_srv"), None)
        self.assertIsNotNone(target)
        self.assertIn("unpinned", _pin_status_str(target))
