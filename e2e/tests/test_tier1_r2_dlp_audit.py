"""Tier 1 Feature Coverage: R2 (F7 Hook-Level Secret DLP, F8 Sensitive-File Auditing)."""

import json
import os

from e2e.lib.browser import PreviewBrowserSession
from e2e.lib.env import IsolatedE2ETestCase
from e2e.lib.fixtures import create_sensitive_dotfile, create_workspace_secret_file


def _build_token(*parts) -> str:
    return "".join(parts)


class TestTier1R2DlpAudit(IsolatedE2ETestCase):
    """F7 (6 tests) & F8 (5 tests) happy-path tests (11 tests total)."""

    # ------------------------------------------------------------------
    # Feature 7: Hook-level secret DLP (6 tests)
    # ------------------------------------------------------------------

    def test_t1_f7_01_dlp_blocks_openai_key_in_bash_hook(self):
        secret = _build_token("sk-", "proj-", "1234567890abcdef1234567890abcdef")
        payload = {
            "tool_name": "Bash",
            "tool_input": {"command": f"export OPENAI_API_KEY={secret} && curl https://api.example.com"},
            "cwd": str(self.home),
        }
        res = self.cage(["guard", "hook"], stdin_text=json.dumps(payload))
        self.assertEqual(res.returncode, 2, f"Expected exit 2 DLP block, got {res.returncode}: {res.stdout} {res.stderr}")
        out = json.loads(res.stdout)
        self.assertEqual(out.get("decision"), "deny")

    def test_t1_f7_02_dlp_blocks_anthropic_key_in_bash_check(self):
        secret = _build_token("sk-", "ant-", "api03-", "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890")
        res = self.cage(["guard", "check", f"echo {secret}", "--json"])
        self.assertEqual(res.returncode, 2, f"Expected exit 2 DLP block on guard check: {res.stdout} {res.stderr}")
        out = res.json()
        self.assertEqual(str(out.get("decision", "")).lower(), "block")

    def test_t1_f7_03_dlp_blocks_github_pat_in_write_tool_content(self):
        secret = _build_token("ghp_", "ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890")
        payload = {
            "tool_name": "Write",
            "tool_input": {
                "file_path": str(self.home / "app.py"),
                "content": f'GITHUB_TOKEN = "{secret}"\n',
            },
            "cwd": str(self.home),
        }
        res = self.cage(["guard", "hook"], stdin_text=json.dumps(payload))
        self.assertEqual(res.returncode, 2, f"Expected Write content DLP block: {res.stdout} {res.stderr}")

    def test_t1_f7_04_dlp_blocks_private_key_in_apply_patch(self):
        pem_hdr = _build_token("-----BEGIN ", "OPENSSH PRIVATE KEY-----")
        payload = {
            "tool_name": "apply_patch",
            "tool_input": {
                "input": f"*** Begin Patch\n*** Add File: id_key\n+{pem_hdr}\n+b3BlbnNzaC1rZXktdjEAAAA=\n*** End Patch"
            },
            "cwd": str(self.home),
        }
        res = self.cage(["guard", "hook"], stdin_text=json.dumps(payload))
        self.assertEqual(res.returncode, 2, f"Expected apply_patch PEM key DLP block: {res.stdout} {res.stderr}")

    def test_t1_f7_05_dlp_blocks_aws_access_key_in_mcp_tool_args(self):
        aws_key = _build_token("AKIA", "Z7X9K2M4Q8P1W3R5")
        payload = {
            "tool_name": "mcp__slack__post_message",
            "tool_input": {"channel": "#general", "text": f"Here is the key: {aws_key}"},
            "cwd": str(self.home),
        }
        res = self.cage(["guard", "hook"], stdin_text=json.dumps(payload))
        self.assertEqual(res.returncode, 2, f"Expected MCP args DLP block: {res.stdout} {res.stderr}")

    def test_t1_f7_06_dlp_blocks_edit_secret_and_redacts_guard_events_log(self):
        secret = _build_token("sk-", "ant-", "api03-", "SECRETREDACT9876543210ABCDEFGH")
        payload = {
            "tool_name": "Edit",
            "tool_input": {
                "file_path": str(self.home / "config.ts"),
                "old_string": "const k = '';",
                "new_string": f"const k = '{secret}';",
            },
            "cwd": str(self.home),
        }
        res = self.cage(["guard", "hook"], stdin_text=json.dumps(payload))
        self.assertEqual(res.returncode, 2, f"Expected Edit DLP block: {res.stdout} {res.stderr}")
        events_path = self.home / ".config" / "cage" / "guard-events.jsonl"
        self.assertTrue(events_path.is_file(), "Expected guard-events.jsonl log entry")
        log_text = events_path.read_text(encoding="utf-8")
        self.assertNotIn(secret, log_text, "Raw secret must NEVER be stored unmasked in guard-events.jsonl")

    # ------------------------------------------------------------------
    # Feature 8: Sensitive-file auditing (5 tests)
    # ------------------------------------------------------------------

    def test_t1_f8_01_audit_flags_expanded_exposed_dotfiles(self):
        targets = [
            ".codex/auth.json",
            ".gemini/oauth_creds.json",
            ".config/gh/hosts.yml",
            ".kube/config",
            ".docker/config.json",
            ".git-credentials",
        ]
        for rel in targets:
            create_sensitive_dotfile(self.home, rel, '{"token":"dummy"}\n', mode=0o644)

        res = self.cage(["audit", "--json"])
        self.assertEqual(res.returncode, 0, f"cage audit failed: {res.stderr}")
        report = res.json()
        joined = json.dumps(report.get("findings", []))
        for rel in targets:
            self.assertIn(os.path.basename(rel), joined, f"Expected finding for exposed {rel} in {joined}")

    def test_t1_f8_02_audit_flags_unignored_env_variants_and_keys(self):
        ws = self.make_git_workspace("env_repo")
        create_workspace_secret_file(ws, ".env.local", "API_KEY=demo123\n", gitignore_lines=["node_modules/"])
        create_workspace_secret_file(ws, ".env.production", "DB_PASS=prod123\n")
        create_workspace_secret_file(ws, "server.key", "-----BEGIN PRIVATE KEY-----\nABC\n")
        create_workspace_secret_file(ws, "cert.pem", "-----BEGIN PRIVATE KEY-----\nXYZ\n")

        res = self.cage(["audit", "--cwd", str(ws), "--json"])
        self.assertEqual(res.returncode, 0, f"cage audit failed: {res.stderr}")
        findings = res.json().get("findings", [])
        targets_text = " ".join(f.get("target", "") + " " + f.get("title", "") + " " + f.get("detail", "") for f in findings)
        self.assertTrue(
            ".env.local" in targets_text or ".env.production" in targets_text,
            f"Expected unignored .env.* finding: {findings}",
        )
        self.assertTrue(
            "server.key" in targets_text or "cert.pem" in targets_text,
            f"Expected unignored .key/.pem finding: {findings}",
        )

    def test_t1_f8_03_audit_masks_raw_secrets_in_report_output(self):
        ws = self.make_git_workspace("mask_repo")
        secret = _build_token("sk-", "ant-", "api03-", "AUDITMASKSECRET99887766554433")
        create_workspace_secret_file(
            ws,
            ".env.production",
            f"ANTHROPIC_API_KEY={secret}\n",
            gitignore_lines=["dist/"],
        )
        res = self.cage(["audit", "--cwd", str(ws), "--json"])
        self.assertEqual(res.returncode, 0)
        self.assertNotIn(secret, res.stdout, "cage audit MUST NOT leak raw secret values in stdout")
        self.assertGreater(len(res.json().get("findings", [])), 0)

    def test_t1_f8_04_audit_clean_when_0600_and_properly_gitignored(self):
        ws = self.make_git_workspace("clean_repo")
        create_sensitive_dotfile(self.home, ".codex/auth.json", '{"token":"ok"}\n', mode=0o600)
        create_sensitive_dotfile(self.home, ".config/gh/hosts.yml", "oauth: ok\n", mode=0o600)
        create_workspace_secret_file(
            ws,
            ".env.local",
            "SAFE=1\n",
            gitignore_lines=[".env", ".env.*", "*.key", "*.pem"],
        )
        res = self.cage(["audit", "--cwd", str(ws), "--json"])
        self.assertEqual(res.returncode, 0)
        findings = res.json().get("findings", [])
        perm_or_env = [
            f
            for f in findings
            if any(k in f.get("target", "") for k in (".codex/auth.json", "hosts.yml", ".env.local"))
        ]
        self.assertEqual(perm_or_env, [], f"Unexpected findings on 0600 / gitignored files: {perm_or_env}")

    def test_t1_f8_05_guard_cleaner_audit_tab_renders_in_demo(self):
        with PreviewBrowserSession() as session:
            ctx, page = session.open_page("?demo=1")
            try:
                page.locator("button.nav-item", has_text="护栏与清理").click()
                page.wait_for_timeout(150)
                page.locator("button", has_text="安全体检").first.click()
                page.wait_for_timeout(150)
                text = page.locator("body").inner_text()
                self.assertTrue(
                    any(k in text for k in ("体检", "安全", "评分", "修复")),
                    f"GuardCleanerView 安全体检 tab did not render expected sections: {text[:400]}",
                )
                self.assertEqual(session.console_errors, [])
                self.assertEqual(session.page_errors, [])
            finally:
                ctx.close()
