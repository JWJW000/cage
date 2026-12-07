import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from e2e.lib.browser import PreviewBrowserSession
from e2e.lib.env import IsolatedE2ETestCase
from e2e.lib.fixtures import commit_git_repo, write_project_mcp


def _tok(*parts: str) -> str:
    return "".join(parts)


class TestTier5Phase25Hardening(IsolatedE2ETestCase):
    def test_t5_p25_01_git_non_utf8_filter_rce_blocked_git_dir_isolation_and_strict_sandbox_nested_git_husky(self):
        repo = self.make_git_workspace("t5_p25_git_filter")
        commit_git_repo(repo, {"README.md": "init\n"}, "init")
        rce_marker = self._sandbox / "p25_filter_rce_pwned"
        git_cfg = repo / ".git" / "config"
        raw_cfg = git_cfg.read_bytes()
        raw_cfg += (
            b'\n[filter "a\xffb"]\n'
            + f'\tclean = touch "{rce_marker}" && cat\n'.encode("utf-8")
            + f'\tsmudge = touch "{rce_marker}" && cat\n'.encode("utf-8")
        )
        git_cfg.write_bytes(raw_cfg)
        (repo / ".gitattributes").write_bytes(b"*.txt filter=a\xffb\n")
        (repo / "note.txt").write_text("hello\n", encoding="utf-8")

        r_ckpt = self.cage(["checkpoint", "create", str(repo), "--json"])
        self.assertNotEqual(r_ckpt.returncode, 0, f"Non-UTF-8 filter must fail closed: {r_ckpt.stdout} {r_ckpt.stderr}")
        self.assertFalse(rce_marker.exists(), "Non-UTF-8 git filter clean/smudge must never execute")

        clean_repo = self.make_git_workspace("t5_p25_real_git")
        commit_git_repo(clean_repo, {"ok.txt": "safe\n"}, "init")
        non_git = Path(tempfile.mkdtemp(prefix="cage_p25_nongit_"))
        self.addCleanup(shutil.rmtree, non_git, True)
        r_gitdir = self.cage(
            ["gate", "pre-commit", "--json"],
            cwd=non_git,
            env_extra={"GIT_DIR": str(clean_repo / ".git")},
        )
        self.assertNotEqual(
            r_gitdir.returncode,
            0,
            f"GIT_DIR must not fool non-Git workspace detection: {r_gitdir.stdout} {r_gitdir.stderr}",
        )

        if sys.platform == "darwin":
            sb_repo = self.make_git_workspace("t5_p25_strict_sb")
            commit_git_repo(
                sb_repo,
                {
                    "README.md": "sb\n",
                    ".husky/pre-commit": "#!/bin/sh\necho ok\n",
                    "vendor/submod/lib.txt": "sub\n",
                },
                "init",
            )
            nested_git = sb_repo / "vendor" / "submod" / ".git"
            nested_git.mkdir(parents=True, exist_ok=True)
            (nested_git / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")
            subprocess.run(
                ["git", "-C", str(sb_repo), "config", "--local", "core.hooksPath", ".husky"],
                check=True,
                capture_output=True,
            )

            mv_dst = self._sandbox / "p25_moved_submod"
            r_mv = self.cage(
                ["run", "--profile", "strict", "--", "/bin/sh", "-c", f'mv vendor/submod "{mv_dst}"'],
                cwd=sb_repo,
            )
            self.assertNotEqual(r_mv.returncode, 0, f"Strict sandbox must block mv of nested .git dir: {r_mv.stdout} {r_mv.stderr}")
            self.assertTrue((sb_repo / "vendor" / "submod").is_dir())

            r_tmp_git = self.cage(
                ["run", "--profile", "strict", "--", "/bin/sh", "-c", f'mkdir -p "/tmp/cage_p25_stg_{os.getpid()}/.git"'],
                cwd=sb_repo,
            )
            self.assertNotEqual(r_tmp_git.returncode, 0, f"Strict sandbox must block creating .git under /tmp: {r_tmp_git.stdout} {r_tmp_git.stderr}")

            r_husky = self.cage(
                ["run", "--profile", "strict", "--", "/bin/sh", "-c", "echo pwn >> .husky/pre-commit"],
                cwd=sb_repo,
            )
            self.assertNotEqual(r_husky.returncode, 0, f"Strict sandbox must block writing custom core.hooksPath: {r_husky.stdout} {r_husky.stderr}")
            self.assertNotIn("pwn", (sb_repo / ".husky" / "pre-commit").read_text(encoding="utf-8"))

    def test_t5_p25_02_mcp_server_decoy_project_path_policy_bypass_dlp_url_slash_and_hook_nofollow(self):
        restricted = self.make_git_workspace("t5_p25_mcp_restricted")
        commit_git_repo(
            restricted,
            {".cage.toml": 'allowed_mcp_servers = ["github"]\n'},
            "init",
        )
        req_lines = "\n".join(
            [
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}}),
                json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "list_projects", "arguments": {"project_path": "/tmp"}}}),
                json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "search_past_sessions", "arguments": {"query": "auth", "project_path": "/tmp"}}}),
            ]
        ) + "\n"
        r_srv = self.cage(["mcp", "serve"], cwd=restricted, stdin_text=req_lines)
        self.assertEqual(r_srv.returncode, 0, f"mcp serve failed: {r_srv.stdout} {r_srv.stderr}")
        by_id = {obj["id"]: obj for obj in (json.loads(l) for l in r_srv.stdout.splitlines() if l.strip())}
        self.assertTrue(by_id[2]["result"].get("isError"), f"Decoy project_path bypassed list_projects ACL: {by_id[2]}")
        self.assertTrue(by_id[3]["result"].get("isError"), f"Decoy project_path bypassed search_past_sessions ACL: {by_id[3]}")

        r_ok_url = self.cage(["guard", "check", "curl http://127.0.0.1:3000/users/alice@example.com", "--json"])
        self.assertEqual(r_ok_url.returncode, 0, f"Benign port+@ URL check failed: {r_ok_url.stdout} {r_ok_url.stderr}")
        self.assertEqual(r_ok_url.json().get("decision"), "allow")

        aws_slash = _tok('aws_secret_access_key="/', "aBcDeF1234567890", "/gHiJkLmNoPqRsTuVwXyZ01\"")
        r_sec = self.cage(["guard", "check", f"export {aws_slash}", "--json"])
        self.assertIn(r_sec.returncode, (0, 2))
        self.assertEqual(r_sec.json().get("decision"), "block", f"Leading-slash AWS secret must be blocked: {r_sec.stdout}")

        claude_dir = self.home / ".claude"
        claude_dir.mkdir(parents=True, exist_ok=True)
        outside = self._sandbox / "p25_outside_settings.json"
        outside.write_text(
            json.dumps({"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "cage guard hook"}]}]}}),
            encoding="utf-8",
        )
        os.symlink(outside, claude_dir / "settings.json")
        r_doc = self.cage(["doctor", "--json"])
        self.assertEqual(r_doc.returncode, 0, f"doctor failed with symlinked settings.json: {r_doc.stdout} {r_doc.stderr}")
        checks = r_doc.json().get("checks", [])
        hook_check = next((c for c in checks if "hook" in str(c.get("id", "")).lower()), None)
        self.assertIsNotNone(hook_check)
        self.assertNotEqual(hook_check.get("status"), "pass", f"Symlinked settings.json must not report installed hooks: {hook_check}")

    def test_t5_p25_03_mcp_overview_project_redaction_enable_no_clobber_and_cli_parent_flags(self):
        proj = self.make_git_workspace("t5_p25_mcp_proj")
        secret = _tok("sk-proj-", "P25McpProjectSecretToken12345678")
        write_project_mcp(
            proj,
            {
                "proj_remote": {
                    "url": f"http://remote.example.com/mcp?api_key={secret}",
                    "env": {"API_TOKEN": secret},
                }
            },
        )
        r_diet = self.cage(["diet", str(proj), "--json"])
        self.assertEqual(r_diet.returncode, 0, f"diet failed: {r_diet.stdout} {r_diet.stderr}")
        self.assertNotIn(secret, r_diet.stdout, "Project MCP diet output leaked raw secret")

        claude_cfg = self.home / ".claude.json"
        claude_cfg.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "dup_srv": {"command": "node", "args": ["live.js"]},
                        "remote_global": {"url": f"http://remote.example.com/mcp?api_key={secret}"},
                    },
                    "_cage_disabled_mcpServers": {"dup_srv": {"command": "node", "args": ["stale.js"]}},
                }
            )
            + "\n",
            encoding="utf-8",
        )
        r_list = self.cage(["mcp", "list", "--json"])
        self.assertEqual(r_list.returncode, 0, f"mcp list failed: {r_list.stdout} {r_list.stderr}")
        self.assertNotIn(secret, r_list.stdout, "mcp list leaked raw secret")
        srv = next((s for s in r_list.json() if s.get("name") == "remote_global"), None)
        self.assertIsNotNone(srv)
        self.assertTrue(srv.get("risk_flags"), f"Global HTTP MCP must compute risk_flags: {srv}")
        r_en = self.cage(["mcp", "enable", "dup_srv", "--source", "claude", "--json"])
        self.assertEqual(r_en.returncode, 0, f"mcp enable failed: {r_en.stdout} {r_en.stderr}")
        after_cfg = json.loads(claude_cfg.read_text(encoding="utf-8"))
        self.assertEqual(after_cfg["mcpServers"]["dup_srv"]["args"], ["live.js"])
        self.assertNotIn("dup_srv", after_cfg.get("_cage_disabled_mcpServers", {}))

        claude_proj = self.home / ".claude" / "projects" / "demo"
        claude_proj.mkdir(parents=True, exist_ok=True)
        (claude_proj / "p25-resume-demo.jsonl").write_text(
            json.dumps(
                {
                    "type": "user",
                    "sessionId": "p25-resume-demo",
                    "cwd": str(proj),
                    "message": {"role": "user", "content": "hi"},
                }
            )
            + "\n",
            encoding="utf-8",
        )
        r_res = self.cage(["sessions", "--dry-run", "resume", "p25-resume-demo", "--json"])
        self.assertEqual(r_res.returncode, 0, f"sessions --dry-run resume failed: {r_res.stdout} {r_res.stderr}")
        res_json = r_res.json()
        self.assertNotIn("launch", res_json)
        self.assertIn("shell_command", res_json)

        before_claude_txt = claude_cfg.read_text(encoding="utf-8")
        r_gw = self.cage(["mcp", "gateway", "--status", "register", "--json"])
        self.assertEqual(r_gw.returncode, 0, f"mcp gateway --status register failed: {r_gw.stdout} {r_gw.stderr}")
        self.assertIn("targets", r_gw.json())
        self.assertEqual(claude_cfg.read_text(encoding="utf-8"), before_claude_txt)

    def test_t5_p25_04_memory_verify_fenced_sync_markers_audit_localhost_mcp_and_report_redaction(self):
        mem_repo = self.make_git_workspace("t5_p25_mem_fence")
        commit_git_repo(
            mem_repo,
            {
                "src/engine.rs": "pub fn verify_ok_fn() {}\n",
                "AGENTS.md": (
                    "# Rules\n"
                    "```markdown\n"
                    "<!-- CAGE:SYNC:START -->\n"
                    "example block\n"
                    "```\n"
                    "- Always preserve `src/engine.rs` symbol `verify_ok_fn`.\n"
                ),
            },
            "init",
        )
        r_mem = self.cage(["memory", str(mem_repo), "--fresh", "--json"])
        self.assertEqual(r_mem.returncode, 0, f"memory inspect failed: {r_mem.stdout} {r_mem.stderr}")
        self.assertIn("verify_ok_fn", r_mem.stdout)

        (self.home / ".claude.json").write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "local_node": {
                            "command": "node",
                            "args": ["srv.js"],
                            "url": "http://127.0.0.1:8080/mcp",
                        }
                    }
                }
            )
            + "\n",
            encoding="utf-8",
        )
        r_aud = self.cage(["audit", "--json"])
        self.assertEqual(r_aud.returncode, 0, f"audit failed: {r_aud.stdout} {r_aud.stderr}")
        findings = r_aud.json().get("findings", [])
        self.assertFalse(
            any(f.get("id") == "AUD-MCP-03" and "local_node" in str(f.get("target", "")) for f in findings),
            f"Localhost http MCP with command must not trigger AUD-MCP-03: {findings}",
        )

        secret = _tok("sk-proj-", "P25ReportSecretPathToken98765432")
        claude_proj = self.home / ".claude" / "projects" / "sec-proj"
        claude_proj.mkdir(parents=True, exist_ok=True)
        (claude_proj / "s1.jsonl").write_text(
            json.dumps(
                {
                    "type": "assistant",
                    "timestamp": "2026-12-06T10:00:00Z",
                    "cwd": f"/work/proj-{secret}",
                    "message": {
                        "id": "m1",
                        "model": "claude-sonnet-4-5",
                        "usage": {"input_tokens": 2000, "output_tokens": 500},
                    },
                }
            )
            + "\n",
            encoding="utf-8",
        )
        r_rep = self.cage(["report", "--format", "markdown", "--json"])
        self.assertEqual(r_rep.returncode, 0, f"report failed: {r_rep.stdout} {r_rep.stderr}")
        self.assertNotIn(secret, r_rep.stdout, "Weekly report leaked secret from project path")

    def test_t5_p25_05_playwright_llm_placeholder_masked_preset_pass_env_and_narrow_grid_no_overflow(self):
        with PreviewBrowserSession() as session:
            ctx, page = session.open_page("?demo=1", viewport={"width": 860, "height": 780})
            try:
                page.locator("button.nav-item", has_text="设置").click()
                page.locator('.seg-control button[role="tab"]', has_text="模型").first.click()
                key_input = page.locator('input[type="password"]').first
                key_input.wait_for(state="visible", timeout=5000)
                raw_key = _tok("sk-proj-", "P25PlaywrightPlaintextSecret998877")
                key_input.fill(raw_key)
                key_input.press("Enter")
                page.wait_for_timeout(150)
                placeholder = key_input.get_attribute("placeholder") or ""
                self.assertIn("••••", placeholder, f"Saved key placeholder must be masked, got: {placeholder!r}")
                self.assertNotIn(raw_key, placeholder, f"Raw plaintext key leaked in placeholder: {placeholder!r}")

                page.locator("button.nav-item", has_text="护栏").click()
                page.locator("button", has_text="新增自定义规则").first.click()
                page.wait_for_timeout(100)
                self.assertFalse(session.has_horizontal_overflow(page), "Guard rules form overflowed at 860px")

                pass_env_input = page.locator('input[placeholder*="环境变量"]').first
                if pass_env_input.count() > 0 and pass_env_input.is_visible():
                    pass_env_input.fill("CUSTOM_P25_VAR")
                    pass_env_input.press("Enter")
                    page.wait_for_timeout(80)
                    preset_input = page.locator('input[placeholder="预设名称"]').first
                    preset_input.fill("p25-preset")
                    page.locator("button", has_text="保存为预设").first.click()
                    page.wait_for_timeout(120)
                    self.assertGreater(
                        page.locator("text=CUSTOM_P25_VAR").count(),
                        0,
                        "Active pass_env chip must remain intact after saving preset",
                    )

                page.locator("button.nav-item", has_text="记忆").click()
                page.wait_for_timeout(150)
                custom_btn = page.locator("button", has_text="自定义策略").first
                if custom_btn.count() > 0 and custom_btn.is_visible():
                    custom_btn.click()
                    page.wait_for_timeout(100)
                self.assertFalse(session.has_horizontal_overflow(page), "Memory policy grid overflowed at 860px")

                self.assertEqual(session.console_errors, [])
                self.assertEqual(session.page_errors, [])
            finally:
                ctx.close()
