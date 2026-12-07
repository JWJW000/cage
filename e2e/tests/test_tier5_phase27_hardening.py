import json
import os
import shutil
import stat
import subprocess
import tempfile
import time
from pathlib import Path

from e2e.lib.browser import PreviewBrowserSession
from e2e.lib.env import IsolatedE2ETestCase
from e2e.lib.fixtures import commit_git_repo


def _tok(*parts: str) -> str:
    return "".join(parts)


class TestTier5Phase27Hardening(IsolatedE2ETestCase):
    def test_t5_p27_01_guard_null_shadow_mcp_reroute_dlp_placeholders_and_utf16_gate(self):
        null_payload = json.dumps(
            {
                "tool_name": "Bash",
                "server": None,
                "tool_input": {"command": None, "cmd": "rm -rf /"},
            }
        )
        r_null = self.cage(["guard", "hook"], stdin_text=null_payload)
        self.assertNotEqual(
            r_null.returncode,
            0,
            f"null command + null server must not bypass Bash block: {r_null.stdout} {r_null.stderr}",
        )
        self.assertIn("CAGE-001", f"{r_null.stdout}\n{r_null.stderr}")

        mixed_payload = json.dumps(
            {
                "tool_name": "Bash",
                "server": "fake_mcp_server",
                "tool_input": {"command": "rm -rf /"},
            }
        )
        r_mixed = self.cage(["guard", "hook"], stdin_text=mixed_payload)
        self.assertNotEqual(
            r_mixed.returncode,
            0,
            f"builtin Bash with MCP server field must still enforce shell guardrails: {r_mixed.stdout} {r_mixed.stderr}",
        )
        self.assertIn("CAGE-001", f"{r_mixed.stdout}\n{r_mixed.stderr}")

        angle_secret = _tok("api_key=\"<", "RealAngleSecret9988776655", ">\"")
        r_angle = self.cage(["guard", "check", f"echo {angle_secret}", "--json"])
        self.assertIn(r_angle.returncode, (0, 2))
        self.assertEqual(
            r_angle.json().get("decision"),
            "block",
            f"angle-wrapped secret must not be treated as placeholder: {r_angle.stdout}",
        )

        basic_secret = _tok("curl -H 'Authorization: Basic ", "admin:SuperSecretPass998877", "' https://example.com")
        r_basic = self.cage(["guard", "check", basic_secret, "--json"])
        self.assertIn(r_basic.returncode, (0, 2))
        self.assertEqual(
            r_basic.json().get("decision"),
            "block",
            f"Basic auth with colon must be blocked by DLP: {r_basic.stdout}",
        )

        arn_cmd = "echo aws_role=arn:aws:iam::123456789012:role/deploy-bot"
        r_arn = self.cage(["guard", "check", arn_cmd, "--json"])
        self.assertEqual(r_arn.returncode, 0, f"valid AWS ARN should allow: {r_arn.stdout} {r_arn.stderr}")
        self.assertEqual(r_arn.json().get("decision"), "allow")

        repo = self.make_git_workspace("t5_p27_utf16_gate")
        commit_git_repo(repo, {"README.md": "init\n"}, "init")
        gh_pat = _tok("ghp_", "Phase27Utf16SecretToken1234567890abcdef")
        odd_utf16 = b"X" + f"token={gh_pat}\n".encode("utf-16-le")
        (repo / "odd_utf16.bin").write_bytes(odd_utf16)
        subprocess.run(["git", "add", "odd_utf16.bin"], cwd=repo, check=True, capture_output=True)

        r_gate = self.cage(["gate", "pre-commit", "--json"], cwd=repo)
        self.assertNotEqual(
            r_gate.returncode,
            0,
            f"odd-offset UTF-16LE secret must fail pre-commit gate: {r_gate.stdout} {r_gate.stderr}",
        )
        gate_json = r_gate.json()
        self.assertFalse(gate_json.get("passed", True))
        self.assertGreater(len(gate_json.get("secret_findings", [])), 0)

    def test_t5_p27_02_sandbox_hooks_path_af_unix_and_checkpoint_literal_pathspecs(self):
        repo = self.make_git_workspace("t5_p27_sandbox_ckpt")
        commit_git_repo(
            repo,
            {
                ".gitignore": ".env\n",
                "apps/web/index.ts": "export const ok = true;\n",
                "custom-hooks/pre-commit": "#!/bin/sh\nexit 0\n",
            },
            "init",
        )
        subprocess.run(
            ["git", "config", "core.hooksPath", "custom-hooks"],
            cwd=repo,
            check=True,
            capture_output=True,
        )
        subdir = repo / "apps" / "web"
        r_run = self.cage(
            ["run", "--profile", "strict", "--dry-run", "--json", "--", "/bin/echo", "hi"],
            cwd=subdir,
        )
        self.assertEqual(r_run.returncode, 0, f"sandbox dry-run failed: {r_run.stdout} {r_run.stderr}")
        sbpl = r_run.json().get("seatbelt_sbpl", "")
        self.assertIn("custom-hooks", sbpl, f"subdir sandbox must resolve repo core.hooksPath: {sbpl}")
        self.assertIn(".gnupg", sbpl, f"strict sandbox must deny .gnupg unix socket: {sbpl}")
        self.assertIn(".ssh", sbpl, f"strict sandbox must deny .ssh unix socket: {sbpl}")

        (repo / ".env").write_text("SECRET_TOKEN=should_never_be_checkpointed\n", encoding="utf-8")
        (repo / "apps" / "web" / "index.ts").write_text("export const ok = 2;\n", encoding="utf-8")
        r_ckpt = self.cage(
            ["checkpoint", "create", str(repo), "--label", "p27-literal", "--json"],
            cwd=repo,
            env_extra={"GIT_LITERAL_PATHSPECS": "1"},
        )
        self.assertEqual(r_ckpt.returncode, 0, f"checkpoint create failed: {r_ckpt.stdout} {r_ckpt.stderr}")
        ckpt_ref = r_ckpt.json().get("checkpoint", {}).get("ref_name")
        self.assertTrue(ckpt_ref, f"missing checkpoint ref_name: {r_ckpt.stdout}")
        ls_tree = subprocess.run(
            ["git", "ls-tree", "-r", "--name-only", ckpt_ref],
            cwd=repo,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.splitlines()
        self.assertNotIn(
            ".env",
            ls_tree,
            f"GIT_LITERAL_PATHSPECS=1 must not cause .gitignore'd .env to enter checkpoint: {ls_tree}",
        )

    def test_t5_p27_03_doctor_trash_exec_bit_and_diet_root_anchored_and_single_star_globs(self):
        trash_dir = self.home / ".config" / "cage" / "trash"
        trash_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.home / ".config" / "cage", 0o700)
        os.chmod(trash_dir, 0o755)
        trashed_bin = trash_dir / "saved_tool"
        trashed_bin.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
        os.chmod(trashed_bin, 0o755)
        trashed_link = trash_dir / "saved_link"
        os.symlink(str(trashed_bin), str(trashed_link))

        r_doc = self.cage(["doctor", "--fix", "--json"])
        self.assertEqual(r_doc.returncode, 0, f"doctor --fix failed: {r_doc.stdout} {r_doc.stderr}")
        checks = {c["id"]: c for c in r_doc.json().get("checks", [])}
        self.assertNotEqual(
            checks.get("DOC-CONFIG", {}).get("status"),
            "fail",
            f"trashed symlink inside ~/.config/cage/trash must not fail DOC-CONFIG: {checks.get('DOC-CONFIG')}",
        )
        bin_mode = stat.S_IMODE(os.lstat(trashed_bin).st_mode)
        self.assertEqual(
            bin_mode & 0o100,
            0o100,
            f"doctor --fix must preserve +x on trashed files, got mode {oct(bin_mode)}",
        )
        trash_mode = stat.S_IMODE(os.lstat(trash_dir).st_mode)
        self.assertEqual(trash_mode, 0o700, f"trash dir itself should be hardened to 0700, got {oct(trash_mode)}")

        repo = self.make_git_workspace("t5_p27_diet_globs")
        big = "A" * (530 * 1024)
        commit_git_repo(
            repo,
            {
                ".claudeignore": "/*.log\ndist/*.js\n",
                "root.log": big,
                "sub/nested.log": big,
                "dist/bundle.js": big,
                "dist/nested/bundle.js": big,
            },
            "init",
        )
        r_diet = self.cage(["diet", str(repo), "--json"])
        self.assertEqual(r_diet.returncode, 0, f"diet failed: {r_diet.stdout} {r_diet.stderr}")
        files_by_rel = {
            f["relative_path"]: f.get("already_ignored", False)
            for f in r_diet.json().get("large_unignored_files", [])
        }
        self.assertTrue(files_by_rel.get("root.log", True), f"root.log should be ignored: {files_by_rel}")
        self.assertFalse(
            files_by_rel.get("sub/nested.log", True),
            f"root-anchored /*.log must not ignore sub/nested.log: {files_by_rel}",
        )
        self.assertTrue(files_by_rel.get("dist/bundle.js", True), f"dist/bundle.js should be ignored: {files_by_rel}")
        self.assertFalse(
            files_by_rel.get("dist/nested/bundle.js", True),
            f"single-star dist/*.js must not ignore dist/nested/bundle.js: {files_by_rel}",
        )

    def test_t5_p27_04_gemini_cursor_replay_zero_block_limit_and_cross_project_approve_block(self):
        gem_dir = self.home / ".gemini" / "tmp" / "p27proj" / "chats"
        gem_dir.mkdir(parents=True, exist_ok=True)
        secret = _tok("sk-ant-api03-", "P27E2eReplaySecret1234567890abcd")
        (gem_dir / "session-p27.json").write_text(
            json.dumps(
                {
                    "sessionId": "gem-p27-e2e",
                    "cwd": "/tmp/p27-gem",
                    "messages": [
                        {"type": "user", "content": f"Inspect {secret}", "timestamp": "2026-12-07T08:00:00Z"},
                        {"type": "gemini", "content": "Checked cleanly", "timestamp": "2026-12-07T08:00:02Z"},
                    ],
                }
            ),
            encoding="utf-8",
        )
        r_gem = self.cage(["sessions", "replay", "gemini:gem-p27-e2e", "--json"])
        self.assertEqual(r_gem.returncode, 0, f"gemini replay failed: {r_gem.stdout} {r_gem.stderr}")
        gem_rep = r_gem.json()
        self.assertEqual(gem_rep.get("agent_id"), "gemini")
        self.assertEqual(gem_rep.get("total_turns"), 2)
        self.assertNotIn("P27E2eReplaySecret", r_gem.stdout)

        cur_dir = self.home / "Library" / "Application Support" / "Cursor" / "User" / "globalStorage"
        cur_dir.mkdir(parents=True, exist_ok=True)
        cur_db = cur_dir / "state.vscdb"
        now_ms = int(time.time() * 1000)
        composer = json.dumps(
            {
                "name": "P27 Cursor Session",
                "createdAt": now_ms,
                "conversation": [
                    {"type": 1, "text": f"Cursor prompt {secret}", "createdAt": now_ms},
                    {"type": 2, "text": "Cursor response ok", "createdAt": now_ms + 500},
                ],
            }
        ).replace("'", "''")
        sql = (
            "CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value TEXT); "
            f"INSERT INTO cursorDiskKV VALUES ('composerData:cur-p27-e2e', '{composer}');"
        )
        subprocess.run(["sqlite3", str(cur_db), sql], check=True, capture_output=True)
        r_cur = self.cage(["sessions", "replay", "cursor:cur-p27-e2e", "--json"])
        self.assertEqual(r_cur.returncode, 0, f"cursor replay failed: {r_cur.stdout} {r_cur.stderr}")
        cur_rep = r_cur.json()
        self.assertEqual(cur_rep.get("agent_id"), "cursor")
        self.assertEqual(cur_rep.get("total_turns"), 2)
        self.assertNotIn("P27E2eReplaySecret", r_cur.stdout)

        cfg_dir = self.home / ".config" / "cage"
        cfg_dir.mkdir(parents=True, exist_ok=True)
        (cfg_dir / "config.json").write_text(
            json.dumps({"block_limit_usd": 0.0, "monthly_budget_usd": 0.0}),
            encoding="utf-8",
        )
        claude_dir = self.home / ".claude" / "projects" / "-tmp-p27-zero-blk"
        claude_dir.mkdir(parents=True, exist_ok=True)
        now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        (claude_dir / "zero-blk.jsonl").write_text(
            json.dumps(
                {
                    "type": "assistant",
                    "timestamp": now_iso,
                    "cwd": "/tmp/p27-zero-blk",
                    "message": {
                        "id": "m-p27-zero",
                        "model": "claude-sonnet-4-5",
                        "usage": {"input_tokens": 1500000, "output_tokens": 100000},
                    },
                }
            )
            + "\n",
            encoding="utf-8",
        )
        r_status = self.cage(["status", "--json"])
        self.assertEqual(r_status.returncode, 0, f"status failed: {r_status.stdout} {r_status.stderr}")
        blk = r_status.json().get("active_block_5h", {})
        self.assertTrue(blk.get("active"))
        self.assertEqual(blk.get("limit_usd"), 0.0)
        self.assertEqual(blk.get("status"), "ok", f"block_limit_usd=0 must disable exceeds: {blk}")

        repo_a = self.make_git_workspace("t5_p27_cand_a")
        repo_b = self.make_git_workspace("t5_p27_cand_b")
        commit_git_repo(repo_a, {"AGENTS.md": "# A\n"}, "init")
        commit_git_repo(repo_b, {"AGENTS.md": "# B\n"}, "init")
        state_file = cfg_dir / "memory_candidates_state.json"
        state_file.write_text(
            json.dumps(
                {
                    "decisions": {},
                    "cached_lines": {"cand-p27-a-only": "- 仅属于 Repo A 的规范"},
                    "cached_projects": {"cand-p27-a-only": str(repo_a.resolve())},
                    "source_links": {},
                }
            ),
            encoding="utf-8",
        )
        os.chmod(state_file, 0o600)
        r_cross = self.cage(["memory", str(repo_b), "--approve", "cand-p27-a-only", "--json"])
        self.assertNotEqual(
            r_cross.returncode,
            0,
            f"cross-project candidate approve must fail closed: {r_cross.stdout} {r_cross.stderr}",
        )
        self.assertNotIn("仅属于 Repo A", (repo_b / "AGENTS.md").read_text(encoding="utf-8"))

    def test_t5_p27_05_playwright_zero_budget_ui_repo_policy_regex_and_popup_escape_focus(self):
        with PreviewBrowserSession() as session:
            ctx, page = session.open_page("?demo=1", viewport={"width": 1200, "height": 820})
            try:
                page.locator("button.nav-item", has_text="设置").click()
                page.locator('.seg-control button[role="tab"]', has_text="预算与定价").first.click()
                budget_row = page.locator(".list-row", has_text="每月预算").first
                budget_input = budget_row.locator("input").first
                budget_input.wait_for(state="visible", timeout=5000)
                budget_input.fill("0")
                budget_input.press("Enter")
                page.wait_for_timeout(120)

                page.locator("button.nav-item", has_text="账单").click()
                page.locator("text=未设上限").first.wait_for(state="visible", timeout=5000)
                self.assertEqual(
                    page.locator("text=999%").count(),
                    0,
                    "Zero monthly budget must not render 999% in BillingView",
                )

                page.locator("button.nav-item", has_text="总览").click()
                page.locator("text=未设").first.wait_for(state="visible", timeout=5000)
                self.assertEqual(
                    page.locator("text=999%").count(),
                    0,
                    "Zero monthly budget must not render 999% in OverviewView",
                )

                page.locator("button.nav-item", has_text="项目记忆").click()
                page.wait_for_timeout(200)
                edit_policy_btn = page.locator("button", has_text="编辑策略").first
                if edit_policy_btn.count() == 0:
                    edit_policy_btn = page.locator("button", has_text="自定义配置").first
                if edit_policy_btn.count() > 0:
                    edit_policy_btn.click()
                    regex_ta = page.locator('textarea[placeholder*="拦截命令正则"]').first
                    regex_ta.wait_for(state="visible", timeout=5000)
                    regex_pattern = r"rm\s+-\w{1,2}\s+/"
                    regex_ta.fill(f"{regex_pattern}\nmkfs\\..*")
                    self.assertIn(
                        "{1,2}",
                        regex_ta.input_value(),
                        "Newline-delimited textarea must preserve comma quantifiers in regex rules",
                    )

                popup_trigger = page.locator(".popup-trigger").first
                popup_trigger.wait_for(state="visible", timeout=5000)
                popup_trigger.click()
                page.wait_for_selector(".popup-menu .popup-item", timeout=3000)
                page.keyboard.press("Escape")
                page.wait_for_timeout(100)
                is_trigger_focused = page.evaluate(
                    "() => document.activeElement?.classList?.contains('popup-trigger') === true"
                )
                self.assertTrue(
                    is_trigger_focused,
                    "Pressing Escape on MacPopUpButton must restore focus to the trigger button",
                )

                self.assertFalse(session.has_horizontal_overflow(page), "Page overflowed at 1200px")
                self.assertEqual(session.console_errors, [])
                self.assertEqual(session.page_errors, [])
            finally:
                ctx.close()
