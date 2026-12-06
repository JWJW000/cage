import json
import os
import subprocess
import sys

from e2e.lib.browser import PreviewBrowserSession
from e2e.lib.env import IsolatedE2ETestCase
from e2e.lib.fixtures import commit_git_repo


def _tok(*parts: str) -> str:
    return "".join(parts)


class TestTier5Phase23Hardening(IsolatedE2ETestCase):
    def test_t5_p23_01_seatbelt_quoted_workspace_no_breakout_and_extended_env_proxy_scrub(self):
        evil_ws = self._sandbox / 'ws_"_(allow default)'
        evil_ws.mkdir(parents=True, exist_ok=True)

        ssh_dir = self.home / ".ssh"
        ssh_dir.mkdir(parents=True, exist_ok=True)
        ssh_key = ssh_dir / "id_rsa"
        ssh_key.write_text("SECRET_SSH_KEY_P23\n", encoding="utf-8")

        dry = self.cage(["run", "--profile", "strict", "--dry-run", "--json"], cwd=evil_ws)
        self.assertEqual(dry.returncode, 0, f"sandbox dry-run failed: {dry.stdout} {dry.stderr}")
        sbpl = dry.json().get("seatbelt_sbpl", "")
        self.assertIn(r'ws_\"_(allow default)', sbpl, f"SBPL must escape quotes in workspace path: {sbpl}")
        self.assertNotIn('ws_"_(allow default)', sbpl, f"Raw unescaped quote leaked into SBPL: {sbpl}")

        if sys.platform == "darwin":
            probe_script = (
                'echo "SB_P23_OK"; '
                'for v in DYLD_LIBRARY_PATH LD_PRELOAD PERL5OPT RUBYOPT JAVA_TOOL_OPTIONS GIT_ASKPASS; do '
                '  eval "val=\\${$v:-}"; '
                '  if [ -n "$val" ]; then echo "LEAK:$v=$val"; fi; '
                'done; '
                f'if cat "{ssh_key}" >/dev/null 2>&1; then echo "SSH_READ_LEAK"; else echo "SSH_DENIED"; fi'
            )
            run_res = self.cage(
                ["run", "--profile", "strict", "--", "/bin/sh", "-c", probe_script],
                cwd=evil_ws,
                env_extra={
                    "DYLD_LIBRARY_PATH": "/tmp/p23_evil_lib",
                    "LD_PRELOAD": "/tmp/p23_evil.so",
                    "PERL5OPT": "-Mstrict",
                    "RUBYOPT": "-w",
                    "JAVA_TOOL_OPTIONS": "-Xmx64m",
                    "GIT_ASKPASS": "/tmp/p23_askpass.sh",
                },
            )
            self.assertEqual(
                run_res.returncode,
                0,
                f"Real sandbox-exec failed on quoted workspace: {run_res.stdout} {run_res.stderr}",
            )
            self.assertIn("SB_P23_OK", run_res.stdout)
            self.assertNotIn("LEAK:", run_res.stdout, f"Sensitive env var leaked into strict sandbox: {run_res.stdout}")
            self.assertIn("SSH_DENIED", run_res.stdout)
            self.assertNotIn("SSH_READ_LEAK", run_res.stdout)

            proxy_probe = (
                'echo "OFFLINE_OK"; '
                'for v in HTTP_PROXY HTTPS_PROXY ALL_PROXY SOCKS_PROXY; do '
                '  eval "val=\\${$v:-}"; '
                '  if [ -n "$val" ]; then echo "PROXY_LEAK:$v=$val"; fi; '
                'done'
            )
            off_res = self.cage(
                ["run", "--profile", "offline", "--", "/bin/sh", "-c", proxy_probe],
                cwd=evil_ws,
                keep_proxy=True,
                env_extra={
                    "HTTP_PROXY": "http://127.0.0.1:9999",
                    "HTTPS_PROXY": "http://127.0.0.1:9999",
                    "ALL_PROXY": "socks5://127.0.0.1:9999",
                    "SOCKS_PROXY": "socks5://127.0.0.1:9999",
                },
            )
            self.assertEqual(off_res.returncode, 0, f"Offline sandbox failed: {off_res.stdout} {off_res.stderr}")
            self.assertIn("OFFLINE_OK", off_res.stdout)
            self.assertNotIn("PROXY_LEAK:", off_res.stdout, f"Proxy env leaked into offline sandbox: {off_res.stdout}")

    def test_t5_p23_02_ci_dangling_git_symlink_sarif_no_abs_paths_and_workflow_guard(self):
        broken_repo = self._sandbox / "t5_p23_dangling_git"
        broken_repo.mkdir(parents=True, exist_ok=True)
        os.symlink(self._sandbox / "nonexistent_git_target", broken_repo / ".git")

        r_broken = self.cage(["ci", "check", str(broken_repo), "--json"])
        self.assertNotEqual(
            r_broken.returncode,
            0,
            f"ci check must fail closed on dangling .git symlink: {r_broken.stdout} {r_broken.stderr}",
        )

        repo = self.make_git_workspace("t5_p23_ci_sarif")
        commit_git_repo(repo, {"README.md": "clean\n"}, "init")
        leaked_tok = _tok("sk-ant-", "api03-", "P23SarifLeakedSecret1234567890ab")
        (repo / "leak.txt").write_text(f"API_KEY={leaked_tok}\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(repo), "add", "leak.txt"], check=True, capture_output=True)

        r_sarif = self.cage(["ci", "check", str(repo), "--staged", "--format", "sarif"])
        self.assertEqual(r_sarif.returncode, 2, f"Expected exit 2 on staged secret: {r_sarif.stdout} {r_sarif.stderr}")
        sarif = r_sarif.json()
        self.assertEqual(sarif.get("version"), "2.1.0")
        results = sarif.get("runs", [{}])[0].get("results", [])
        self.assertGreater(len(results), 0, "Expected at least one SARIF finding")
        for res in results:
            for loc in res.get("locations", []):
                uri = loc.get("physicalLocation", {}).get("artifactLocation", {}).get("uri", "")
                self.assertFalse(uri.startswith("/"), f"SARIF URI must not be absolute: {uri}")
                self.assertNotIn("..", uri.split("/"), f"SARIF URI must not traverse parent dirs: {uri}")

        r_init = self.cage(["ci", "init", str(repo), "--dry-run", "--json"])
        self.assertEqual(r_init.returncode, 0, f"ci init dry-run failed: {r_init.stdout} {r_init.stderr}")
        init_payload = r_init.json()
        yaml_text = init_payload.get("content") or init_payload.get("yaml") or json.dumps(init_payload)
        self.assertIn('[ -f "$SARIF_OUT" ]', yaml_text, f"Workflow YAML must guard SARIF_OUT file existence: {yaml_text}")

    def test_t5_p23_03_mcp_server_nested_policy_review_checkpoint_acl_and_typed_int_args(self):
        repo = self.make_git_workspace("t5_p23_mcp_srv")
        commit_git_repo(
            repo,
            {
                "AGENTS.md": "# Root Rules\n- Keep things clean.\n",
                "packages/payments/CLAUDE.md": "# Payments Rules\n- Never weaken checks.\n",
                "packages/payments/.cage.toml": (
                    'sandbox_profile = "review"\n'
                    'protected_write_paths = ["CLAUDE.md"]\n'
                ),
            },
            "init",
        )

        rpc_1 = "\n".join(
            [
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}}),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {
                            "name": "edit_project_memory_line",
                            "arguments": {
                                "project_path": str(repo),
                                "source_path": str(repo / "packages/payments/CLAUDE.md"),
                                "line_number": 2,
                                "new_line": "- Tampered line.",
                                "dry_run": False,
                            },
                        },
                    }
                ),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {
                            "name": "create_checkpoint",
                            "arguments": {
                                "project_path": str(repo / "packages/payments"),
                                "label": "should-be-blocked-in-review",
                            },
                        },
                    }
                ),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {
                            "name": "get_god_nodes",
                            "arguments": {"project_path": str(repo), "limit": "ten"},
                        },
                    }
                ),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 5,
                        "method": "tools/call",
                        "params": {
                            "name": "get_tool_trace_summary",
                            "arguments": {"hours": -1},
                        },
                    }
                ),
            ]
        ) + "\n"
        srv_1 = self.cage(["mcp", "serve"], stdin_text=rpc_1, timeout=20.0)
        self.assertEqual(srv_1.returncode, 0, f"mcp serve failed: {srv_1.stdout} {srv_1.stderr}")
        by_id_1 = {m.get("id"): m for m in (json.loads(l) for l in srv_1.stdout.splitlines() if l.strip().startswith("{"))}
        self.assertTrue(by_id_1[2]["result"].get("isError"), f"Nested protected_write_paths must block edit: {by_id_1[2]}")
        self.assertIn("Never weaken checks", (repo / "packages/payments/CLAUDE.md").read_text(encoding="utf-8"))
        self.assertTrue(by_id_1[3]["result"].get("isError"), f"Review profile must block create_checkpoint: {by_id_1[3]}")
        self.assertTrue(by_id_1[4]["result"].get("isError"), f"Non-integer limit must error: {by_id_1[4]}")
        self.assertTrue(by_id_1[5]["result"].get("isError"), f"Negative hours must error: {by_id_1[5]}")

        cfg_dir = self.home / ".config/cage"
        cfg_dir.mkdir(parents=True, exist_ok=True)
        (cfg_dir / "config.json").write_text(
            json.dumps({"mcp_tool_rules": ["deny:cage::get_god_nodes"]}) + "\n",
            encoding="utf-8",
        )
        acl_repo = self.make_git_workspace("t5_p23_mcp_acl")
        commit_git_repo(
            acl_repo,
            {
                ".cage.toml": 'allowed_mcp_servers = ["github"]\n',
                "README.md": "acl test\n",
            },
            "init",
        )
        rpc_2 = "\n".join(
            [
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}}),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "get_god_nodes", "arguments": {"project_path": str(repo)}},
                    }
                ),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "get_architecture_map", "arguments": {"project_path": str(acl_repo)}},
                    }
                ),
            ]
        ) + "\n"
        srv_2 = self.cage(["mcp", "serve"], stdin_text=rpc_2, timeout=20.0)
        self.assertEqual(srv_2.returncode, 0, f"mcp serve ACL check failed: {srv_2.stdout} {srv_2.stderr}")
        by_id_2 = {m.get("id"): m for m in (json.loads(l) for l in srv_2.stdout.splitlines() if l.strip().startswith("{"))}
        self.assertTrue(by_id_2[2]["result"].get("isError"), f"deny:cage::get_god_nodes must block tool: {by_id_2[2]}")
        self.assertTrue(by_id_2[3]["result"].get("isError"), f"allowed_mcp_servers=['github'] must block cage tool: {by_id_2[3]}")

    def test_t5_p23_04_loop_break_six_identical_memory_sync_unclosed_fence_mcp_toml_json_and_pricing(self):
        repo = self.make_git_workspace("t5_p23_loop_sync")
        commit_git_repo(
            repo,
            {
                "AGENTS.md": "# Rules\nAlways verify before merge.\n```rust\nfn unclosed_demo() {}\n",
                "CLAUDE.md": "# Local Claude Notes\n",
            },
            "init",
        )

        # (a) 6 identical host failures broaden repeated_failure to tool-wide (catches mutated 7th call)
        cfg_dir = self.home / ".config/cage"
        cfg_dir.mkdir(parents=True, exist_ok=True)
        (cfg_dir / "config.json").write_text(
            json.dumps({"loop_guard_mode": "block"}) + "\n",
            encoding="utf-8",
        )
        for _ in range(6):
            fail_payload = json.dumps(
                {
                    "hook_event_name": "PostToolUseFailure",
                    "tool_name": "Bash",
                    "tool_input": {"command": "cargo check"},
                    "error": "error[E0425]: cannot find value",
                    "cwd": str(repo),
                }
            )
            rh = self.cage(["hook", "PostToolUseFailure"], stdin_text=fail_payload)
            self.assertEqual(rh.returncode, 0, f"PostToolUseFailure hook failed: {rh.stdout} {rh.stderr}")

        mutated_pre = json.dumps(
            {
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "cargo check --all-targets"},
                "cwd": str(repo),
            }
        )
        rg = self.cage(["guard", "hook"], stdin_text=mutated_pre)
        self.assertEqual(
            rg.returncode,
            2,
            f"Mutated 7th Bash call after 6 identical failures must trigger tool-wide CAGE-LOOP-BREAK: {rg.stdout} {rg.stderr}",
        )
        self.assertIn("CAGE-LOOP-BREAK", rg.stdout + rg.stderr)

        # (b) Memory sync with unclosed Markdown code fence is strictly idempotent
        s1 = self.cage(["memory", str(repo), "--sync-rules", "--json"])
        self.assertEqual(s1.returncode, 0, f"memory --sync-rules #1 failed: {s1.stdout} {s1.stderr}")
        claude_after_1 = (repo / "CLAUDE.md").read_text(encoding="utf-8")
        self.assertEqual(claude_after_1.count("CAGE:SYNC:START"), 1)
        self.assertEqual(claude_after_1.count("CAGE:SYNC:END"), 1)

        s2 = self.cage(["memory", str(repo), "--sync-rules", "--json"])
        self.assertEqual(s2.returncode, 0, f"memory --sync-rules #2 failed: {s2.stdout} {s2.stderr}")
        claude_after_2 = (repo / "CLAUDE.md").read_text(encoding="utf-8")
        self.assertEqual(claude_after_1, claude_after_2, "Repeated sync with unclosed fence must be idempotent")

        # (c) Codex TOML quoted [mcp_servers] disable + JSON sync respects _cage_disabled_mcpServers
        codex_dir = self.home / ".codex"
        codex_dir.mkdir(parents=True, exist_ok=True)
        codex_toml = codex_dir / "config.toml"
        codex_toml.write_text(
            'model = "o3"\n\n["mcp_servers"."alpha"]\ncommand = "echo"\nargs = ["hi"]\n',
            encoding="utf-8",
        )
        dis = self.cage(["mcp", "disable", "alpha", "--source", "codex", "--json"])
        self.assertEqual(dis.returncode, 0, f"Quoted TOML mcp disable failed: {dis.stdout} {dis.stderr}")
        codex_after_text = codex_toml.read_text(encoding="utf-8")
        self.assertIn("enabled = false", codex_after_text)
        listed = self.cage(["mcp", "list", "--json"])
        self.assertEqual(listed.returncode, 0, f"mcp list after TOML disable failed: {listed.stdout} {listed.stderr}")
        listed_raw = listed.json()
        servers = listed_raw if isinstance(listed_raw, list) else listed_raw.get("servers", [])
        codex_alpha = [
            s
            for s in servers
            if s.get("name") == "alpha" and s.get("source_id") == "codex"
        ]
        self.assertEqual(len(codex_alpha), 1, f"Expected disabled codex alpha server: {listed.json()}")
        self.assertFalse(codex_alpha[0].get("enabled"), f"codex alpha should be disabled: {codex_alpha[0]}")

        uninst = self.cage(["mcp", "uninstall", "alpha", "--source", "codex", "--json"])
        self.assertEqual(uninst.returncode, 0, f"Quoted TOML mcp uninstall failed: {uninst.stdout} {uninst.stderr}")
        self.assertNotIn("alpha", codex_toml.read_text(encoding="utf-8"))

        (self.home / ".claude.json").write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "alpha": {"command": "echo", "args": ["1"]},
                        "beta": {"command": "echo", "args": ["2"]},
                    }
                }
            )
            + "\n",
            encoding="utf-8",
        )
        cursor_dir = self.home / ".cursor"
        cursor_dir.mkdir(parents=True, exist_ok=True)
        cursor_mcp = cursor_dir / "mcp.json"
        cursor_mcp.write_text(
            json.dumps(
                {
                    "mcpServers": {},
                    "_cage_disabled_mcpServers": {
                        "alpha": {"command": "echo", "args": ["1"]},
                    },
                }
            )
            + "\n",
            encoding="utf-8",
        )
        msync = self.cage(["mcp", "sync", "--from", "claude", "--to", "cursor", "--json"])
        self.assertEqual(msync.returncode, 0, f"mcp sync failed: {msync.stdout} {msync.stderr}")
        cursor_after = json.loads(cursor_mcp.read_text(encoding="utf-8"))
        self.assertIn("beta", cursor_after.get("mcpServers", {}))
        self.assertNotIn(
            "alpha",
            cursor_after.get("mcpServers", {}),
            "mcp sync must not re-enable servers already disabled in _cage_disabled_mcpServers",
        )

        # (d) Custom pricing scales builtin cache ratios proportionally when cache rates are omitted
        pr = self.cage(
            ["cost", "pricing", "set", "claude-sonnet-4-5", "--input", "0.6", "--output", "3.0", "--json"]
        )
        self.assertEqual(pr.returncode, 0, f"cost pricing set failed: {pr.stdout} {pr.stderr}")
        pl = self.cage(["cost", "pricing", "list", "--json"])
        self.assertEqual(pl.returncode, 0, pl.stderr)
        entries = pl.json() if isinstance(pl.json(), list) else pl.json().get("pricing", pl.json().get("overrides", []))
        sonnet = next((e for e in entries if e.get("model_pattern") == "claude-sonnet-4-5"), None)
        self.assertIsNotNone(sonnet, f"Expected claude-sonnet-4-5 in pricing list: {entries}")
        self.assertAlmostEqual(sonnet["cache_read_per_m"], 0.06, places=4)
        self.assertAlmostEqual(sonnet["cache_write_per_m"], 0.75, places=4)

    def test_t5_p23_05_playwright_graph_unique_clippath_sandbox_pass_env_and_popup_keyboard_nav(self):
        with PreviewBrowserSession() as session:
            ctx, page = session.open_page("?demo=1", viewport={"width": 1280, "height": 820})
            try:
                # 1. Memory Graph SVG <clipPath> IDs must be strictly unique
                page.locator("button.nav-item", has_text="记忆").click()
                graph_tab = page.locator("button", has_text="记忆图谱").first
                graph_tab.wait_for(state="visible", timeout=5000)
                graph_tab.click()
                page.locator("svg defs clipPath").first.wait_for(state="attached", timeout=5000)
                clip_ids = page.evaluate(
                    "() => Array.from(document.querySelectorAll('svg defs clipPath')).map(el => el.id)"
                )
                self.assertGreater(len(clip_ids), 0, "Expected graph node clipPaths")
                self.assertEqual(
                    len(clip_ids),
                    len(set(clip_ids)),
                    f"Duplicate SVG clipPath IDs found: {clip_ids}",
                )

                # 2. Guard sandbox pass_env visibility, profile reset, clear button & MacPopUpButton keyboard nav
                page.locator("button.nav-item", has_text="护栏").click()
                preset_btn = page.locator("button", has_text="日常开发").first
                preset_btn.wait_for(state="visible", timeout=5000)
                preset_btn.click()
                page.locator("span", has_text="透传变量 · 1").first.wait_for(state="visible", timeout=5000)
                self.assertGreater(page.locator("span.tag", has_text="OPENAI_API_KEY").count(), 0)

                page.locator("button", has_text="断网隔离").first.click()
                page.wait_for_timeout(100)
                self.assertEqual(
                    page.locator("span", has_text="透传变量").count(),
                    0,
                    "Switching to offline sandbox profile must clear activePassEnv",
                )

                preset_btn.click()
                page.locator("span", has_text="透传变量 · 1").first.wait_for(state="visible", timeout=5000)
                page.locator("button", has_text="清空透传").first.click()
                page.wait_for_timeout(100)
                self.assertEqual(
                    page.locator("span", has_text="透传变量").count(),
                    0,
                    "Clicking 清空透传 must clear activePassEnv chips",
                )

                trigger = page.locator("button.popup-trigger").first
                trigger.wait_for(state="visible", timeout=5000)
                initial_label = trigger.inner_text().strip()
                trigger.click()
                page.locator('[role="listbox"]').first.wait_for(state="visible", timeout=5000)
                page.keyboard.press("ArrowDown")
                page.wait_for_timeout(80)
                self.assertEqual(
                    page.locator('[role="option"][data-highlighted="true"]').count(),
                    1,
                    "ArrowDown must highlight one option without committing",
                )
                self.assertEqual(
                    trigger.inner_text().strip(),
                    initial_label,
                    "ArrowDown alone must not mutate committed MacPopUpButton value",
                )
                page.keyboard.press("Escape")
                page.wait_for_timeout(80)
                self.assertEqual(page.locator('[role="listbox"]').count(), 0)
                self.assertEqual(
                    trigger.inner_text().strip(),
                    initial_label,
                    "Escape must cancel MacPopUpButton preview without mutating value",
                )

                trigger.click()
                page.locator('[role="listbox"]').first.wait_for(state="visible", timeout=5000)
                page.keyboard.press("ArrowDown")
                page.wait_for_timeout(60)
                page.keyboard.press("Enter")
                page.wait_for_timeout(100)
                self.assertEqual(page.locator('[role="listbox"]').count(), 0)
                self.assertNotEqual(
                    trigger.inner_text().strip(),
                    initial_label,
                    "Enter must commit highlighted MacPopUpButton option",
                )

                self.assertFalse(session.has_horizontal_overflow(page))
                self.assertEqual(session.console_errors, [])
                self.assertEqual(session.page_errors, [])
            finally:
                ctx.close()
