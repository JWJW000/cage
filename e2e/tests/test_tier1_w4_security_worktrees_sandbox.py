"""Tier 1 Wave 4 Coverage: W4-S0 (Security Hardening), W4-F1 (Worktree Diff/Commit/Discard), W4-F2 (Isolated Worktree & Multi-Terminal), W4-F3 (Sandbox Review & Env Scrub)."""

import json
from pathlib import Path
import subprocess

from e2e.lib.browser import PreviewBrowserSession
from e2e.lib.env import REPO_ROOT, IsolatedE2ETestCase
from e2e.lib.fake_mcp_http import FakeMcpHttpServer
from e2e.lib.fixtures import (
    commit_git_repo,
    make_dirty_worktree_files,
    write_claude_mcp,
    write_repo_claude_settings,
)


def _tok(*parts) -> str:
    return "".join(parts)


def _read_tauri_src() -> str:
    return "\n".join(
        p.read_text(encoding="utf-8")
        for p in sorted((REPO_ROOT / "apps" / "desktop" / "src-tauri" / "src").rglob("*.rs"))
    )


def _read_memory_src() -> str:
    mem_dir = REPO_ROOT / "crates" / "cage-core" / "src" / "memory"
    if mem_dir.is_dir():
        return "\n".join(p.read_text(encoding="utf-8") for p in sorted(mem_dir.rglob("*.rs")))
    return (REPO_ROOT / "crates" / "cage-core" / "src" / "memory.rs").read_text(encoding="utf-8")


def _extract_rust_fn_body(src: str, fn_name: str) -> str:
    idx = src.find(f"fn {fn_name}(")
    if idx == -1:
        return ""
    pos = src.find("(", idx)
    paren_depth = 0
    while pos < len(src):
        ch = src[pos]
        if ch == "(":
            paren_depth += 1
        elif ch == ")":
            paren_depth -= 1
            if paren_depth == 0:
                break
        pos += 1
    brace_start = src.find("{", pos)
    if brace_start == -1:
        return ""
    depth = 0
    i = brace_start
    n = len(src)
    while i < n:
        ch = src[i]
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            nl = src.find("\n", i)
            i = n if nl == -1 else nl + 1
            continue
        if ch == '"':
            i += 1
            while i < n:
                if src[i] == "\\":
                    i += 2
                    continue
                if src[i] == '"':
                    break
                i += 1
            i += 1
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[idx : i + 1]
        i += 1
    return src[idx:]


class TestTier1W4SecurityWorktreesSandbox(IsolatedE2ETestCase):
    """20 happy-path tests (5 each for W4-S0, W4-F1, W4-F2, W4-F3)."""

    # ------------------------------------------------------------------
    # W4-S0: Core & Desktop Security Hardening (5 tests)
    # ------------------------------------------------------------------

    def test_t1_w4_s0_01_tauri_csp_strict_and_meta_safe(self):
        conf = json.loads(
            (REPO_ROOT / "apps" / "desktop" / "src-tauri" / "tauri.conf.json").read_text(encoding="utf-8")
        )
        sec = conf.get("app", {}).get("security", {})
        csp = sec.get("csp")
        dev_csp = sec.get("devCsp")
        self.assertIsInstance(csp, str, "tauri.conf.json app.security.csp must be non-null string")
        self.assertIsInstance(dev_csp, str, "tauri.conf.json app.security.devCsp must be non-null string")
        self.assertNotIn("frame-ancestors", csp, "<meta> CSP must omit frame-ancestors")
        self.assertNotIn("unsafe-eval", csp)
        self.assertNotIn("unsafe-eval", dev_csp)
        for directive in (
            "default-src 'self'",
            "script-src 'self'",
            "object-src 'none'",
            "base-uri 'self'",
            "form-action 'self'",
            "https://ipc.localhost",
        ):
            self.assertIn(directive, csp, f"CSP missing directive '{directive}': {csp}")
        # Prod script-src must not allow unsafe-inline
        script_part = next((p.strip() for p in csp.split(";") if p.strip().startswith("script-src")), "")
        self.assertNotIn("unsafe-inline", script_part)

    def test_t1_w4_s0_02_validate_safe_export_path_wired_all_exporters(self):
        lib_rs = _read_tauri_src()
        memory_rs = _read_memory_src()
        system_rs = (REPO_ROOT / "crates" / "cage-core" / "src" / "system.rs").read_text(encoding="utf-8")

        lib_validator = _extract_rust_fn_body(lib_rs, "validate_safe_export_path")
        self.assertTrue(lib_validator, "Missing fn validate_safe_export_path( in lib.rs")
        sys_validator = _extract_rust_fn_body(system_rs, "validate_safe_export_path")
        sys_validator_in = _extract_rust_fn_body(system_rs, "validate_safe_export_path_in")
        self.assertTrue(sys_validator, "Missing fn validate_safe_export_path( in system.rs")
        self.assertIn("canonicalize", sys_validator + sys_validator_in)

        delegates_to_core = (
            "cage_core::system::validate_safe_export_path" in lib_validator
            or "system::validate_safe_export_path" in lib_validator
        )
        self.assertTrue(
            "canonicalize" in lib_validator or delegates_to_core,
            "lib.rs::validate_safe_export_path must call canonicalize or delegate to cage_core::system::validate_safe_export_path",
        )

        for fn_name in (
            "export_cost_report",
            "export_weekly_report",
            "export_session_transcript_cmd",
            "save_session_handoff_cmd",
        ):
            fn_body = _extract_rust_fn_body(lib_rs, fn_name)
            self.assertTrue(fn_body, f"Missing {fn_name} in lib.rs")
            self.assertIn(
                "validate_safe_export_path",
                fn_body,
                f"{fn_name} must enforce validate_safe_export_path",
            )

        lib_graph_body = _extract_rust_fn_body(lib_rs, "export_project_graph_report")
        self.assertTrue(lib_graph_body, "Missing export_project_graph_report in lib.rs")
        self.assertTrue(
            "validate_safe_export_path" in lib_graph_body
            or "core_export_project_graph_report" in lib_graph_body,
            "lib.rs::export_project_graph_report must enforce validate_safe_export_path or delegate to core_export_project_graph_report",
        )

        # Ensure GRAPH_REPORT.md write_to_repo in memory.rs enforces canonical validation
        mem_graph_body = _extract_rust_fn_body(memory_rs, "export_project_graph_report")
        self.assertTrue(mem_graph_body, "Missing export_project_graph_report in memory.rs")
        self.assertIn("GRAPH_REPORT.md", mem_graph_body)
        self.assertTrue(
            "validate_safe_export_path" in mem_graph_body or "canonicalize" in mem_graph_body,
            "memory.rs::export_project_graph_report must call validate_safe_export_path or canonicalize",
        )

    def test_t1_w4_s0_03_kill_process_pid_uses_safe_kill_managed_pid(self):
        lib_rs = _read_tauri_src()
        system_rs = (REPO_ROOT / "crates" / "cage-core" / "src" / "system.rs").read_text(encoding="utf-8")
        self.assertIn("pub fn safe_kill_managed_pid(", system_rs)
        kill_idx = lib_rs.find("fn kill_process_pid(")
        self.assertNotEqual(kill_idx, -1)
        kill_slice = lib_rs[kill_idx : kill_idx + 600]
        self.assertIn("safe_kill_managed_pid", kill_slice)
        self.assertNotIn('Command::new("kill")', kill_slice)

    def test_t1_w4_s0_04_updater_direct_first_sanitizes_url_and_clears_proxy(self):
        updater_rs = (REPO_ROOT / "crates" / "cage-core" / "src" / "updater.rs").read_text(encoding="utf-8")
        for sym in ("sanitize_curl_url", "sanitize_curl_header_value", "clear_proxy_env", "--noproxy"):
            self.assertIn(sym, updater_rs, f"updater.rs missing W4-S0 hardening symbol: {sym}")
        # Live direct-first CLI check under unreachable proxy env
        with FakeMcpHttpServer() as srv:
            write_claude_mcp(self.home, {"direct_srv": {"url": srv.mcp_url}})
            res = self.cage(
                ["mcp", "scan", "--json"],
                env_extra={
                    "http_proxy": "http://127.0.0.1:1",
                    "https_proxy": "http://127.0.0.1:1",
                    "all_proxy": "socks5://127.0.0.1:1",
                },
                keep_proxy=True,
                timeout=10.0,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertTrue(res.json()["probes"][0]["reachable"])

    def test_t1_w4_s0_05_demo_loads_cleanly_under_declared_csp(self):
        with PreviewBrowserSession() as session:
            for url, vp in (
                ("?demo=1", {"width": 1280, "height": 800}),
                ("?demo=1&view=popover", {"width": 360, "height": 520}),
            ):
                ctx, page = session.open_page(url, viewport=vp)
                try:
                    self.assertGreater(len(page.locator("body").inner_text().strip()), 40)
                    self.assertFalse(session.has_horizontal_overflow(page), f"Overflow on {url}")
                finally:
                    ctx.close()
            self.assertEqual(session.console_errors, [], f"Console errors: {session.console_errors}")
            self.assertEqual(session.page_errors, [], f"Page errors: {session.page_errors}")

    # ------------------------------------------------------------------
    # W4-F1: Worktree Diff Review & Pre-Merge Gate (5 tests)
    # ------------------------------------------------------------------

    def test_t1_w4_f1_01_worktrees_diff_json_contract(self):
        repo = self.make_git_workspace("f1_diff_repo")
        commit_git_repo(repo, {"src/main.rs": "fn main() {}\n"}, "init")
        wt = self._sandbox / "wt_f1_diff"
        subprocess.run(["git", "-C", str(repo), "worktree", "add", "-b", "feat/diff-test", str(wt), "-q"], check=True)
        make_dirty_worktree_files(
            wt,
            {
                "src/main.rs": "fn main() {\n    println!(\"hi\");\n}\n",
                "notes.md": "untracked note\n",
            },
        )
        res = self.cage(["worktrees", "diff", str(wt), "--json"])
        self.assertEqual(res.returncode, 0, f"worktrees diff failed: {res.stderr}")
        data = res.json()
        for key in (
            "worktree_path",
            "branch",
            "base_ref",
            "total_files",
            "total_additions",
            "total_deletions",
            "truncated_total",
            "files",
            "secret_scan",
        ):
            self.assertIn(key, data, f"WorktreeDiffReport missing {key}")
        self.assertEqual(data["branch"], "feat/diff-test")
        self.assertGreaterEqual(data["total_files"], 2)
        paths = [f["path"] for f in data["files"]]
        self.assertIn("src/main.rs", paths)
        self.assertIn("notes.md", paths)

    def test_t1_w4_f1_02_worktrees_commit_all_succeeds_when_clean(self):
        repo = self.make_git_workspace("f1_commit_repo")
        commit_git_repo(repo, {"app.py": "x = 1\n"}, "init")
        wt = self._sandbox / "wt_f1_commit"
        subprocess.run(["git", "-C", str(repo), "worktree", "add", "-b", "feat/commit-ok", str(wt), "-q"], check=True)
        make_dirty_worktree_files(wt, {"app.py": "x = 2\n", "helper.py": "y = 3\n"})

        res = self.cage(["worktrees", "commit", str(wt), "-m", "feat: update logic", "--all", "--json"])
        self.assertEqual(res.returncode, 0, f"worktrees commit failed: {res.stderr}")
        data = res.json()
        self.assertTrue(data["ok"])
        self.assertTrue(data["commit_sha"])
        self.assertTrue(data["gate_report"]["passed"])

    def test_t1_w4_f1_03_worktrees_discard_dry_run_and_apply(self):
        repo = self.make_git_workspace("f1_disc_repo")
        commit_git_repo(repo, {"tracked.txt": "original\n"}, "init")
        wt = self._sandbox / "wt_f1_disc"
        subprocess.run(["git", "-C", str(repo), "worktree", "add", "-b", "feat/disc", str(wt), "-q"], check=True)
        make_dirty_worktree_files(wt, {"tracked.txt": "modified\n", "temp_untracked.txt": "temp\n"})

        dry = self.cage(["worktrees", "discard", str(wt), "--dry-run", "--json"])
        self.assertEqual(dry.returncode, 0, f"discard --dry-run failed: {dry.stderr}")
        self.assertTrue(dry.json()["dry_run"])
        self.assertEqual((wt / "tracked.txt").read_text(encoding="utf-8"), "modified\n")
        self.assertTrue((wt / "temp_untracked.txt").exists())

        live = self.cage(["worktrees", "discard", str(wt), "--json"])
        self.assertEqual(live.returncode, 0, f"discard failed: {live.stderr}")
        self.assertTrue(live.json()["ok"])
        self.assertEqual((wt / "tracked.txt").read_text(encoding="utf-8"), "original\n")
        self.assertFalse((wt / "temp_untracked.txt").exists())

    def test_t1_w4_f1_04_worktrees_diff_base_ref_comparison(self):
        repo = self.make_git_workspace("f1_base_repo")
        commit_git_repo(repo, {"a.txt": "v1\n"}, "c1")
        wt = self._sandbox / "wt_f1_base"
        subprocess.run(["git", "-C", str(repo), "worktree", "add", "-b", "feat/base", str(wt), "-q"], check=True)
        make_dirty_worktree_files(wt, {"a.txt": "v2\n"}, stage=True)
        subprocess.run(["git", "-C", str(wt), "commit", "-q", "-m", "c2"], check=True)

        res = self.cage(["worktrees", "diff", str(wt), "--base", "HEAD~1", "--no-untracked", "--json"])
        self.assertEqual(res.returncode, 0, f"worktrees diff --base failed: {res.stderr}")
        data = res.json()
        self.assertEqual(data["base_ref"], "HEAD~1")
        self.assertGreaterEqual(data["total_files"], 1)

    def test_t1_w4_f1_05_demo_diff_review_drawer_interactive(self):
        with PreviewBrowserSession() as session:
            ctx, page = session.open_page("?demo=1")
            try:
                page.locator("button.nav-item", has_text="运行时").click()
                page.wait_for_timeout(150)
                wt_tab = page.locator("button.seg-option", has_text="Worktree")
                self.assertGreater(wt_tab.count(), 0, "Missing Worktree tab in RuntimeView")
                wt_tab.first.click()
                page.wait_for_timeout(120)
                review_btn = page.locator("button", has_text="审查变更").first
                self.assertTrue(review_btn.is_visible(), "Missing 审查变更 button in RuntimeView worktrees")
                review_btn.click()
                page.wait_for_timeout(150)
                body = page.locator("body").inner_text()
                self.assertIn("变更审查", body)
                self.assertTrue(
                    "密钥预检通过" in body or "拦截" in body,
                    f"Diff drawer missing secret gate status: {body[:500]}",
                )
                self.assertIn("预检并提交", body)
                self.assertIn("丢弃全部", body)
                self.assertGreater(page.locator('input[placeholder="输入提交说明"]').count(), 0)
                self.assertEqual(session.console_errors, [])
                self.assertEqual(session.page_errors, [])
            finally:
                ctx.close()

    # ------------------------------------------------------------------
    # W4-F2: Isolated Worktree Provisioning & Multi-Terminal Launch (5 tests)
    # ------------------------------------------------------------------

    def test_t1_w4_f2_01_worktrees_create_with_env_and_port(self):
        repo = self.make_git_workspace("f2_create_repo")
        commit_git_repo(
            repo,
            {
                "README.md": "# App\n",
                ".worktreeinclude": ".env.shared\n",
            },
            "init",
        )
        (repo / ".env").write_text("APP_MODE=dev\n", encoding="utf-8")
        (repo / ".env.shared").write_text("FEATURE_FLAG=1\n", encoding="utf-8")

        res = self.cage(
            [
                "worktrees",
                "create",
                "feat/auth-flow",
                "--repo",
                str(repo),
                "--copy-env",
                "--allocate-port",
                "--json",
            ]
        )
        self.assertEqual(res.returncode, 0, f"worktrees create failed: {res.stderr}")
        data = res.json()
        self.assertTrue(data["ok"])
        wt_path = Path(data["worktree_path"])
        self.assertTrue(wt_path.is_dir())
        self.assertTrue(str(wt_path).endswith(".worktrees/feat-auth-flow"))
        self.assertTrue((wt_path / ".env").is_file())
        self.assertTrue((wt_path / ".env.shared").is_file())
        self.assertIsNotNone(data["allocated_port"])
        env_cage = wt_path / ".env.cage.local"
        self.assertTrue(env_cage.is_file())
        self.assertIn(f"PORT={data['allocated_port']}", env_cage.read_text(encoding="utf-8"))
        exclude_txt = (repo / ".git" / "info" / "exclude").read_text(encoding="utf-8")
        self.assertIn(".worktrees/", exclude_txt)
        self.assertIn(".env.cage.local", exclude_txt)

    def test_t1_w4_f2_02_worktrees_create_link_deps_default_false(self):
        repo = self.make_git_workspace("f2_deps_repo")
        commit_git_repo(repo, {"package.json": "{}\n"}, "init")
        (repo / "node_modules" / "pkg").mkdir(parents=True, exist_ok=True)
        (repo / "node_modules" / "pkg" / "index.js").write_text("module.exports = 1;\n", encoding="utf-8")

        res = self.cage(["worktrees", "create", "feat/no-links", "--repo", str(repo), "--json"])
        self.assertEqual(res.returncode, 0, f"worktrees create failed: {res.stderr}")
        data = res.json()
        self.assertEqual(data["linked_deps"], [])
        self.assertFalse((Path(data["worktree_path"]) / "node_modules").exists())

    def test_t1_w4_f2_03_worktrees_create_runs_repo_trust_preflight(self):
        repo = self.make_git_workspace("f2_trust_repo")
        commit_git_repo(repo, {"README.md": "# Clean\n"}, "init")
        res = self.cage(["worktrees", "create", "feat/trust-ok", "--repo", str(repo), "--json"])
        self.assertEqual(res.returncode, 0, f"worktrees create failed: {res.stderr}")
        trust = res.json()["repo_trust"]
        self.assertEqual(trust["trust_level"], "safe")
        self.assertGreaterEqual(trust["score"], 80)

    def test_t1_w4_f2_04_demo_create_worktree_drawer_interactive(self):
        with PreviewBrowserSession() as session:
            ctx, page = session.open_page("?demo=1")
            try:
                page.locator("button.nav-item", has_text="运行时").click()
                page.wait_for_timeout(150)
                wt_tab = page.locator("button.seg-option", has_text="Worktree")
                self.assertGreater(wt_tab.count(), 0, "Missing Worktree tab in RuntimeView")
                wt_tab.first.click()
                page.wait_for_timeout(120)
                btn = page.locator("button", has_text="新建隔离工作区").first
                self.assertTrue(btn.is_visible(), "Missing 新建隔离工作区 button")
                btn.click()
                page.wait_for_timeout(150)
                body = page.locator("body").inner_text()
                for tok in (
                    "新建隔离工作区",
                    "所属仓库",
                    "分支名称",
                    "同步环境变量",
                    "分配独立端口",
                    "启动 Agent",
                    "安全档位",
                    "目标终端",
                    "工作区信任",
                    "创建并启动",
                    "仅创建工作区",
                ):
                    self.assertIn(tok, body, f"Create worktree drawer missing '{tok}'")
                self.assertEqual(session.console_errors, [])
                self.assertEqual(session.page_errors, [])
            finally:
                ctx.close()

    def test_t1_w4_f2_05_demo_settings_default_terminal_selector(self):
        with PreviewBrowserSession() as session:
            ctx, page = session.open_page("?demo=1")
            try:
                page.locator("button.nav-item", has_text="设置与授权").click()
                page.wait_for_timeout(150)
                body = page.locator("body").inner_text()
                self.assertIn("默认终端", body)
                self.assertIn("命令行工具", body)
                self.assertGreater(page.locator("button", has_text="PATH").count(), 0)
                self.assertEqual(session.console_errors, [])
                self.assertEqual(session.page_errors, [])
            finally:
                ctx.close()

    # ------------------------------------------------------------------
    # W4-F3: Sandbox Env Secret Scrubbing & Review Profile (5 tests)
    # ------------------------------------------------------------------

    def test_t1_w4_f3_01_sandbox_review_profile_preview_json(self):
        ws = self.make_git_workspace("f3_rev_ws")
        res = self.cage(["run", "--profile", "review", "--dry-run", "--json"], cwd=ws)
        self.assertEqual(res.returncode, 0, f"run --profile review failed: {res.stderr}")
        data = res.json()
        self.assertEqual(data["profile"], "review")
        self.assertEqual(data["env_policy"], "scrub")
        self.assertEqual(data["network_mode"], "loopback-only")
        ws_real = str(ws.resolve())
        self.assertNotIn(ws_real, data["allowed_write_paths"])
        joined_denied = "\n".join(data["denied_workspace_writes"])
        for protected in (".git", ".claude", ".mcp.json", ".vscode"):
            self.assertIn(protected, joined_denied)

    def test_t1_w4_f3_02_sandbox_env_scrub_strips_secrets_and_dlps(self):
        ws = self.make_git_workspace("f3_scrub_ws")
        secret_key_val = _tok("sk-", "ant-", "api03-", "SANDBOXKEYVAL1234567890AB")
        custom_dlp_val = _tok("ghp_", "CUSTOMNAMEDLPVAL123456789012345")
        res = self.cage(
            ["run", "--profile", "strict", "--", "/usr/bin/env"],
            cwd=ws,
            env_extra={
                "ANTHROPIC_API_KEY": secret_key_val,
                "AWS_SECRET_ACCESS_KEY": "aws-secret-test-val",
                "HARMLESS_NAME": custom_dlp_val,
                "SAFE_APP_ENV": "staging",
            },
        )
        self.assertEqual(res.returncode, 0, f"sandbox strict env failed: {res.stderr}")
        self.assertNotIn("ANTHROPIC_API_KEY=", res.stdout)
        self.assertNotIn("AWS_SECRET_ACCESS_KEY=", res.stdout)
        self.assertNotIn("HARMLESS_NAME=", res.stdout)
        self.assertNotIn(secret_key_val, res.stdout)
        self.assertNotIn(custom_dlp_val, res.stdout)
        self.assertIn("SAFE_APP_ENV=staging", res.stdout)

    def test_t1_w4_f3_03_sandbox_pass_env_allowlists_specific_var(self):
        ws = self.make_git_workspace("f3_passenv_ws")
        res = self.cage(
            [
                "run",
                "--profile",
                "strict",
                "--pass-env",
                "OPENAI_API_KEY",
                "--",
                "/usr/bin/env",
            ],
            cwd=ws,
            env_extra={
                "OPENAI_API_KEY": "allowed-key-e2e",
                "GITHUB_TOKEN": "should-be-stripped",
            },
        )
        self.assertEqual(res.returncode, 0, f"run --pass-env failed: {res.stderr}")
        self.assertIn("OPENAI_API_KEY=allowed-key-e2e", res.stdout)
        self.assertNotIn("GITHUB_TOKEN=", res.stdout)

    def test_t1_w4_f3_04_sandbox_inherit_policy_for_workspace(self):
        ws = self.make_git_workspace("f3_inherit_ws")
        res = self.cage(["run", "--profile", "workspace", "--dry-run", "--json"], cwd=ws)
        self.assertEqual(res.returncode, 0, f"run --profile workspace failed: {res.stderr}")
        data = res.json()
        self.assertEqual(data["profile"], "workspace")
        self.assertEqual(data["env_policy"], "inherit")
        self.assertEqual(data["stripped_env_keys"], [])

    def test_t1_w4_f3_05_demo_guard_cleaner_review_and_env_scrub(self):
        with PreviewBrowserSession() as session:
            ctx, page = session.open_page("?demo=1")
            try:
                page.locator("button.nav-item", has_text="护栏与清理").click()
                page.wait_for_timeout(150)
                review_seg = page.locator("button.seg-option", has_text="只读审查").first
                self.assertTrue(review_seg.is_visible(), "GuardCleanerView missing 只读审查 segment")
                review_seg.click()
                page.wait_for_timeout(120)
                body = page.locator("body").inner_text()
                self.assertIn("环境变量隔离", body)
                self.assertIn("已屏蔽 ·", body)
                extra_input = page.locator('input[placeholder="多个路径以逗号分隔"]').first
                self.assertTrue(extra_input.is_disabled(), "额外可写目录 must be disabled under 只读审查")
                self.assertEqual(session.console_errors, [])
                self.assertEqual(session.page_errors, [])
            finally:
                ctx.close()
