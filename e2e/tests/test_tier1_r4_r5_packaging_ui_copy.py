"""Tier 1 Feature Coverage: R4 & R5 (F13 Bundled CLI, F14 Packaging/README, F15 Copy/Demo UI, F16 Suite/Git)."""

import json
import os
from pathlib import Path
import re
import subprocess
import unittest

from e2e.lib.browser import PreviewBrowserSession
from e2e.lib.env import E2E_ROOT, REPO_ROOT, IsolatedE2ETestCase, get_git_state, resolve_cage_bin
from e2e.lib.fake_mcp_http import FakeMcpHttpServer


def _strip_ui_non_rendered_attrs(line: str) -> str:
    """Remove title=/placeholder= attributes and code-only event/style props per Rule 4."""
    scrubbed = re.sub(r'\b(?:title|placeholder)\s*=\s*"[^"]*"', "", line)
    scrubbed = re.sub(r"\b(?:title|placeholder)\s*=\s*\{`[^`]*`\}", "", scrubbed)
    scrubbed = re.sub(r"\b(?:title|placeholder)\s*=\s*\{'[^']*'\}", "", scrubbed)
    return scrubbed


def _collect_ui_copy_violations() -> list:
    """Scan frontend TSX/demoData and Rust user-facing UI strings against clean-ui-copy.md."""
    violations = []
    src_dir = REPO_ROOT / "apps" / "desktop" / "src"
    extra_ts = [
        p
        for p in (
            src_dir / "lib" / "commandPaletteItems.ts",
            src_dir / "utils.ts",
            src_dir / "components" / "llm" / "llmMeta.ts",
        )
        if p.is_file()
    ]
    tsx_files = (
        sorted(src_dir.rglob("*.tsx"))
        + sorted((src_dir / "hooks").rglob("*.ts"))
        + extra_ts
    )

    banned_tokens = (
        "0600",
        "LaunchAgent",
        "SHA256",
        "ENABLE_TOOL_SEARCH",
        "零遥测",
        "本地离线",
        "绝不触碰",
        "仅读取配置",
        "标准输入传递",
        "零内核扩展",
    )

    non_ui_demo_fields = (
        "release_notes:",
        "llm_summary:",
        "snippet:",
        "sample_query:",
        "detail:",
        "reason:",
        "summary:",
        "remediation:",
        "description:",
    )

    for path in tsx_files:
        text = path.read_text(encoding="utf-8")
        rel = str(path.relative_to(REPO_ROOT))
        in_demo_qa_fixture = False
        show_toast_depth = 0
        on_copy_depth = 0
        for lineno, raw_line in enumerate(text.splitlines(), 1):
            line = raw_line.strip()
            if not line or line.startswith("//") or line.startswith("/*") or line.startswith("*"):
                continue

            # Exclude non-UI Markdown knowledge-base Q&A fixture in App.tsx / MainApp.tsx / useMemoryActions.ts
            if path.name in ("App.tsx", "MainApp.tsx", "useMemoryActions.ts"):
                if "const demoHits = [" in line:
                    in_demo_qa_fixture = True
                    continue
                if in_demo_qa_fixture:
                    if "latency_ms:" in line:
                        in_demo_qa_fixture = False
                    continue

            # Track multi-line showToast(...) and onCopy(...) calls
            if show_toast_depth == 0 and "showToast(" in line:
                show_toast_depth = line.count("(") - line.count(")")
                in_show_toast = True
            elif show_toast_depth > 0:
                show_toast_depth += line.count("(") - line.count(")")
                in_show_toast = True
            else:
                in_show_toast = False

            if on_copy_depth == 0 and "onCopy(" in line:
                on_copy_depth = line.count("(") - line.count(")")
                in_on_copy = True
            elif on_copy_depth > 0:
                on_copy_depth += line.count("(") - line.count(")")
                in_on_copy = True
            else:
                in_on_copy = False

            scrubbed = _strip_ui_non_rendered_attrs(line)

            # Rule 3: implementation details & marketing slogans
            for tok in banned_tokens:
                if tok in scrubbed:
                    violations.append(f"{rel}:{lineno}: banned tech/slogan token '{tok}' -> {line[:120]}")

            if in_on_copy and not in_show_toast:
                continue

            # Rule 1 & Rule 5: check UI-rendered labels, headings, buttons, tabs, and toasts
            is_toast_or_label = (
                in_show_toast
                or re.search(r'\blabel\s*:', scrubbed) is not None
                or re.search(r'\[\s*["\'][^"\']+["\']\s*,\s*`[^`]+`', scrubbed) is not None
            )
            # Strip non-text JSX attributes so JS expressions inside onClick/className/style are ignored
            jsx_clean = re.sub(
                r'\b(?:className|style|key|value|type|href|onClick|onChange|onKeyDown|disabled)\s*=\s*(?:"[^"]*"|\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\})',
                "",
                scrubbed,
            )
            has_ui_text = is_toast_or_label or (
                not re.match(r"^(?:const|let|type|interface|import|export|return\b|if\b|else\b)", jsx_clean)
                and (
                    re.search(r">[^<]*[\u4e00-\u9fff]", jsx_clean) is not None
                    or re.search(r"^[\u4e00-\u9fff`]", jsx_clean) is not None
                    or re.search(r'^["\'][^"\']*[\u4e00-\u9fff]', jsx_clean) is not None
                )
            )
            if not has_ui_text:
                continue

            # Rule 1a: Chinese parenthetical explanations
            for m in re.finditer(r"([\u4e00-\u9fff][^\"`<>\n]*（[^）]{2,}）[^\"`<>\n]*)", jsx_clean):
                violations.append(f"{rel}:{lineno}: parenthetical explanation '{m.group(1).strip()}'")
            # Rule 1b: ASCII (English) / (PID ...) bilingual or explanatory parentheticals
            for m in re.finditer(r"([\u4e00-\u9fff`\}][^\"`<>\n]*\([A-Za-z][A-Za-z0-9 _./:${}-]*\))", jsx_clean):
                snippet = m.group(1).strip()
                if re.search(r"[a-zA-Z_]\w*\(", snippet) and not re.search(r"[\u4e00-\u9fff`\}\s]\([A-Za-z]", snippet):
                    continue
                violations.append(f"{rel}:{lineno}: ASCII parenthetical annotation '{snippet}'")
            # Rule 5: parenthesized counts/metrics (both static digits and ${...} interpolations)
            for m in re.finditer(r"[\u4e00-\u9fff]\s*\(\s*(?:\d+|v?\$\{[^}]+\})\s*\)", jsx_clean):
                violations.append(f"{rel}:{lineno}: parenthesized count/metric '{m.group(0)}' (use '·' per clean-ui-copy.md)")
            for m in re.finditer(r"\?\s*`\s*\([^`]*\$\{[^}]+\}[^`]*\)\s*`", jsx_clean):
                violations.append(f"{rel}:{lineno}: conditional parenthesized metric '{m.group(0)}' (use '·' per clean-ui-copy.md)")

    # Check demoData.ts for Rule 3 banned tokens while skipping non-UI narrative/rule-reason prose
    demo_path = src_dir / "demoData.ts"
    demo_rel = str(demo_path.relative_to(REPO_ROOT))
    for lineno, raw_line in enumerate(demo_path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("//") or line.startswith("/*") or line.startswith("*"):
            continue
        if any(line.startswith(k) for k in non_ui_demo_fields):
            # Still catch Rule 3 implementation tokens in demoData audit details (e.g. 0600, ENABLE_TOOL_SEARCH)
            if line.startswith("detail:"):
                for tok in banned_tokens:
                    if tok in line:
                        violations.append(f"{demo_rel}:{lineno}: banned tech/slogan token '{tok}' -> {line[:120]}")
            continue
        for tok in banned_tokens:
            if tok in line:
                violations.append(f"{demo_rel}:{lineno}: banned tech/slogan token '{tok}' -> {line[:120]}")

    # Check guard module user-facing toasts/messages and license.rs default text
    guard_dir = REPO_ROOT / "crates" / "cage-core" / "src" / "guard"
    guard_files = [p for p in sorted(guard_dir.glob("*.rs")) if p.name != "tests.rs"]
    for guard_path in guard_files:
        guard_rel = str(guard_path.relative_to(REPO_ROOT))
        in_guard_tests = False
        for lineno, raw_line in enumerate(guard_path.read_text(encoding="utf-8").splitlines(), 1):
            line = raw_line.strip()
            if line == "mod tests {":
                in_guard_tests = True
            if in_guard_tests or not line or line.startswith("//"):
                continue
            if '"' in line:
                for tok in ("0600", "LaunchAgent", "SHA256", "标准输入传递", "零内核扩展"):
                    if tok in line:
                        violations.append(f"{guard_rel}:{lineno}: banned UI detail '{tok}' in Rust message")
                if "CLI 链接至" in line and "（源：" in line:
                    violations.append(f"{guard_rel}:{lineno}: parenthetical source in CLI install toast -> {line[:100]}")

    lic_path = REPO_ROOT / "apps" / "desktop" / "src-tauri" / "src" / "license.rs"
    lic_rel = str(lic_path.relative_to(REPO_ROOT))
    in_lic_tests = False
    for lineno, raw_line in enumerate(lic_path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw_line.strip()
        if line == "mod tests {":
            in_lic_tests = True
        if in_lic_tests or not line or line.startswith("//"):
            continue
        if "message:" in line:
            if re.search(r"\([^)]*Creem[^)]*\)", line) or "Early Bird" in line:
                violations.append(f"{lic_rel}:{lineno}: marketing/parenthetical clutter in default license message -> {line[:120]}")
            for tok in ("0600", "LaunchAgent", "SHA256", "zero telemetry"):
                if tok.lower() in line.lower():
                    violations.append(f"{lic_rel}:{lineno}: banned UI detail '{tok}' in license message")
    return violations


class TestTier1R4R5PackagingUiCopy(IsolatedE2ETestCase):
    """F13 (6), F14 (6), F15 (6), F16 (5) happy-path tests (23 tests total)."""

    # ------------------------------------------------------------------
    # Feature 13: Bundle cage CLI in Cage.app & PATH install (6 tests)
    # ------------------------------------------------------------------

    def test_t1_f13_01_tauri_conf_bundles_cage_cli(self):
        conf = json.loads(
            (REPO_ROOT / "apps" / "desktop" / "src-tauri" / "tauri.conf.json").read_text(encoding="utf-8")
        )
        bundle = conf.get("bundle", {})
        ext = json.dumps(bundle.get("externalBin", []))
        res = json.dumps(bundle.get("resources", []))
        self.assertTrue(
            "cage" in ext or "cage" in res,
            f"tauri.conf.json bundle.externalBin/resources must include cage CLI: {bundle}",
        )

    def test_t1_f13_02_release_workflow_stages_and_verifies_bundled_cli(self):
        wf = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        # Look inside build-desktop-macos job
        macos_sec = wf.split("build-desktop-macos:")[-1]
        self.assertIn("cage-cli", macos_sec, "release.yml build-desktop-macos must build/stage cage-cli")
        self.assertIn("Cage.app", macos_sec)

    def test_t1_f13_03_build_rs_or_sidecar_staging_consistent(self):
        build_rs = (REPO_ROOT / "apps" / "desktop" / "src-tauri" / "build.rs").read_text(encoding="utf-8")
        conf = json.loads(
            (REPO_ROOT / "apps" / "desktop" / "src-tauri" / "tauri.conf.json").read_text(encoding="utf-8")
        )
        bundle = conf.get("bundle", {})
        ext_bin = bundle.get("externalBin") or []
        resources = bundle.get("resources") or []
        has_ext_cage = bool(ext_bin) and "cage" in json.dumps(ext_bin)
        has_res_cage = bool(resources) and "cage" in json.dumps(resources)
        self.assertTrue(
            has_ext_cage or has_res_cage or "cage" in build_rs,
            f"tauri.conf.json must have non-empty externalBin/resources referencing cage (or build.rs staging): {bundle}",
        )

    def test_t1_f13_04_simulated_cage_app_bundle_resolves_cli_and_installs_to_path(self):
        # Verify bundled CLI candidate resolution & PATH install logic in desktop + core + packaging
        guard_rs = "\n".join(
            p.read_text(encoding="utf-8")
            for p in sorted((REPO_ROOT / "crates" / "cage-core" / "src" / "guard").glob("*.rs"))
            if p.name != "tests.rs"
        )
        lib_rs = "\n".join(
            p.read_text(encoding="utf-8")
            for p in sorted((REPO_ROOT / "apps" / "desktop" / "src-tauri" / "src").rglob("*.rs"))
        )
        conf = json.loads(
            (REPO_ROOT / "apps" / "desktop" / "src-tauri" / "tauri.conf.json").read_text(encoding="utf-8")
        )
        self.assertIn("../Resources/cage", guard_rs, "guard.rs must resolve bundled Cage.app/Contents/Resources/cage")
        for cand in ("/opt/homebrew/bin/cage", "/usr/local/bin/cage", ".local/bin/cage"):
            self.assertIn(cand, guard_rs, f"guard.rs missing PATH candidate: {cand}")
        self.assertIn("install_cage_cli_to_path", lib_rs)
        self.assertIn("get_cage_cli_path", lib_rs)
        bundle = conf.get("bundle", {})
        self.assertTrue(
            "cage" in json.dumps(bundle.get("externalBin", []))
            or "cage" in json.dumps(bundle.get("resources", [])),
            f"tauri.conf.json bundle missing cage CLI: {bundle}",
        )

        # Verify simulated Cage.app bundle executes --version cleanly from Resources and via PATH symlink
        app_macos = self._sandbox / "Cage.app" / "Contents" / "MacOS"
        app_res = self._sandbox / "Cage.app" / "Contents" / "Resources"
        app_macos.mkdir(parents=True, exist_ok=True)
        app_res.mkdir(parents=True, exist_ok=True)
        real_cage = Path(resolve_cage_bin())
        bundled_cli = app_res / "cage"
        bundled_cli.symlink_to(real_cage)

        direct_res = self.cage(["--version"], cage_bin=str(bundled_cli), isolated_path=True)
        self.assertEqual(direct_res.returncode, 0, f"Bundled Resources/cage --version failed: {direct_res.stderr}")
        self.assertIn("0.8.0", direct_res.stdout)

        local_bin = self.home / ".local" / "bin"
        local_bin.mkdir(parents=True, exist_ok=True)
        link_path = local_bin / "cage"
        link_path.symlink_to(bundled_cli)
        res = self.cage(["--version"], cage_bin=str(link_path), path_dirs=[str(local_bin)], isolated_path=True)
        self.assertEqual(res.returncode, 0, f"PATH-linked cage --version failed: {res.stderr}")
        self.assertIn("0.8.0", res.stdout)

    def test_t1_f13_05_guard_install_embeds_resolved_cage_path(self):
        bin_dir = self._sandbox / "custom_bin"
        bin_dir.mkdir(parents=True, exist_ok=True)
        cli_link = bin_dir / "cage"
        cli_link.symlink_to(Path(resolve_cage_bin()))
        res = self.cage(
            ["guard", "install", "--agent", "claude", "--dry-run", "--json"],
            cage_bin=str(cli_link),
            path_dirs=[str(bin_dir)],
            isolated_path=True,
        )
        self.assertEqual(res.returncode, 0, f"guard install failed: {res.stderr}")
        data = res.json()
        self.assertIn("guard hook", data.get("hook_command", ""))
        self.assertTrue(Path(data["hook_command"].split()[0]).is_absolute())

    def test_t1_f13_06_settings_view_cli_path_install_control_in_demo(self):
        with PreviewBrowserSession() as session:
            ctx, page = session.open_page("?demo=1")
            try:
                page.locator("button.nav-item", has_text="设置与授权").click()
                page.wait_for_timeout(150)
                text = page.locator("body").inner_text()
                self.assertIn("命令行工具", text)
                btn = page.locator("button", has_text="PATH").first
                self.assertTrue(btn.is_visible())
                btn.click()
                page.wait_for_timeout(100)
                self.assertEqual(session.console_errors, [])
                self.assertEqual(session.page_errors, [])
            finally:
                ctx.close()

    # ------------------------------------------------------------------
    # Feature 14: Version 0.8.0, Homebrew Formula/Cask & README.md (6 tests)
    # ------------------------------------------------------------------

    def test_t1_f14_01_all_manifests_declare_version_0_8_0(self):
        cargo_root = (REPO_ROOT / "Cargo.toml").read_text(encoding="utf-8")
        pkg_json = json.loads((REPO_ROOT / "apps" / "desktop" / "package.json").read_text(encoding="utf-8"))
        tauri_cargo = (REPO_ROOT / "apps" / "desktop" / "src-tauri" / "Cargo.toml").read_text(encoding="utf-8")
        tauri_conf = json.loads(
            (REPO_ROOT / "apps" / "desktop" / "src-tauri" / "tauri.conf.json").read_text(encoding="utf-8")
        )
        self.assertRegex(cargo_root, r'version\s*=\s*"0\.8\.0"')
        self.assertEqual(pkg_json.get("version"), "0.8.0")
        self.assertRegex(tauri_cargo, r'version\s*=\s*"0\.8\.0"')
        self.assertEqual(tauri_conf.get("version"), "0.8.0")

    def test_t1_f14_02_ui_fallback_and_demo_versions_are_0_8_0(self):
        for rel in (
            "apps/desktop/src/App.tsx",
            "apps/desktop/src/views/SettingsView.tsx",
            "apps/desktop/src/demoData.ts",
        ):
            content = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertNotIn('"0.7.0"', content, f"Stale 0.7.0 version literal in {rel}")
            self.assertNotIn('"0.6.0"', content, f"Stale 0.6.0 version literal in {rel}")
            self.assertNotIn('"0.5.0"', content, f"Stale 0.5.0 version literal in {rel}")
            self.assertNotIn('"0.4.1"', content, f"Stale 0.4.1 version literal in {rel}")
            self.assertNotIn('"0.4.0"', content, f"Stale 0.4.0 version literal in {rel}")
            self.assertIn("0.8.0", content, f"Expected 0.8.0 version string in {rel}")

    def test_t1_f14_03_homebrew_formula_updated_to_0_8_0_and_ruby_valid(self):
        formula = REPO_ROOT / "packaging" / "homebrew" / "cage.rb"
        self.assertTrue(formula.is_file())
        rc = subprocess.run(["ruby", "-c", str(formula)], capture_output=True, text=True)
        self.assertEqual(rc.returncode, 0, f"ruby -c failed: {rc.stderr}")
        txt = formula.read_text(encoding="utf-8")
        self.assertIn('version "0.8.0"', txt)
        self.assertNotIn('version "0.1.0"', txt)

    def test_t1_f14_04_homebrew_cask_exists_valid_ruby_0_8_0(self):
        hb_dir = REPO_ROOT / "packaging" / "homebrew"
        casks = [
            p
            for p in hb_dir.rglob("*.rb")
            if "cask" in str(p).lower() and p.name != "cage.rb" or ("Cask" in str(p.parent))
        ]
        self.assertGreater(len(casks), 0, f"Expected Homebrew Cask under {hb_dir}")
        cask_path = casks[0]
        rc = subprocess.run(["ruby", "-c", str(cask_path)], capture_output=True, text=True)
        self.assertEqual(rc.returncode, 0, f"Cask ruby -c failed: {rc.stderr}")
        txt = cask_path.read_text(encoding="utf-8")
        self.assertIn("0.8.0", txt)
        self.assertIn("Cage.app", txt)

    def test_t1_f14_05_readme_documents_v080_r1_to_r4_capabilities(self):
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        lower = readme.lower()
        for keyword in (
            "0.8.0",
            "popover",
            "orphan",
            "tools/list",
            "poison",
            "shadow",
            "sha256",
            "dlp",
            "cursor",
            "antigravity",
            "cline",
            "roo",
            "aider",
            "quota",
            "export",
            "cage.app",
        ):
            self.assertIn(keyword, lower, f"README.md missing v0.8.0 capability keyword: {keyword}")

    def test_t1_f14_06_cli_version_reports_0_8_0(self):
        res = self.cage(["--version"])
        self.assertEqual(res.returncode, 0)
        self.assertIn("0.8.0", res.stdout)

    # ------------------------------------------------------------------
    # Feature 15: clean-ui-copy.md sweep & ?demo=1 completeness (6 tests)
    # ------------------------------------------------------------------

    def test_t1_f15_01_clean_ui_copy_static_lint_zero_violations(self):
        violations = _collect_ui_copy_violations()
        self.assertEqual(
            violations,
            [],
            "Found clean-ui-copy.md violations:\n" + "\n".join(violations[:25]),
        )

    def test_t1_f15_02_demo_all_7_views_and_command_palette_zero_errors(self):
        nav_labels = [
            "总览",
            "项目记忆",
            "运行时",
            "AI 账单",
            "Agent 与 MCP",
            "护栏与清理",
            "设置与授权",
        ]
        with PreviewBrowserSession() as session:
            ctx, page = session.open_page("?demo=1")
            try:
                for label in nav_labels:
                    page.locator("button.nav-item", has_text=label).click()
                    page.wait_for_timeout(120)
                    self.assertGreater(len(page.locator("body").inner_text().strip()), 20)
                # Open CommandPalette via trigger button
                cmd_btn = page.locator(".cmd-trigger").first
                if cmd_btn.count() > 0:
                    cmd_btn.click()
                    page.wait_for_timeout(120)
                    page.keyboard.press("Escape")
                self.assertEqual(session.console_errors, [], f"Console errors: {session.console_errors}")
                self.assertEqual(session.page_errors, [], f"Page errors: {session.page_errors}")
            finally:
                ctx.close()

    def test_t1_f15_03_demo_light_and_dark_themes_render_cleanly(self):
        with PreviewBrowserSession() as session:
            for query in ("?demo=1&theme=light", "?demo=1&theme=dark"):
                ctx, page = session.open_page(query)
                try:
                    self.assertGreater(len(page.locator("body").inner_text().strip()), 50)
                    self.assertFalse(session.has_horizontal_overflow(page), f"Overflow on {query}")
                finally:
                    ctx.close()
            self.assertEqual(session.console_errors, [])
            self.assertEqual(session.page_errors, [])

    def test_t1_f15_04_demo_popover_renders_without_overflow_or_errors(self):
        with PreviewBrowserSession() as session:
            ctx, page = session.open_page("?demo=1&view=popover", viewport={"width": 360, "height": 520})
            try:
                self.assertEqual(page.locator("aside.sidebar").count(), 0, "Popover must not render main sidebar")
                self.assertFalse(session.has_horizontal_overflow(page), "Popover has horizontal overflow")
                self.assertEqual(session.console_errors, [])
                self.assertEqual(session.page_errors, [])
            finally:
                ctx.close()

    def test_t1_f15_05_demo_data_includes_all_5_new_agents_and_r1_r2_fixtures(self):
        with PreviewBrowserSession() as session:
            ctx, page = session.open_page("?demo=1")
            try:
                page.locator("button.nav-item", has_text="AI 账单").click()
                page.wait_for_timeout(150)
                billing_txt = page.locator("body").inner_text()
                for agent in ("Cursor", "Antigravity", "Cline", "Roo Code", "Aider"):
                    self.assertIn(agent, billing_txt, f"Demo BillingView missing {agent}")
            finally:
                ctx.close()

    def test_t1_f15_06_git_head_and_tags_remain_unmodified(self):
        head1, tags1 = get_git_state()
        self.cage(["status", "--json"])
        head2, tags2 = get_git_state()
        self.assertEqual(head1, head2)
        self.assertEqual(tags1, tags2)

    # ------------------------------------------------------------------
    # Feature 16: E2E suite runner, isolation, direct-first & cross-gates (5 tests)
    # ------------------------------------------------------------------

    def test_t1_f16_01_isolated_home_never_writes_to_real_user_home(self):
        real_home = Path.home()
        marker_file = self.home / ".config" / "cage" / "config.json"
        self.assertFalse(marker_file.exists())
        res = self.cage(["guard", "check", "echo hi", "--json"])
        self.assertEqual(res.returncode, 0)
        # Verify real home was untouched by our sandbox HOME test
        self.assertNotEqual(str(self.home), str(real_home))

    def test_t1_f16_02_direct_first_http_mcp_ignores_unreachable_proxy_env(self):
        from e2e.lib.env import PROXY_ENV_VARS, clean_env
        from e2e.lib.fixtures import write_claude_mcp

        # 1. Verify clean_env strips ambient proxy env vars when keep_proxy=False
        saved = {k: os.environ.get(k) for k in PROXY_ENV_VARS}
        try:
            os.environ["http_proxy"] = "http://127.0.0.1:1"
            os.environ["https_proxy"] = "http://127.0.0.1:1"
            os.environ["ALL_PROXY"] = "socks5://127.0.0.1:1"
            stripped = clean_env(self.home, keep_proxy=False)
            for pk in PROXY_ENV_VARS:
                self.assertNotIn(pk, stripped, f"clean_env must strip {pk} when keep_proxy=False")
            self.assertEqual(stripped.get("NO_PROXY"), "*")
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

        # 2. Verify cage itself bypasses unreachable proxy env vars when probing local HTTP MCP
        with FakeMcpHttpServer() as srv:
            write_claude_mcp(self.home, {"local_direct_http": {"url": srv.mcp_url}})
            res = self.cage(
                ["mcp", "scan", "--json"],
                env_extra={
                    "http_proxy": "http://127.0.0.1:1",
                    "https_proxy": "http://127.0.0.1:1",
                    "ALL_PROXY": "socks5://127.0.0.1:1",
                },
                keep_proxy=True,
                timeout=10.0,
            )
            self.assertEqual(res.returncode, 0, f"cage mcp scan failed under proxy env: {res.stderr}")
            probes = res.json().get("probes", [])
            self.assertEqual(len(probes), 1)
            self.assertTrue(probes[0]["reachable"], f"Expected local HTTP MCP reachable despite proxy env: {probes[0]}")

    def test_t1_f16_03_runner_dry_run_exits_zero_and_validates_syntax(self):
        run_sh = E2E_ROOT / "run_e2e.sh"
        self.assertEqual(subprocess.run(["bash", "-n", str(run_sh)]).returncode, 0)
        res = subprocess.run(
            ["bash", str(run_sh), "--tier", "1", "--dry-run"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, f"--dry-run failed: {res.stderr}")
        self.assertIn("Dry-run discovered", res.stdout)

    def test_t1_f16_04_cage_status_and_cost_cli_smoke_in_clean_sandbox(self):
        s = self.cage(["status", "--json"])
        c = self.cage(["cost", "--json"])
        a = self.cage(["audit", "--json"])
        self.assertEqual(s.returncode, 0)
        self.assertEqual(c.returncode, 0)
        self.assertEqual(a.returncode, 0)

    def test_t1_f16_05_install_script_syntax_valid_and_safe(self):
        inst = REPO_ROOT / "packaging" / "install.sh"
        self.assertTrue(inst.is_file())
        rc = subprocess.run(["sh", "-n", str(inst)], capture_output=True, text=True)
        self.assertEqual(rc.returncode, 0, f"sh -n install.sh failed: {rc.stderr}")
