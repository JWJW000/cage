"""Tier 2 real headless Chromium Playwright verification of Bastion Desktop UI."""

import os
from pathlib import Path
import re
import unittest

from e2e.lib.browser import PreviewBrowserSession


class TestBastionDesktopUi(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.session = PreviewBrowserSession()
        cls.session.__enter__()
        shot_dir = os.environ.get("BASTION_SCREENSHOT_DIR", "").strip()
        cls.shot_dir = Path(shot_dir) if shot_dir else None
        if cls.shot_dir:
            cls.shot_dir.mkdir(parents=True, exist_ok=True)

    @classmethod
    def tearDownClass(cls):
        cls.session.__exit__(None, None, None)

    def _snap(self, page, name: str):
        if self.shot_dir:
            page.screenshot(path=str(self.shot_dir / f"{name}.png"))

    def test_full_bastion_workbench_flow_dark_and_light(self):
        self.session.reset_errors()
        context, page = self.session.open_page("?demo=1", viewport={"width": 1280, "height": 800})
        try:
            # 1. Hosts dashboard renders cleanly in dark mode
            page.get_by_test_id("hosts-dashboard").wait_for(state="visible", timeout=5000)
            self.assertEqual(page.evaluate("() => document.documentElement.dataset.theme"), "dark")
            self.assertFalse(self.session.has_horizontal_overflow(page))
            self.assertTrue(page.get_by_test_id("host-card-prod-api-01").is_visible())
            self._snap(page, "01_hosts_dark")

            # Clean UI copy check: no Chinese/English parenthetical explanations in buttons/headings
            bad_ui_copy = page.evaluate("""() => {
                const els = Array.from(document.querySelectorAll('button, label, h1, h2, h3, .drawer-title'));
                return els
                  .map(e => (e.textContent || '').trim())
                  .filter(t => /[（(][^）)]{2,}[）)]/.test(t));
            }""")
            self.assertEqual(bad_ui_copy, [], f"Found parenthetical annotations in UI labels: {bad_ui_copy}")

            # 2. Add a new host via HostModal
            page.get_by_test_id("new-host-btn").click()
            page.get_by_test_id("host-modal").wait_for(state="visible")
            modal = page.get_by_test_id("host-modal")
            modal.locator("input").nth(0).fill("edge-sg-01")
            modal.locator("input").nth(2).fill("10.88.0.9")
            modal.get_by_role("button", name="保存").click()
            page.get_by_test_id("host-card-edge-sg-01").wait_for(state="visible")

            # 3. Connect to prod-api-01 -> GPU xterm.js terminal + live telemetry micro-bar
            page.get_by_test_id("host-card-prod-api-01").get_by_role("button", name="连接").click()
            page.get_by_test_id("telemetry-bar").wait_for(state="visible", timeout=5000)
            page.wait_for_timeout(300)
            self.assertTrue(page.locator(".xterm").first.is_visible())
            telemetry_text = page.get_by_test_id("telemetry-bar").inner_text()
            self.assertRegex(telemetry_text, r"CPU\s+\d+\.\d+%")
            self.assertIn("ms", telemetry_text)

            # 4. Open SFTP browser -> edit remote file -> save -> create folder
            page.get_by_test_id("toggle-sftp-btn").click()
            page.get_by_test_id("sftp-drawer").wait_for(state="visible")
            page.get_by_test_id("sftp-row-docker-compose.yml").wait_for(state="visible")
            self._snap(page, "02_terminal_sftp_dark")

            page.get_by_test_id("sftp-row-docker-compose.yml").click()
            page.get_by_test_id("remote-editor-modal").wait_for(state="visible")
            editor = page.get_by_test_id("remote-editor-modal").locator("textarea")
            self.assertIn("ghcr.io/acme/api", editor.input_value())
            editor.fill(editor.input_value() + "\n# edited-by-e2e\n")
            page.get_by_test_id("remote-editor-modal").get_by_role("button", name="保存").click()
            page.get_by_test_id("remote-editor-modal").get_by_role("button", name="已保存").wait_for(state="visible")
            page.get_by_test_id("remote-editor-modal").locator("button").last.click()

            # 5. Open Port Forwarding drawer -> verify auto-started tunnel + toggle Grafana tunnel
            page.get_by_test_id("toggle-tunnels-btn").click()
            page.get_by_test_id("tunnels-drawer").wait_for(state="visible")
            self.assertTrue(page.get_by_test_id("tunnel-card-demo-tun-pg").is_visible())
            page.get_by_test_id("tunnel-card-demo-tun-grafana").locator(".toggle").click()
            page.wait_for_timeout(150)
            self._snap(page, "03_terminal_tunnels_dark")

            # 6. Open Snippets drawer & toggle Split Pane
            page.get_by_test_id("toggle-snippets-btn").click()
            page.get_by_test_id("snippets-drawer").wait_for(state="visible")
            page.get_by_test_id("toggle-split-btn").click()
            page.wait_for_timeout(200)
            self.assertGreaterEqual(page.locator(".xterm").count(), 2)
            self._snap(page, "04_split_snippets_dark")

            # 7. Open Command Palette (⌘K button)
            page.get_by_test_id("open-palette-btn").click()
            page.get_by_test_id("quick-connect-palette").wait_for(state="visible")
            page.keyboard.press("Escape")

            # 8. Switch to Light Porcelain theme via Settings modal & verify layout
            page.get_by_test_id("open-settings-btn").click()
            page.get_by_test_id("settings-modal").wait_for(state="visible")
            page.get_by_test_id("settings-modal").locator("select").first.select_option("light")
            page.get_by_test_id("settings-modal").get_by_role("button", name="完成").click()
            page.wait_for_timeout(200)
            self.assertEqual(page.evaluate("() => document.documentElement.dataset.theme"), "light")
            self.assertFalse(self.session.has_horizontal_overflow(page))
            self._snap(page, "05_terminal_light")

            page.get_by_test_id("tab-hosts").click()
            page.wait_for_timeout(150)
            self._snap(page, "06_hosts_light")

            # Zero console errors & zero uncaught page errors
            self.assertEqual(self.session.console_errors, [])
            self.assertEqual(self.session.page_errors, [])
        finally:
            context.close()
