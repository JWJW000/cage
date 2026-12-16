"""Tier 2 real headless Chromium Playwright verification of Bastion Desktop UI."""

import os
from pathlib import Path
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

            # 1b. Hosts row right-click context menu opens & dismisses with Escape
            page.get_by_test_id("host-card-prod-api-01").click(button="right")
            page.get_by_test_id("host-context-menu").wait_for(state="visible")
            self._snap(page, "01b_host_context_menu_dark")
            page.keyboard.press("Escape")
            page.get_by_test_id("host-context-menu").wait_for(state="detached")

            # 1c. Slow connection shows instant 0ms connecting tab, live phase stepper,
            #     deduplicated return-to-progress from Hosts tab, and instant cancellation
            page.get_by_test_id("quick-connect-input").fill("ops@slow.demo")
            page.get_by_test_id("quick-connect-input").press("Enter")
            page.get_by_test_id("connect-stage").wait_for(state="visible", timeout=2000)
            page.get_by_test_id("connect-steps").wait_for(state="visible", timeout=2000)
            page.get_by_test_id("connect-phase-status").wait_for(state="visible", timeout=2000)
            page.wait_for_timeout(360)
            self._snap(page, "01c_connecting_stage_dark")
            # Switching back to Hosts while connecting shows active "连接中" feedback and jumps back without duplicating tabs
            page.get_by_test_id("tab-hosts").click()
            page.get_by_test_id("hosts-dashboard").wait_for(state="visible", timeout=2000)
            page.locator(".quick-connect-bar").get_by_role("button", name="连接中").click()
            page.get_by_test_id("connect-stage").wait_for(state="visible", timeout=2000)
            page.get_by_test_id("cancel-connect-btn").click()
            page.get_by_test_id("connect-stage").wait_for(state="detached", timeout=2000)
            page.get_by_test_id("hosts-dashboard").wait_for(state="visible", timeout=2000)
            page.get_by_test_id("quick-connect-input").fill("")

            # Clean UI copy check: no Chinese/English parenthetical explanations in buttons/headings
            bad_ui_copy = page.evaluate("""() => {
                const els = Array.from(document.querySelectorAll('button, label, h1, h2, h3, .ui-drawer-title'));
                return els
                  .map(e => (e.textContent || '').trim())
                  .filter(t => /[（(][^）)]{2,}[）)]/.test(t));
            }""")
            self.assertEqual(bad_ui_copy, [], f"Found parenthetical annotations in UI labels: {bad_ui_copy}")

            # 2. Add a new vault host via Xshell-style HostModal (Connection + Auth + Advanced)
            page.get_by_test_id("new-host-btn").click()
            page.get_by_test_id("host-modal").wait_for(state="visible")
            modal = page.get_by_test_id("host-modal")
            modal.get_by_test_id("host-input-name").fill("edge-sg-01")
            modal.get_by_test_id("host-input-hostname").fill("10.88.0.9")
            page.wait_for_timeout(160)
            self._snap(page, "02_host_modal_conn_dark")

            # Switch to User Authentication tab: default method is "自动" with username, password + key picker
            modal.get_by_test_id("host-tab-auth").click()
            modal.get_by_test_id("host-input-username").wait_for(state="visible")
            modal.get_by_test_id("host-input-password").wait_for(state="visible")

            # Test switching to 密码 mode (shows ONLY username + password + remember toggle)
            modal.get_by_test_id("host-auth-method").get_by_role("tab", name="密码").click()
            self.assertEqual(modal.get_by_test_id("host-key-picker").count(), 0)
            modal.get_by_test_id("host-input-password").fill("s3cr3t-pass")

            # Switch back to 自动 -> upload + paste private key
            modal.get_by_test_id("host-auth-method").get_by_role("tab", name="自动").click()
            modal.get_by_test_id("host-key-file-input").set_input_files(
                {
                    "name": "aws-sg-prod.pem",
                    "mimeType": "application/x-pem-file",
                    "buffer": b"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n-----END OPENSSH PRIVATE KEY-----\n",
                }
            )
            modal.get_by_test_id("host-key-chip").wait_for(state="visible")
            self.assertIn("aws-sg-prod.pem", modal.get_by_test_id("host-key-chip").inner_text())
            page.wait_for_timeout(120)
            self._snap(page, "02b_host_modal_auth_dark")

            # Also verify inline paste private key flow works
            modal.get_by_test_id("host-key-paste-btn").click()
            modal.get_by_test_id("host-key-paste-panel").wait_for(state="visible")
            modal.get_by_test_id("host-key-paste-name").fill("pasted-deploy.pem")
            modal.get_by_test_id("host-key-paste-content").fill(
                "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtest\n-----END RSA PRIVATE KEY-----\n"
            )
            modal.get_by_test_id("host-key-paste-submit").click()
            modal.get_by_test_id("host-key-paste-panel").wait_for(state="detached")
            self.assertIn("pasted-deploy.pem", modal.get_by_test_id("host-key-chip").inner_text())

            # Advanced tab: Agent Forwarding defaults to OFF and can be opted in
            modal.get_by_test_id("host-tab-advanced").click()
            fa_switch = modal.get_by_test_id("host-forward-agent-switch")
            fa_switch.wait_for(state="visible")
            self.assertEqual(fa_switch.get_attribute("aria-checked"), "false")
            fa_switch.click()
            self.assertEqual(fa_switch.get_attribute("aria-checked"), "true")

            modal.get_by_test_id("host-save-btn").click()
            page.get_by_test_id("host-card-edge-sg-01").wait_for(state="visible")

            # 3. Edit and delete real SSH Config entries + open raw ~/.ssh/config editor
            page.get_by_test_id("sidebar-group-SSH Config").click()
            page.get_by_test_id("host-card-staging-web").wait_for(state="visible")
            page.get_by_test_id("host-card-staging-web").hover()
            page.get_by_test_id("edit-host-staging-web").click()
            page.get_by_test_id("host-modal").wait_for(state="visible")
            ssh_modal = page.get_by_test_id("host-modal")
            ssh_modal.get_by_test_id("host-input-name").fill("staging-api")
            ssh_modal.get_by_test_id("host-input-port").fill("2222")
            ssh_modal.get_by_test_id("host-save-btn").click()
            page.get_by_test_id("host-card-staging-api").wait_for(state="visible")

            page.get_by_test_id("host-card-bastion-edge").hover()
            page.get_by_test_id("delete-host-bastion-edge").click()
            page.get_by_test_id("confirm-dialog").wait_for(state="visible")
            page.get_by_test_id("confirm-dialog-submit").click()
            page.get_by_test_id("host-card-bastion-edge").wait_for(state="detached")

            page.get_by_test_id("edit-raw-ssh-config-btn").click()
            page.get_by_test_id("ssh-config-editor-modal").wait_for(state="visible")
            raw_area = page.get_by_test_id("ssh-config-editor-modal").locator("textarea")
            self.assertIn("Host staging-api", raw_area.input_value())
            self.assertIn("Port 2222", raw_area.input_value())
            page.get_by_test_id("ssh-config-editor-modal").get_by_role("button", name="保存").click()
            page.get_by_test_id("ssh-config-editor-modal").get_by_role("button", name="已保存").wait_for(state="visible")
            page.keyboard.press("Escape")

            page.get_by_test_id("sidebar-group-全部").click()

            # 4. Connect to prod-api-01 -> GPU xterm.js terminal + live telemetry micro-bar
            page.get_by_test_id("host-card-prod-api-01").get_by_role("button", name="连接").click()
            page.get_by_test_id("telemetry-bar").wait_for(state="visible", timeout=5000)
            page.wait_for_timeout(300)
            self.assertTrue(page.locator(".xterm").first.is_visible())
            telemetry_text = page.get_by_test_id("telemetry-bar").inner_text().strip()
            self.assertFalse(telemetry_text.startswith("·"), f"Orphan leading dot: {telemetry_text}")
            self.assertFalse(telemetry_text.endswith("·"), f"Orphan trailing dot: {telemetry_text}")
            self.assertRegex(telemetry_text, r"CPU\s+\d+\.\d+%")
            self.assertIn("ms", telemetry_text)

            # 4b. Verify typing, Backspace erasure, and Tab completion keep focus strictly inside xterm
            page.locator(".xterm").first.click()
            page.keyboard.type("cat depx")
            page.keyboard.press("Backspace")
            page.keyboard.press("Tab")
            page.wait_for_timeout(120)
            active_class = page.evaluate("() => document.activeElement?.className || ''")
            self.assertIn(
                "xterm-helper-textarea",
                active_class,
                f"Tab leaked focus out of terminal to: {active_class}",
            )
            page.keyboard.press("Enter")
            page.wait_for_timeout(120)
            # Toolbar toggle should not steal keyboard focus away from terminal
            page.get_by_test_id("toggle-snippets-btn").click()
            page.get_by_test_id("snippets-drawer").wait_for(state="visible")
            page.wait_for_timeout(80)
            active_after_toolbar = page.evaluate("() => document.activeElement?.className || ''")
            self.assertIn(
                "xterm-helper-textarea",
                active_after_toolbar,
                f"Toolbar click stole terminal focus: {active_after_toolbar}",
            )
            page.get_by_test_id("toggle-snippets-btn").click()
            page.get_by_test_id("snippets-drawer").wait_for(state="detached")

            # 4c. Verify terminal right-click context menu opens & dismisses cleanly
            page.locator(".xterm").first.click(button="right")
            page.get_by_test_id("terminal-context-menu").wait_for(state="visible")
            page.keyboard.press("Escape")
            page.get_by_test_id("terminal-context-menu").wait_for(state="detached")

            # 5. Open SFTP browser -> chmod, confirm-delete guard, edit remote file
            page.get_by_test_id("toggle-sftp-btn").click()
            page.get_by_test_id("sftp-drawer").wait_for(state="visible")
            page.get_by_test_id("sftp-row-docker-compose.yml").wait_for(state="visible")
            page.get_by_test_id("sftp-row-deploy.sh").hover()
            page.get_by_test_id("sftp-chmod-deploy.sh").click()
            page.get_by_test_id("sftp-chmod-bar").wait_for(state="visible")
            page.get_by_test_id("sftp-chmod-apply").click()
            page.get_by_test_id("sftp-chmod-bar").wait_for(state="detached")
            page.get_by_test_id("sftp-row-deploy.sh").hover()
            page.get_by_test_id("sftp-delete-deploy.sh").click()
            page.get_by_test_id("confirm-dialog").wait_for(state="visible")
            page.keyboard.press("Escape")
            page.get_by_test_id("confirm-dialog").wait_for(state="detached")
            self.assertTrue(page.get_by_test_id("sftp-row-deploy.sh").is_visible())
            self._snap(page, "03_terminal_sftp_dark")

            page.get_by_test_id("sftp-row-docker-compose.yml").click()
            page.get_by_test_id("remote-editor-modal").wait_for(state="visible")
            editor = page.get_by_test_id("remote-editor-modal").locator("textarea")
            self.assertIn("ghcr.io/acme/api", editor.input_value())
            editor.fill(editor.input_value() + "\n# edited-by-e2e\n")
            page.get_by_test_id("remote-editor-modal").get_by_role("button", name="保存").click()
            page.get_by_test_id("remote-editor-modal").get_by_role("button", name="已保存").wait_for(state="visible")
            page.keyboard.press("Escape")

            # 5b. SFTP direct path jump via inline path input (directory + direct file)
            page.get_by_test_id("sftp-edit-path-btn").click()
            path_input = page.get_by_test_id("sftp-path-input")
            path_input.wait_for(state="visible")
            path_input.fill("/etc/nginx")
            path_input.press("Enter")
            page.get_by_test_id("sftp-row-nginx.conf").wait_for(state="visible")

            page.get_by_test_id("sftp-edit-path-btn").click()
            path_input = page.get_by_test_id("sftp-path-input")
            path_input.wait_for(state="visible")
            path_input.fill("/etc/nginx/nginx.conf")
            path_input.press("Enter")
            page.get_by_test_id("sftp-focused-file-bar").wait_for(state="visible")
            page.get_by_test_id("sftp-row-nginx.conf").wait_for(state="visible")

            # 6. Open Port Forwarding drawer -> verify live metrics & toggle Grafana tunnel switch
            page.get_by_test_id("toggle-tunnels-btn").click()
            page.get_by_test_id("tunnels-drawer").wait_for(state="visible")
            self.assertTrue(page.get_by_test_id("tunnel-card-demo-tun-pg").is_visible())
            self.assertIn("连接", page.get_by_test_id("tunnel-metrics-demo-tun-pg").inner_text())
            page.get_by_test_id("tunnel-card-demo-tun-grafana").locator('button[role="switch"]').click()
            page.wait_for_timeout(150)
            self._snap(page, "04_terminal_tunnels_dark")

            # 7. Open Snippets drawer & assert zero horizontal scrollbar overlap inside snippet cards
            page.get_by_test_id("toggle-snippets-btn").click()
            page.get_by_test_id("snippets-drawer").wait_for(state="visible")
            page.wait_for_timeout(120)
            snippet_overflow = page.evaluate("""() => {
                return Array.from(document.querySelectorAll('.snippet-cmd')).map(el => ({
                    text: el.textContent,
                    scrollW: el.scrollWidth,
                    clientW: el.clientWidth,
                    height: el.getBoundingClientRect().height,
                })).filter(x => x.scrollW > x.clientW + 2 || x.height < 28);
            }""")
            self.assertEqual(snippet_overflow, [], f"Snippet command box clipped/overflowed: {snippet_overflow}")
            self._snap(page, "04b_snippets_dark")

            page.get_by_test_id("toggle-split-btn").click()
            page.wait_for_timeout(200)
            self.assertGreaterEqual(page.locator(".xterm").count(), 2)

            # 7b. Split-pane broadcast input toggle & strip
            page.get_by_test_id("toggle-broadcast-btn").click()
            page.get_by_test_id("broadcast-strip").wait_for(state="visible")
            page.wait_for_timeout(120)
            self._snap(page, "04c_split_broadcast_dark")
            page.locator(".xterm").first.click()
            page.keyboard.type("echo broadcast_ok")
            page.keyboard.press("Enter")
            page.wait_for_timeout(120)
            page.get_by_test_id("broadcast-close-btn").click()
            page.get_by_test_id("broadcast-strip").wait_for(state="detached")
            page.get_by_test_id("toggle-split-btn").click()
            page.wait_for_timeout(120)

            # 7c. Unexpected SSH drop triggers inline auto-reconnect bar & immediate reconnect recovers
            page.locator(".xterm").first.click()
            page.keyboard.type("simulate-drop")
            page.keyboard.press("Enter")
            page.get_by_test_id("reconnect-strip").wait_for(state="visible", timeout=4000)
            page.wait_for_timeout(120)
            self._snap(page, "04d_reconnect_strip_dark")
            page.get_by_test_id("reconnect-now-btn").click()
            page.get_by_test_id("reconnect-strip").wait_for(state="detached", timeout=4000)

            # 8. Open Command Palette
            page.get_by_test_id("open-palette-btn").click()
            page.get_by_test_id("quick-connect-palette").wait_for(state="visible")
            page.keyboard.press("Escape")

            # 9. Switch to Light theme via Settings segmented control & verify Update checker UI
            page.get_by_test_id("open-settings-btn").click()
            page.get_by_test_id("settings-modal").wait_for(state="visible")
            page.get_by_test_id("settings-tab-updates").click()
            page.get_by_test_id("check-updates-btn").click()
            page.get_by_test_id("update-available-card").wait_for(state="visible")
            self.assertIn("0.2.0", page.get_by_test_id("update-available-card").inner_text())
            page.wait_for_timeout(160)
            self._snap(page, "05_settings_updates_dark")
            page.get_by_test_id("settings-tab-appearance").click()
            page.get_by_test_id("settings-font-select").wait_for(state="visible")
            page.wait_for_timeout(120)
            self._snap(page, "05b_settings_appearance_dark")
            page.get_by_test_id("settings-theme-segment").get_by_role("tab", name="浅色").click()
            page.get_by_test_id("settings-modal").get_by_role("button", name="完成").click()
            page.wait_for_timeout(200)
            self.assertEqual(page.evaluate("() => document.documentElement.dataset.theme"), "light")
            self.assertFalse(self.session.has_horizontal_overflow(page))

            page.get_by_test_id("tab-hosts").click()
            page.wait_for_timeout(150)
            self._snap(page, "06_hosts_light")

            # 10. Narrow viewport (920x640 min window size) has zero horizontal overflow
            page.set_viewport_size({"width": 920, "height": 640})
            page.wait_for_timeout(150)
            self.assertFalse(self.session.has_horizontal_overflow(page))

            self.assertEqual(self.session.console_errors, [])
            self.assertEqual(self.session.page_errors, [])
        finally:
            context.close()

    def test_remote_desktop_rdp_and_vnc_workbench_flow(self):
        self.session.reset_errors()
        context, page = self.session.open_page("?demo=1", viewport={"width": 1280, "height": 800})
        try:
            page.get_by_test_id("hosts-dashboard").wait_for(state="visible", timeout=5000)

            # 1. Verify sidebar 远程桌面 filter, header 远程桌面 shortcut, and demo RDP/VNC cards
            page.get_by_test_id("sidebar-group-远程桌面").wait_for(state="visible")
            page.get_by_test_id("new-desktop-btn").wait_for(state="visible")
            page.get_by_test_id("sidebar-group-远程桌面").click()
            win_card = page.get_by_test_id("host-card-win-build-01")
            vnc_card = page.get_by_test_id("host-card-lab-ubuntu-gui")
            win_card.wait_for(state="visible")
            vnc_card.wait_for(state="visible")
            self.assertIn("RDP", win_card.inner_text())
            self.assertIn("VNC", vnc_card.inner_text())
            self.assertEqual(win_card.locator('button[title="SFTP"]').count(), 0)
            self.assertEqual(vnc_card.locator('button[title="SFTP"]').count(), 0)
            page.get_by_test_id("sidebar-group-全部").click()

            # 1b. Clicking header 远程桌面 opens HostModal pre-set to RDP (port 3389)
            page.get_by_test_id("new-desktop-btn").click()
            modal = page.get_by_test_id("host-modal")
            modal.wait_for(state="visible")
            self.assertEqual(modal.get_by_test_id("host-input-port").input_value(), "3389")
            modal.get_by_test_id("host-input-name").fill("win-gpu-dev")
            modal.get_by_test_id("host-input-hostname").fill("10.24.9.10")
            page.wait_for_timeout(160)
            self._snap(page, "07_host_modal_rdp_dark")

            bad_modal_copy = page.evaluate("""() => {
                const els = Array.from(document.querySelectorAll('button, label, h1, h2, h3, .ui-drawer-title'));
                return els
                  .map(e => (e.textContent || '').trim())
                  .filter(t => /[（(][^）)]{2,}[）)]/.test(t));
            }""")
            self.assertEqual(bad_modal_copy, [], f"Found parenthetical UI copy in RDP modal: {bad_modal_copy}")

            modal.get_by_test_id("host-tab-auth").click()
            modal.get_by_test_id("host-input-domain").wait_for(state="visible")
            modal.get_by_test_id("host-input-domain").fill("ACME")
            modal.get_by_test_id("host-input-password").fill("win-secret-pass")

            modal.get_by_test_id("host-tab-advanced").click()
            modal.get_by_test_id("host-resolution-select").wait_for(state="visible")
            modal.get_by_test_id("host-resolution-select").select_option("1440x900")
            modal.get_by_test_id("host-save-btn").click()
            page.get_by_test_id("host-card-win-gpu-dev").wait_for(state="visible")

            # 2. SSH host row Desktop hover action opens Quick Desktop Launch modal pre-wired with SSH tunnel
            gpu_card = page.get_by_test_id("host-card-gpu-train-a100")
            gpu_card.hover()
            page.get_by_test_id("desktop-host-gpu-train-a100").click()
            launch_modal = page.get_by_test_id("desktop-launch-modal")
            launch_modal.wait_for(state="visible")
            self.assertEqual(
                launch_modal.get_by_test_id("desktop-launch-tunnel-switch").get_attribute("aria-checked"),
                "true",
            )
            page.wait_for_timeout(160)
            self._snap(page, "07b_desktop_launch_modal_dark")
            bad_launch_copy = page.evaluate("""() => {
                const els = Array.from(document.querySelectorAll('button, label, h1, h2, h3, .ui-drawer-title'));
                return els
                  .map(e => (e.textContent || '').trim())
                  .filter(t => /[（(][^）)]{2,}[）)]/.test(t));
            }""")
            self.assertEqual(bad_launch_copy, [], f"Found parenthetical UI copy in launch modal: {bad_launch_copy}")
            page.keyboard.press("Escape")
            launch_modal.wait_for(state="detached")

            # 2b. Connected SSH session with detected active desktop shows live ready dot & 1-click launches desktop!
            page.get_by_test_id("host-card-prod-api-01").get_by_role("button", name="连接").click()
            page.get_by_test_id("telemetry-bar").wait_for(state="visible", timeout=5000)
            page.get_by_test_id("toggle-desktop-btn").wait_for(state="visible")
            page.get_by_test_id("desktop-ready-dot").wait_for(state="visible", timeout=3000)
            self._snap(page, "07c_ssh_toolbar_desktop_ready_dark")
            page.get_by_test_id("toggle-desktop-btn").click()
            page.locator("canvas.desktop-canvas:visible").first.wait_for(state="visible", timeout=5000)
            page.get_by_test_id("tab-hosts").click()

            # 3. Connect to demo Windows RDP host -> binary RGBA canvas renders & reacts to input
            win_card.get_by_role("button", name="连接").click()
            canvas = page.locator("canvas.desktop-canvas:visible").first
            canvas.wait_for(state="visible", timeout=5000)
            page.wait_for_timeout(200)

            meta_text = page.get_by_test_id("desktop-toolbar-meta").inner_text()
            self.assertIn("1280×800", meta_text)

            before_img = page.evaluate("""() => {
                const canvases = Array.from(document.querySelectorAll('canvas.desktop-canvas'));
                const c = canvases.find(el => el.offsetParent !== null) || canvases[canvases.length - 1];
                if (!c) return { w: 0, h: 0, nonZero: 0, hash: '' };
                const ctx = c.getContext('2d');
                const data = ctx.getImageData(0, 0, c.width, c.height).data;
                let nonZero = 0;
                for (let i = 0; i < data.length; i += 400) {
                    if (data[i] !== 0 || data[i + 1] !== 0 || data[i + 2] !== 0) nonZero++;
                }
                return { w: c.width, h: c.height, nonZero, hash: c.toDataURL('image/png') };
            }""")
            self.assertEqual((before_img["w"], before_img["h"]), (1280, 800))
            self.assertGreater(before_img["nonZero"], 100, "RDP canvas appears blank")

            # Click, type, and send Ctrl+Alt+Del -> canvas pixels must update
            canvas.click()
            page.keyboard.type("hello rdp")
            page.get_by_test_id("desktop-cad-btn").click()
            page.wait_for_timeout(160)

            after_hash = page.evaluate("""() => {
                const canvases = Array.from(document.querySelectorAll('canvas.desktop-canvas'));
                const c = canvases.find(el => el.offsetParent !== null) || canvases[canvases.length - 1];
                return c.toDataURL('image/png');
            }""")
            self.assertNotEqual(before_img["hash"], after_hash, "RDP canvas did not update after input")
            self._snap(page, "08_rdp_desktop_dark")

            # Toggle scale mode (自适应 <-> 1:1) & View-Only mode
            page.get_by_test_id("desktop-scale-toggle").click()
            self.assertIn("1:1", page.get_by_test_id("desktop-scale-toggle").inner_text())
            page.get_by_test_id("desktop-scale-toggle").click()
            self.assertIn("自适应", page.get_by_test_id("desktop-scale-toggle").inner_text())

            page.get_by_test_id("desktop-viewonly-btn").click()
            page.get_by_test_id("desktop-view-only-pill").wait_for(state="visible")
            page.get_by_test_id("desktop-viewonly-btn").click()
            page.get_by_test_id("desktop-view-only-pill").wait_for(state="detached")

            bad_desktop_copy = page.evaluate("""() => {
                const els = Array.from(document.querySelectorAll('button, label, h1, h2, h3, .ui-drawer-title'));
                return els
                  .map(e => (e.textContent || '').trim())
                  .filter(t => /[（(][^）)]{2,}[）)]/.test(t));
            }""")
            self.assertEqual(bad_desktop_copy, [], f"Found parenthetical UI copy in desktop toolbar: {bad_desktop_copy}")

            # 4. Connect to Linux VNC host (lab-ubuntu-gui) and verify Ubuntu desktop canvas renders
            page.get_by_test_id("tab-hosts").click()
            vnc_card.get_by_role("button", name="连接").click()
            page.wait_for_timeout(450)
            visible_canvases = page.locator("canvas.desktop-canvas:visible")
            visible_canvases.first.wait_for(state="visible", timeout=5000)
            visible_canvases.first.click()
            page.keyboard.type("ubuntu-vnc-ok")
            page.wait_for_timeout(150)
            self._snap(page, "09_vnc_desktop_dark")

            # 5. Peer-to-Peer & Self-Hosted Relay Devices UI flow
            page.get_by_test_id("tab-hosts").click()
            page.get_by_test_id("sidebar-group-直连设备").click()
            page.get_by_test_id("peer-devices-view").wait_for(state="visible", timeout=5000)
            page.get_by_test_id("peer-host-toggle").click()
            page.get_by_test_id("peer-settings-btn").click()
            page.get_by_test_id("peer-settings-modal").wait_for(state="visible", timeout=3000)
            bad_peer_copy = page.evaluate("""() => {
                const els = Array.from(document.querySelectorAll('button, label, h1, h2, h3, .ui-dialog-title'));
                return els
                  .map(e => (e.textContent || '').trim())
                  .filter(t => /[（(][^）)]{2,}[）)]/.test(t));
            }""")
            self.assertEqual(bad_peer_copy, [], f"Found parenthetical UI copy in peer settings: {bad_peer_copy}")
            page.get_by_test_id("peer-relay-addr-input").fill("relay.example.local:24433")
            page.get_by_test_id("peer-relay-token-input").fill("demo-token")
            page.get_by_test_id("peer-setup-signer-btn").click()
            self.assertIn("已启用", page.get_by_test_id("peer-setup-signer-btn").inner_text())
            page.get_by_test_id("peer-settings-save-btn").click()
            page.get_by_test_id("peer-settings-modal").wait_for(state="detached", timeout=3000)

            # 5b. GitHub Device Flow Login -> Same-Account badge -> Logout
            page.get_by_test_id("peer-account-btn").click()
            page.get_by_test_id("peer-account-modal").wait_for(state="visible", timeout=3000)
            bad_acct_copy = page.evaluate("""() => {
                const els = Array.from(document.querySelectorAll('button, label, h1, h2, h3, .ui-dialog-title'));
                return els
                  .map(e => (e.textContent || '').trim())
                  .filter(t => /[（(][^）)]{2,}[）)]/.test(t));
            }""")
            self.assertEqual(bad_acct_copy, [], f"Found parenthetical UI copy in account modal: {bad_acct_copy}")
            page.get_by_test_id("peer-account-submit-btn").click()
            page.get_by_test_id("peer-github-user-code").wait_for(state="visible", timeout=3000)
            self.assertEqual(page.get_by_test_id("peer-github-user-code").inner_text().strip(), "BSTN-2026")
            page.get_by_test_id("peer-account-modal").wait_for(state="detached", timeout=5000)
            self.assertIn("@octocat", page.get_by_test_id("sidebar-account-btn").inner_text())
            self.assertIn("同账号", page.get_by_test_id("peer-row-739204815").inner_text())
            self._snap(page, "10_peer_devices_dark")

            # Logout flow
            page.get_by_test_id("sidebar-account-btn").click()
            page.get_by_test_id("peer-account-modal").wait_for(state="visible", timeout=3000)
            page.get_by_test_id("peer-account-logout-btn").click()
            page.get_by_test_id("peer-account-modal").wait_for(state="detached", timeout=3000)
            self.assertIn("登录账号", page.get_by_test_id("sidebar-account-btn").inner_text())

            # Connect to discovered peer Mac mini
            page.get_by_test_id("peer-connect-btn-739204815").click()
            page.wait_for_timeout(450)
            page.locator("canvas.desktop-canvas:visible").first.wait_for(state="visible", timeout=5000)

            self.assertFalse(self.session.has_horizontal_overflow(page))
            self.assertEqual(self.session.console_errors, [])
            self.assertEqual(self.session.page_errors, [])
        finally:
            context.close()
