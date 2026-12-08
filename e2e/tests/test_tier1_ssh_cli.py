"""Tier 1 opaque-box E2E tests for the real compiled `bastion` CLI against a real SSH/SFTP server."""

import json
import os
import socket
import stat
import threading
import time

from e2e.lib.env import IsolatedE2ETestCase, find_free_port


class TestBastionSshCli(IsolatedE2ETestCase):
    def _start_ssh_server(self, user="ops", password="e2e-secret-password"):
        root = self._sandbox / "sftp_root"
        root.mkdir(parents=True, exist_ok=True)
        ready = self._sandbox / "server_ready.json"
        proc = self.spawn_bastion([
            "test-server",
            "--bind", "127.0.0.1:0",
            "--root", str(root),
            "--user", user,
            "--password", password,
            "--ready-file", str(ready),
        ])
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if ready.is_file():
                data = json.loads(ready.read_text(encoding="utf-8"))
                return proc, root, data
            if proc.poll() is not None:
                raise RuntimeError(f"test-server exited early: {proc.stderr.read()}")
            time.sleep(0.05)
        raise RuntimeError("timed out waiting for bastion test-server ready file")

    def test_vault_add_list_remove_and_permissions(self):
        add = self.bastion(["add", "prod-api", "deploy@10.24.0.18:2222", "--group", "生产环境"])
        self.assertEqual(add.returncode, 0, add.stderr)

        vault_file = self.home / ".config" / "bastion" / "vault.json"
        self.assertTrue(vault_file.is_file())
        mode = stat.S_IMODE(vault_file.stat().st_mode)
        self.assertEqual(mode, 0o600)

        listed = self.bastion(["hosts", "--json"])
        self.assertEqual(listed.returncode, 0, listed.stderr)
        payload = listed.json()
        self.assertEqual(len(payload["vault_hosts"]), 1)
        h = payload["vault_hosts"][0]
        self.assertEqual(h["name"], "prod-api")
        self.assertEqual(h["hostname"], "10.24.0.18")
        self.assertEqual(h["port"], 2222)
        self.assertEqual(h["username"], "deploy")

        rm = self.bastion(["remove", "prod-api"])
        self.assertEqual(rm.returncode, 0, rm.stderr)
        listed2 = self.bastion(["hosts", "--json"]).json()
        self.assertEqual(len(listed2["vault_hosts"]), 0)

    def test_real_ssh_tofu_exec_and_sftp_roundtrip(self):
        _proc, _root, srv = self._start_ssh_server()
        port = srv["port"]
        target = f"ops@127.0.0.1:{port}"
        pw_env = {"BASTION_PASSWORD": "e2e-secret-password"}

        # 1. Strict default rejects unknown host key
        strict_fail = self.bastion(["exec", target, "--", "echo", "hello"], env_extra=pw_env)
        self.assertNotEqual(strict_fail.returncode, 0)
        self.assertIn("未知主机密钥", strict_fail.stderr)

        # 2. --trust learns known_hosts and executes command
        ok = self.bastion(
            ["exec", target, "--trust", "--json", "--", "echo", "bastion_e2e_ok"],
            env_extra=pw_env,
        )
        self.assertEqual(ok.returncode, 0, ok.stderr)
        res = ok.json()
        self.assertEqual(res["exit_code"], 0)
        self.assertEqual(res["stdout"].strip(), "bastion_e2e_ok")

        # 3. Subsequent strict exec succeeds without --trust
        strict_ok = self.bastion(["exec", target, "--", "whoami"], env_extra=pw_env)
        self.assertEqual(strict_ok.returncode, 0, strict_ok.stderr)
        self.assertEqual(strict_ok.stdout.strip(), "ops")

        # 4. SFTP put -> ls -> cat -> get roundtrip
        local_src = self._sandbox / "app.conf"
        expected_text = "server_name bastion.local;\nlisten 443 ssl;\n"
        local_src.write_text(expected_text, encoding="utf-8")

        put = self.bastion(
            ["sftp", "put", target, str(local_src), "/app.conf"],
            env_extra=pw_env,
        )
        self.assertEqual(put.returncode, 0, put.stderr)

        ls_res = self.bastion(["sftp", "ls", target, "/", "--json"], env_extra=pw_env)
        self.assertEqual(ls_res.returncode, 0, ls_res.stderr)
        names = [e["name"] for e in ls_res.json()["entries"]]
        self.assertIn("app.conf", names)

        cat_res = self.bastion(["sftp", "cat", target, "/app.conf"], env_extra=pw_env)
        self.assertEqual(cat_res.returncode, 0, cat_res.stderr)
        self.assertEqual(cat_res.stdout, expected_text)

        local_dst = self._sandbox / "downloaded.conf"
        get_res = self.bastion(
            ["sftp", "get", target, "/app.conf", str(local_dst)],
            env_extra=pw_env,
        )
        self.assertEqual(get_res.returncode, 0, get_res.stderr)
        self.assertEqual(local_dst.read_text(encoding="utf-8"), expected_text)

    def test_real_ssh_local_port_forward_tunnel(self):
        _proc, _root, srv = self._start_ssh_server()
        port = srv["port"]
        target = f"ops@127.0.0.1:{port}"
        pw_env = {"BASTION_PASSWORD": "e2e-secret-password"}

        # Start a local TCP echo server that the SSH server will dial
        echo_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        echo_sock.bind(("127.0.0.1", 0))
        echo_sock.listen(4)
        echo_port = echo_sock.getsockname()[1]
        stop_flag = threading.Event()

        def echo_loop():
            echo_sock.settimeout(0.2)
            while not stop_flag.is_set():
                try:
                    conn, _ = echo_sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                with conn:
                    data = conn.recv(4096)
                    if data:
                        conn.sendall(b"ECHO:" + data)

        t = threading.Thread(target=echo_loop, daemon=True)
        t.start()

        try:
            fwd_port = find_free_port()
            ready_file = self._sandbox / "tunnel_ready.json"
            tun_proc = self.spawn_bastion(
                [
                    "tunnel",
                    target,
                    "--trust",
                    "-L",
                    f"127.0.0.1:{fwd_port}:127.0.0.1:{echo_port}",
                    "--ready-file",
                    str(ready_file),
                ],
                env_extra=pw_env,
            )
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline and not ready_file.is_file():
                if tun_proc.poll() is not None:
                    raise RuntimeError(f"tunnel exited early: {tun_proc.stderr.read()}")
                time.sleep(0.05)
            self.assertTrue(ready_file.is_file(), "tunnel ready file not created")

            with socket.create_connection(("127.0.0.1", fwd_port), timeout=5.0) as client:
                client.sendall(b"bastion-forward-ok")
                reply = client.recv(4096)
            self.assertEqual(reply, b"ECHO:bastion-forward-ok")
        finally:
            stop_flag.set()
            echo_sock.close()
            t.join(timeout=2.0)

    def test_keys_and_snippets_json(self):
        keys = self.bastion(["keys", "--json"])
        self.assertEqual(keys.returncode, 0, keys.stderr)
        self.assertIn("keys", keys.json())

        snips = self.bastion(["snippets", "--json"])
        self.assertEqual(snips.returncode, 0, snips.stderr)
        self.assertGreaterEqual(len(snips.json()), 1)
