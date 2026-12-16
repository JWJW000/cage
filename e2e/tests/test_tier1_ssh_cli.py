"""Tier 1 opaque-box E2E tests for the real compiled `bastion` CLI against a real SSH/SFTP server."""

import json
import re
import signal
import socket
import stat
import struct
import threading
import time

from e2e.lib.env import IsolatedE2ETestCase, find_free_port


def _start_local_echo_server():
    echo_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    echo_sock.bind(("127.0.0.1", 0))
    echo_sock.listen(8)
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

    def stop():
        stop_flag.set()
        echo_sock.close()
        t.join(timeout=2.0)

    return echo_port, stop


class TestBastionSshCli(IsolatedE2ETestCase):
    def _start_ssh_server(
        self,
        user="ops",
        password="e2e-secret-password",
        bind="127.0.0.1:0",
        ready_name="server_ready.json",
    ):
        root = self._sandbox / "sftp_root"
        root.mkdir(parents=True, exist_ok=True)
        ready = self._sandbox / ready_name
        if ready.exists():
            ready.unlink()
        proc = self.spawn_bastion([
            "test-server",
            "--bind", bind,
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

        # Duplicate host name MUST fail without --force
        dup = self.bastion(["add", "prod-api", "deploy@10.24.0.19:2222"])
        self.assertNotEqual(dup.returncode, 0)
        self.assertIn("已存在", dup.stderr)

        # --force overwrites in-place without duplicating
        overwrite = self.bastion(["add", "prod-api", "deploy@10.24.0.18:2222", "--group", "生产环境", "--force"])
        self.assertEqual(overwrite.returncode, 0, overwrite.stderr)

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

        # 2. --trust learns known_hosts and executes command (with explicit --timeout)
        ok = self.bastion(
            ["exec", target, "--trust", "--timeout", "10", "--json", "--", "echo", "bastion_e2e_ok"],
            env_extra=pw_env,
        )
        self.assertEqual(ok.returncode, 0, ok.stderr)
        res = ok.json()
        self.assertEqual(res["exit_code"], 0)
        self.assertEqual(res["stdout"].strip(), "bastion_e2e_ok")

        # 3. Subsequent strict exec succeeds without --trust and propagates remote exit code
        strict_ok = self.bastion(["exec", target, "--", "whoami"], env_extra=pw_env)
        self.assertEqual(strict_ok.returncode, 0, strict_ok.stderr)
        self.assertEqual(strict_ok.stdout.strip(), "ops")

        nonzero = self.bastion(["exec", target, "--", "exit-code", "42"], env_extra=pw_env)
        self.assertEqual(nonzero.returncode, 42)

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

    def test_sftp_mkdir_mv_chmod_stat_and_rm(self):
        _proc, _root, srv = self._start_ssh_server()
        port = srv["port"]
        target = f"ops@127.0.0.1:{port}"
        pw_env = {"BASTION_PASSWORD": "e2e-secret-password"}

        # 1. mkdir (also learns host key via --trust)
        mk = self.bastion(["sftp", "mkdir", target, "/workspace", "--trust"], env_extra=pw_env)
        self.assertEqual(mk.returncode, 0, mk.stderr)

        # 2. put -> mv -> chmod -> stat
        src = self._sandbox / "sample.txt"
        src.write_text("bastion sftp cli parity\n", encoding="utf-8")
        put = self.bastion(["sftp", "put", target, str(src), "/workspace/raw.txt"], env_extra=pw_env)
        self.assertEqual(put.returncode, 0, put.stderr)

        mv = self.bastion(
            ["sftp", "mv", target, "/workspace/raw.txt", "/workspace/final.txt"],
            env_extra=pw_env,
        )
        self.assertEqual(mv.returncode, 0, mv.stderr)

        chmod_res = self.bastion(
            ["sftp", "chmod", target, "0640", "/workspace/final.txt"],
            env_extra=pw_env,
        )
        self.assertEqual(chmod_res.returncode, 0, chmod_res.stderr)

        st = self.bastion(
            ["sftp", "stat", target, "/workspace/final.txt", "--json"],
            env_extra=pw_env,
        )
        self.assertEqual(st.returncode, 0, st.stderr)
        meta = st.json()
        self.assertEqual(meta["name"], "final.txt")
        self.assertFalse(meta["is_dir"])
        self.assertEqual(meta["size"], len("bastion sftp cli parity\n"))
        self.assertEqual(meta["permissions"] & 0o777, 0o640)

        # 3. rm file then rm empty directory
        rm_file = self.bastion(["sftp", "rm", target, "/workspace/final.txt"], env_extra=pw_env)
        self.assertEqual(rm_file.returncode, 0, rm_file.stderr)

        rm_dir = self.bastion(["sftp", "rm", target, "/workspace"], env_extra=pw_env)
        self.assertEqual(rm_dir.returncode, 0, rm_dir.stderr)

        ls_root = self.bastion(["sftp", "ls", target, "/", "--json"], env_extra=pw_env)
        self.assertEqual(ls_root.returncode, 0, ls_root.stderr)
        root_names = [e["name"] for e in ls_root.json()["entries"]]
        self.assertNotIn("workspace", root_names)

    def test_real_ssh_local_port_forward_tunnel(self):
        _proc, _root, srv = self._start_ssh_server()
        port = srv["port"]
        target = f"ops@127.0.0.1:{port}"
        pw_env = {"BASTION_PASSWORD": "e2e-secret-password"}

        echo_port, stop_echo = _start_local_echo_server()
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
            stop_echo()

    def test_real_ssh_reverse_and_dynamic_socks5_tunnels(self):
        _proc, _root, srv = self._start_ssh_server()
        port = srv["port"]
        target = f"ops@127.0.0.1:{port}"
        pw_env = {"BASTION_PASSWORD": "e2e-secret-password"}

        echo_port, stop_echo = _start_local_echo_server()
        try:
            rev_port = find_free_port()
            socks_port = find_free_port()
            ready_file = self._sandbox / "tun_rd_ready.json"
            tun_proc = self.spawn_bastion(
                [
                    "tunnel",
                    target,
                    "--trust",
                    "-R",
                    f"127.0.0.1:{rev_port}:127.0.0.1:{echo_port}",
                    "-D",
                    f"127.0.0.1:{socks_port}",
                    "--ready-file",
                    str(ready_file),
                ],
                env_extra=pw_env,
            )
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline and not ready_file.is_file():
                if tun_proc.poll() is not None:
                    raise RuntimeError(f"tunnel -R/-D exited early: {tun_proc.stderr.read()}")
                time.sleep(0.05)
            self.assertTrue(ready_file.is_file(), "tunnel -R/-D ready file not created")

            # 1. Verify -R reverse tunnel forwards connections back to local echo server
            with socket.create_connection(("127.0.0.1", rev_port), timeout=5.0) as rev_client:
                rev_client.sendall(b"bastion-reverse-ok")
                rev_reply = rev_client.recv(4096)
            self.assertEqual(rev_reply, b"ECHO:bastion-reverse-ok")

            # 2. Verify -D dynamic SOCKS5 proxy connects through SSH to echo server
            with socket.create_connection(("127.0.0.1", socks_port), timeout=5.0) as sc:
                sc.sendall(b"\x05\x01\x00")
                self.assertEqual(sc.recv(2), b"\x05\x00")
                connect_req = b"\x05\x01\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", echo_port)
                sc.sendall(connect_req)
                resp = sc.recv(10)
                self.assertEqual(len(resp), 10)
                self.assertEqual(resp[0], 0x05)
                self.assertEqual(resp[1], 0x00)
                sc.sendall(b"bastion-socks5-ok")
                socks_reply = sc.recv(4096)
            self.assertEqual(socks_reply, b"ECHO:bastion-socks5-ok")
        finally:
            stop_echo()

    def test_mitm_host_key_mismatch_rejected_via_cli(self):
        fixed_port = find_free_port()
        bind_addr = f"127.0.0.1:{fixed_port}"
        target = f"ops@127.0.0.1:{fixed_port}"
        pw_env = {"BASTION_PASSWORD": "e2e-secret-password"}

        # 1. Start first server and learn its host key
        proc1, _root, _srv1 = self._start_ssh_server(bind=bind_addr, ready_name="mitm_srv1.json")
        first = self.bastion(["exec", target, "--trust", "--", "echo", "key1"], env_extra=pw_env)
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(first.stdout.strip(), "key1")

        # Shut down server #1 cleanly so port is freed
        proc1.terminate()
        try:
            proc1.wait(timeout=5)
        except Exception:
            proc1.kill()
            proc1.wait(timeout=3)

        # 2. Start second server on the exact same port (fresh random Ed25519 host key)
        _proc2, _root2, _srv2 = self._start_ssh_server(bind=bind_addr, ready_name="mitm_srv2.json")

        # Strict mode MUST reject mismatch
        strict_mitm = self.bastion(["exec", target, "--", "echo", "mitm"], env_extra=pw_env)
        self.assertNotEqual(strict_mitm.returncode, 0)
        self.assertIn("主机密钥不匹配", strict_mitm.stderr)

        # Even with --trust, MITM host-key mismatch MUST STILL be hard-rejected!
        trust_mitm = self.bastion(["exec", target, "--trust", "--", "echo", "mitm"], env_extra=pw_env)
        self.assertNotEqual(trust_mitm.returncode, 0)
        self.assertIn("主机密钥不匹配", trust_mitm.stderr)

    def test_relay_smoke_ephemeral_bind_and_clean_shutdown(self):
        relay_data = self._sandbox / "relay_data"
        proc = self.spawn_bastion([
            "relay",
            "--listen", "127.0.0.1:0",
            "--token", "e2e-relay-token",
            "--data-dir", str(relay_data),
        ])

        bound_port = None
        ready_line = ""
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(f"bastion relay exited early: {proc.stderr.read()}")
            line = proc.stdout.readline()
            if line:
                ready_line = line
                m = re.search(r"127\.0\.0\.1:(\d+)", line)
                if m:
                    bound_port = int(m.group(1))
                    break
            else:
                time.sleep(0.05)

        self.assertIsNotNone(bound_port, f"relay did not print ephemeral port; got: {ready_line!r}")
        self.assertGreater(bound_port, 0)

        # Verify TCP listener is accepting connections on the bound ephemeral port
        with socket.create_connection(("127.0.0.1", bound_port), timeout=5.0):
            pass

        # Verify clean shutdown on SIGINT / SIGTERM with exit code 0
        proc.send_signal(signal.SIGINT)
        exit_code = proc.wait(timeout=5.0)
        self.assertEqual(exit_code, 0, f"expected clean relay shutdown (0), got {exit_code}")

    def test_keys_and_snippets_json(self):
        keys = self.bastion(["keys", "--json"])
        self.assertEqual(keys.returncode, 0, keys.stderr)
        self.assertIn("keys", keys.json())

        snips = self.bastion(["snippets", "--json"])
        self.assertEqual(snips.returncode, 0, snips.stderr)
        self.assertGreaterEqual(len(snips.json()), 1)
