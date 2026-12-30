use base64::Engine as _;
use bastion_core::local_pty::LocalPtyRegistry;
use bastion_core::ssh::sftp;
use bastion_core::ssh::telemetry::poll_server_telemetry;
use bastion_core::ssh::tunnel::TunnelManager;
use bastion_core::ssh::{
    ConnectHooks, ConnectRequest, ConnectedSshSession, HostKeyPolicy, SshSessionRegistry,
};
use bastion_core::test_server::{start_test_server, TestServerConfig};
use bastion_core::vault::TunnelSpec;
use bastion_core::BastionError;
use russh::keys::ssh_key::LineEnding;
use russh::keys::{Algorithm, PrivateKey};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

fn make_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "bastion-itest-{label}-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test]
async fn real_ssh_tofu_pubkey_shell_exec_telemetry_sftp_and_tunnels() {
    let tmp = make_temp_dir("full");
    let sftp_root = tmp.join("remote_root");
    let known_hosts = tmp.join("known_hosts");

    // Generate real Ed25519 client keypair
    let client_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let client_key_path = tmp.join("id_ed25519_test");
    client_key
        .write_openssh_file(&client_key_path, LineEnding::LF)
        .unwrap();

    // Start real in-process SSH + SFTP + Direct-TCP server
    let srv = start_test_server(
        "127.0.0.1:0",
        TestServerConfig {
            username: "alice".into(),
            password: Some("s3cret!".into()),
            authorized_keys: vec![client_key.public_key().clone()],
            sftp_root: sftp_root.clone(),
            host_key: None,
        },
    )
    .await
    .unwrap();

    let port = srv.addr.port();

    // 1. Strict policy MUST reject unknown host key with structured HostKeyUnknown
    let mut req = ConnectRequest {
        hostname: "127.0.0.1".into(),
        port,
        username: "alice".into(),
        auth_kind: "password".into(),
        password: Some("s3cret!".into()),
        host_key_policy: HostKeyPolicy::Strict,
        known_hosts_path: Some(known_hosts.clone()),
        ..Default::default()
    };
    let err = match ConnectedSshSession::connect(&req).await {
        Ok(_) => panic!("strict policy should reject unknown host key"),
        Err(e) => e,
    };
    match err {
        BastionError::HostKeyUnknown { fingerprint, .. } => {
            assert_eq!(fingerprint, srv.host_fingerprint);
        }
        other => panic!("expected HostKeyUnknown, got {other:?}"),
    }

    // 2. TrustAndSave learns host key and connects via password
    req.host_key_policy = HostKeyPolicy::TrustAndSave;
    let session = Arc::new(ConnectedSshSession::connect(&req).await.unwrap());

    // 3. Exec command + Zero-agent telemetry probe
    let (code, stdout, _) = session.exec_command("echo bastion_alive", 5).await.unwrap();
    assert_eq!(code, 0);
    assert_eq!(stdout.trim(), "bastion_alive");

    let telemetry = poll_server_telemetry(&session).await.unwrap();
    assert!(telemetry.available);
    assert_eq!(telemetry.os_name, "Linux");
    assert_eq!(telemetry.hostname, "bastion-test-node");
    assert_eq!(telemetry.mem_total_mb, Some(8192));
    assert_eq!(telemetry.disk_used_pct, Some(37));

    // 4. Full SFTP lifecycle (mkdir, write_text, read_text, list, upload, download, rename, chmod, delete)
    sftp::mkdir(&session, "/configs").await.unwrap();
    sftp::write_text_file(&session, "/configs/nginx.conf", "worker_processes auto;\n")
        .await
        .unwrap();
    let content = sftp::read_text_file(&session, "/configs/nginx.conf", 512 * 1024)
        .await
        .unwrap();
    assert_eq!(content, "worker_processes auto;\n");

    let listing = sftp::list_dir(&session, "/configs").await.unwrap();
    assert_eq!(listing.entries.len(), 1);
    assert_eq!(listing.entries[0].name, "nginx.conf");

    let local_up = tmp.join("upload.bin");
    let payload: Vec<u8> = (0..40_000).map(|i| (i % 251) as u8).collect();
    std::fs::write(&local_up, &payload).unwrap();
    let mut progress_hits = 0usize;
    sftp::upload_file(
        &session,
        &local_up,
        "/configs/payload.bin",
        "up-1".into(),
        |_p| {
            progress_hits += 1;
        },
    )
    .await
    .unwrap();
    assert!(progress_hits >= 1);

    let local_down = tmp.join("download.bin");
    sftp::download_file(
        &session,
        "/configs/payload.bin",
        &local_down,
        "down-1".into(),
        |_| {},
    )
    .await
    .unwrap();
    assert_eq!(std::fs::read(&local_down).unwrap(), payload);

    sftp::rename(&session, "/configs/payload.bin", "/configs/renamed.bin")
        .await
        .unwrap();
    sftp::chmod(&session, "/configs/renamed.bin", 0o640)
        .await
        .unwrap();
    sftp::remove_entry(&session, "/configs/renamed.bin", false)
        .await
        .unwrap();
    let after_del = sftp::list_dir(&session, "/configs").await.unwrap();
    assert_eq!(after_del.entries.len(), 1);

    // 5. Real Local (-L) and Dynamic SOCKS5 (-D) port forwarding against a real TCP echo server
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo_listener.local_addr().unwrap().port();
    let echo_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = echo_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let _ = sock.write_all(&buf[..n]).await;
                }
            });
        }
    });

    let tunnels = TunnelManager::new();
    let local_fwd_spec = TunnelSpec {
        id: "t-local".into(),
        name: "Echo Local".into(),
        host_id: "h1".into(),
        kind: "local".into(),
        bind_host: "127.0.0.1".into(),
        bind_port: 0,
        target_host: "127.0.0.1".into(),
        target_port: echo_port,
        auto_start: false,
    };
    let active_local = tunnels
        .start_tunnel("sess-1".into(), Arc::clone(&session), local_fwd_spec)
        .await
        .unwrap();
    assert!(active_local.bind_port > 0);

    let mut c = TcpStream::connect(("127.0.0.1", active_local.bind_port))
        .await
        .unwrap();
    c.write_all(b"hello-local-tunnel").await.unwrap();
    let mut reply = [0u8; 18];
    c.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"hello-local-tunnel");
    drop(c);

    // Dynamic SOCKS5 (-D) test
    let socks_spec = TunnelSpec {
        id: "t-socks".into(),
        name: "SOCKS5".into(),
        host_id: "h1".into(),
        kind: "dynamic".into(),
        bind_host: "127.0.0.1".into(),
        bind_port: 0,
        target_host: String::new(),
        target_port: 0,
        auto_start: false,
    };
    let active_socks = tunnels
        .start_tunnel("sess-1".into(), Arc::clone(&session), socks_spec)
        .await
        .unwrap();

    let mut sc = TcpStream::connect(("127.0.0.1", active_socks.bind_port))
        .await
        .unwrap();
    // SOCKS5 greeting: ver=5, nmethods=1, no-auth=0
    sc.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut greet_resp = [0u8; 2];
    sc.read_exact(&mut greet_resp).await.unwrap();
    assert_eq!(greet_resp, [0x05, 0x00]);
    // SOCKS5 CONNECT to 127.0.0.1:echo_port
    let mut connect_req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
    connect_req.extend_from_slice(&echo_port.to_be_bytes());
    sc.write_all(&connect_req).await.unwrap();
    let mut connect_resp = [0u8; 10];
    sc.read_exact(&mut connect_resp).await.unwrap();
    assert_eq!(connect_resp[0], 0x05);
    assert_eq!(connect_resp[1], 0x00);

    sc.write_all(b"hello-socks5").await.unwrap();
    let mut socks_reply = [0u8; 12];
    sc.read_exact(&mut socks_reply).await.unwrap();
    assert_eq!(&socks_reply, b"hello-socks5");
    drop(sc);

    tunnels.stop_for_session("sess-1").await;
    echo_task.abort();
    session.disconnect().await.unwrap();

    // 6. Subsequent Strict connect using Ed25519 private key succeeds (key already learned)
    let registry = SshSessionRegistry::new();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel();
    let (exit_tx, mut exit_rx) = mpsc::unbounded_channel();

    let key_req = ConnectRequest {
        hostname: "127.0.0.1".into(),
        port,
        username: "alice".into(),
        auth_kind: "key".into(),
        identity_file: Some(client_key_path.to_string_lossy().into_owned()),
        host_key_policy: HostKeyPolicy::Strict,
        known_hosts_path: Some(known_hosts.clone()),
        ..Default::default()
    };
    let summary = registry
        .connect_with_shell(key_req, out_tx, exit_tx)
        .await
        .unwrap();

    registry.resize(&summary.session_id, 132, 40).await.unwrap();
    registry
        .write(&summary.session_id, b"echo bastion_pty_shell\r")
        .await
        .unwrap();

    let mut collected = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline && !collected.contains("bastion_pty_shell") {
        if let Ok(Some(chunk)) =
            tokio::time::timeout(Duration::from_millis(300), out_rx.recv()).await
        {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(chunk.data_b64)
                .unwrap();
            collected.push_str(&String::from_utf8_lossy(&bytes));
        }
    }
    assert!(
        collected.contains("bastion_pty_shell"),
        "expected shell output, got: {collected:?}"
    );

    registry
        .write(&summary.session_id, b"exit\r")
        .await
        .unwrap();
    let exit_evt = tokio::time::timeout(Duration::from_secs(3), exit_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(exit_evt.session_id, summary.session_id);
    registry.disconnect(&summary.session_id).await.unwrap();

    // 7. Wrong password returns AuthFailed
    let bad_pw_req = ConnectRequest {
        hostname: "127.0.0.1".into(),
        port,
        username: "alice".into(),
        auth_kind: "password".into(),
        password: Some("wrong-pw".into()),
        host_key_policy: HostKeyPolicy::Strict,
        known_hosts_path: Some(known_hosts.clone()),
        ..Default::default()
    };
    let auth_err = match ConnectedSshSession::connect(&bad_pw_req).await {
        Ok(_) => panic!("wrong password should fail"),
        Err(e) => e,
    };
    assert!(matches!(auth_err, BastionError::AuthFailed(_)));

    srv.shutdown().await;

    // 8. Key rotation on the same host:port triggers hard HostKeyMismatch (even with TrustAndSave!)
    let rotated_srv = start_test_server(
        &format!("127.0.0.1:{port}"),
        TestServerConfig {
            username: "alice".into(),
            password: Some("s3cret!".into()),
            authorized_keys: vec![],
            sftp_root: sftp_root.clone(),
            host_key: None,
        },
    )
    .await
    .unwrap();
    let mitm_req = ConnectRequest {
        hostname: "127.0.0.1".into(),
        port,
        username: "alice".into(),
        auth_kind: "password".into(),
        password: Some("s3cret!".into()),
        host_key_policy: HostKeyPolicy::TrustAndSave,
        known_hosts_path: Some(known_hosts.clone()),
        ..Default::default()
    };
    let mitm_err = match ConnectedSshSession::connect(&mitm_req).await {
        Ok(_) => panic!("rotated host key MUST trigger HostKeyMismatch"),
        Err(e) => e,
    };
    assert!(
        matches!(mitm_err, BastionError::HostKeyMismatch { .. }),
        "expected HostKeyMismatch, got {mitm_err:?}"
    );
    rotated_srv.shutdown().await;

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn parses_ssh_config_with_include_proxyjump_and_wildcards() {
    let tmp = make_temp_dir("sshcfg");
    let inc_dir = tmp.join("conf.d");
    std::fs::create_dir_all(&inc_dir).unwrap();
    std::fs::write(
        inc_dir.join("prod.conf"),
        r#"
Host prod-db
    HostName 10.20.0.15
    User postgres
    Port 2222
    ProxyJump bastion-gw
    IdentityFile ~/.ssh/id_prod
"#,
    )
    .unwrap();

    let main_cfg = tmp.join("config");
    std::fs::write(
        &main_cfg,
        format!(
            r#"
Include {}/*.conf

Host bastion-gw
    HostName 203.0.113.10
    User ops

Host *
    ServerAliveInterval 30
"#,
            inc_dir.display()
        ),
    )
    .unwrap();

    let hosts = bastion_core::ssh_config::parse_ssh_config_file(&main_cfg);
    assert_eq!(hosts.len(), 2);
    let prod = hosts.iter().find(|h| h.name == "prod-db").unwrap();
    assert_eq!(prod.hostname, "10.20.0.15");
    assert_eq!(prod.username, "postgres");
    assert_eq!(prod.port, 2222);
    assert_eq!(prod.proxy_jump.as_deref(), Some("bastion-gw"));
    assert_eq!(prod.keepalive_secs, 30);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn vault_enforces_private_permissions_and_rejects_symlinks() {
    use bastion_core::vault::{load_vault_at, save_vault_at, HostProfile, VaultData};

    let tmp = make_temp_dir("vault");
    let vault_path = tmp.join("vault.json");
    let mut data = VaultData::default();
    data.hosts.push(HostProfile {
        id: "h-1".into(),
        name: "staging".into(),
        hostname: "10.0.0.8".into(),
        username: "deploy".into(),
        ..Default::default()
    });
    save_vault_at(&vault_path, &data).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&vault_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let loaded = load_vault_at(&vault_path);
    assert_eq!(loaded.hosts.len(), 1);
    assert_eq!(loaded.hosts[0].name, "staging");

    #[cfg(unix)]
    {
        let decoy = tmp.join("decoy.json");
        std::fs::write(&decoy, "{}").unwrap();
        let sym = tmp.join("sym_vault.json");
        std::os::unix::fs::symlink(&decoy, &sym).unwrap();
        let err = save_vault_at(&sym, &data).unwrap_err();
        assert!(matches!(err, BastionError::SafetyBlocked(_)));
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn real_local_pty_spawns_echoes_resizes_and_closes() {
    let pty_reg = LocalPtyRegistry::new();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel();
    let (exit_tx, _exit_rx) = mpsc::unbounded_channel();

    let summary = pty_reg
        .spawn_shell(100, 30, None, out_tx, exit_tx)
        .await
        .unwrap();
    assert_eq!(summary.kind, "local");
    assert!(pty_reg.has(&summary.session_id).await);

    pty_reg.resize(&summary.session_id, 120, 36).await.unwrap();
    pty_reg
        .write(&summary.session_id, b"echo BASTION_LOCAL_PTY_OK\n")
        .await
        .unwrap();

    let mut out = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while tokio::time::Instant::now() < deadline && !out.contains("BASTION_LOCAL_PTY_OK") {
        if let Ok(Some(chunk)) =
            tokio::time::timeout(Duration::from_millis(250), out_rx.recv()).await
        {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(chunk.data_b64)
                .unwrap();
            out.push_str(&String::from_utf8_lossy(&bytes));
        }
    }
    assert!(
        out.contains("BASTION_LOCAL_PTY_OK"),
        "expected local PTY echo, got: {out:?}"
    );

    pty_reg.close(&summary.session_id).await.unwrap();
    assert!(!pty_reg.has(&summary.session_id).await);
}

#[test]
fn edits_and_deletes_ssh_config_preserving_comments_and_extra_directives() {
    use bastion_core::ssh_config::{
        delete_ssh_config_host_at, parse_ssh_config_file, upsert_ssh_config_host_at,
        SshConfigHostInput,
    };

    let tmp = make_temp_dir("sshcfg_edit");
    let cfg = tmp.join("config");
    std::fs::write(
        &cfg,
        r#"# Global header comment
Host prod-a prod-b
    HostName 10.1.0.1
    User ubuntu
    ForwardAgent yes

Host staging
    HostName 10.2.0.5
    User deploy
    Port 2222
    ControlMaster auto

Host *
    ServerAliveInterval 30
"#,
    )
    .unwrap();

    // 1. Edit single-alias block in place: preserves ControlMaster and global Host *
    upsert_ssh_config_host_at(
        &cfg,
        &SshConfigHostInput {
            original_alias: Some("staging".into()),
            config_file: None,
            alias: "staging-new".into(),
            hostname: "10.2.0.99".into(),
            port: 2200,
            username: "ops".into(),
            identity_file: Some("~/.ssh/id_ed25519".into()),
            proxy_jump: Some("bastion-gw".into()),
            keepalive_secs: Some(30),
            forward_agent: Some(true),
        },
    )
    .unwrap();

    let after_edit = std::fs::read_to_string(&cfg).unwrap();
    assert!(after_edit.contains("# Global header comment"));
    assert!(after_edit.contains("ControlMaster auto"));
    assert!(after_edit.contains("Host staging-new"));
    assert!(!after_edit.contains("Host staging\n"));
    assert!(after_edit.contains("HostName 10.2.0.99"));
    assert!(after_edit.contains("Port 2200"));
    assert!(after_edit.contains("ProxyJump bastion-gw"));
    assert!(after_edit.contains("ForwardAgent yes"));

    let parsed_mid = parse_ssh_config_file(&cfg);
    let staging_mid = parsed_mid.iter().find(|h| h.name == "staging-new").unwrap();
    assert!(staging_mid.forward_agent);
    let prod_b_mid = parsed_mid.iter().find(|h| h.name == "prod-b").unwrap();
    assert!(prod_b_mid.forward_agent);

    // Disable ForwardAgent explicitly and verify directive is removed
    upsert_ssh_config_host_at(
        &cfg,
        &SshConfigHostInput {
            original_alias: Some("staging-new".into()),
            config_file: None,
            alias: "staging-new".into(),
            hostname: "10.2.0.99".into(),
            port: 2200,
            username: "ops".into(),
            identity_file: Some("~/.ssh/id_ed25519".into()),
            proxy_jump: Some("bastion-gw".into()),
            keepalive_secs: Some(30),
            forward_agent: Some(false),
        },
    )
    .unwrap();
    let parsed_disabled = parse_ssh_config_file(&cfg);
    let staging_disabled = parsed_disabled.iter().find(|h| h.name == "staging-new").unwrap();
    assert!(!staging_disabled.forward_agent);

    // 2. Delete one alias from a multi-alias block: prod-b MUST remain intact
    let deleted = delete_ssh_config_host_at(&cfg, "prod-a").unwrap();
    assert!(deleted);
    let hosts = parse_ssh_config_file(&cfg);
    assert!(hosts.iter().all(|h| h.name != "prod-a"));
    assert!(hosts.iter().any(|h| h.name == "prod-b"));
    assert!(hosts.iter().any(|h| h.name == "staging-new"));

    // 3. Delete single-alias block completely
    assert!(delete_ssh_config_host_at(&cfg, "staging-new").unwrap());
    let hosts_after = parse_ssh_config_file(&cfg);
    assert!(hosts_after.iter().all(|h| h.name != "staging-new"));

    // 4. Append new Host block
    upsert_ssh_config_host_at(
        &cfg,
        &SshConfigHostInput {
            original_alias: None,
            config_file: None,
            alias: "edge-01".into(),
            hostname: "203.0.113.5".into(),
            port: 22,
            username: "root".into(),
            identity_file: None,
            proxy_jump: None,
            keepalive_secs: None,
            forward_agent: None,
        },
    )
    .unwrap();
    let hosts_final = parse_ssh_config_file(&cfg);
    let edge = hosts_final.iter().find(|h| h.name == "edge-01").unwrap();
    assert_eq!(edge.hostname, "203.0.113.5");
    assert_eq!(edge.username, "root");
    assert!(!edge.forward_agent);

    // 5. Reject injection & wildcard aliases
    assert!(upsert_ssh_config_host_at(
        &cfg,
        &SshConfigHostInput {
            original_alias: None,
            config_file: None,
            alias: "bad*alias".into(),
            hostname: "1.2.3.4".into(),
            port: 22,
            username: "root".into(),
            identity_file: None,
            proxy_jump: None,
            keepalive_secs: None,
            forward_agent: None,
        },
    )
    .is_err());

    assert!(upsert_ssh_config_host_at(
        &cfg,
        &SshConfigHostInput {
            original_alias: None,
            config_file: None,
            alias: "ok-alias".into(),
            hostname: "1.2.3.4\nProxyCommand evil".into(),
            port: 22,
            username: "root".into(),
            identity_file: None,
            proxy_jump: None,
            keepalive_secs: None,
            forward_agent: None,
        },
    )
    .is_err());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&cfg).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn concurrent_multiplexed_channels_tunnel_cancel_sftp_recovery_and_jump_cycle_guard() {
    let tmp = make_temp_dir("stress");
    let sftp_root = tmp.join("sftp_root");
    let known_hosts = tmp.join("known_hosts");

    // 1. ProxyJump self-cycle must fail immediately with SafetyBlocked
    let cycle_req = ConnectRequest {
        hostname: "127.0.0.1".into(),
        port: 2222,
        username: "alice".into(),
        proxy_jump: Some("alice@127.0.0.1:2222".into()),
        known_hosts_path: Some(known_hosts.clone()),
        ..Default::default()
    };
    let cycle_err = match ConnectedSshSession::connect(&cycle_req).await {
        Ok(_) => panic!("self-referencing ProxyJump must be rejected"),
        Err(e) => e,
    };
    assert!(matches!(cycle_err, BastionError::SafetyBlocked(_)));

    let srv = start_test_server(
        "127.0.0.1:0",
        TestServerConfig {
            username: "ops".into(),
            password: Some("stress-pass".into()),
            authorized_keys: vec![],
            sftp_root: sftp_root.clone(),
            host_key: None,
        },
    )
    .await
    .unwrap();

    let req = ConnectRequest {
        hostname: "127.0.0.1".into(),
        port: srv.addr.port(),
        username: "ops".into(),
        auth_kind: "password".into(),
        password: Some("stress-pass".into()),
        host_key_policy: HostKeyPolicy::TrustAndSave,
        known_hosts_path: Some(known_hosts.clone()),
        ..Default::default()
    };
    let session = Arc::new(ConnectedSshSession::connect(&req).await.unwrap());

    // 2. Concurrent lock-free multiplexing: 8 parallel forwarded TCP streams + 4 execs + SFTP
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo_listener.local_addr().unwrap().port();
    let echo_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = echo_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let _ = sock.write_all(&buf[..n]).await;
                }
            });
        }
    });

    let tunnels = TunnelManager::new();
    let active = tunnels
        .start_tunnel(
            "stress-sess".into(),
            Arc::clone(&session),
            TunnelSpec {
                id: "t-stress".into(),
                name: "Stress Echo".into(),
                host_id: "h".into(),
                kind: "local".into(),
                bind_host: "127.0.0.1".into(),
                bind_port: 0,
                target_host: "127.0.0.1".into(),
                target_port: echo_port,
                auto_start: false,
            },
        )
        .await
        .unwrap();

    let mut handles = Vec::new();
    for idx in 0..8usize {
        let port = active.bind_port;
        handles.push(tokio::spawn(async move {
            let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let msg = format!("parallel-stream-{idx:02}");
            stream.write_all(msg.as_bytes()).await.unwrap();
            let mut buf = vec![0u8; msg.len()];
            stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, msg.as_bytes());
        }));
    }
    for idx in 0..4usize {
        let s = Arc::clone(&session);
        handles.push(tokio::spawn(async move {
            let (code, out, _) = s.exec_command(&format!("echo job-{idx}"), 5).await.unwrap();
            assert_eq!(code, 0);
            assert_eq!(out.trim(), format!("job-{idx}"));
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    // 3. Stopping a tunnel immediately terminates active proxied connections
    let mut held = TcpStream::connect(("127.0.0.1", active.bind_port))
        .await
        .unwrap();
    held.write_all(b"ping").await.unwrap();
    let mut pong = [0u8; 4];
    held.read_exact(&mut pong).await.unwrap();
    assert_eq!(&pong, b"ping");

    tunnels.stop_tunnel("t-stress").await;
    let mut eof_buf = [0u8; 8];
    let read_after_stop = tokio::time::timeout(Duration::from_secs(2), held.read(&mut eof_buf))
        .await
        .expect("held tunnel socket should close promptly when tunnel stops");
    assert!(matches!(read_after_stop, Ok(0) | Err(_)));
    assert!(tunnels.list_active().await.is_empty());

    // 4. Large 1.5MB SFTP upload/download + throttled progress + cache invalidation recovery
    let big_src = tmp.join("big_1_5mb.bin");
    let big_payload: Vec<u8> = (0..(1536 * 1024)).map(|i| ((i * 31) % 256) as u8).collect();
    std::fs::write(&big_src, &big_payload).unwrap();
    let mut saw_done = false;
    let mut progress_events = 0usize;
    sftp::upload_file(&session, &big_src, "/big.bin", "up-big".into(), |p| {
        progress_events += 1;
        if p.done {
            saw_done = true;
        }
    })
    .await
    .unwrap();
    assert!(saw_done);
    assert!(progress_events >= 1);

    let big_dst = tmp.join("big_out.bin");
    sftp::download_file(&session, "/big.bin", &big_dst, "down-big".into(), |_| {})
        .await
        .unwrap();
    assert_eq!(std::fs::read(&big_dst).unwrap(), big_payload);

    // Force SFTP cache invalidation and ensure seamless automatic re-open
    session.invalidate_sftp().await;
    let listing = sftp::list_dir(&session, "/").await.unwrap();
    assert!(listing.entries.iter().any(|e| e.name == "big.bin"));

    echo_task.abort();
    session.disconnect().await.unwrap();
    srv.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn local_pty_close_all_cleans_up_multiple_shells() {
    let pty_reg = LocalPtyRegistry::new();
    let (out_tx, _out_rx) = mpsc::unbounded_channel();
    let (exit_tx, _exit_rx) = mpsc::unbounded_channel();

    let s1 = pty_reg
        .spawn_shell(80, 24, None, out_tx.clone(), exit_tx.clone())
        .await
        .unwrap();
    let s2 = pty_reg
        .spawn_shell(80, 24, None, out_tx, exit_tx)
        .await
        .unwrap();
    assert_eq!(pty_reg.list().await.len(), 2);
    assert!(pty_reg.has(&s1.session_id).await);
    assert!(pty_reg.has(&s2.session_id).await);

    pty_reg.close_all().await;
    assert!(pty_reg.list().await.is_empty());
}

#[tokio::test]
async fn connect_emits_ordered_phases_and_resolves_password_lazily() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex as StdMutex;

    let tmp = make_temp_dir("phases");
    let known_hosts = tmp.join("known_hosts");
    let client_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let client_key_path = tmp.join("id_ed25519_phase");
    client_key
        .write_openssh_file(&client_key_path, LineEnding::LF)
        .unwrap();

    let srv = start_test_server(
        "127.0.0.1:0",
        TestServerConfig {
            username: "alice".into(),
            password: Some("lazy-secret".into()),
            authorized_keys: vec![client_key.public_key().clone()],
            sftp_root: tmp.join("sftp"),
            host_key: None,
        },
    )
    .await
    .unwrap();

    let port = srv.addr.port();
    let registry = SshSessionRegistry::new();
    let (out_tx, _out_rx) = mpsc::unbounded_channel();
    let (exit_tx, _exit_rx) = mpsc::unbounded_channel();

    // 1. Key auth succeeds via 1-RTT direct auth: lazy password resolver must NEVER be called,
    //    and phases must arrive in strict connection order.
    let phases = Arc::new(StdMutex::new(Vec::<String>::new()));
    let pw_calls = Arc::new(AtomicUsize::new(0));
    let phases_cb = Arc::clone(&phases);
    let pw_calls_cb = Arc::clone(&pw_calls);

    let key_req = ConnectRequest {
        hostname: "127.0.0.1".into(),
        port,
        username: "alice".into(),
        auth_kind: "key".into(),
        identity_file: Some(client_key_path.to_string_lossy().into_owned()),
        host_key_policy: HostKeyPolicy::TrustAndSave,
        known_hosts_path: Some(known_hosts.clone()),
        ..Default::default()
    };
    let hooks = ConnectHooks {
        on_phase: Some(Arc::new(move |evt| {
            phases_cb.lock().unwrap().push(evt.phase);
        })),
        resolve_password: Some(Arc::new(move || {
            pw_calls_cb.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Some("lazy-secret".to_string()) })
        })),
    };
    let summary = registry
        .connect_with_shell_with_hooks(key_req, out_tx.clone(), exit_tx.clone(), hooks)
        .await
        .unwrap();

    assert_eq!(pw_calls.load(Ordering::SeqCst), 0, "key auth must never invoke lazy password resolver");
    assert_eq!(
        *phases.lock().unwrap(),
        vec!["tcp_connecting", "handshake", "authenticating", "opening_shell"]
    );
    registry.disconnect(&summary.session_id).await.unwrap();

    // 2. Password auth with empty req.password resolves lazily and connects cleanly
    let pw_calls_2 = Arc::new(AtomicUsize::new(0));
    let pw_calls_2_cb = Arc::clone(&pw_calls_2);
    let pw_req = ConnectRequest {
        hostname: "127.0.0.1".into(),
        port,
        username: "alice".into(),
        auth_kind: "password".into(),
        password: None,
        host_key_policy: HostKeyPolicy::Strict,
        known_hosts_path: Some(known_hosts.clone()),
        ..Default::default()
    };
    let hooks_2 = ConnectHooks {
        on_phase: None,
        resolve_password: Some(Arc::new(move || {
            pw_calls_2_cb.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Some("lazy-secret".to_string()) })
        })),
    };
    let summary_2 = registry
        .connect_with_shell_with_hooks(pw_req, out_tx, exit_tx, hooks_2)
        .await
        .unwrap();
    assert_eq!(pw_calls_2.load(Ordering::SeqCst), 1);

    registry.disconnect(&summary_2.session_id).await.unwrap();
    srv.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn sftp_large_directory_bounded_listing_search_and_direct_stat() {
    let tmp = make_temp_dir("sftp-large-dir");
    let sftp_root = tmp.join("remote_root");
    let huge_dir = sftp_root.join("huge");
    let exact_dir = sftp_root.join("exact200");
    let known_hosts = tmp.join("known_hosts");
    std::fs::create_dir_all(&huge_dir).unwrap();
    std::fs::create_dir_all(&exact_dir).unwrap();

    // Populate 2,500 files in /huge and 200 files in /exact200
    for i in 0..2_499 {
        std::fs::write(huge_dir.join(format!("paper_{i:05}.pdf")), b"pdf").unwrap();
    }
    std::fs::write(huge_dir.join("needle_2499.pdf"), b"unique-needle-content").unwrap();
    for i in 0..200 {
        std::fs::write(exact_dir.join(format!("item_{i:03}.txt")), b"x").unwrap();
    }

    let srv = start_test_server(
        "127.0.0.1:0",
        TestServerConfig {
            username: "alice".into(),
            password: Some("s3cret!".into()),
            authorized_keys: vec![],
            sftp_root: sftp_root.clone(),
            host_key: None,
        },
    )
    .await
    .unwrap();

    let req = ConnectRequest {
        hostname: "127.0.0.1".into(),
        port: srv.addr.port(),
        username: "alice".into(),
        auth_kind: "password".into(),
        password: Some("s3cret!".into()),
        host_key_policy: HostKeyPolicy::TrustAndSave,
        known_hosts_path: Some(known_hosts.clone()),
        ..Default::default()
    };
    let session = ConnectedSshSession::connect(&req).await.unwrap();

    // 1. Bounded listing stops cleanly at limit and marks truncated=true
    let partial = sftp::list_dir_limited(&session, "/huge", 200).await.unwrap();
    assert_eq!(partial.cwd, "/huge");
    assert_eq!(partial.entries.len(), 200);
    assert!(partial.truncated);
    assert!(partial.has_more);

    // 2. Default limit (2000) also truncates 2,500 files cleanly
    let default_listing = sftp::list_dir(&session, "/huge").await.unwrap();
    assert_eq!(default_listing.entries.len(), sftp::DEFAULT_DIR_LIMIT);
    assert!(default_listing.truncated);
    assert!(default_listing.has_more);

    // 3. Exact boundary (200 files with limit 200) must NOT mark truncated
    let exact = sftp::list_dir_limited(&session, "/exact200", 200)
        .await
        .unwrap();
    assert_eq!(exact.entries.len(), 200);
    assert!(!exact.truncated);
    assert!(!exact.has_more);

    // 4. Higher limit returns all 2,500 files with truncated=false
    let full = sftp::list_dir_limited(&session, "/huge", 3_000)
        .await
        .unwrap();
    assert_eq!(full.entries.len(), 2_500);
    assert!(!full.truncated);
    assert!(!full.has_more);

    // 5. Remote search finds a specific file even past the default truncation limit
    let searched = sftp::search_dir(&session, "/huge", "NEEDLE_2499", 50)
        .await
        .unwrap();
    assert_eq!(searched.cwd, "/huge");
    assert_eq!(searched.search_query.as_deref(), Some("NEEDLE_2499"));
    assert_eq!(searched.entries.len(), 1);
    assert_eq!(searched.entries[0].name, "needle_2499.pdf");
    assert_eq!(searched.entries[0].size, 21);
    assert!(!searched.truncated);

    // 6. Direct stat_entry locates a regular file without reading the huge directory
    let st = sftp::stat_entry(&session, "/huge/needle_2499.pdf")
        .await
        .unwrap();
    assert_eq!(st.name, "needle_2499.pdf");
    assert_eq!(st.path, "/huge/needle_2499.pdf");
    assert!(!st.is_dir);
    assert_eq!(st.size, 21);

    // 7. Direct stat_entry detects directories too
    let dir_st = sftp::stat_entry(&session, "/huge").await.unwrap();
    assert!(dir_st.is_dir);
    assert_eq!(dir_st.path, "/huge");

    session.disconnect().await.unwrap();
    srv.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn exec_captures_post_eof_exit_status_and_registry_auto_cleans_exited_sessions() {
    let tmp = make_temp_dir("eof-exit-cleanup");
    let known_hosts = tmp.join("known_hosts");

    let srv = start_test_server(
        "127.0.0.1:0",
        TestServerConfig {
            username: "alice".into(),
            password: Some("pw123".into()),
            authorized_keys: vec![],
            sftp_root: tmp.join("sftp"),
            host_key: None,
        },
    )
    .await
    .unwrap();

    // 1. Corrupt known_hosts entry for this host:port must fail closed even with TrustAndSave!
    let corrupt_kh = tmp.join("corrupt_known_hosts");
    std::fs::write(
        &corrupt_kh,
        format!("[127.0.0.1]:{} ssh-ed25519 !!!CORRUPT!!!\n", srv.addr.port()),
    )
    .unwrap();
    let corrupt_req = ConnectRequest {
        hostname: "127.0.0.1".into(),
        port: srv.addr.port(),
        username: "alice".into(),
        auth_kind: "password".into(),
        password: Some("pw123".into()),
        host_key_policy: HostKeyPolicy::TrustAndSave,
        known_hosts_path: Some(corrupt_kh),
        ..Default::default()
    };
    let corrupt_err = match ConnectedSshSession::connect(&corrupt_req).await {
        Ok(_) => panic!("corrupt known_hosts MUST fail closed even with TrustAndSave"),
        Err(e) => e,
    };
    assert!(
        matches!(corrupt_err, BastionError::Ssh(_)),
        "expected fail-closed Ssh error, got {corrupt_err:?}"
    );

    // 2. Wrong expected_host_key_fingerprint triggers HostKeyMismatch (blocks TOCTOU MITM swap)
    let bad_fp_req = ConnectRequest {
        hostname: "127.0.0.1".into(),
        port: srv.addr.port(),
        username: "alice".into(),
        auth_kind: "password".into(),
        password: Some("pw123".into()),
        host_key_policy: HostKeyPolicy::TrustAndSave,
        expected_host_key_fingerprint: Some("SHA256:definitely-not-the-real-key".into()),
        known_hosts_path: Some(known_hosts.clone()),
        ..Default::default()
    };
    let bad_fp_err = match ConnectedSshSession::connect(&bad_fp_req).await {
        Ok(_) => panic!("mismatched expected_host_key_fingerprint MUST fail"),
        Err(e) => e,
    };
    assert!(matches!(bad_fp_err, BastionError::HostKeyMismatch { .. }));

    // 3. Matching expected_host_key_fingerprint succeeds and saves to known_hosts
    let pinned_req = ConnectRequest {
        hostname: "127.0.0.1".into(),
        port: srv.addr.port(),
        username: "alice".into(),
        auth_kind: "password".into(),
        password: Some("pw123".into()),
        host_key_policy: HostKeyPolicy::TrustAndSave,
        expected_host_key_fingerprint: Some(srv.host_fingerprint.clone()),
        known_hosts_path: Some(known_hosts.clone()),
        ..Default::default()
    };
    let session = Arc::new(ConnectedSshSession::connect(&pinned_req).await.unwrap());

    // 4. Test server emits EOF BEFORE ExitStatus (RFC 4254 §6.10): exec_command MUST capture non-zero exit codes!
    let (code_false, _, _) = session.exec_command("false", 5).await.unwrap();
    assert_eq!(code_false, 1, "exec_command must capture exit status 1 after EOF");
    let (code_42, _, _) = session.exec_command("exit-code 42", 5).await.unwrap();
    assert_eq!(code_42, 42, "exec_command must capture exit status 42 after EOF");

    // 5. Concurrent TunnelManager::start_tunnel with identical spec ID allows only 1 winner,
    //    and live byte counters update while the TCP connection is STILL open.
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo_listener.local_addr().unwrap().port();
    let echo_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = echo_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let _ = sock.write_all(&buf[..n]).await;
                }
            });
        }
    });

    let tunnels = Arc::new(TunnelManager::new());
    let spec = TunnelSpec {
        id: "dup-tun-id".into(),
        name: "Live Counter Tunnel".into(),
        host_id: "h".into(),
        kind: "local".into(),
        bind_host: "127.0.0.1".into(),
        bind_port: 0,
        target_host: "127.0.0.1".into(),
        target_port: echo_port,
        auto_start: false,
    };
    let (r1, r2) = tokio::join!(
        tunnels.start_tunnel("s1".into(), Arc::clone(&session), spec.clone()),
        tunnels.start_tunnel("s1".into(), Arc::clone(&session), spec),
    );
    let active = match (r1, r2) {
        (Ok(a), Err(_)) | (Err(_), Ok(a)) => a,
        other => panic!("expected exactly 1 winner for duplicate tunnel ID, got {other:?}"),
    };

    let mut live_sock = TcpStream::connect(("127.0.0.1", active.bind_port))
        .await
        .unwrap();
    live_sock.write_all(b"live-bytes-12345").await.unwrap();
    let mut back = [0u8; 16];
    live_sock.read_exact(&mut back).await.unwrap();
    assert_eq!(&back, b"live-bytes-12345");
    // Check live counters WHILE `live_sock` is still open!
    let stats = tunnels.list_active().await;
    assert_eq!(stats.len(), 1);
    assert_eq!(stats[0].active_connections, 1);
    assert!(stats[0].bytes_up >= 16, "bytes_up should update live, got {}", stats[0].bytes_up);
    assert!(
        stats[0].bytes_down >= 16,
        "bytes_down should update live, got {}",
        stats[0].bytes_down
    );
    drop(live_sock);
    tunnels.stop_all().await;
    session.disconnect().await.unwrap();

    // 6. SshSessionRegistry auto-removes exited shell sessions and stops their tunnels
    let registry = SshSessionRegistry::new();
    let (out_tx, _out_rx) = mpsc::unbounded_channel();
    let (exit_tx, mut exit_rx) = mpsc::unbounded_channel();
    let reg_req = ConnectRequest {
        hostname: "127.0.0.1".into(),
        port: srv.addr.port(),
        username: "alice".into(),
        auth_kind: "password".into(),
        password: Some("pw123".into()),
        host_key_policy: HostKeyPolicy::Strict,
        known_hosts_path: Some(known_hosts.clone()),
        ..Default::default()
    };
    let summary = registry
        .connect_with_shell(reg_req, out_tx, exit_tx)
        .await
        .unwrap();
    let managed = registry.get(&summary.session_id).await.unwrap();
    registry
        .tunnels
        .start_tunnel(
            summary.session_id.clone(),
            Arc::clone(&managed.session),
            TunnelSpec {
                id: "auto-clean-tun".into(),
                name: "Auto Clean".into(),
                host_id: "h".into(),
                kind: "local".into(),
                bind_host: "127.0.0.1".into(),
                bind_port: 0,
                target_host: "127.0.0.1".into(),
                target_port: echo_port,
                auto_start: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(registry.list().await.len(), 1);
    assert_eq!(registry.tunnels.list_active().await.len(), 1);

    registry.write(&summary.session_id, b"exit\r").await.unwrap();
    let exit_evt = tokio::time::timeout(Duration::from_secs(3), exit_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(
        exit_evt.reason.contains("code 0"),
        "expected post-EOF exit code 0 in reason, got {:?}",
        exit_evt.reason
    );
    assert!(
        registry.list().await.is_empty(),
        "exited session must be auto-removed from SshSessionRegistry"
    );
    assert!(
        registry.tunnels.list_active().await.is_empty(),
        "tunnels for exited session must be auto-stopped"
    );

    echo_task.abort();
    srv.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn proxy_jump_never_blindly_trusts_unknown_jump_or_target_hops() {
    let tmp = make_temp_dir("proxy-jump-trust");
    let known_hosts = tmp.join("known_hosts");

    let client_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let client_key_path = tmp.join("id_jump");
    client_key
        .write_openssh_file(&client_key_path, LineEnding::LF)
        .unwrap();

    let jump_srv = start_test_server(
        "127.0.0.1:0",
        TestServerConfig {
            username: "ops".into(),
            password: None,
            authorized_keys: vec![client_key.public_key().clone()],
            sftp_root: tmp.join("jump_sftp"),
            host_key: None,
        },
    )
    .await
    .unwrap();
    let target_srv = start_test_server(
        "127.0.0.1:0",
        TestServerConfig {
            username: "ops".into(),
            password: Some("target-pw".into()),
            authorized_keys: vec![],
            sftp_root: tmp.join("target_sftp"),
            host_key: None,
        },
    )
    .await
    .unwrap();

    // 1. Blanket TrustAndSave on target MUST keep jump hop Strict and reject unknown jump key!
    let blanket_req = ConnectRequest {
        hostname: "127.0.0.1".into(),
        port: target_srv.addr.port(),
        username: "ops".into(),
        auth_kind: "password".into(),
        password: Some("target-pw".into()),
        proxy_jump: Some(format!("ops@127.0.0.1:{}", jump_srv.addr.port())),
        host_key_policy: HostKeyPolicy::TrustAndSave,
        known_hosts_path: Some(known_hosts.clone()),
        ..Default::default()
    };
    let jump_err = match ConnectedSshSession::connect(&blanket_req).await {
        Ok(_) => panic!("blanket TrustAndSave MUST NOT blindly trust unknown ProxyJump hop"),
        Err(e) => e,
    };
    match jump_err {
        BastionError::HostKeyUnknown {
            port, fingerprint, ..
        } => {
            assert_eq!(port, jump_srv.addr.port());
            assert_eq!(fingerprint, jump_srv.host_fingerprint);
        }
        other => panic!("expected HostKeyUnknown for jump hop, got {other:?}"),
    }

    // 2. Explicitly approving ONLY the jump hop (via expected_host_key_host/port/fingerprint)
    //    must trust the jump hop (note: auth will fail if key not in vault/agent, so pre-learn
    //    via jump_srv key auth by trusting jump hop with identity via vault-free direct check):
    //    Even simpler: start jump_srv accepting passwordless key in temp HOME? No, test_server
    //    rejects auth AFTER host key check, so let's verify jump key WAS learned and target is
    //    still rejected when jump succeeds! Let's use a password-less `none`? test_server doesn't
    //    enable `none`, so let's connect directly to jump_srv first with pinned fingerprint to save
    //    it, OR verify jump_srv's key is saved when explicitly approving jump hop.
    let approve_jump_req = ConnectRequest {
        hostname: "127.0.0.1".into(),
        port: jump_srv.addr.port(),
        username: "ops".into(),
        auth_kind: "key".into(),
        identity_file: Some(client_key_path.to_string_lossy().into_owned()),
        host_key_policy: HostKeyPolicy::TrustAndSave,
        expected_host_key_fingerprint: Some(jump_srv.host_fingerprint.clone()),
        expected_host_key_host: Some("127.0.0.1".into()),
        expected_host_key_port: Some(jump_srv.addr.port()),
        known_hosts_path: Some(known_hosts.clone()),
        ..Default::default()
    };
    let direct_jump = ConnectedSshSession::connect(&approve_jump_req)
        .await
        .unwrap();
    direct_jump.disconnect().await.unwrap();

    // 3. Even with jump hop explicitly bound in `expected_host_key_host`, target hop remains Strict
    //    and MUST NOT be blindly trusted!
    let target_check_req = ConnectRequest {
        hostname: "127.0.0.1".into(),
        port: target_srv.addr.port(),
        username: "ops".into(),
        auth_kind: "password".into(),
        password: Some("target-pw".into()),
        host_key_policy: HostKeyPolicy::TrustAndSave,
        expected_host_key_fingerprint: Some(jump_srv.host_fingerprint.clone()),
        expected_host_key_host: Some("127.0.0.1".into()),
        expected_host_key_port: Some(jump_srv.addr.port()),
        known_hosts_path: Some(known_hosts.clone()),
        ..Default::default()
    };
    let target_err = match ConnectedSshSession::connect(&target_check_req).await {
        Ok(_) => panic!("approval bound to jump port MUST NOT blindly trust target port"),
        Err(e) => e,
    };
    match target_err {
        BastionError::HostKeyUnknown {
            port, fingerprint, ..
        } => {
            assert_eq!(port, target_srv.addr.port());
            assert_eq!(fingerprint, target_srv.host_fingerprint);
        }
        other => panic!("expected HostKeyUnknown for target hop, got {other:?}"),
    }

    jump_srv.shutdown().await;
    target_srv.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn sftp_single_channel_pipelined_atomic_download_cancel_and_symlink_dirs() {
    let tmp = make_temp_dir("sftp-pipeline");
    let sftp_root = tmp.join("remote_root");
    let known_hosts = tmp.join("known_hosts");
    std::fs::create_dir_all(sftp_root.join("real_target_dir")).unwrap();

    #[cfg(unix)]
    std::os::unix::fs::symlink(
        sftp_root.join("real_target_dir"),
        sftp_root.join("link_to_dir"),
    )
    .unwrap();

    let srv = start_test_server(
        "127.0.0.1:0",
        TestServerConfig {
            username: "alice".into(),
            password: Some("pipe-pass".into()),
            authorized_keys: vec![],
            sftp_root: sftp_root.clone(),
            host_key: None,
        },
    )
    .await
    .unwrap();

    let req = ConnectRequest {
        hostname: "127.0.0.1".into(),
        port: srv.addr.port(),
        username: "alice".into(),
        auth_kind: "password".into(),
        password: Some("pipe-pass".into()),
        host_key_policy: HostKeyPolicy::TrustAndSave,
        known_hosts_path: Some(known_hosts),
        ..Default::default()
    };
    let session = Arc::new(ConnectedSshSession::connect(&req).await.unwrap());

    // 1. Both get_or_open_sftp() and get_or_open_raw_sftp() MUST share the exact same RawSftpSession.
    let sftp_client = session.get_or_open_sftp().await.unwrap();
    let raw_sftp = session.get_or_open_raw_sftp().await.unwrap();
    assert!(
        Arc::ptr_eq(sftp_client.raw(), &raw_sftp),
        "SftpClient and RawSftpSession must consolidate onto one channel"
    );

    // SftpClient::write works over the shared channel
    sftp_client
        .write("/via_client.txt", b"hello-shared-channel")
        .await
        .unwrap();
    assert_eq!(
        sftp::read_text_file(&session, "/via_client.txt", 1024)
            .await
            .unwrap(),
        "hello-shared-channel"
    );

    // 2. Multi-MB pipelined upload + download roundtrip (2.5 MB exercises full 16-packet window)
    let big_src = tmp.join("multi_mb.bin");
    let big_len = 2_621_440usize; // 2.5 MiB
    let big_payload: Vec<u8> = (0..big_len)
        .map(|i| ((i.wrapping_mul(131) ^ (i >> 7)) & 0xff) as u8)
        .collect();
    std::fs::write(&big_src, &big_payload).unwrap();

    let mut up_last = 0u64;
    let mut up_done = false;
    let uploaded = sftp::upload_file(&session, &big_src, "/multi_mb.bin", "up-pipe".into(), |p| {
        assert!(p.transferred_bytes >= up_last);
        up_last = p.transferred_bytes;
        if p.done {
            up_done = true;
            assert_eq!(p.transferred_bytes, big_len as u64);
        }
    })
    .await
    .unwrap();
    assert_eq!(uploaded, big_len as u64);
    assert!(up_done);

    let big_dst = tmp.join("multi_mb_down.bin");
    let mut down_last = 0u64;
    let mut down_done = false;
    let downloaded =
        sftp::download_file(&session, "/multi_mb.bin", &big_dst, "down-pipe".into(), |p| {
            assert!(p.transferred_bytes >= down_last);
            down_last = p.transferred_bytes;
            if p.done {
                down_done = true;
                assert_eq!(p.transferred_bytes, big_len as u64);
            }
        })
        .await
        .unwrap();
    assert_eq!(downloaded, big_len as u64);
    assert!(down_done);
    assert_eq!(std::fs::read(&big_dst).unwrap(), big_payload);

    // 3. Zero-byte file upload & download roundtrip
    let empty_src = tmp.join("empty.bin");
    std::fs::write(&empty_src, b"").unwrap();
    assert_eq!(
        sftp::upload_file(&session, &empty_src, "/empty.bin", "up-0".into(), |_| {})
            .await
            .unwrap(),
        0
    );
    let empty_dst = tmp.join("empty_out.bin");
    assert_eq!(
        sftp::download_file(&session, "/empty.bin", &empty_dst, "down-0".into(), |_| {})
            .await
            .unwrap(),
        0
    );
    assert!(std::fs::read(&empty_dst).unwrap().is_empty());

    // 4. Cancelled download leaves pre-existing target file intact and leaves zero `.part` files
    let protected_dst = tmp.join("protected.bin");
    std::fs::write(&protected_dst, b"ORIGINAL_UNCORRUPTED_DATA").unwrap();
    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(true);
    let _ = cancel_tx;
    let cancel_err = sftp::download_file_cancellable(
        &session,
        "/multi_mb.bin",
        &protected_dst,
        "down-cancel".into(),
        Some(cancel_rx),
        |_| {},
    )
    .await
    .unwrap_err();
    assert!(cancel_err.to_string().contains("取消"));
    assert_eq!(
        std::fs::read(&protected_dst).unwrap(),
        b"ORIGINAL_UNCORRUPTED_DATA"
    );
    let leftover_parts: Vec<_> = std::fs::read_dir(&tmp)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".part"))
        .collect();
    assert!(
        leftover_parts.is_empty(),
        "cancelled download must not leave .part files: {leftover_parts:?}"
    );

    // 5. Symlinked directory resolves `is_dir = true` consistently in `list_dir`
    #[cfg(unix)]
    {
        let listing = sftp::list_dir(&session, "/").await.unwrap();
        let sym = listing
            .entries
            .iter()
            .find(|e| e.name == "link_to_dir")
            .expect("link_to_dir should appear in listing");
        assert!(sym.is_symlink, "expected is_symlink=true");
        assert!(sym.is_dir, "symlinked directory must resolve is_dir=true in list_dir");
        assert!(sym.permissions_text.starts_with('l'));
    }

    // 6. Reverse tunnel (-R) end-to-end against loopback-only test_server tcpip_forward
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo_listener.local_addr().unwrap().port();
    let echo_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = echo_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let _ = sock.write_all(&buf[..n]).await;
                }
            });
        }
    });

    let tunnels = TunnelManager::new();
    let active_rev = tunnels
        .start_tunnel(
            "rev-sess".into(),
            Arc::clone(&session),
            TunnelSpec {
                id: "t-rev".into(),
                name: "Reverse Echo".into(),
                host_id: "h1".into(),
                kind: "remote".into(),
                bind_host: "127.0.0.1".into(),
                bind_port: 0,
                target_host: "127.0.0.1".into(),
                target_port: echo_port,
                auto_start: false,
            },
        )
        .await
        .unwrap();
    assert!(active_rev.bind_port > 0);

    let mut rc = TcpStream::connect(("127.0.0.1", active_rev.bind_port))
        .await
        .unwrap();
    rc.write_all(b"hello-reverse-tunnel").await.unwrap();
    let mut rev_reply = [0u8; 20];
    rc.read_exact(&mut rev_reply).await.unwrap();
    assert_eq!(&rev_reply, b"hello-reverse-tunnel");
    drop(rc);

    tunnels.stop_all().await;
    echo_task.abort();
    session.disconnect().await.unwrap();
    srv.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn sftp_wire_dircursor_symlinks_atomic_write_striping_and_batch() {
    let tmp = make_temp_dir("sftp-wire");
    let sftp_root = tmp.join("remote_root");
    std::fs::create_dir_all(sftp_root.join("real_dir")).unwrap();
    std::fs::write(sftp_root.join("target_cfg.conf"), b"initial=1\n").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::os::unix::fs::symlink("real_dir", sftp_root.join("link_to_dir")).unwrap();
        std::os::unix::fs::symlink("target_cfg.conf", sftp_root.join("link_to_file")).unwrap();
        let secret_path = sftp_root.join("secret.cfg");
        std::fs::write(&secret_path, b"token=old\n").unwrap();
        std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    // Create 550 entries in `/many` to test `DirCursor` `list_dir_page` O(N) pagination
    let many_dir = sftp_root.join("many");
    std::fs::create_dir_all(&many_dir).unwrap();
    for idx in 0..550usize {
        std::fs::write(
            many_dir.join(format!("item_{idx:04}.txt")),
            format!("v{idx}"),
        )
        .unwrap();
    }

    let srv = start_test_server(
        "127.0.0.1:0",
        TestServerConfig {
            username: "alice".into(),
            password: Some("wire-pass".into()),
            authorized_keys: vec![],
            sftp_root: sftp_root.clone(),
            host_key: None,
        },
    )
    .await
    .unwrap();

    // Use `HostKeyPolicy::AcceptOnce` to also prove secondary bulk session pins verified host key!
    let req = ConnectRequest {
        hostname: "127.0.0.1".into(),
        port: srv.addr.port(),
        username: "alice".into(),
        auth_kind: "password".into(),
        password: Some("wire-pass".into()),
        host_key_policy: HostKeyPolicy::AcceptOnce,
        known_hosts_path: Some(tmp.join("known_hosts_unused")),
        ..Default::default()
    };
    let session = Arc::new(ConnectedSshSession::connect(&req).await.unwrap());
    session.spawn_prewarm_sftp();

    // 1. `stat_entry` preserves `is_symlink == true` and resolves target `is_dir`
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let link_dir = sftp::stat_entry(&session, "/link_to_dir").await.unwrap();
        assert_eq!(link_dir.name, "link_to_dir");
        assert!(link_dir.is_symlink, "stat_entry must preserve is_symlink=true");
        assert!(link_dir.is_dir, "symlink to dir must report is_dir=true");
        assert!(link_dir.permissions_text.starts_with('l'));

        let link_file = sftp::stat_entry(&session, "/link_to_file").await.unwrap();
        assert_eq!(link_file.name, "link_to_file");
        assert!(link_file.is_symlink, "stat_entry must preserve is_symlink=true");
        assert!(!link_file.is_dir, "symlink to file must report is_dir=false");

        // 2. `write_text_file` preserves `0600` mode across atomic posix-rename AND preserves symlinks
        sftp::write_text_file(&session, "/secret.cfg", "token=rotated\n")
            .await
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(sftp_root.join("secret.cfg")).unwrap(),
            "token=rotated\n"
        );
        let secret_mode = std::fs::metadata(sftp_root.join("secret.cfg"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            secret_mode, 0o600,
            "atomic write_text_file must preserve 0600 permissions"
        );

        sftp::write_text_file(&session, "/link_to_file", "initial=2\n")
            .await
            .unwrap();
        assert!(
            std::fs::symlink_metadata(sftp_root.join("link_to_file"))
                .unwrap()
                .file_type()
                .is_symlink(),
            "write_text_file must not clobber symlinks"
        );
        assert_eq!(
            std::fs::read_to_string(sftp_root.join("target_cfg.conf")).unwrap(),
            "initial=2\n"
        );
    }

    // 3. `read_text_bytes_with_hint` multi-chunk pipelined read + UTF-8 check
    let large_utf8 = "Bastion-UTF8-Line-测试-🚀\n".repeat(12_000); // ~336 KiB
    std::fs::write(sftp_root.join("large_note.txt"), large_utf8.as_bytes()).unwrap();
    let hinted = sftp::read_text_bytes_with_hint(
        &session,
        "/large_note.txt",
        2 * 1024 * 1024,
        Some(large_utf8.len() as u64),
    )
    .await
    .unwrap();
    assert_eq!(hinted, large_utf8.as_bytes());
    let unhinted =
        sftp::read_text_bytes_with_hint(&session, "/large_note.txt", 2 * 1024 * 1024, None)
            .await
            .unwrap();
    assert_eq!(unhinted, large_utf8.as_bytes());

    std::fs::write(sftp_root.join("bad_utf8.bin"), [0xff, 0xfe, 0xfd, 0x00]).unwrap();
    let utf8_err = sftp::read_text_bytes_with_hint(&session, "/bad_utf8.bin", 1024, Some(4))
        .await
        .unwrap_err();
    assert!(matches!(utf8_err, BastionError::InvalidInput(_)));
    assert!(utf8_err.to_string().contains("二进制"));

    // 4. `list_dir_page` (`DirCursor`) paginates all 550 items without restarting from offset 0
    let p1 = sftp::list_dir_page(&session, "/many", None, 200)
        .await
        .unwrap();
    assert_eq!(p1.entries.len(), 200);
    assert!(p1.has_more);
    assert!(p1.cursor_id.is_some());

    let p2 = sftp::list_dir_page(&session, "/many", p1.cursor_id.as_deref(), 200)
        .await
        .unwrap();
    assert_eq!(p2.entries.len(), 200);
    assert!(p2.has_more);
    assert!(p2.cursor_id.is_some());

    let p3 = sftp::list_dir_page(&session, "/many", p2.cursor_id.as_deref(), 200)
        .await
        .unwrap();
    assert_eq!(p3.entries.len(), 150);
    assert!(!p3.has_more);
    assert!(p3.cursor_id.is_none());

    let mut seen_names = std::collections::BTreeSet::new();
    for e in p1
        .entries
        .into_iter()
        .chain(p2.entries.into_iter())
        .chain(p3.entries.into_iter())
    {
        seen_names.insert(e.name);
    }
    assert_eq!(seen_names.len(), 550);

    // 5. >= 4 MiB upload exercises 4-channel `pwrite` striping + secondary bulk session
    let striped_len: usize = 5 * 1024 * 1024 + 17_777; // ~5.01 MiB unaligned size
    let striped_data: Vec<u8> = (0..striped_len)
        .map(|i| ((i.wrapping_mul(73) ^ (i >> 9) ^ (i >> 17)) & 0xff) as u8)
        .collect();
    let striped_src = tmp.join("striped_5m.bin");
    std::fs::write(&striped_src, &striped_data).unwrap();

    let up_n = sftp::upload_file(
        &session,
        &striped_src,
        "/striped_5m.bin",
        "up-striped".into(),
        |_| {},
    )
    .await
    .unwrap();
    assert_eq!(up_n, striped_len as u64);
    assert_eq!(
        std::fs::read(sftp_root.join("striped_5m.bin")).unwrap(),
        striped_data
    );

    let striped_dst = tmp.join("striped_5m_down.bin");
    let down_n = sftp::download_file(
        &session,
        "/striped_5m.bin",
        &striped_dst,
        "down-striped".into(),
        |_| {},
    )
    .await
    .unwrap();
    assert_eq!(down_n, striped_len as u64);
    assert_eq!(std::fs::read(&striped_dst).unwrap(), striped_data);

    // 6. `transfer_batch` recursive directory upload & download roundtrip
    let local_tree = tmp.join("project_tree");
    std::fs::create_dir_all(local_tree.join("src/nested")).unwrap();
    std::fs::create_dir_all(local_tree.join("assets")).unwrap();
    let mut expected_bytes = 0u64;
    for idx in 0..25usize {
        let sub = if idx % 3 == 0 {
            local_tree.join("src/nested")
        } else if idx % 2 == 0 {
            local_tree.join("assets")
        } else {
            local_tree.clone()
        };
        let body = format!("batch-file-{idx:02}-payload-{}\n", "x".repeat(idx * 37));
        expected_bytes += body.len() as u64;
        std::fs::write(sub.join(format!("f_{idx:02}.txt")), body).unwrap();
    }

    let up_batch = sftp::transfer_batch(
        &session,
        sftp::SftpBatchDirection::Upload,
        vec![sftp::SftpBatchItem {
            local_path: local_tree.clone(),
            remote_path: "/uploaded_tree".into(),
        }],
        "batch-up".into(),
        |_| {},
    )
    .await
    .unwrap();
    assert_eq!(up_batch.files_transferred, 25);
    assert!(up_batch.dirs_created >= 3);
    assert_eq!(up_batch.bytes_transferred, expected_bytes);
    assert_eq!(up_batch.entries.len(), 1);
    assert_eq!(up_batch.entries[0].path, "/uploaded_tree");

    let down_tree = tmp.join("downloaded_tree");
    let down_batch = sftp::transfer_batch(
        &session,
        sftp::SftpBatchDirection::Download,
        &[sftp::SftpBatchItem {
            local_path: down_tree.clone(),
            remote_path: "/uploaded_tree".into(),
        }],
        "batch-down".into(),
        |_| {},
    )
    .await
    .unwrap();
    assert_eq!(down_batch.files_transferred, 25);
    assert_eq!(down_batch.bytes_transferred, expected_bytes);
    assert_eq!(
        std::fs::read_to_string(down_tree.join("src/nested/f_03.txt")).unwrap(),
        std::fs::read_to_string(local_tree.join("src/nested/f_03.txt")).unwrap()
    );

    session.disconnect().await.unwrap();
    srv.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}
