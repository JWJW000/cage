#[cfg(target_os = "macos")]
use super::macos_agent::{read_ready_fifo_nonblocking, MACOS_O_NONBLOCK};
use super::macos_agent::{parse_stream_ready_line, ParsedStreamReady};
use super::runtime::jitter_reconnect_backoff;
use super::*;
use crate::peer::identity::load_or_create_identity_at;
use crate::peer::protocol::client_handshake;
use crate::ssh::ConnectHooks;
use std::path::Path;
use std::sync::atomic::Ordering;

fn make_isolated_manager(
    name: &str,
    host_enabled: bool,
) -> (Arc<PeerHostManager>, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("bastion-host-test-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("peer_identity.json");
    let mut id = load_or_create_identity_at(&path).unwrap();
    id.device_name = name.into();
    id.host_enabled = host_enabled;
    id.allow_approval = true;
    save_identity_at(&path, &id).unwrap();
    (
        Arc::new(PeerHostManager::new_isolated_for_test(id, path)),
        dir,
    )
}

#[test]
fn parses_codesign_identities_preferring_developer_id_then_local_signer() {
    let local_only = r#"
  1) 0123456789ABCDEF0123456789ABCDEF01234567 "Apple Development: someone@example.com"
  2) AABBCCDDEEFF00112233445566778899AABBCCDD "BastionStream Local Signer"
     2 valid identities found
"#;
    assert_eq!(
        parse_codesign_identities(local_only),
        Some((
            "AABBCCDDEEFF00112233445566778899AABBCCDD".to_string(),
            "BastionStream Local Signer".to_string()
        ))
    );

    let with_dev_id = r#"
  1) AABBCCDDEEFF00112233445566778899AABBCCDD "BastionStream Local Signer"
  2) 1111222233334444555566667777888899990000 "Developer ID Application: Bastion Labs (ABCDE12345)"
     2 valid identities found
"#;
    assert_eq!(
        parse_codesign_identities(with_dev_id),
        Some((
            "1111222233334444555566667777888899990000".to_string(),
            "Developer ID Application: Bastion Labs (ABCDE12345)".to_string()
        ))
    );

    assert_eq!(
        parse_codesign_identities("     0 valid identities found\n"),
        None
    );
}

#[test]
fn formats_security_import_stdin_without_argv_password_or_security_trust() {
    let p12 = Path::new("/tmp/bastion-signer-test/signer.p12");
    let kc = Path::new("/Users/demo/Library/Keychains/login.keychain-db");
    let pass = "0123456789abcdef0123456789abcdef01234567";
    let cmd = format_security_import_stdin(p12, kc, pass).unwrap();
    assert_eq!(
        cmd,
        "import \"/tmp/bastion-signer-test/signer.p12\" -k \"/Users/demo/Library/Keychains/login.keychain-db\" -f pkcs12 -P \"0123456789abcdef0123456789abcdef01234567\" -T /usr/bin/codesign\n"
    );
    assert!(!cmd.contains("/usr/bin/security"));

    assert!(format_security_import_stdin(p12, kc, "bad\"pass").is_err());
    assert!(format_security_import_stdin(p12, kc, "bad\npass").is_err());
    assert!(format_security_import_stdin(Path::new("/tmp/a\"b.p12"), kc, pass).is_err());
}

#[test]
fn parses_stream_ready_line_including_agent_pid_and_errors() {
    let ok = parse_stream_ready_line("READY 43210 1920 1080 2560 1600 8421").unwrap();
    assert_eq!(
        ok,
        ParsedStreamReady {
            port: 43210,
            enc_w: 1920,
            enc_h: 1080,
            agent_pid: Some(8421),
        }
    );

    let no_pid = parse_stream_ready_line("READY 43210 1920 1080").unwrap();
    assert_eq!(no_pid.agent_pid, None);

    assert!(parse_stream_ready_line("ERR_SOCKET:BIND_FAILED").is_err());
    assert!(parse_stream_ready_line("READY 0 1920 1080").is_err());
    assert!(parse_stream_ready_line("GARBAGE").is_err());
}

#[test]
fn jitter_reconnect_backoff_stays_within_25_percent() {
    let base = Duration::from_secs(4);
    for _ in 0..32 {
        let d = jitter_reconnect_backoff(base);
        assert!(d >= Duration::from_millis(3000) && d <= Duration::from_millis(5000));
    }
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn nonblocking_ready_fifo_times_out_cleanly_and_reads_async_writer() {
    use std::os::unix::fs::OpenOptionsExt as _;

    let dir = std::env::temp_dir().join(format!("bastion-fifo-test-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let fifo = dir.join("ready.fifo");
    let st = std::process::Command::new("mkfifo")
        .args(["-m", "600", fifo.to_string_lossy().as_ref()])
        .status()
        .unwrap();
    assert!(st.success());

    let f1 = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(MACOS_O_NONBLOCK)
        .open(&fifo)
        .unwrap();
    let start = Instant::now();
    let res = read_ready_fifo_nonblocking(f1, Duration::from_millis(120)).await;
    assert!(res.is_err());
    assert!(start.elapsed() < Duration::from_secs(2));

    let f2 = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(MACOS_O_NONBLOCK)
        .open(&fifo)
        .unwrap();
    let fifo_w = fifo.clone();
    let writer = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let _ = std::fs::write(&fifo_w, "READY 51234 1920 1080 2560 1600 42424\n");
    });
    let got = read_ready_fifo_nonblocking(f2, Duration::from_secs(2))
        .await
        .unwrap();
    writer.await.unwrap();
    let parsed = parse_stream_ready_line(got.trim()).unwrap();
    assert_eq!(parsed.port, 51234);
    assert_eq!(parsed.agent_pid, Some(42424));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn peer_host_manager_approval_reject_lifecycle_and_host_enabled_guards() {
    let (mgr, host_dir) = make_isolated_manager("Studio Host", false);
    let ctrl_dir =
        std::env::temp_dir().join(format!("bastion-ctrl-test-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&ctrl_dir).unwrap();
    let mut controller = load_or_create_identity_at(&ctrl_dir.join("ctrl.json")).unwrap();
    controller.device_name = "MacBook Controller".into();

    let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel::<IncomingApprovalEvent>();
    mgr.set_event_callback(Arc::new(move |ev| {
        if let PeerHostEvent::IncomingApproval(req) = ev {
            let _ = ev_tx.send(req);
        }
    }))
    .await;

    // 1. host_enabled == false blocks handshake immediately before emitting approval
    let (mut c1, mut s1) = tokio::io::duplex(16 * 1024);
    let mgr1 = Arc::clone(&mgr);
    let h1 = tokio::spawn(async move {
        mgr1.negotiate_incoming_handshake(&mut s1, "局域网直连")
            .await
    });
    let ctrl1 = client_handshake(
        &mut c1,
        &controller,
        None,
        None,
        false,
        1920,
        1080,
        60,
        8_000_000,
        None,
        &ConnectHooks::default(),
    )
    .await;
    assert!(ctrl1.is_err());
    assert!(h1.await.unwrap().is_none());
    assert!(ev_rx.try_recv().is_err());

    // Enable host_enabled
    mgr.identity.write().await.host_enabled = true;
    mgr.bump_identity_generation();

    // 2. Interactive reject lifecycle
    let (mut c2, mut s2) = tokio::io::duplex(16 * 1024);
    let mgr2 = Arc::clone(&mgr);
    let h2 = tokio::spawn(async move {
        mgr2.negotiate_incoming_handshake(&mut s2, "局域网直连")
            .await
    });
    let ctrl_ref = controller.clone();
    let c2_task = tokio::spawn(async move {
        client_handshake(
            &mut c2,
            &ctrl_ref,
            None,
            None,
            false,
            1920,
            1080,
            60,
            8_000_000,
            None,
            &ConnectHooks::default(),
        )
        .await
    });
    let req2 = tokio::time::timeout(Duration::from_secs(2), ev_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(req2.controller_device_id, controller.device_id);
    assert!(mgr.respond_approval(&req2.request_id, false, false).await);
    // Second response to same request_id returns false
    assert!(!mgr.respond_approval(&req2.request_id, true, false).await);
    assert!(h2.await.unwrap().is_none());
    let c2_err = c2_task.await.unwrap().unwrap_err();
    assert!(matches!(c2_err, BastionError::AuthFailed(_)));

    // 3. Interactive allow lifecycle produces matching session keys and remember_device=true
    let (mut c3, mut s3) = tokio::io::duplex(16 * 1024);
    let mgr3 = Arc::clone(&mgr);
    let h3 = tokio::spawn(async move {
        let (sess, resp) = mgr3
            .negotiate_incoming_handshake(&mut s3, "局域网直连")
            .await
            .expect("approved handshake must return session");
        resp.send_approved(&mut s3, 1920, 1080).await.unwrap();
        sess
    });
    let ctrl_ref3 = controller.clone();
    let c3_task = tokio::spawn(async move {
        client_handshake(
            &mut c3,
            &ctrl_ref3,
            None,
            None,
            false,
            1920,
            1080,
            60,
            8_000_000,
            None,
            &ConnectHooks::default(),
        )
        .await
        .unwrap()
    });
    let req3 = tokio::time::timeout(Duration::from_secs(2), ev_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(mgr.respond_approval(&req3.request_id, true, true).await);
    let s3_out = h3.await.unwrap();
    let c3_out = c3_task.await.unwrap();
    assert_eq!(s3_out.session_key, c3_out.session_key);
    assert!(s3_out.remember_device);

    // 4. Toggling host_enabled = false MID-APPROVAL rejects even if user clicks Allow!
    let (mut c4, mut s4) = tokio::io::duplex(16 * 1024);
    let mgr4 = Arc::clone(&mgr);
    let h4 = tokio::spawn(async move {
        mgr4.negotiate_incoming_handshake(&mut s4, "局域网直连")
            .await
    });
    let ctrl_ref4 = controller.clone();
    let c4_task = tokio::spawn(async move {
        client_handshake(
            &mut c4,
            &ctrl_ref4,
            None,
            None,
            false,
            1920,
            1080,
            60,
            8_000_000,
            None,
            &ConnectHooks::default(),
        )
        .await
    });
    let req4 = tokio::time::timeout(Duration::from_secs(2), ev_rx.recv())
        .await
        .unwrap()
        .unwrap();
    mgr.identity.write().await.host_enabled = false;
    mgr.bump_identity_generation();
    assert!(mgr.respond_approval(&req4.request_id, true, false).await);
    assert!(h4.await.unwrap().is_none());
    let c4_err = c4_task.await.unwrap().unwrap_err();
    assert!(
        c4_err.to_string().contains("已关闭"),
        "expected host-disabled rejection, got: {c4_err}"
    );

    mgr.shutdown().await;
    let _ = std::fs::remove_dir_all(&host_dir);
    let _ = std::fs::remove_dir_all(&ctrl_dir);
}

#[tokio::test]
async fn sync_host_runtime_concurrency_and_generation_safety() {
    let (mgr, dir) = make_isolated_manager("Concurrency Host", true);

    // Fire 8 concurrent sync_host_runtime calls; sync_lock + runtime_generation must keep state coherent
    let mut handles = Vec::new();
    for _ in 0..8 {
        let m = Arc::clone(&mgr);
        handles.push(tokio::spawn(async move {
            m.sync_host_runtime().await;
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    assert_eq!(mgr.runtime_generation.load(Ordering::SeqCst), 8);
    assert_eq!(mgr.host_tasks.lock().await.len(), 1);
    let listen_port = mgr
        .current_lan_listen_port()
        .expect("enabled host must have exactly one bound TCP listener");
    assert!(tokio::net::TcpStream::connect(("127.0.0.1", listen_port))
        .await
        .is_ok());

    // Disabling host_enabled and syncing cleans up listener & tasks
    mgr.identity.write().await.host_enabled = false;
    mgr.bump_identity_generation();
    mgr.sync_host_runtime().await;
    assert_eq!(mgr.runtime_generation.load(Ordering::SeqCst), 9);
    assert!(mgr.host_tasks.lock().await.is_empty());
    assert!(mgr.current_lan_listen_port().is_none());

    mgr.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn peer_host_manager_drop_has_no_arc_self_cycles_and_stops_background_runtime() {
    let (mgr, dir) = make_isolated_manager("Drop Cycle Host", true);
    mgr.ensure_lan_discovery_loop_on_port(0).await;
    mgr.sync_host_runtime().await;

    let bound_port = mgr
        .current_lan_listen_port()
        .expect("enabled host must bind a local port");
    let weak = Arc::downgrade(&mgr);
    assert_eq!(weak.strong_count(), 1);

    // Dropping the sole external Arc must immediately drop PeerHostManager (proving zero Arc self-cycles!)
    drop(mgr);
    assert_eq!(
        weak.strong_count(),
        0,
        "background discovery thread and host tasks must hold Weak, never strong Arc"
    );

    // Listener task must exit promptly once shutdown watch fires on Drop
    let mut closed = false;
    for _ in 0..30 {
        if tokio::net::TcpStream::connect(("127.0.0.1", bound_port))
            .await
            .is_err()
        {
            closed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(closed, "bound TCP listener must close promptly on Drop");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn update_config_runs_pbkdf2_off_lock_and_status_caches_probes() {
    let (mgr, dir) = make_isolated_manager("OffLock Host", false);

    // Pre-populate status probe cache so status(false) avoids spawning subprocesses
    {
        let mut cache = mgr.status_probes.lock().await;
        let now = Instant::now();
        cache.has_relay_token = Some(CachedProbe {
            value: false,
            fetched_at: now,
        });
        cache.lan_addrs = Some(CachedProbe {
            value: vec!["192.168.1.9".into()],
            fetched_at: now,
        });
        cache.signer_identity = Some(CachedProbe {
            value: None,
            fetched_at: now,
        });
    }

    let st1 = mgr.status(false).await;
    assert_eq!(st1.lan_addrs, vec!["192.168.1.9"]);
    assert!(!st1.has_access_password);

    // Run update_config with a password while concurrently polling identity.read()
    let mgr_upd = Arc::clone(&mgr);
    let upd_task = tokio::spawn(async move {
        mgr_upd
            .update_config(PeerHostConfigUpdate {
                device_name: Some("Updated Host".into()),
                access_password: Some("super-secret-pw-2026".into()),
                ..Default::default()
            })
            .await
            .unwrap()
    });

    // Readers must never stall behind PBKDF2 (~50-150ms)
    for _ in 0..5 {
        let read_start = Instant::now();
        let _ = mgr.identity.read().await.device_id.clone();
        assert!(read_start.elapsed() < Duration::from_millis(50));
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let st2 = upd_task.await.unwrap();
    assert_eq!(st2.device_name, "Updated Host");
    assert!(st2.has_access_password);
    // Cached probe value was reused without respawning subprocesses
    assert_eq!(st2.lan_addrs, vec!["192.168.1.9"]);
    // Pubkey cache populated cleanly
    assert_eq!(st1.pubkey_b64, st2.pubkey_b64);
    assert_eq!(st1.fingerprint, st2.fingerprint);

    mgr.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}
