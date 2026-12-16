use super::client::{
    connect_relay_tcp, read_challenge_verified, relay_list_peers_with_pin,
    relay_logout_account_with_pin, run_relay_host_session_with_timeouts,
};
use super::crypto::{
    account_auth_transcript, compute_auth_proof, derive_account_auth_keys, open_relay_json,
    relay_challenge_sig_input, seal_relay_json,
};
use super::store::{
    load_or_create_relay_identity, AccountStore, RelayAccountUser, RelayDeviceSession,
};
use super::wire::{
    read_line_exact, write_json_line, AccountAuthPayload, BoundedLineReader, RelayClientMsg,
    RelayServerMsg,
};
use super::*;
use crate::BastionError;
use base64::Engine as _;
use chrono::Utc;
use ring::agreement::{EphemeralPrivateKey, X25519};
use ring::rand::SystemRandom;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, watch, Mutex};

#[tokio::test]
async fn relay_authenticates_lists_and_bridges_e2e_streams() {
    let token = "test-secret-relay-token-2026".to_string();
    let (ready_tx, ready_rx) = oneshot::channel();
    let tok_srv = token.clone();
    let srv = tokio::spawn(async move {
        let _ = run_relay_server("127.0.0.1:0", tok_srv, Some(ready_tx)).await;
    });
    let addr = ready_rx.await.unwrap().to_string();

    // Wrong token must be rejected
    let bad_auth = RelayAuth::SharedToken("bad-token".into());
    assert!(relay_list_peers(&addr, &bad_auth, "111222333").await.is_err());

    let auth = RelayAuth::SharedToken(token.clone());

    // Register a host
    let host_reg = RelayHostRegistration {
        device_id: "999888777".into(),
        device_name: "Mac mini".into(),
        pubkey_b64: "dGVzdC1wdWJrZXk=".into(),
        os: "macOS".into(),
        arch: "arm64".into(),
        lan_addrs: vec!["192.168.31.117:21118".into()],
        has_password: true,
        allow_approval: true,
        account_tag: None,
    };
    let (reg_tx, reg_rx) = oneshot::channel::<()>();
    let reg_tx = Arc::new(Mutex::new(Some(reg_tx)));
    let (in_tx, mut in_rx) = mpsc::unbounded_channel::<String>();

    let addr_h = addr.clone();
    let auth_h = auth.clone();
    let host_task = tokio::spawn(async move {
        let _ = run_relay_host_session(
            &addr_h,
            &auth_h,
            host_reg,
            move |ok, _| {
                if ok {
                    if let Ok(mut g) = reg_tx.try_lock() {
                        if let Some(tx) = g.take() {
                            let _ = tx.send(());
                        }
                    }
                }
            },
            move |st| {
                let _ = in_tx.send(st);
            },
        )
        .await;
    });
    reg_rx.await.unwrap();

    // Controller sees registered host in peer list
    let peers = relay_list_peers(&addr, &auth, "111222333").await.unwrap();
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].device_id, "999888777");
    assert_eq!(peers[0].lan_addrs, vec!["192.168.31.117:21118"]);

    // Controller opens bridged stream; Host accepts incoming token
    let addr_c = addr.clone();
    let auth_c = auth.clone();
    let ctrl_fut = tokio::spawn(async move {
        let mut s = relay_open_peer_stream(&addr_c, &auth_c, "111222333", "999888777")
            .await
            .unwrap();
        s.write_all(b"ping-from-controller").await.unwrap();
        let mut buf = [0u8; 14];
        s.read_exact(&mut buf).await.unwrap();
        buf
    });

    let session_token = in_rx.recv().await.unwrap();
    let mut host_bridge =
        relay_accept_peer_stream(&addr, &auth, "999888777", &session_token)
            .await
            .unwrap();
    let mut got = [0u8; 20];
    host_bridge.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"ping-from-controller");
    host_bridge.write_all(b"pong-from-host").await.unwrap();

    let ctrl_got = ctrl_fut.await.unwrap();
    assert_eq!(&ctrl_got, b"pong-from-host");

    host_task.abort();
    srv.abort();
}

#[tokio::test]
async fn relay_account_register_login_isolation_bridge_and_logout() {
    use crate::peer::identity::derive_account_credentials;

    let invite = "invite-code-2026".to_string();
    let data_dir =
        std::env::temp_dir().join(format!("bastion-relay-acct-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&data_dir).unwrap();

    let (ready_tx, ready_rx) = oneshot::channel();
    let inv_srv = invite.clone();
    let dir_srv = data_dir.clone();
    let srv = tokio::spawn(async move {
        let _ = run_relay_server_with_store("127.0.0.1:0", inv_srv, Some(dir_srv), Some(ready_tx))
            .await;
    });
    let addr = ready_rx.await.unwrap().to_string();

    let alice_d1 =
        derive_account_credentials("Alice", "alice-secret-99", "111111111", "pub-a1").unwrap();
    let alice_d2 =
        derive_account_credentials("alice", "alice-secret-99", "222222222", "pub-a2").unwrap();
    let bob_d3 =
        derive_account_credentials("bob", "bob-secret-88", "333333333", "pub-b3").unwrap();

    // Wrong invite code rejected
    assert!(relay_register_account(
        &addr,
        "alice",
        &alice_d1.auth_secret_hex,
        "bad-invite",
        "111111111",
        "Mac 1"
    )
    .await
    .is_err());

    // Register Alice on Device 1
    let reg_a1 = relay_register_account(
        &addr,
        "Alice",
        &alice_d1.auth_secret_hex,
        &invite,
        "111111111",
        "Mac 1",
    )
    .await
    .unwrap();
    assert_eq!(reg_a1.username, "alice");
    assert!(data_dir.join("accounts.json").is_file());

    // Duplicate registration rejected
    assert!(relay_register_account(
        &addr,
        "alice",
        &alice_d1.auth_secret_hex,
        &invite,
        "111111111",
        "Mac 1"
    )
    .await
    .is_err());

    // Wrong password login rejected
    let wrong_secret =
        derive_account_credentials("alice", "wrong-pass-00", "222222222", "pub-a2").unwrap();
    assert!(relay_login_account(
        &addr,
        "alice",
        &wrong_secret.auth_secret_hex,
        "222222222",
        "Mac 2"
    )
    .await
    .is_err());

    // Login Alice on Device 2 + Register Bob on Device 3
    let login_a2 = relay_login_account(
        &addr,
        "alice",
        &alice_d2.auth_secret_hex,
        "222222222",
        "Mac 2",
    )
    .await
    .unwrap();
    let reg_b3 = relay_register_account(
        &addr,
        "bob",
        &bob_d3.auth_secret_hex,
        &invite,
        "333333333",
        "Bob Mac",
    )
    .await
    .unwrap();

    let auth_a1 = RelayAuth::Account {
        username: reg_a1.username.clone(),
        session_token: reg_a1.session_token.clone(),
    };
    let auth_a2 = RelayAuth::Account {
        username: login_a2.username.clone(),
        session_token: login_a2.session_token.clone(),
    };
    let auth_b3 = RelayAuth::Account {
        username: reg_b3.username.clone(),
        session_token: reg_b3.session_token.clone(),
    };

    // Start Alice Device 1 host registration
    let (reg_tx, reg_rx) = oneshot::channel::<()>();
    let reg_tx = Arc::new(Mutex::new(Some(reg_tx)));
    let (in_tx, mut in_rx) = mpsc::unbounded_channel::<String>();
    let addr_h = addr.clone();
    let auth_h = auth_a1.clone();
    let host_a1 = tokio::spawn(async move {
        let _ = run_relay_host_session(
            &addr_h,
            &auth_h,
            RelayHostRegistration {
                device_id: "111111111".into(),
                device_name: "Alice Mac 1".into(),
                pubkey_b64: "pub-a1".into(),
                os: "macOS".into(),
                arch: "aarch64".into(),
                lan_addrs: vec![],
                has_password: false,
                allow_approval: false,
                account_tag: Some("aabbccdd11223344".into()),
            },
            move |ok, _| {
                if ok {
                    if let Ok(mut g) = reg_tx.try_lock() {
                        if let Some(tx) = g.take() {
                            let _ = tx.send(());
                        }
                    }
                }
            },
            move |st| {
                let _ = in_tx.send(st);
            },
        )
        .await;
    });
    reg_rx.await.unwrap();

    // Bob MUST NOT see Alice's device or bridge to it
    let bob_peers = relay_list_peers(&addr, &auth_b3, "333333333").await.unwrap();
    assert!(bob_peers.is_empty());
    assert!(relay_open_peer_stream(&addr, &auth_b3, "333333333", "111111111")
        .await
        .is_err());

    // Legacy shared-token caller MUST NOT see Alice's account device either
    let legacy_auth = RelayAuth::SharedToken(invite.clone());
    assert!(relay_list_peers(&addr, &legacy_auth, "444444444")
        .await
        .unwrap()
        .is_empty());

    // Alice Device 2 sees Alice Device 1 marked same_account + is_trusted and bridges cleanly
    let alice_peers = relay_list_peers(&addr, &auth_a2, "222222222").await.unwrap();
    assert_eq!(alice_peers.len(), 1);
    assert_eq!(alice_peers[0].device_id, "111111111");
    assert!(alice_peers[0].same_account);
    assert!(alice_peers[0].is_trusted);

    let addr_c = addr.clone();
    let auth_c = auth_a2.clone();
    let ctrl_task = tokio::spawn(async move {
        let mut s = relay_open_peer_stream(&addr_c, &auth_c, "222222222", "111111111")
            .await
            .unwrap();
        s.write_all(b"hello-acct").await.unwrap();
        let mut buf = [0u8; 7];
        s.read_exact(&mut buf).await.unwrap();
        buf
    });
    let st = in_rx.recv().await.unwrap();
    let mut h_bridge = relay_accept_peer_stream(&addr, &auth_a1, "111111111", &st)
        .await
        .unwrap();
    let mut got = [0u8; 10];
    h_bridge.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"hello-acct");
    h_bridge.write_all(b"ok-acct").await.unwrap();
    assert_eq!(&ctrl_task.await.unwrap(), b"ok-acct");

    // Logout revokes Device 2's session token immediately
    relay_logout_account(&addr, "alice", &login_a2.session_token, "222222222")
        .await
        .unwrap();
    assert!(relay_list_peers(&addr, &auth_a2, "222222222").await.is_err());

    host_a1.abort();
    srv.abort();
    let _ = std::fs::remove_dir_all(&data_dir);
}

#[tokio::test]
async fn relay_github_device_flow_enforces_allowlist_and_issues_shared_e2e_certs() {
    use crate::peer::identity::verify_account_device_cert;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let poll_counter = Arc::new(AtomicUsize::new(0));
    let poll_c = Arc::clone(&poll_counter);
    let mock_srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = mock_listener.accept().await else {
                break;
            };
            let counter = Arc::clone(&poll_c);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let Ok(n) = sock.read(&mut buf).await else { return };
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let first_line = req.lines().next().unwrap_or("");
                let body = if first_line.starts_with("POST /login/device/code") {
                    r#"{"device_code":"dev_code_abc","user_code":"WXYZ-1234","verification_uri":"https://github.com/login/device","expires_in":900,"interval":1}"#.to_string()
                } else if first_line.starts_with("POST /login/oauth/access_token") {
                    let step = counter.fetch_add(1, Ordering::SeqCst);
                    match step {
                        0 => r#"{"error":"authorization_pending"}"#.to_string(),
                        1 => r#"{"access_token":"gho_stranger_token"}"#.to_string(),
                        2 => r#"{"access_token":"gho_jw_token_1"}"#.to_string(),
                        _ => r#"{"access_token":"gho_jw_token_2"}"#.to_string(),
                    }
                } else if first_line.starts_with("GET /user") {
                    if req.contains("Bearer gho_stranger_token") {
                        r#"{"id":999999,"login":"StrangerUser"}"#.to_string()
                    } else {
                        r#"{"id":424242,"login":"JWJW000"}"#.to_string()
                    }
                } else {
                    "{}".to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let data_dir =
        std::env::temp_dir().join(format!("bastion-relay-gh-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&data_dir).unwrap();
    let base_url = format!("http://{mock_addr}");
    let cfg = RelayServerConfig {
        relay_token: "unused-invite".into(),
        data_dir: Some(data_dir.clone()),
        github_client_id: Some("Ov23liTestClientId".into()),
        github_allowlist: vec!["jwjw000".into()],
        github_web_base: base_url.clone(),
        github_api_base: base_url,
    };
    let srv = RelayServer::start("127.0.0.1:0", cfg).await.unwrap();
    let relay_addr = srv.local_addr().to_string();

    // 1. Start Device Flow -> returns user_code
    let started1 = relay_github_device_start(&relay_addr, "").await.unwrap();
    assert_eq!(started1.user_code, "WXYZ-1234");
    assert_eq!(started1.verification_uri, "https://github.com/login/device");

    // 2. First poll -> authorization_pending
    match relay_github_device_poll(&relay_addr, &started1.flow_id, "111222333", "Mac 1", "pub-1")
        .await
        .unwrap()
    {
        GithubDevicePollResult::Pending { interval } => assert_eq!(interval, 1),
        other => panic!("expected Pending, got {other:?}"),
    }

    // 3. Second poll returns stranger -> rejected by allowlist!
    assert!(
        relay_github_device_poll(&relay_addr, &started1.flow_id, "111222333", "Mac 1", "pub-1")
            .await
            .is_err()
    );

    // 4. Allowed user JWJW000 logs in on Device 1 and Device 2 (no invite code needed!)
    let s_d1 = relay_github_device_start(&relay_addr, "").await.unwrap();
    let d1 = match relay_github_device_poll(
        &relay_addr,
        &s_d1.flow_id,
        "111222333",
        "MacBook",
        "pub-d1",
    )
    .await
    .unwrap()
    {
        GithubDevicePollResult::Completed(res) => res,
        other => panic!("expected Completed for d1, got {other:?}"),
    };
    assert_eq!(d1.username, "@jwjw000");

    let s_d2 = relay_github_device_start(&relay_addr, "").await.unwrap();
    let d2 = match relay_github_device_poll(
        &relay_addr,
        &s_d2.flow_id,
        "444555666",
        "Mac mini",
        "pub-d2",
    )
    .await
    .unwrap()
    {
        GithubDevicePollResult::Completed(res) => res,
        other => panic!("expected Completed for d2, got {other:?}"),
    };
    assert_eq!(d2.username, "@jwjw000");

    // Both devices received the exact same pinned relay trust pubkey and valid Ed25519 certs bound to gh:424242!
    assert_eq!(d1.account_id.as_deref(), Some("gh:424242"));
    assert_eq!(d2.account_id.as_deref(), Some("gh:424242"));
    let trust_pub = d1.trust_pub_b64.as_deref().unwrap();
    assert_eq!(Some(trust_pub), d2.trust_pub_b64.as_deref());
    assert!(verify_account_device_cert(
        trust_pub,
        "gh:424242",
        "111222333",
        "pub-d1",
        d1.device_cert_b64.as_deref().unwrap()
    ));
    assert!(verify_account_device_cert(
        trust_pub,
        "gh:424242",
        "444555666",
        "pub-d2",
        d2.device_cert_b64.as_deref().unwrap()
    ));

    let raw_accounts = std::fs::read_to_string(data_dir.join("accounts.json")).unwrap();
    assert!(!raw_accounts.contains("trust_pkcs8_b64"));
    assert!(raw_accounts.contains("\"gh:424242\""));
    assert!(raw_accounts.contains("\"pub-d1\""));
    assert!(raw_accounts.contains("\"pub-d2\""));
    assert!(data_dir.join("relay_identity.key").is_file());

    let auth_gh_id = RelayAuth::Account {
        username: "gh:424242".into(),
        session_token: d1.session_token.clone(),
    };
    let auth_handle = RelayAuth::Account {
        username: "@jwjw000".into(),
        session_token: d2.session_token.clone(),
    };
    assert!(relay_list_peers(&relay_addr, &auth_gh_id, "111222333")
        .await
        .is_ok());
    assert!(relay_list_peers(&relay_addr, &auth_handle, "444555666")
        .await
        .is_ok());

    srv.shutdown().await.unwrap();
    mock_srv.abort();
    let _ = std::fs::remove_dir_all(&data_dir);
}

#[test]
fn estimates_steady_state_relay_rtt_from_handshake_timings() {
    let est = estimate_relay_steady_rtt(Duration::from_millis(60), Duration::from_millis(240));
    assert_eq!(est, Duration::from_millis(120));

    let est2 = estimate_relay_steady_rtt(Duration::from_millis(20), Duration::from_millis(320));
    assert_eq!(est2, Duration::from_millis(120));

    let est3 = estimate_relay_steady_rtt(Duration::from_millis(80), Duration::from_millis(50));
    assert_eq!(est3, Duration::from_millis(80));
}

#[tokio::test]
async fn relay_v2_signed_challenge_tofu_pin_persists_and_rejects_mitm_and_downgrade() {
    let data_dir =
        std::env::temp_dir().join(format!("bastion-relay-tofu-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&data_dir).unwrap();
    let pin_file = data_dir.join("client_peer_identity.json");

    let cfg1 = RelayServerConfig {
        relay_token: "tok-v2".into(),
        data_dir: Some(data_dir.clone()),
        ..Default::default()
    };
    let srv1 = RelayServer::start("127.0.0.1:0", cfg1).await.unwrap();
    let addr1 = srv1.local_addr().to_string();
    let auth = RelayAuth::SharedToken("tok-v2".into());

    // Verify v2 Challenge carries min_version, max_version, and capabilities
    {
        let mut s = connect_relay_tcp(&addr1).await.unwrap();
        let ch = read_challenge_verified(&mut s, &addr1, Some(&pin_file))
            .await
            .unwrap();
        assert_eq!(ch.version, RELAY_PROTOCOL_VERSION);
        assert_eq!(ch.min_version, Some(MIN_SUPPORTED_RELAY_PROTOCOL_VERSION));
        assert_eq!(ch.max_version, Some(RELAY_PROTOCOL_VERSION));
        assert!(ch.capabilities.iter().any(|c| c == "signed_challenge_v2"));
    }

    relay_list_peers_with_pin(&addr1, &auth, "111222333", Some(&pin_file))
        .await
        .unwrap();
    let id_after_pin = crate::peer::identity::load_or_create_identity_at(&pin_file).unwrap();
    let pinned_key = id_after_pin.pinned_relays.get(&addr1).cloned().unwrap();
    assert!(!pinned_key.is_empty());

    relay_list_peers_with_pin(&addr1, &auth, "111222333", Some(&pin_file))
        .await
        .unwrap();
    srv1.shutdown().await.unwrap();

    let (_, reloaded_pub) = load_or_create_relay_identity(Some(&data_dir)).unwrap();
    assert_eq!(reloaded_pub, pinned_key);

    // Pre-seed a DIFFERENT pubkey for a brand-new server address to simulate MITM key swap
    let cfg2 = RelayServerConfig {
        relay_token: "tok-v2".into(),
        ..Default::default()
    };
    let srv2 = RelayServer::start("127.0.0.1:0", cfg2).await.unwrap();
    let addr2 = srv2.local_addr().to_string();
    {
        let mut id = crate::peer::identity::load_or_create_identity_at(&pin_file).unwrap();
        id.pinned_relays.insert(addr2.clone(), pinned_key.clone());
        crate::peer::identity::save_identity_at(&pin_file, &id).unwrap();
    }
    let mitm_err = relay_list_peers_with_pin(&addr2, &auth, "111222333", Some(&pin_file))
        .await
        .unwrap_err();
    assert!(matches!(mitm_err, BastionError::AuthFailed(_)));
    srv2.shutdown().await.unwrap();

    // Mock server sending unsigned v1 downgrade Challenge must be hard-rejected
    let v1_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let v1_addr = v1_listener.local_addr().unwrap().to_string();
    let v1_srv = tokio::spawn(async move {
        if let Ok((mut s, _)) = v1_listener.accept().await {
            let _ = write_json_line(
                &mut s,
                &RelayServerMsg::Challenge {
                    nonce: "deadbeef".into(),
                    version: 1,
                    min_version: None,
                    max_version: None,
                    capabilities: Vec::new(),
                    x25519_pub_b64: Some("AAAA".into()),
                    relay_pubkey_b64: None,
                    challenge_sig_b64: None,
                },
            )
            .await;
        }
    });
    let v1_err = relay_list_peers_with_pin(&v1_addr, &auth, "111222333", Some(&pin_file))
        .await
        .unwrap_err();
    assert!(matches!(v1_err, BastionError::AuthFailed(_)));
    v1_srv.abort();

    // Mock server sending tampered v2 signature must be hard-rejected
    let bad_sig_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bad_sig_addr = bad_sig_listener.local_addr().unwrap().to_string();
    let pinned_for_bad = pinned_key.clone();
    let bad_sig_srv = tokio::spawn(async move {
        if let Ok((mut s, _)) = bad_sig_listener.accept().await {
            let _ = write_json_line(
                &mut s,
                &RelayServerMsg::Challenge {
                    nonce: "deadbeef".into(),
                    version: 2,
                    min_version: Some(2),
                    max_version: Some(2),
                    capabilities: Vec::new(),
                    x25519_pub_b64: Some("AAAA".into()),
                    relay_pubkey_b64: Some(pinned_for_bad),
                    challenge_sig_b64: Some(
                        base64::engine::general_purpose::STANDARD.encode([0u8; 64]),
                    ),
                },
            )
            .await;
        }
    });
    let sig_err =
        relay_list_peers_with_pin(&bad_sig_addr, &auth, "111222333", Some(&pin_file))
            .await
            .unwrap_err();
    assert!(matches!(sig_err, BastionError::AuthFailed(_)));
    bad_sig_srv.abort();

    let _ = std::fs::remove_dir_all(&data_dir);
}

#[test]
fn accounts_store_scrubs_legacy_trust_pkcs8_migrates_gh_id_and_fails_closed_on_corrupt() {
    let dir =
        std::env::temp_dir().join(format!("bastion-acct-scrub-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let acct_path = dir.join("accounts.json");

    let legacy_json = r#"{
        "users": {
            "@oldhandle": {
                "username": "@oldhandle",
                "auth_secret_hash": "",
                "github_id": 778899,
                "trust_pkcs8_b64": "SECRET_PLAINTEXT_PRIVATE_KEY",
                "created_at_ms": 1700000000000,
                "sessions": {}
            }
        }
    }"#;
    std::fs::write(&acct_path, legacy_json).unwrap();
    let loaded = AccountStore::load(Some(&dir)).unwrap();
    assert!(loaded.data.users.contains_key("gh:778899"));
    assert!(!loaded.data.users.contains_key("@oldhandle"));
    let disk_after = std::fs::read_to_string(&acct_path).unwrap();
    assert!(!disk_after.contains("trust_pkcs8_b64"));
    assert!(!disk_after.contains("SECRET_PLAINTEXT_PRIVATE_KEY"));

    let corrupt_dir =
        std::env::temp_dir().join(format!("bastion-acct-corrupt-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&corrupt_dir).unwrap();
    let corrupt_path = corrupt_dir.join("accounts.json");
    std::fs::write(&corrupt_path, "{broken-json").unwrap();
    assert!(AccountStore::load(Some(&corrupt_dir)).is_err());
    assert_eq!(
        std::fs::read_to_string(&corrupt_path).unwrap(),
        "{broken-json"
    );
    let backups: Vec<_> = std::fs::read_dir(&corrupt_dir)
        .unwrap()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("accounts.json.corrupt.")
        })
        .collect();
    assert_eq!(backups.len(), 1);

    // Session cap (32) and 90d TTL pruning
    let now = Utc::now().timestamp_millis();
    let mut user = RelayAccountUser {
        username: "tester".into(),
        auth_secret_hash: String::new(),
        github_id: None,
        legacy_trust_pkcs8_b64: None,
        created_at_ms: now,
        sessions: HashMap::new(),
        devices: HashMap::new(),
    };
    user.upsert_session(
        "expired00".into(),
        RelayDeviceSession {
            token: "old".into(),
            device_name: "Old Mac".into(),
            updated_at_ms: now - SESSION_TTL_MS - 10_000,
        },
        now,
    );
    assert!(!user.sessions.contains_key("expired00"));
    for i in 0..40usize {
        user.upsert_session(
            format!("{:09}", 100_000_000 + i),
            RelayDeviceSession {
                token: format!("tok-{i}"),
                device_name: format!("Mac {i}"),
                updated_at_ms: now + i as i64,
            },
            now + 50,
        );
    }
    assert_eq!(user.sessions.len(), MAX_SESSIONS_PER_ACCOUNT);
    assert!(!user.sessions.contains_key("100000000"));
    assert!(user.sessions.contains_key("100000039"));

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&corrupt_dir);
}

#[tokio::test]
async fn pending_bridge_validates_namespace_and_target_before_removing_and_blocks_register_spoof() {
    use crate::peer::identity::derive_account_credentials;

    let invite = "iso-invite-2026".to_string();
    let srv = RelayServer::start(
        "127.0.0.1:0",
        RelayServerConfig {
            relay_token: invite.clone(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let addr = srv.local_addr().to_string();

    let shared_auth = RelayAuth::SharedToken(invite.clone());
    let bob_creds =
        derive_account_credentials("bob", "bob-pass-1234", "333333333", "pub-bob").unwrap();
    let bob_reg = relay_register_account(
        &addr,
        "bob",
        &bob_creds.auth_secret_hex,
        &invite,
        "333333333",
        "Bob Mac",
    )
    .await
    .unwrap();
    let bob_auth = RelayAuth::Account {
        username: bob_reg.username,
        session_token: bob_reg.session_token,
    };

    let (reg_tx, reg_rx) = oneshot::channel::<()>();
    let reg_tx = Arc::new(Mutex::new(Some(reg_tx)));
    let (in_tx, mut in_rx) = mpsc::unbounded_channel::<String>();
    let addr_h = addr.clone();
    let auth_h = shared_auth.clone();
    let host_task = tokio::spawn(async move {
        let _ = run_relay_host_session(
            &addr_h,
            &auth_h,
            RelayHostRegistration {
                device_id: "999888777".into(),
                device_name: "Target Mac".into(),
                pubkey_b64: "pub-target".into(),
                os: "macOS".into(),
                arch: "aarch64".into(),
                lan_addrs: vec![],
                has_password: false,
                allow_approval: true,
                account_tag: None,
            },
            move |ok, _| {
                if ok {
                    if let Ok(mut g) = reg_tx.try_lock() {
                        if let Some(tx) = g.take() {
                            let _ = tx.send(());
                        }
                    }
                }
            },
            move |st| {
                let _ = in_tx.send(st);
            },
        )
        .await;
    });
    reg_rx.await.unwrap();

    let addr_c = addr.clone();
    let auth_c = shared_auth.clone();
    let ctrl_task = tokio::spawn(async move {
        let mut s = relay_open_peer_stream(&addr_c, &auth_c, "111222333", "999888777")
            .await
            .unwrap();
        s.write_all(b"secret").await.unwrap();
        s
    });

    let session_token = in_rx.recv().await.unwrap();

    // 1. Cross-namespace Accept probe (Bob) MUST fail and MUST NOT delete session_token!
    assert!(relay_accept_peer_stream(&addr, &bob_auth, "333333333", &session_token)
        .await
        .is_err());

    // 2. Same-namespace WRONG target_device_id Accept probe MUST fail and MUST NOT delete session_token!
    assert!(relay_accept_peer_stream(&addr, &shared_auth, "555666777", &session_token)
        .await
        .is_err());

    // 3. Real target host 999888777 STILL succeeds because probes did not remove the pending bridge!
    let mut bridged = relay_accept_peer_stream(&addr, &shared_auth, "999888777", &session_token)
        .await
        .unwrap();
    let mut got = [0u8; 6];
    bridged.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"secret");
    let _ = ctrl_task.await.unwrap();

    // 4. Mid-session RegisterHost spoofing device_id is forced back to authenticated device_id
    let mut raw_stream = connect_relay_tcp(&addr).await.unwrap();
    let ch = read_challenge_verified(&mut raw_stream, &addr, None)
        .await
        .unwrap();
    let proof = compute_auth_proof(&invite, &ch.nonce, "register_host", "888777666");
    write_json_line(
        &mut raw_stream,
        &RelayClientMsg::RegisterHost {
            proof,
            account: None,
            host: RelayHostRegistration {
                device_id: "888777666".into(),
                device_name: "Original".into(),
                pubkey_b64: "orig-pub".into(),
                os: "macOS".into(),
                arch: "aarch64".into(),
                lan_addrs: vec![],
                has_password: false,
                allow_approval: true,
                account_tag: None,
            },
        },
    )
    .await
    .unwrap();
    let _ = read_line_exact(&mut raw_stream).await.unwrap();
    write_json_line(
        &mut raw_stream,
        &RelayClientMsg::RegisterHost {
            proof: String::new(),
            account: None,
            host: RelayHostRegistration {
                device_id: "111111111".into(),
                device_name: "Updated".into(),
                pubkey_b64: "spoof-pub".into(),
                os: "macOS".into(),
                arch: "aarch64".into(),
                lan_addrs: vec!["192.168.1.10:21118".into()],
                has_password: true,
                allow_approval: false,
                account_tag: None,
            },
        },
    )
    .await
    .unwrap();
    write_json_line(&mut raw_stream, &RelayClientMsg::Ping)
        .await
        .unwrap();
    let _ = read_line_exact(&mut raw_stream).await.unwrap();

    let listed = relay_list_peers(&addr, &shared_auth, "222333444")
        .await
        .unwrap();
    let entry = listed.iter().find(|p| p.device_name == "Updated").unwrap();
    assert_eq!(entry.device_id, "888777666");
    assert_eq!(entry.pubkey_b64, "orig-pub");
    assert!(!listed.iter().any(|p| p.device_id == "111111111"));

    drop(raw_stream);
    host_task.abort();
    srv.shutdown().await.unwrap();
}

#[tokio::test]
async fn bounded_line_reader_is_cancel_safe_and_host_idle_timeout_fires_despite_pings() {
    let (mut writer, reader) = tokio::io::duplex(64);
    let mut line_reader = BoundedLineReader::new(reader, MAX_LINE_BYTES);
    let expected = r#"{"op":"incoming","session_token":"tok123456","from_device_id":"111222333"}"#;
    let expected_owned = format!("{expected}\n");
    let w_task = tokio::spawn(async move {
        for chunk in expected_owned.as_bytes().chunks(3) {
            writer.write_all(chunk).await.unwrap();
            tokio::time::sleep(Duration::from_millis(8)).await;
        }
    });

    let mut tick = tokio::time::interval(Duration::from_millis(3));
    let mut cancel_count = 0usize;
    let got = loop {
        tokio::select! {
            _ = tick.tick() => {
                cancel_count += 1;
            }
            res = line_reader.next_line() => {
                break res.unwrap();
            }
        }
    };
    w_task.await.unwrap();
    assert_eq!(got, expected);
    assert!(cancel_count > 0);

    // Oversized line rejected cleanly
    let (mut w2, r2) = tokio::io::duplex(64 * 1024);
    let mut lr2 = BoundedLineReader::new(r2, 64);
    let w2_task = tokio::spawn(async move {
        let _ = w2.write_all(&[b'a'; 128]).await;
    });
    assert!(lr2.next_line().await.is_err());
    let _ = w2_task.await;

    // Host idle timeout MUST fire even when outbound Ping ticks faster than idle timeout
    let (kp, pub_b64) = load_or_create_relay_identity(None).unwrap();
    let silent_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent_addr = silent_listener.local_addr().unwrap().to_string();
    let silent_srv = tokio::spawn(async move {
        let Ok((mut s, _)) = silent_listener.accept().await else {
            return;
        };
        let nonce = "aabbccdd".to_string();
        let x_pub = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
        let sig = kp.sign(&relay_challenge_sig_input(
            RELAY_PROTOCOL_VERSION,
            &nonce,
            &x_pub,
        ));
        let _ = write_json_line(
            &mut s,
            &RelayServerMsg::Challenge {
                nonce,
                version: RELAY_PROTOCOL_VERSION,
                min_version: Some(MIN_SUPPORTED_RELAY_PROTOCOL_VERSION),
                max_version: Some(RELAY_PROTOCOL_VERSION),
                capabilities: Vec::new(),
                x25519_pub_b64: Some(x_pub),
                relay_pubkey_b64: Some(pub_b64),
                challenge_sig_b64: Some(
                    base64::engine::general_purpose::STANDARD.encode(sig.as_ref()),
                ),
            },
        )
        .await;
        let _ = read_line_exact(&mut s).await;
        let _ = write_json_line(
            &mut s,
            &RelayServerMsg::Registered {
                device_id: "999888777".into(),
            },
        )
        .await;
        let mut sink = [0u8; 256];
        while let Ok(n) = s.read(&mut sink).await {
            if n == 0 {
                break;
            }
        }
    });

    let pin_dir =
        std::env::temp_dir().join(format!("bastion-idle-pin-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&pin_dir).unwrap();
    let pin_path = pin_dir.join("id.json");

    let start = Instant::now();
    let res = run_relay_host_session_with_timeouts(
        &silent_addr,
        &RelayAuth::SharedToken("tok".into()),
        RelayHostRegistration {
            device_id: "999888777".into(),
            device_name: "Idle Test".into(),
            pubkey_b64: "pub".into(),
            os: "macOS".into(),
            arch: "aarch64".into(),
            lan_addrs: vec![],
            has_password: false,
            allow_approval: false,
            account_tag: None,
        },
        Duration::from_millis(30),
        Duration::from_millis(140),
        Some(&pin_path),
        None,
        None,
        |_, _| {},
        |_| {},
    )
    .await;
    assert!(res.is_err());
    assert!(res.unwrap_err().to_string().contains("超时"));
    assert!(start.elapsed() < Duration::from_secs(2));

    silent_srv.abort();
    let _ = std::fs::remove_dir_all(&pin_dir);
}

#[tokio::test]
async fn github_start_enforces_early_invite_and_per_ip_rate_limit() {
    let cfg = RelayServerConfig {
        relay_token: "secret-invite".into(),
        data_dir: None,
        github_client_id: Some("Ov23liTest".into()),
        github_allowlist: Vec::new(),
        github_web_base: "http://127.0.0.1:1".into(),
        github_api_base: "http://127.0.0.1:1".into(),
    };
    let srv = RelayServer::start("127.0.0.1:0", cfg).await.unwrap();
    let addr = srv.local_addr().to_string();

    let inv_err = relay_github_device_start(&addr, "wrong-invite")
        .await
        .unwrap_err();
    assert!(inv_err.to_string().contains("邀请码"));

    for _ in 0..(GITHUB_START_RATE_LIMIT_PER_IP - 1) {
        let _ = relay_github_device_start(&addr, "secret-invite").await;
    }
    let rl_err = relay_github_device_start(&addr, "secret-invite")
        .await
        .unwrap_err();
    assert!(rl_err.to_string().contains("频繁"));

    srv.shutdown().await.unwrap();
}

#[test]
fn account_auth_hkdf_and_aead_bind_both_x25519_pubkeys_nonce_and_relay_pubkey() {
    let rng = SystemRandom::new();
    let c_priv = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
    let c_pub = base64::engine::general_purpose::STANDARD
        .encode(c_priv.compute_public_key().unwrap().as_ref());
    let s_priv = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
    let s_pub = base64::engine::general_purpose::STANDARD
        .encode(s_priv.compute_public_key().unwrap().as_ref());

    let (c2s_c, _s2c_c, aad_c) =
        derive_account_auth_keys(c_priv, &s_pub, &c_pub, &s_pub, "nonce-1", "relay-pub-1")
            .unwrap();
    let (c2s_s, _s2c_s, aad_s) =
        derive_account_auth_keys(s_priv, &c_pub, &c_pub, &s_pub, "nonce-1", "relay-pub-1")
            .unwrap();
    assert_eq!(aad_c, aad_s);

    let ct = seal_relay_json(
        &c2s_c,
        &aad_c,
        ACCT_AUTH_DIR_C2S,
        &AccountAuthPayload::GithubStart {
            invite_code: "ok".into(),
        },
    )
    .unwrap();
    let opened: AccountAuthPayload =
        open_relay_json(&c2s_s, &aad_s, ACCT_AUTH_DIR_C2S, &ct).unwrap();
    assert!(matches!(opened, AccountAuthPayload::GithubStart { .. }));

    let tampered_aad = account_auth_transcript(&c_pub, &s_pub, "nonce-2", "relay-pub-1");
    assert!(
        open_relay_json::<AccountAuthPayload>(&c2s_s, &tampered_aad, ACCT_AUTH_DIR_C2S, &ct)
            .is_err()
    );
    assert!(
        open_relay_json::<AccountAuthPayload>(&c2s_s, &aad_s, ACCT_AUTH_DIR_S2C, &ct).is_err()
    );
}

#[tokio::test]
async fn relay_server_graceful_shutdown_closes_listener_and_active_hosts() {
    let token = "shutdown-tok".to_string();
    let srv = RelayServer::start(
        "127.0.0.1:0",
        RelayServerConfig {
            relay_token: token.clone(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let addr = srv.local_addr().to_string();
    let auth = RelayAuth::SharedToken(token);

    let (reg_tx, reg_rx) = oneshot::channel::<()>();
    let reg_tx = Arc::new(Mutex::new(Some(reg_tx)));
    let addr_h = addr.clone();
    let auth_h = auth.clone();
    let host_task = tokio::spawn(async move {
        run_relay_host_session(
            &addr_h,
            &auth_h,
            RelayHostRegistration {
                device_id: "777888999".into(),
                device_name: "Shutdown Host".into(),
                pubkey_b64: "pub-shutdown".into(),
                os: "macOS".into(),
                arch: "aarch64".into(),
                lan_addrs: vec![],
                has_password: false,
                allow_approval: true,
                account_tag: None,
            },
            move |ok, _| {
                if ok {
                    if let Ok(mut g) = reg_tx.try_lock() {
                        if let Some(tx) = g.take() {
                            let _ = tx.send(());
                        }
                    }
                }
            },
            |_| {},
        )
        .await
    });
    reg_rx.await.unwrap();

    // Graceful shutdown must complete promptly and close active host connections
    tokio::time::timeout(Duration::from_secs(3), srv.shutdown())
        .await
        .expect("RelayServer::shutdown must complete promptly")
        .unwrap();

    let host_res = tokio::time::timeout(Duration::from_secs(3), host_task)
        .await
        .expect("host session must exit once server closes")
        .unwrap();
    assert!(host_res.is_err());

    // Subsequent TCP connects to the shut-down listener must fail
    assert!(tokio::net::TcpStream::connect(&addr).await.is_err());
}

#[tokio::test]
async fn relay_enforces_pending_bridge_cap_and_rejects_excess_sessions() {
    let token = "cap-tok".to_string();
    let srv = RelayServer::start_with_limits(
        "127.0.0.1:0",
        RelayServerConfig {
            relay_token: token.clone(),
            ..Default::default()
        },
        32,
        1, // Allow at most 1 pending bridge
    )
    .await
    .unwrap();
    let addr = srv.local_addr().to_string();
    let auth = RelayAuth::SharedToken(token);

    let (reg_tx, reg_rx) = oneshot::channel::<()>();
    let reg_tx = Arc::new(Mutex::new(Some(reg_tx)));
    let (in_tx, mut in_rx) = mpsc::unbounded_channel::<String>();
    let addr_h = addr.clone();
    let auth_h = auth.clone();
    let host_task = tokio::spawn(async move {
        let _ = run_relay_host_session(
            &addr_h,
            &auth_h,
            RelayHostRegistration {
                device_id: "666777888".into(),
                device_name: "Cap Host".into(),
                pubkey_b64: "pub-cap".into(),
                os: "macOS".into(),
                arch: "aarch64".into(),
                lan_addrs: vec![],
                has_password: false,
                allow_approval: true,
                account_tag: None,
            },
            move |ok, _| {
                if ok {
                    if let Ok(mut g) = reg_tx.try_lock() {
                        if let Some(tx) = g.take() {
                            let _ = tx.send(());
                        }
                    }
                }
            },
            move |tok| {
                let _ = in_tx.send(tok);
            },
        )
        .await;
    });
    reg_rx.await.unwrap();

    // First pending bridge fills the cap (1/1)
    let addr_c1 = addr.clone();
    let auth_c1 = auth.clone();
    let c1 = tokio::spawn(async move {
        relay_open_peer_stream(&addr_c1, &auth_c1, "111222333", "666777888").await
    });
    let first_token = in_rx.recv().await.unwrap();

    // Second concurrent Connect must be rejected immediately with capacity error
    let cap_err = relay_open_peer_stream(&addr, &auth, "444555666", "666777888")
        .await
        .unwrap_err();
    assert!(
        cap_err.to_string().contains("上限"),
        "expected capacity error, got: {cap_err}"
    );

    // Accepting the first bridge still succeeds cleanly
    let _host_s = relay_accept_peer_stream(&addr, &auth, "666777888", &first_token)
        .await
        .unwrap();
    let _ctrl_s = c1.await.unwrap().unwrap();

    host_task.abort();
    srv.shutdown().await.unwrap();
}

#[tokio::test]
async fn relay_logout_account_errors_on_unexpected_reply_op() {
    let (kp, pub_b64) = load_or_create_relay_identity(None).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let mock_srv = tokio::spawn(async move {
        let Ok((mut s, _)) = listener.accept().await else {
            return;
        };
        let nonce = "feedface".to_string();
        let x_pub = base64::engine::general_purpose::STANDARD.encode([9u8; 32]);
        let sig = kp.sign(&relay_challenge_sig_input(
            RELAY_PROTOCOL_VERSION,
            &nonce,
            &x_pub,
        ));
        let _ = write_json_line(
            &mut s,
            &RelayServerMsg::Challenge {
                nonce,
                version: RELAY_PROTOCOL_VERSION,
                min_version: Some(2),
                max_version: Some(2),
                capabilities: Vec::new(),
                x25519_pub_b64: Some(x_pub),
                relay_pubkey_b64: Some(pub_b64),
                challenge_sig_b64: Some(
                    base64::engine::general_purpose::STANDARD.encode(sig.as_ref()),
                ),
            },
        )
        .await;
        let _ = read_line_exact(&mut s).await;
        // Reply with Pong instead of LoggedOut
        let _ = write_json_line(&mut s, &RelayServerMsg::Pong).await;
    });

    let pin_dir =
        std::env::temp_dir().join(format!("bastion-logout-op-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&pin_dir).unwrap();
    let pin_path = pin_dir.join("id.json");

    let err = relay_logout_account_with_pin(
        &addr,
        "alice",
        "tok-123",
        "111222333",
        Some(&pin_path),
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("异常"));

    mock_srv.abort();
    let _ = std::fs::remove_dir_all(&pin_dir);
}

#[tokio::test]
async fn relay_host_session_managed_pushes_mid_session_lan_addr_updates_and_shuts_down() {
    let token = "upd-tok".to_string();
    let srv = RelayServer::start(
        "127.0.0.1:0",
        RelayServerConfig {
            relay_token: token.clone(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let addr = srv.local_addr().to_string();
    let auth = RelayAuth::SharedToken(token);

    let (reg_tx, reg_rx) = oneshot::channel::<()>();
    let reg_tx = Arc::new(Mutex::new(Some(reg_tx)));
    let (upd_tx, upd_rx) = mpsc::channel(4);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let initial_reg = RelayHostRegistration {
        device_id: "555444333".into(),
        device_name: "Laptop".into(),
        pubkey_b64: "pub-laptop".into(),
        os: "macOS".into(),
        arch: "aarch64".into(),
        lan_addrs: vec!["192.168.1.10:21118".into()],
        has_password: false,
        allow_approval: true,
        account_tag: None,
    };

    let addr_h = addr.clone();
    let auth_h = auth.clone();
    let reg_clone = initial_reg.clone();
    let host_task = tokio::spawn(async move {
        run_relay_host_session_managed(
            &addr_h,
            &auth_h,
            reg_clone,
            upd_rx,
            shutdown_rx,
            move |ok, _| {
                if ok {
                    if let Ok(mut g) = reg_tx.try_lock() {
                        if let Some(tx) = g.take() {
                            let _ = tx.send(());
                        }
                    }
                }
            },
            |_| {},
        )
        .await
    });
    reg_rx.await.unwrap();

    // Push mid-session IP change
    let mut updated_reg = initial_reg;
    updated_reg.lan_addrs = vec!["10.0.2.55:21118".into(), "100.90.1.2:21118".into()];
    upd_tx.send(updated_reg).await.unwrap();

    // Poll briefly until relay reflects the updated lan_addrs
    let mut observed = Vec::new();
    for _ in 0..20 {
        let peers = relay_list_peers(&addr, &auth, "111222333").await.unwrap();
        if let Some(p) = peers.into_iter().find(|p| p.device_id == "555444333") {
            observed = p.lan_addrs;
            if observed.iter().any(|a| a == "10.0.2.55:21118") {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        observed,
        vec![
            "10.0.2.55:21118".to_string(),
            "100.90.1.2:21118".to_string()
        ]
    );

    // Graceful shutdown of the host session
    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(2), host_task)
        .await
        .expect("managed host session must stop promptly on watch shutdown")
        .unwrap()
        .unwrap();

    srv.shutdown().await.unwrap();
}
