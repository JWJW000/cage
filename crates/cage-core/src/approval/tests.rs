use super::*;
use std::io::{BufRead, BufReader, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

fn short_test_sock_path(tag: &str) -> PathBuf {
    let dir = PathBuf::from(format!("/tmp/cg_ap_{}_{}", std::process::id(), tag));
    let _ = fs::remove_dir_all(&dir);
    dir.join("a.sock")
}

fn make_req(id: &str, summary: &str) -> PendingApprovalRequest {
    let now = Utc::now();
    PendingApprovalRequest {
        request_id: id.into(),
        agent: "Claude Code".into(),
        project: "moves".into(),
        cwd: Some("/tmp/moves".into()),
        tool_name: "Bash".into(),
        summary: summary.into(),
        rule_verdict: None,
        created_at: now,
        expires_at: now + chrono::Duration::seconds(55),
    }
}

#[test]
fn generates_128bit_hex_request_id_and_enforces_sun_path_limit() {
    let id1 = generate_request_id();
    let id2 = generate_request_id();
    assert_eq!(id1.len(), 32);
    assert!(id1.chars().all(|c| c.is_ascii_hexdigit()));
    assert_ne!(id1, id2);

    let too_long = PathBuf::from(format!("/tmp/{}.sock", "a".repeat(105)));
    assert!(bind_approval_listener_at(&too_long).is_err());
    assert!(request_interactive_approval_at(
        &too_long,
        &make_req(&id1, "echo ok"),
        Duration::from_secs(1)
    )
    .is_err());
}

#[test]
fn fails_fast_under_50ms_when_socket_offline() {
    let sock = short_test_sock_path("offline");
    let req = make_req(&generate_request_id(), "git status");
    let start = Instant::now();
    let res = request_interactive_approval_at(&sock, &req, Duration::from_secs(5)).unwrap();
    assert!(res.is_none());
    assert!(
        start.elapsed() < Duration::from_millis(50),
        "offline connect took {:?}",
        start.elapsed()
    );
}

#[test]
fn rejects_symlink_socket_and_enforces_0700_0600_perms() {
    let sock = short_test_sock_path("perms");
    let parent = sock.parent().unwrap().to_path_buf();
    let listener = bind_approval_listener_at(&sock).unwrap();

    #[cfg(unix)]
    {
        let dir_mode = fs::metadata(&parent).unwrap().permissions().mode() & 0o777;
        let sock_mode = fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(sock_mode, 0o600);
    }
    drop(listener);

    #[cfg(unix)]
    {
        let _ = fs::remove_file(&sock);
        std::os::unix::fs::symlink("/tmp/nonexistent_target", &sock).unwrap();
        assert!(bind_approval_listener_at(&sock).is_err());
        let req = make_req(&generate_request_id(), "ls");
        assert!(request_interactive_approval_at(&sock, &req, Duration::from_secs(1)).is_err());
    }

    let _ = fs::remove_dir_all(&parent);
}

#[test]
fn roundtrips_allow_deny_timeout_and_rejects_mismatched_request_id() {
    let sock = short_test_sock_path("rt");
    let parent = sock.parent().unwrap().to_path_buf();
    let listener = bind_approval_listener_at(&sock).unwrap();

    let id_ok = generate_request_id();
    let fake_ant = format!("{}{}", "sk-ant-api03-", "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890");
    let mut req_ok = make_req(&id_ok, &format!("curl -H {fake_ant}"));
    req_ok.agent = format!("Agent-{fake_ant}");
    req_ok.project = format!("Proj-{fake_ant}");
    req_ok.cwd = Some(format!("/tmp/proj-{fake_ant}"));
    req_ok.tool_name = format!("Tool-{fake_ant}");
    req_ok.rule_verdict = Some(format!("Warn-{fake_ant}"));

    let id_ok_srv = id_ok.clone();
    let handle = std::thread::spawn(move || {
        let (mut s1, _) = listener.accept().unwrap();
        verify_peer_uid(&s1).unwrap();
        let mut line = String::new();
        BufReader::new(&s1).read_line(&mut line).unwrap();
        let wire: ApprovalWireMessage = serde_json::from_str(line.trim()).unwrap();
        match wire {
            ApprovalWireMessage::Request { payload } => {
                assert_eq!(payload.request_id, id_ok_srv);
                assert!(!payload.agent.contains("sk-ant-api03-"));
                assert!(!payload.project.contains("sk-ant-api03-"));
                assert!(!payload.cwd.as_deref().unwrap_or("").contains("sk-ant-api03-"));
                assert!(!payload.tool_name.contains("sk-ant-api03-"));
                assert!(!payload.summary.contains("sk-ant-api03-"));
                assert!(!payload.rule_verdict.as_deref().unwrap_or("").contains("sk-ant-api03-"));
            }
            _ => panic!("expected request"),
        }
        let reply = serde_json::to_string(&ApprovalDecisionMessage {
            request_id: id_ok_srv.clone(),
            decision: ApprovalDecision::Allow,
            reason: None,
            timeout_source: None,
        })
        .unwrap();
        writeln!(s1, "{reply}").unwrap();
        s1.flush().unwrap();

        let (mut s2, _) = listener.accept().unwrap();
        let mut l2 = String::new();
        BufReader::new(&s2).read_line(&mut l2).unwrap();
        let bad_reply = serde_json::to_string(&ApprovalDecisionMessage {
            request_id: "wrong-id".into(),
            decision: ApprovalDecision::Allow,
            reason: None,
            timeout_source: None,
        })
        .unwrap();
        writeln!(s2, "{bad_reply}").unwrap();
        s2.flush().unwrap();

        let (s3, _) = listener.accept().unwrap();
        std::thread::sleep(Duration::from_millis(250));
        drop(s3);
    });

    let got1 =
        request_interactive_approval_at(&sock, &req_ok, Duration::from_secs(2))
            .unwrap()
            .unwrap();
    assert_eq!(got1.decision, ApprovalDecision::Allow);
    assert_eq!(got1.request_id, id_ok);

    let req_mismatch = make_req(&generate_request_id(), "git push");
    assert!(request_interactive_approval_at(&sock, &req_mismatch, Duration::from_secs(2)).is_err());

    let req_timeout = make_req(&generate_request_id(), "npm publish");
    let got3 =
        request_interactive_approval_at(&sock, &req_timeout, Duration::from_millis(80))
            .unwrap()
            .unwrap();
    assert_eq!(got3.decision, ApprovalDecision::Timeout);

    handle.join().unwrap();
    let _ = fs::remove_dir_all(&parent);
}

#[test]
fn send_approval_resolution_at_writes_resolve_wire_message() {
    let sock = short_test_sock_path("res");
    let parent = sock.parent().unwrap().to_path_buf();
    let listener = bind_approval_listener_at(&sock).unwrap();
    let id = generate_request_id();
    let id_srv = id.clone();

    let h = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut line = String::new();
        BufReader::new(&s).read_line(&mut line).unwrap();
        let msg: ApprovalWireMessage = serde_json::from_str(line.trim()).unwrap();
        match msg {
            ApprovalWireMessage::Resolve {
                request_id,
                decision,
                reason,
                ..
            } => {
                assert_eq!(request_id, id_srv);
                assert_eq!(decision, ApprovalDecision::Deny);
                assert_eq!(reason.as_deref(), Some("blocked by operator"));
            }
            _ => panic!("expected resolve"),
        }
        writeln!(s, r#"{{"ok":true}}"#).unwrap();
    });

    let ok = send_approval_resolution_at(
        &sock,
        &id,
        ApprovalDecision::Deny,
        Some("blocked by operator"),
    )
    .unwrap();
    assert!(ok);
    h.join().unwrap();

    let _ = fs::remove_dir_all(&parent);
}

#[test]
fn bounded_deadline_reader_defeats_slowloris_and_oversized_lines() {
    let (mut writer, mut reader) = UnixStream::pair().unwrap();
    let drip = std::thread::spawn(move || {
        for _ in 0..8 {
            let _ = writer.write_all(b"a");
            std::thread::sleep(Duration::from_millis(35));
        }
    });
    let started = Instant::now();
    let err = read_line_bounded_with_deadline(
        &mut reader,
        1024,
        Instant::now() + Duration::from_millis(120),
    )
    .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    assert!(started.elapsed() < Duration::from_millis(400));
    let _ = drip.join();

    let (mut writer2, mut reader2) = UnixStream::pair().unwrap();
    let big = std::thread::spawn(move || {
        let _ = writer2.write_all(&vec![b'x'; 2048]);
    });
    let err2 = read_line_bounded_with_deadline(
        &mut reader2,
        256,
        Instant::now() + Duration::from_secs(1),
    )
    .unwrap_err();
    assert_eq!(err2.kind(), std::io::ErrorKind::InvalidData);
    let _ = big.join();
}

#[test]
fn rejects_symlinked_socket_parent_and_does_not_leak_admin_token_to_custom_socket() {
    let base = PathBuf::from(format!("/tmp/cg_ap_sym_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let real_dir = base.join("real");
    fs::create_dir_all(&real_dir).unwrap();
    let sym_parent = base.join("sym");
    std::os::unix::fs::symlink(&real_dir, &sym_parent).unwrap();

    assert!(
        bind_approval_listener_at(&sym_parent.join("a.sock")).is_err(),
        "binding inside a symlinked parent dir must be rejected"
    );
    assert_eq!(
        resolve_admin_token_for_socket(Path::new("/tmp/custom-untrusted.sock")),
        None,
        "default admin token must never be attached to a non-default socket path"
    );

    let loose_tok = real_dir.join("loose.token");
    fs::write(&loose_tok, "secret-token\n").unwrap();
    fs::set_permissions(&loose_tok, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(read_approval_admin_token(&loose_tok), None);
    fs::set_permissions(&loose_tok, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        read_approval_admin_token(&loose_tok).as_deref(),
        Some("secret-token")
    );

    assert!(bind_approval_listener_at(&sym_parent.join("nested").join("b.sock")).is_err());

    let err_sock = real_dir.join("err.sock");
    let listener = bind_approval_listener_at(&err_sock).unwrap();
    let srv = std::thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let _ = read_line_bounded_with_deadline(
                &mut s,
                MAX_APPROVAL_LINE_BYTES,
                Instant::now() + Duration::from_secs(2),
            );
            let _ = s.write_all(b"{\"ok\":false,\"error\":\"unauthorized\"}\n");
        }
    });
    let list_res = list_pending_approvals_with_token_at(&err_sock, Some("bad"));
    let _ = srv.join();
    assert!(list_res.is_err());

    assert!(!claimed_cwd_matches_peer("/tmp", &real_dir));
    assert!(!claimed_cwd_matches_peer("/Users", &real_dir));
    assert!(claimed_cwd_matches_peer(&real_dir.display().to_string(), &real_dir));

    assert!(!claimed_cwd_matches_peer(
        &real_dir.display().to_string(),
        Path::new("/tmp")
    ));
    assert!(claimed_cwd_matches_peer("/tmp", Path::new("/tmp")));

    let workspace_parent = base.join("workspace_parent");
    let victim_repo = workspace_parent.join("victim_repo");
    let victim_sub = victim_repo.join("src");
    fs::create_dir_all(&victim_sub).unwrap();
    let git_init = std::process::Command::new("git")
        .arg("init")
        .arg("-q")
        .current_dir(&victim_repo)
        .status();
    if git_init.is_ok_and(|s| s.success()) {
        assert!(
            !claimed_cwd_matches_peer(
                &victim_repo.display().to_string(),
                &workspace_parent
            ),
            "peer in parent non-git folder must not target nested git repo"
        );
        assert!(
            !claimed_cwd_matches_peer(
                &workspace_parent.display().to_string(),
                &victim_repo
            ),
            "peer inside git repo must not claim parent non-git folder"
        );
        assert!(
            claimed_cwd_matches_peer(
                &victim_repo.display().to_string(),
                &victim_sub
            ),
            "peer in subdir of git repo may claim its own repo root"
        );
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn phase23_approval_socket_requires_abs_path_locks_live_listener_tightens_cwd_and_maps_error_ack() {
    assert!(bind_approval_listener_at(Path::new("rel.sock")).is_err());
    assert!(bind_approval_listener_at(Path::new("./rel.sock")).is_err());

    let sock = short_test_sock_path("p23lock");
    let parent = sock.parent().unwrap().to_path_buf();
    let listener = bind_approval_listener_at(&sock).unwrap();
    assert!(
        bind_approval_listener_at(&sock).is_err(),
        "second bind while lock is held must fail"
    );
    assert!(
        sock.exists(),
        "live socket must remain intact when duplicate bind fails"
    );

    let srv = std::thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let _ = read_line_bounded_with_deadline(
                &mut s,
                MAX_APPROVAL_LINE_BYTES,
                Instant::now() + Duration::from_secs(2),
            );
            let _ = s.write_all(b"{\"ok\":false,\"error\":\"concurrency limit reached\"}\n");
        }
    });
    let req = make_req(&generate_request_id(), "git push");
    let err = request_interactive_approval_at(&sock, &req, Duration::from_secs(2)).unwrap_err();
    let _ = srv.join();
    assert!(
        matches!(err, crate::CageError::SafetyBlocked(ref msg) if msg.contains("concurrency limit reached")),
        "expected SafetyBlocked for ok:false ack, got {err:?}"
    );

    let repo = parent.join("repo");
    let sub = repo.join("sub");
    fs::create_dir_all(&sub).unwrap();
    let git_init = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(&repo)
        .status();
    if git_init.is_ok_and(|s| s.success()) {
        assert!(
            claimed_cwd_matches_peer(&repo.display().to_string(), &sub),
            "subdir peer may claim its ancestor repo root"
        );
        assert!(
            !claimed_cwd_matches_peer(&sub.display().to_string(), &repo),
            "parent peer must NOT claim a child directory"
        );
    }

    let plain_parent = parent.join("plain_ws");
    let plain_child = plain_parent.join("sub");
    fs::create_dir_all(&plain_child).unwrap();
    assert!(
        !claimed_cwd_matches_peer(&plain_parent.display().to_string(), &plain_child),
        "non-git peer must NOT claim ancestor directory"
    );
    assert!(claimed_cwd_matches_peer(
        &plain_child.display().to_string(),
        &plain_child
    ));

    let _ = fs::remove_dir_all(&parent);
}

#[test]
fn phase27_approval_socket_rejects_shared_tmp_root_and_malformed_frames() {
    let tmp_direct = PathBuf::from(format!("/tmp/cage_p27_direct_{}.sock", std::process::id()));
    assert!(
        matches!(
            bind_approval_listener_at(&tmp_direct),
            Err(crate::CageError::SafetyBlocked(_))
        ),
        "binding directly in /tmp root must be rejected"
    );

    #[cfg(unix)]
    {
        use std::os::unix::net::UnixStream;
        let (mut a, mut b) = UnixStream::pair().unwrap();
        a.write_all(b"{\"op\":\"list\"}\nextra").unwrap();
        drop(a);
        let err = read_line_bounded_with_deadline(
            &mut b,
            1024,
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

        let (mut a2, mut b2) = UnixStream::pair().unwrap();
        a2.write_all(b"{\"op\":\"list\"}").unwrap();
        drop(a2);
        let err2 = read_line_bounded_with_deadline(
            &mut b2,
            1024,
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap_err();
        assert_eq!(err2.kind(), std::io::ErrorKind::UnexpectedEof);
    }
}
