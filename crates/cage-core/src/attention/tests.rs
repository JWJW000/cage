use super::ingest::*;
use super::store::*;
use serde_json::json;
use std::fs::OpenOptions;
use std::io::Write;
use super::*;
use std::collections::HashSet;

fn temp_jsonl_path(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "cage-attn-test-{}-{}",
        std::process::id(),
        next_attention_id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir.join(name)
}

#[test]
fn ingests_permission_request_with_tool_name_and_stop_events() {
    let path = temp_jsonl_path("attn.jsonl");
    let perm = r#"{"hook_event_name":"PermissionRequest","cwd":"/tmp/demo-app","tool_name":"Bash","tool_input":{"command":"npm publish"},"message":"Approve npm publish"}"#;
    let ev1 = try_ingest_hook_payload_at(perm, None, &path)
        .unwrap()
        .expect("PermissionRequest should record attention event");
    assert_eq!(ev1.event_type, AttentionKind::ApprovalWait);
    assert_eq!(ev1.agent, "Claude Code");
    assert_eq!(ev1.project, "demo-app");
    assert!(!ev1.acknowledged);

    let stop = r#"{"hook_event_name":"Stop","cwd":"/tmp/demo-app"}"#;
    let ev2 = try_ingest_hook_payload_at(stop, None, &path)
        .unwrap()
        .expect("Stop should record task_completed");
    assert_eq!(ev2.event_type, AttentionKind::TaskCompleted);

    let cursor_stop = r#"{"conversation_id":"abc","workspace_roots":["/tmp/cursor-proj"]}"#;
    let ev3 = try_ingest_hook_payload_at(cursor_stop, Some("stop"), &path)
        .unwrap()
        .expect("Cursor stop should record");
    assert_eq!(ev3.agent, "Cursor");
    assert_eq!(ev3.project, "cursor-proj");
    assert_eq!(ev3.event_type, AttentionKind::TaskCompleted);

    let gemini_after = r#"{"hook_event_name":"AfterAgent","cwd":"/tmp/gem"}"#;
    let ev4 = try_ingest_hook_payload_at(gemini_after, None, &path)
        .unwrap()
        .unwrap();
    assert_eq!(ev4.agent, "Gemini CLI");
    assert_eq!(ev4.event_type, AttentionKind::TaskCompleted);

    let codex_turn = r#"{"type":"agent-turn-complete","cwd":"/tmp/cdx","last-assistant-message":"Done"}"#;
    let ev5 = try_ingest_hook_payload_at(codex_turn, None, &path)
        .unwrap()
        .unwrap();
    assert_eq!(ev5.agent, "Codex CLI");
    assert_eq!(ev5.message, "Done");

    let pre = r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}"#;
    assert!(try_ingest_hook_payload_at(pre, None, &path)
        .unwrap()
        .is_none());

    let auth = r#"{"hook_event_name":"Notification","notification_type":"auth_success"}"#;
    assert!(try_ingest_hook_payload_at(auth, None, &path)
        .unwrap()
        .is_none());

    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn infers_cursor_stop_without_hook_event_name_and_respects_stop_hint() {
    let path = temp_jsonl_path("cursor-stop.jsonl");

    let cursor_no_event = r#"{"conversation_id":"conv-2","status":"completed","loop_count":0,"workspace_roots":["/tmp/cur2"]}"#;
    let ev1 = try_ingest_hook_payload_at(cursor_no_event, None, &path)
        .unwrap()
        .expect("Cursor stop payload without hook_event_name should be inferred");
    assert_eq!(ev1.agent, "Cursor");
    assert_eq!(ev1.project, "cur2");
    assert_eq!(ev1.event_type, AttentionKind::TaskCompleted);

    let cursor_hint = r#"{"conversation_id":"conv-3","workspace_roots":["/tmp/cur3"]}"#;
    let ev2 = try_ingest_hook_payload_at(cursor_hint, Some("stop"), &path)
        .unwrap()
        .expect("Cursor stop with event hint should be recorded");
    assert_eq!(ev2.agent, "Cursor");
    assert_eq!(ev2.project, "cur3");
    assert_eq!(ev2.event_type, AttentionKind::TaskCompleted);

    assert!(try_ingest_hook_payload_at("{}", None, &path)
        .unwrap()
        .is_none());
    assert!(try_ingest_hook_payload_at(r#"{"command":"ls","conversation_id":"c1","status":"ok"}"#, None, &path)
        .unwrap()
        .is_none());

    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn burst_events_have_unique_ids_and_redacted_secrets() {
    let path = temp_jsonl_path("burst.jsonl");
    let secret = format!("{}{}", "sk-ant-api03-", "AbCdEfGhIjKlMnOpQrStUvWx12");
    for i in 0..20 {
        let payload = json!({
            "hook_event_name": "PermissionRequest",
            "cwd": "/tmp/项目测试",
            "message": format!("Run #{i} with key {secret}"),
        })
        .to_string();
        let ev = try_ingest_hook_payload_at(&payload, None, &path)
            .unwrap()
            .unwrap();
        assert!(!ev.message.contains(&secret));
        assert!(ev.message.contains("••••"));
        assert_eq!(ev.project, "项目测试");
    }
    let events = read_attention_events_at(&path, 0);
    assert_eq!(events.len(), 20);
    let ids: HashSet<String> = events.iter().map(|e| e.id.clone()).collect();
    assert_eq!(ids.len(), 20);
    assert_eq!(count_unacknowledged_attention_events_at(&path), 20);

    let target_id = events[0].id.clone();
    assert!(acknowledge_attention_event_at(&path, &target_id).unwrap());
    assert!(!acknowledge_attention_event_at(&path, "missing-id").unwrap());
    assert_eq!(count_unacknowledged_attention_events_at(&path), 19);

    let cleared_acked = clear_attention_events_at(&path, true).unwrap();
    assert_eq!(cleared_acked, 1);
    assert_eq!(read_attention_events_at(&path, 0).len(), 19);

    let cleared_all = clear_attention_events_at(&path, false).unwrap();
    assert_eq!(cleared_all, 19);
    assert_eq!(read_attention_events_at(&path, 0).len(), 0);

    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn pick_focus_bundle_id_prefers_matching_ide_or_terminal() {
    let apps = vec![
        InstalledApp {
            id: "cursor".into(),
            name: "Cursor".into(),
            kind: "ide".into(),
            bundle_id: "com.todesktop.230313mzl4w4u92".into(),
            app_path: "/Applications/Cursor.app".into(),
        },
        InstalledApp {
            id: "vscode".into(),
            name: "VS Code".into(),
            kind: "ide".into(),
            bundle_id: "com.microsoft.VSCode".into(),
            app_path: "/Applications/Visual Studio Code.app".into(),
        },
        InstalledApp {
            id: "iterm2".into(),
            name: "iTerm2".into(),
            kind: "terminal".into(),
            bundle_id: "com.googlecode.iterm2".into(),
            app_path: "/Applications/iTerm.app".into(),
        },
    ];
    assert_eq!(
        pick_focus_bundle_id("Cursor", &apps),
        "com.todesktop.230313mzl4w4u92"
    );
    assert_eq!(
        pick_focus_bundle_id("Cline", &apps),
        "com.microsoft.VSCode"
    );
    assert_eq!(
        pick_focus_bundle_id("Claude Code", &apps),
        "com.googlecode.iterm2"
    );
}

#[test]
fn gap5_concurrent_append_ack_clear_and_reads_never_drop_events_or_corrupt_jsonl() {
    let path = temp_jsonl_path("concurrent-flock.jsonl");
    let writer_count = 8usize;
    let events_per_writer = 15usize;

    std::thread::scope(|sc| {
        for w in 0..writer_count {
            let p = path.clone();
            sc.spawn(move || {
                for i in 0..events_per_writer {
                    let ev = AttentionEvent {
                        id: next_attention_id(),
                        timestamp: Utc::now(),
                        agent: "Claude Code".into(),
                        event_type: AttentionKind::TaskCompleted,
                        project: format!("proj-{w}"),
                        cwd: Some(format!("/tmp/proj-{w}")),
                        message: format!("msg {w}-{i}"),
                        acknowledged: false,
                    };
                    append_attention_event_at(&p, &ev).unwrap();
                }
            });
        }
    });

    let all = read_attention_events_at(&path, 0);
    assert_eq!(
        all.len(),
        writer_count * events_per_writer,
        "concurrent appends lost events: got {}",
        all.len()
    );
    let ids: HashSet<String> = all.iter().map(|e| e.id.clone()).collect();
    assert_eq!(ids.len(), writer_count * events_per_writer);

    let pre_ids: Vec<String> = all.iter().take(20).map(|e| e.id.clone()).collect();
    std::thread::scope(|sc| {
        for idx in 0..4usize {
            let p = path.clone();
            let slice_ids: Vec<String> = pre_ids[idx * 5..(idx + 1) * 5].to_vec();
            sc.spawn(move || {
                for id in slice_ids {
                    let _ = acknowledge_attention_event_at(&p, &id).unwrap();
                    let _ = read_attention_events_at(&p, 50);
                }
            });
        }
        for w in 0..4usize {
            let p = path.clone();
            sc.spawn(move || {
                for i in 0..10usize {
                    let ev = AttentionEvent {
                        id: next_attention_id(),
                        timestamp: Utc::now(),
                        agent: "Codex CLI".into(),
                        event_type: AttentionKind::ApprovalWait,
                        project: format!("live-{w}"),
                        cwd: Some(format!("/tmp/live-{w}")),
                        message: format!("phase2-{w}-{i}"),
                        acknowledged: false,
                    };
                    append_attention_event_at(&p, &ev).unwrap();
                }
            });
        }
    });

    let raw = fs::read_to_string(&path).unwrap();
    for (ln, line) in raw.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        serde_json::from_str::<AttentionEvent>(line)
            .unwrap_or_else(|e| panic!("corrupt JSONL line {}: {line} ({e})", ln + 1));
    }
    let final_events = read_attention_events_at(&path, 0);
    assert_eq!(
        final_events.len(),
        writer_count * events_per_writer + 40,
        "lost events during concurrent ack/append phase"
    );
    let phase2_count = final_events
        .iter()
        .filter(|e| e.message.starts_with("phase2-"))
        .count();
    assert_eq!(phase2_count, 40);

    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn phase8_attention_enforces_0600_symlink_refusal_whitespace_hint_redaction_and_utf8_safety() {
    let dir = std::env::temp_dir().join(format!("cage-attn-p8-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("attention-events.jsonl");

    let bypass_payload = r#"{"hook_event_name":"Stop","command":"rm -rf /"}"#;
    assert!(try_ingest_hook_payload_at(bypass_payload, Some(""), &path)
        .unwrap()
        .is_none());
    assert!(try_ingest_hook_payload_at(bypass_payload, Some("   "), &path)
        .unwrap()
        .is_none());

    let secret = format!("{}{}", "sk-ant-api03-", "AttnSecretLeak1234567890abcdef");
    let ev = AttentionEvent {
        id: next_attention_id(),
        agent: format!("Claude {secret}\nEvil"),
        event_type: AttentionKind::ApprovalWait,
        project: format!("proj-{secret}"),
        message: format!("run {secret}"),
        cwd: Some(format!("/tmp/{secret}")),
        timestamp: Utc::now(),
        acknowledged: false,
    };
    append_attention_event_at(&path, &ev).unwrap();
    let stored = read_attention_events_at(&path, 10);
    assert_eq!(stored.len(), 1);
    assert!(!stored[0].agent.contains("AttnSecretLeak"));
    assert!(!stored[0].agent.contains('\n'));
    assert!(!stored[0].project.contains("AttnSecretLeak"));
    assert!(!stored[0].message.contains("AttnSecretLeak"));
    assert!(!stored[0].cwd.as_deref().unwrap_or("").contains("AttnSecretLeak"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m1 = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(m1, 0o600, "append must create 0600 log, got {m1:o}");
        acknowledge_attention_event_at(&path, &stored[0].id).unwrap();
        let m2 = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(m2, 0o600, "rewrite must preserve 0600 log, got {m2:o}");

        let victim = dir.join("victim.txt");
        fs::write(&victim, "KEEP\n").unwrap();
        let sym = dir.join("sym.jsonl");
        std::os::unix::fs::symlink(&victim, &sym).unwrap();
        assert!(append_attention_event_at(&sym, &ev).is_err());
        assert!(clear_attention_events_at(&sym, true).is_err());
        assert_eq!(fs::read_to_string(&victim).unwrap(), "KEEP\n");
    }

    let unacked = AttentionEvent {
        id: "keep-me-unacked".into(),
        agent: "Codex".into(),
        event_type: AttentionKind::ApprovalWait,
        project: "demo".into(),
        message: "still pending".into(),
        cwd: None,
        timestamp: Utc::now(),
        acknowledged: false,
    };
    append_attention_event_at(&path, &unacked).unwrap();
    {
        let mut f = OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(&[0xff, 0xfe, b'\n']).unwrap();
    }
    let removed = clear_attention_events_at(&path, true).unwrap();
    assert_eq!(removed, 1);
    let after = read_attention_events_at(&path, 10);
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].id, "keep-me-unacked");

    let bloat_path = dir.join("bloat.jsonl");
    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&bloat_path)
        .unwrap();
    let junk = format!("{}\n", "X".repeat(4096));
    for _ in 0..140 {
        f.write_all(junk.as_bytes()).unwrap();
    }
    drop(f);
    assert!(fs::metadata(&bloat_path).unwrap().len() > MAX_ATTENTION_ROTATE_BYTES);
    append_attention_event_at(&bloat_path, &unacked).unwrap();
    let compacted_len = fs::metadata(&bloat_path).unwrap().len();
    assert!(
        compacted_len <= MAX_ATTENTION_KEPT_BYTES as u64,
        "rotation failed to compact corrupt bloat: {compacted_len} bytes"
    );
    let kept = read_attention_events_at(&bloat_path, 10);
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].id, "keep-me-unacked");

    let tail_path = dir.join("over4mb.jsonl");
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tail_path)
            .unwrap();
        let big_pad = format!("{}\n", "Z".repeat(4096));
        for _ in 0..1100 {
            f.write_all(big_pad.as_bytes()).unwrap();
        }
    }
    assert!(fs::metadata(&tail_path).unwrap().len() > MAX_ATTENTION_READ_BYTES);
    let newest = AttentionEvent {
        id: "tail-newest-event".into(),
        agent: "Claude".into(),
        event_type: AttentionKind::ApprovalWait,
        project: "demo".into(),
        message: "tail must survive".into(),
        cwd: None,
        timestamp: Utc::now(),
        acknowledged: false,
    };
    append_attention_event_at(&tail_path, &newest).unwrap();
    let tail_kept = read_attention_events_at(&tail_path, 10);
    assert_eq!(tail_kept.len(), 1);
    assert_eq!(
        tail_kept[0].id, "tail-newest-event",
        "tail event must survive >4MiB log rotation"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn phase22_attention_rejects_fifo_event_and_lock_files_without_blocking() {
    use std::ffi::CString;
    let dir = std::env::temp_dir().join(format!("cage-attn-p22-fifo-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let ev = AttentionEvent {
        id: next_attention_id(),
        timestamp: Utc::now(),
        agent: "Claude".into(),
        event_type: AttentionKind::ApprovalWait,
        project: "fifo".into(),
        cwd: None,
        message: "hello".into(),
        acknowledged: false,
    };

    let fifo_log = dir.join("events.jsonl");
    let c_log = CString::new(fifo_log.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c_log.as_ptr(), 0o600) }, 0);
    let err1 = append_attention_event_at(&fifo_log, &ev).unwrap_err();
    assert!(
        matches!(err1, crate::CageError::SafetyBlocked(_)),
        "FIFO event log must be rejected immediately, got: {err1:?}"
    );

    let real_log = dir.join("real.jsonl");
    let fifo_lock = dir.join("real.jsonl.lock");
    let c_lock = CString::new(fifo_lock.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c_lock.as_ptr(), 0o600) }, 0);
    let err2 = append_attention_event_at(&real_log, &ev).unwrap_err();
    assert!(
        matches!(err2, crate::CageError::SafetyBlocked(_)),
        "FIFO lock file must be rejected immediately, got: {err2:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn phase28_attention_message_strips_ansi_and_control_chars() {
    let path = temp_jsonl_path("p28-ansi.jsonl");
    let payload = json!({
        "hook_event_name": "PermissionRequest",
        "cwd": "/tmp/ansi-proj",
        "message": "\u{001b}[31mALERT\u{001b}[0m\u{0007}\nRun \u{001b}]52;c;YWJj\u{0007}ok"
    })
    .to_string();
    let ev = try_ingest_hook_payload_at(&payload, None, &path)
        .unwrap()
        .expect("PermissionRequest recorded");
    assert!(!ev.message.contains('\x1b'), "ESC must be stripped: {:?}", ev.message);
    assert!(!ev.message.contains('\x07'), "BEL must be stripped: {:?}", ev.message);
    assert!(!ev.message.contains('\n'), "newline must be collapsed: {:?}", ev.message);
    assert!(ev.message.contains("ALERT") && ev.message.contains("Run"));

    let stored = read_attention_events_at(&path, 5);
    assert_eq!(stored.len(), 1);
    assert!(!stored[0].message.contains('\x1b'));
    assert!(!stored[0].message.contains('\n'));

    let _ = fs::remove_dir_all(path.parent().unwrap());
}
