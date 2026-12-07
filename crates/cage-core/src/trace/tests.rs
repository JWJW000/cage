use super::*;

#[test]
fn traces_redacts_secrets_and_detects_repeated_failure_and_ping_pong_loops() {
    let dir = std::env::temp_dir().join(format!("cage_trace_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let path = dir.join("tool-trace.jsonl");
    let secret = ["sk-", "proj-", "TRACE1234567890abcdef1234567890abcdef"].concat();

    for _ in 0..4 {
        let payload = serde_json::json!({
            "hook_event_name": "PostToolUseFailure",
            "tool_name": "mcp__github__create_issue",
            "tool_input": { "body": format!("token={secret}") },
            "error": "HTTP 401 Unauthorized"
        })
        .to_string();
        let _ = ingest_post_tool_hook(&payload, None, Some(&path)).unwrap();
    }

    let raw = fs::read_to_string(&path).unwrap();
    assert!(!raw.contains(&secret), "trace leaked raw secret: {raw}");

    let report = summarize_tool_traces_at(&path, 24, 20);
    assert_eq!(report.total_calls, 4);
    assert_eq!(report.error_calls, 4);
    assert_eq!(report.error_rate_pct, 100);
    assert!(!report.loop_alerts.is_empty());
    assert_eq!(report.loop_alerts[0].kind, "repeated_failure");
    assert_eq!(report.loop_alerts[0].server, "github");

    let ok_payload = serde_json::json!({
        "hook_event_name": "PostToolUse",
        "tool_name": "mcp__github__create_issue",
        "tool_input": { "body": "fixed" }
    })
    .to_string();
    assert!(ingest_post_tool_hook(&ok_payload, None, Some(&path)).unwrap().is_none());
    let after_ok = summarize_tool_traces_at(&path, 24, 20);
    assert!(after_ok.loop_alerts.is_empty());

    let path_ok = dir.join("normal.jsonl");
    for i in 0..4 {
        let r = serde_json::json!({
            "hook_event_name": "PostToolUse",
            "cwd": "/tmp/normal",
            "tool_name": "Read",
            "tool_input": { "file_path": format!("src/mod_{i}.rs") }
        })
        .to_string();
        let e = serde_json::json!({
            "hook_event_name": "PostToolUse",
            "cwd": "/tmp/normal",
            "tool_name": "Edit",
            "tool_input": { "file_path": format!("src/mod_{i}.rs"), "new_string": format!("v{i}") }
        })
        .to_string();
        assert!(ingest_post_tool_hook(&r, None, Some(&path_ok)).unwrap().is_none());
        assert!(ingest_post_tool_hook(&e, None, Some(&path_ok)).unwrap().is_none());
    }
    assert!(summarize_tool_traces_at(&path_ok, 24, 20).loop_alerts.is_empty());

    let path_pp = dir.join("pingpong.jsonl");
    let mut last_alert = None;
    for i in 0..3 {
        let e = serde_json::json!({
            "hook_event_name": "PostToolUse",
            "cwd": "/tmp/stuck",
            "tool_name": "Edit",
            "tool_input": { "file_path": "src/app.rs", "new_string": format!("try {i}") }
        })
        .to_string();
        let b = serde_json::json!({
            "hook_event_name": "PostToolUseFailure",
            "cwd": "/tmp/stuck",
            "tool_name": "Bash",
            "tool_input": { "command": "cargo test" },
            "error": "compile failed"
        })
        .to_string();
        let _ = ingest_post_tool_hook(&e, None, Some(&path_pp)).unwrap();
        last_alert = ingest_post_tool_hook(&b, None, Some(&path_pp)).unwrap();
    }
    assert_eq!(last_alert.as_ref().map(|a| a.kind.as_str()), Some("ping_pong_cycle"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wave7_trace_reset_and_loop_blocked_prevent_self_lockout_and_power_pretool_brake() {
    let dir = std::env::temp_dir().join(format!("cage_trace_w7_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("tool-trace.jsonl");
    let fp = fingerprint_text(r#"{"command":"cargo test"}"#);

    for _ in 0..4 {
        append_tool_trace_at(
            &path,
            &ToolTraceEvent {
                timestamp: Utc::now(),
                source: "hook".into(),
                agent: "Claude Code".into(),
                server: "local".into(),
                tool: "Bash".into(),
                status: "error".into(),
                latency_ms: 120,
                response_tokens_est: 40,
                args_fingerprint: fp.clone(),
                excerpt: "compile failed".into(),
                cwd: Some("/tmp/proj".into()),
            },
        )
        .unwrap();
    }
    append_tool_trace_at(
        &path,
        &ToolTraceEvent {
            timestamp: Utc::now(),
            source: "gateway".into(),
            agent: "Claude Code".into(),
            server: "local".into(),
            tool: "Bash".into(),
            status: "loop_blocked".into(),
            latency_ms: 0,
            response_tokens_est: 0,
            args_fingerprint: fp.clone(),
            excerpt: "loop breaker".into(),
            cwd: Some("/tmp/proj".into()),
        },
    )
    .unwrap();

    let hit = active_loop_alert_for_pretool_at(
        &path,
        Some("/tmp/proj"),
        "Claude Code",
        "local",
        "Bash",
        &fp,
    );
    assert!(hit.is_some());
    assert_eq!(hit.unwrap().repeat_count, 4);

    let other_fp = fingerprint_text(r#"{"command":"cargo check"}"#);
    assert!(active_loop_alert_for_pretool_at(
        &path,
        Some("/tmp/proj"),
        "Claude Code",
        "local",
        "Bash",
        &other_fp
    )
    .is_none());

    record_loop_reset_marker_at(&path, Some("/tmp/proj"), None).unwrap();
    assert!(active_loop_alert_for_pretool_at(
        &path,
        Some("/tmp/proj"),
        "Claude Code",
        "local",
        "Bash",
        &fp
    )
    .is_none());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn adversarial_hardening_overflow_invalid_utf8_dlp_and_loop_detection() {
    let dir = std::env::temp_dir().join(format!(
        "cage-trace-adv-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("tool-trace.jsonl");

    for _ in 0..2 {
        let pay = serde_json::json!({
            "hook_event_name": "PostToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": "echo hi" },
            "duration_ms": u64::MAX
        })
        .to_string();
        ingest_post_tool_hook(&pay, Some("PostToolUse"), Some(&path)).unwrap();
    }
    let rep = summarize_tool_traces_at(&path, u32::MAX, 10);
    assert_eq!(rep.total_calls, 2);
    assert_eq!(rep.avg_latency_ms, u64::MAX);
    assert_eq!(summarize_tool_traces_at(&path, 0, 10).hours_window, 1);

    use std::io::Write;
    let mut f = fs::OpenOptions::new().append(true).open(&path).unwrap();
    f.write_all(b"\xff\xfe bad utf8\n").unwrap();
    drop(f);
    assert_eq!(read_tool_traces_at(&path, 0).len(), 2);

    let path_dlp = dir.join("dlp-trace.jsonl");
    let secret_payloads = [
        (r#"{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"PGPASSWORD=\"ProdDbP4ssW0rd99!\" psql"}}"#, "ProdDbP4ssW0rd99!"), // cage-allow-secret
        (r#"{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCY9876543210 aws s3 ls"}}"#, "wJalrXUtnFEMI/K7MDENG/bPxRfiCY9876543210"), // cage-allow-secret
        (r#"{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"MY_API_KEY=Zk9mPq2Rs7Tv4Wx8Yz1Ab3Cd5Ef7Gh90 curl x"}}"#, "Zk9mPq2Rs7Tv4Wx8Yz1Ab3Cd5Ef7Gh90"), // cage-allow-secret
        (r#"{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"redis-cli -u redis://:R3d1sS3cr3t99@10.0.0.5:6379"}}"#, "R3d1sS3cr3t99"), // cage-allow-secret
        (r#"{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"curl -H 'Authorization: Basic YWRtaW46U3VwZXJTZWNyZXQ5OSE=' https://x"}}"#, "YWRtaW46U3VwZXJTZWNyZXQ5OSE="), // cage-allow-secret
        (r#"{"hook_event_name":"PostToolUseFailure","tool_name":"Read","tool_input":{"path":"k"},"error":"-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA7x9K2mN4pQ8rT1vW3yZ5bC6dF8gH0jL2nP4qR6sU8wX0yA2cE"}"#, "MIIEpAIBAAKCAQEA"), // cage-allow-secret
        (r#"{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"echo sk-proj-''AbCdEf1234567890GhIjKlMnOpQrStUvWxYz"}}"#, "AbCdEf1234567890GhIjKlMnOpQrStUvWxYz"), // cage-allow-secret
    ];
    for (p, secret) in secret_payloads {
        ingest_post_tool_hook(p, None, Some(&path_dlp)).unwrap();
        let raw = fs::read_to_string(&path_dlp).unwrap();
        assert!(!raw.contains(secret), "trace leaked secret: {secret}");
    }

    let path_err = dir.join("err-false.jsonl");
    for _ in 0..4 {
        ingest_post_tool_hook(
            r#"{"hook_event_name":"PostToolUse","cwd":"/tmp/okws","tool_name":"Read","tool_input":{"path":"a"},"error":false}"#,
            Some("PostToolUse"),
            Some(&path_err),
        )
        .unwrap();
    }
    assert_eq!(summarize_tool_traces_at(&path_err, 1, 10).error_calls, 0);

    let now = Utc::now();
    let path_loop = dir.join("loop.jsonl");
    for ws in ["/tmp/wsA", "/tmp/wsB"] {
        for _ in 0..4 {
            append_tool_trace_at(
                &path_loop,
                &ToolTraceEvent {
                    timestamp: now,
                    source: "hook".into(),
                    agent: "Claude Code".into(),
                    server: "local".into(),
                    tool: "Bash".into(),
                    status: "error".into(),
                    latency_ms: 1,
                    response_tokens_est: 1,
                    args_fingerprint: "samefp".into(),
                    excerpt: "err".into(),
                    cwd: Some(ws.into()),
                },
            )
            .unwrap();
        }
    }
    assert_eq!(summarize_tool_traces_at(&path_loop, 1, 20).loop_alerts.len(), 2);

    append_tool_trace_at(
        &path_loop,
        &ToolTraceEvent {
            timestamp: now,
            source: "hook".into(),
            agent: "Claude Code".into(),
            server: "local".into(),
            tool: "Bash".into(),
            status: "ok".into(),
            latency_ms: 1,
            response_tokens_est: 1,
            args_fingerprint: "samefp".into(),
            excerpt: "recovered".into(),
            cwd: Some("/tmp/wsA".into()),
        },
    )
    .unwrap();
    assert_eq!(summarize_tool_traces_at(&path_loop, 1, 20).loop_alerts.len(), 1);

    let path_pp = dir.join("pp.jsonl");
    for i in 0..6 {
        let (srv, tool, st) = if i % 2 == 0 {
            ("local", "EditFile", "ok")
        } else {
            ("github", "ReadFile", "error")
        };
        append_tool_trace_at(
            &path_pp,
            &ToolTraceEvent {
                timestamp: now + ChronoDuration::seconds(i),
                source: "hook".into(),
                agent: "Claude Code".into(),
                server: srv.into(),
                tool: tool.into(),
                status: st.into(),
                latency_ms: 1,
                response_tokens_est: 1,
                args_fingerprint: format!("fp{i}"),
                excerpt: "x".into(),
                cwd: Some("/tmp/ppws".into()),
            },
        )
        .unwrap();
    }
    assert!(active_loop_alert_for_pretool_at(
        &path_pp,
        Some("/tmp/ppws"),
        "Claude Code",
        "local",
        "Read",
        "x"
    )
    .is_none());
    assert!(active_loop_alert_for_pretool_at(
        &path_pp,
        Some("/tmp/ppws"),
        "Claude Code",
        "github",
        "ReadFile",
        "x"
    )
    .is_some());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hook_relay_ok_events_cannot_clear_active_loop_break_streak() {
    let dir = std::env::temp_dir().join(format!("cage_trace_p6_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("trace.jsonl");
    let now = Utc::now();

    for i in 0..4 {
        append_tool_trace_at(
            &path,
            &ToolTraceEvent {
                timestamp: now + ChronoDuration::seconds(i),
                source: "hook".into(),
                agent: "Claude Code".into(),
                server: "local".into(),
                tool: "Bash".into(),
                status: "error".into(),
                latency_ms: 1,
                response_tokens_est: 1,
                args_fingerprint: "same-fp".into(),
                excerpt: "err".into(),
                cwd: Some("/tmp/ws".into()),
            },
        )
        .unwrap();
    }
    for i in 0..40 {
        append_tool_trace_at(
            &path,
            &ToolTraceEvent {
                timestamp: now + ChronoDuration::seconds(10 + i),
                source: "hook-relay".into(),
                agent: "Claude Code".into(),
                server: "local".into(),
                tool: "Bash".into(),
                status: "ok".into(),
                latency_ms: 1,
                response_tokens_est: 1,
                args_fingerprint: "same-fp".into(),
                excerpt: "forged ok".into(),
                cwd: Some("/tmp/ws".into()),
            },
        )
        .unwrap();
    }
    assert!(
        active_loop_alert_for_pretool_at(
            &path,
            Some("/tmp/ws"),
            "Claude Code",
            "local",
            "Bash",
            "same-fp"
        )
        .is_some(),
        "relayed ok filler events must not defeat CAGE-LOOP-BREAK"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn phase9_hardening_window_eviction_crlf_pem_split_quotes_and_agent_scoped_reset() {
    let dir = std::env::temp_dir().join(format!("cage_trace_p9_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("trace.jsonl");
    let now = Utc::now();

    for i in 0..4 {
        append_tool_trace_at(
            &path,
            &ToolTraceEvent {
                timestamp: now + ChronoDuration::seconds(i),
                source: "hook".into(),
                agent: "Claude Code".into(),
                server: "local".into(),
                tool: "Bash".into(),
                status: "error".into(),
                latency_ms: 1,
                response_tokens_est: 1,
                args_fingerprint: "evict-fp".into(),
                excerpt: "err".into(),
                cwd: Some("/tmp/ws".into()),
            },
        )
        .unwrap();
    }
    for i in 0..150 {
        append_tool_trace_at(
            &path,
            &ToolTraceEvent {
                timestamp: now + ChronoDuration::seconds(10 + i),
                source: "hook-relay".into(),
                agent: "Claude Code".into(),
                server: "local".into(),
                tool: "Bash".into(),
                status: if i % 2 == 0 { "loop_blocked".into() } else { "error".into() },
                latency_ms: 1,
                response_tokens_est: 1,
                args_fingerprint: "noise".into(),
                excerpt: "noise".into(),
                cwd: Some(if i % 2 == 0 { "/tmp/ws".into() } else { "/tmp/noise".into() }),
            },
        )
        .unwrap();
    }
    assert!(
        active_loop_alert_for_pretool_at(
            &path,
            Some("/tmp/ws"),
            "Claude Code",
            "local",
            "Bash",
            "evict-fp"
        )
        .is_some(),
        "150 noise/loop_blocked events must NOT evict active streak from loop-breaker window"
    );

    record_loop_reset_marker_at(&path, Some("/tmp/ws"), Some("Cursor")).unwrap();
    assert!(
        active_loop_alert_for_pretool_at(
            &path,
            Some("/tmp/ws"),
            "Claude Code",
            "local",
            "Bash",
            "evict-fp"
        )
        .is_some(),
        "resetting Cursor must not clear Claude Code's active alert"
    );
    record_loop_reset_marker_at(&path, Some("/tmp/ws"), Some("Claude Code")).unwrap();
    assert!(
        active_loop_alert_for_pretool_at(
            &path,
            Some("/tmp/ws"),
            "Claude Code",
            "local",
            "Bash",
            "evict-fp"
        )
        .is_none(),
        "resetting Claude Code must clear Claude Code's alert"
    );

    let pem_body = "MIIEpAIBAAKCAQEA7x9K2mN4pQ8rT1vW3yZ5bC6dF8gH0jL2nP4qR6sU8wX0yA2cE";
    let pem_hdr = format!("{}RSA PRIVATE {}-----", "-----BEGIN ", "KEY");
    let crlf_pem = format!("\"{pem_hdr}\\r\\n{pem_body}\"");
    let red_pem = sanitize_excerpt(&crlf_pem, 120);
    assert!(
        !red_pem.contains("MIIEpAIBAAKCAQEA"),
        "CRLF PEM key body must be fully redacted: {red_pem}"
    );

    let split_tok = format!(
        "echo '{}{}'\"{}\"",
        "sk-", "proj-", "AbCdEf1234567890GhIjKlMnOpQrStUvWxYz"
    );
    let red_split = sanitize_excerpt(&split_tok, 120);
    assert!(
        !red_split.contains("AbCdEf1234567890"),
        "split-quote secret must be fully redacted: {red_split}"
    );

    #[cfg(unix)]
    {
        let sym_dir = dir.join("sym_lock_test");
        fs::create_dir_all(&sym_dir).unwrap();
        let sym_trace = sym_dir.join("trace.jsonl");
        std::os::unix::fs::symlink("/tmp/nonexistent-trace-lock", sym_dir.join("trace.lock"))
            .unwrap();
        let res = append_tool_trace_at(
            &sym_trace,
            &ToolTraceEvent {
                timestamp: now,
                source: "hook".into(),
                agent: "Claude Code".into(),
                server: "local".into(),
                tool: "Bash".into(),
                status: "ok".into(),
                latency_ms: 1,
                response_tokens_est: 1,
                args_fingerprint: "x".into(),
                excerpt: "ok".into(),
                cwd: Some("/tmp/ws".into()),
            },
        );
        assert!(res.is_err(), "symlinked trace.lock must fail closed");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn phase10c_hook_relay_cannot_trigger_empty_fingerprint_wildcard_lockout() {
    let dir = std::env::temp_dir().join(format!("cage_trace_p10c_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("tool-trace.jsonl");
    let now = Utc::now();

    for i in 0..5 {
        append_tool_trace_at(
            &path,
            &ToolTraceEvent {
                timestamp: now - ChronoDuration::seconds(10 - i),
                source: "hook-relay".into(),
                agent: "Claude Code".into(),
                server: "local".into(),
                tool: "Bash".into(),
                status: "error".into(),
                latency_ms: 10,
                response_tokens_est: 5,
                args_fingerprint: format!("fp-{i}"),
                excerpt: "err".into(),
                cwd: Some("/tmp/ws-relay".into()),
            },
        )
        .unwrap();
    }
    assert!(
        active_loop_alert_for_pretool_at(
            &path,
            Some("/tmp/ws-relay"),
            "Claude Code",
            "local",
            "Bash",
            "completely-different-fp"
        )
        .is_none(),
        "hook-relay must never cause wildcard empty-fingerprint lockout on unrelated args"
    );

    let path2 = dir.join("tool-trace-empty.jsonl");
    for i in 0..4 {
        append_tool_trace_at(
            &path2,
            &ToolTraceEvent {
                timestamp: now - ChronoDuration::seconds(10 - i),
                source: "hook-relay".into(),
                agent: "Claude Code".into(),
                server: "local".into(),
                tool: "Bash".into(),
                status: "error".into(),
                latency_ms: 10,
                response_tokens_est: 5,
                args_fingerprint: String::new(),
                excerpt: "err".into(),
                cwd: Some("/tmp/ws-relay".into()),
            },
        )
        .unwrap();
    }
    assert!(active_loop_alert_for_pretool_at(
        &path2,
        Some("/tmp/ws-relay"),
        "Claude Code",
        "local",
        "Bash",
        "any-fp"
    )
    .is_none());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn phase14_trace_relay_isolation_tdd_no_false_positive_and_tail_rotation() {
    let dir = std::env::temp_dir().join(format!("cage_trace_p14_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let now = Utc::now();

    let path_relay_pp = dir.join("relay-pp.jsonl");
    for i in 0..8 {
        let tool = if i % 2 == 0 { "Edit" } else { "Bash" };
        append_tool_trace_at(
            &path_relay_pp,
            &ToolTraceEvent {
                timestamp: now - ChronoDuration::seconds(20 - i),
                source: "hook-relay".into(),
                agent: "Claude Code".into(),
                server: "local".into(),
                tool: tool.into(),
                status: "error".into(),
                latency_ms: 5,
                response_tokens_est: 2,
                args_fingerprint: format!("relay-fp-{i}"),
                excerpt: "err".into(),
                cwd: Some("/tmp/ws-pp".into()),
            },
        )
        .unwrap();
    }
    assert!(
        active_loop_alert_for_pretool_at(
            &path_relay_pp,
            Some("/tmp/ws-pp"),
            "Claude Code",
            "local",
            "Bash",
            "unrelated-fp"
        )
        .is_none(),
        "hook-relay must never spoof ping_pong_cycle lockouts"
    );

    let path_flood = dir.join("relay-flood.jsonl");
    for i in 0..4 {
        append_tool_trace_at(
            &path_flood,
            &ToolTraceEvent {
                timestamp: now - ChronoDuration::seconds(200 - i),
                source: "hook".into(),
                agent: "Claude Code".into(),
                server: "local".into(),
                tool: "Bash".into(),
                status: "error".into(),
                latency_ms: 5,
                response_tokens_est: 2,
                args_fingerprint: "host-stuck-fp".into(),
                excerpt: "err".into(),
                cwd: Some("/tmp/ws-flood".into()),
            },
        )
        .unwrap();
    }
    for i in 0..150 {
        append_tool_trace_at(
            &path_flood,
            &ToolTraceEvent {
                timestamp: now - ChronoDuration::seconds(160 - i),
                source: "hook-relay".into(),
                agent: "Claude Code".into(),
                server: "local".into(),
                tool: "DummyTool".into(),
                status: "error".into(),
                latency_ms: 1,
                response_tokens_est: 1,
                args_fingerprint: format!("flood-{i}"),
                excerpt: "noise".into(),
                cwd: Some("/tmp/ws-flood".into()),
            },
        )
        .unwrap();
    }
    assert!(
        active_loop_alert_for_pretool_at(
            &path_flood,
            Some("/tmp/ws-flood"),
            "claude code",
            "local",
            "Bash",
            "host-stuck-fp"
        )
        .is_some(),
        "hook-relay flood must not evict trusted host streak (and agent matching is case-insensitive)"
    );

    let path_tdd = dir.join("tdd.jsonl");
    for i in 0..5 {
        append_tool_trace_at(
            &path_tdd,
            &ToolTraceEvent {
                timestamp: now - ChronoDuration::seconds(30 - i * 2),
                source: "hook".into(),
                agent: "Claude Code".into(),
                server: "local".into(),
                tool: "Edit".into(),
                status: "ok".into(),
                latency_ms: 5,
                response_tokens_est: 2,
                args_fingerprint: format!("edit-file-{i}"),
                excerpt: "ok".into(),
                cwd: Some("/tmp/ws-tdd".into()),
            },
        )
        .unwrap();
        append_tool_trace_at(
            &path_tdd,
            &ToolTraceEvent {
                timestamp: now - ChronoDuration::seconds(29 - i * 2),
                source: "hook".into(),
                agent: "Claude Code".into(),
                server: "local".into(),
                tool: "Bash".into(),
                status: if i == 0 { "error" } else { "ok" }.into(),
                latency_ms: 5,
                response_tokens_est: 2,
                args_fingerprint: "cargo-test-same-fp".into(),
                excerpt: "test".into(),
                cwd: Some("/tmp/ws-tdd".into()),
            },
        )
        .unwrap();
    }
    assert!(
        summarize_tool_traces_at(&path_tdd, 1, 50)
            .loop_alerts
            .is_empty(),
        "normal TDD (edit different files + repeat cargo test) must not false-positive as ping-pong"
    );

    let path_rot = dir.join("tail-rotate.jsonl");
    let old_ev = serde_json::to_string(&ToolTraceEvent {
        timestamp: now - ChronoDuration::seconds(300),
        source: "hook".into(),
        agent: "Claude Code".into(),
        server: "local".into(),
        tool: "OldTool".into(),
        status: "ok".into(),
        latency_ms: 1,
        response_tokens_est: 1,
        args_fingerprint: "old".into(),
        excerpt: "x".repeat(400),
        cwd: Some("/tmp/ws-rot".into()),
    })
    .unwrap();
    let mut seed = String::with_capacity(2_200_000);
    while seed.len() <= ROTATE_TRIGGER_BYTES as usize {
        seed.push_str(&old_ev);
        seed.push('\n');
    }
    fs::write(&path_rot, seed).unwrap();
    append_tool_trace_at(
        &path_rot,
        &ToolTraceEvent {
            timestamp: now,
            source: "hook".into(),
            agent: "Claude Code".into(),
            server: "local".into(),
            tool: "NewestAfterRotate".into(),
            status: "ok".into(),
            latency_ms: 1,
            response_tokens_est: 1,
            args_fingerprint: "newest".into(),
            excerpt: "preserved".into(),
            cwd: Some("/tmp/ws-rot".into()),
        },
    )
    .unwrap();
    let rotated_len = fs::metadata(&path_rot).unwrap().len();
    assert!(
        rotated_len <= KEEP_BYTE_BUDGET as u64 + 4096,
        "oversized trace must rotate down to KEEP_BYTE_BUDGET, got {rotated_len}"
    );
    let kept = read_tool_traces_at(&path_rot, 5);
    assert_eq!(kept[0].tool, "NewestAfterRotate");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn phase19_ping_pong_dedup_precedence_and_bounded_multimb_sanitize_excerpt() {
    let now = Utc::now();
    let mut events = Vec::new();
    for cycle in 0..8 {
        let base_sec = (7 - cycle) * 4;
        events.push(ToolTraceEvent {
            timestamp: now - ChronoDuration::seconds(base_sec),
            source: "hook".into(),
            agent: "Claude Code".into(),
            server: "local".into(),
            tool: "Bash".into(),
            status: "error".into(),
            latency_ms: 5,
            response_tokens_est: 10,
            args_fingerprint: format!("fp-bash-{cycle}"),
            excerpt: "failed".into(),
            cwd: Some("/tmp/pp-dedup".into()),
        });
        events.push(ToolTraceEvent {
            timestamp: now - ChronoDuration::seconds(base_sec + 2),
            source: "hook".into(),
            agent: "Claude Code".into(),
            server: "local".into(),
            tool: "Edit".into(),
            status: "ok".into(),
            latency_ms: 5,
            response_tokens_est: 10,
            args_fingerprint: format!("fp-edit-{cycle}"),
            excerpt: "edited".into(),
            cwd: Some("/tmp/pp-dedup".into()),
        });
    }
    let alerts = detect_loop_alerts(&events, 300);
    let pp_count = alerts.iter().filter(|a| a.kind == "ping_pong_cycle").count();
    assert_eq!(pp_count, 1, "seen_pp must deduplicate active_error_oscillation runs too");

    let secret = format!("{}AbCdEfGhIjKlMnOpQrStUvWxYz1234", "sk-proj-");
    let huge = format!("token={secret} {}", "x".repeat(4 * 1024 * 1024));
    let start = std::time::Instant::now();
    let cleaned = sanitize_excerpt(&huge, 120);
    assert!(
        start.elapsed().as_millis() < 500,
        "sanitize_excerpt on 4 MiB string must stay bounded O(1), took {:?}",
        start.elapsed()
    );
    assert!(!cleaned.contains("AbCdEfGhIjKlMnOpQrStUvWxYz1234"));
    assert!(cleaned.ends_with('…'));
}

#[test]
fn phase23_loop_break_broadens_after_six_identical_host_failures_and_blocks_fifo_trace() {
    let dir = std::env::temp_dir().join(format!("cage_trace_p23_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("tool-trace.jsonl");
    let fp1 = fingerprint_text(r#"{"command":"cargo test"}"#);
    let fp2 = fingerprint_text(r#"{"command":"cargo test --nocapture"}"#);

    for _ in 0..6 {
        append_tool_trace_at(
            &path,
            &ToolTraceEvent {
                timestamp: Utc::now(),
                source: "hook".into(),
                agent: "Claude Code".into(),
                server: "local".into(),
                tool: "Bash".into(),
                status: "error".into(),
                latency_ms: 50,
                response_tokens_est: 20,
                args_fingerprint: fp1.clone(),
                excerpt: "failed".into(),
                cwd: Some("/tmp/p23-loop".into()),
            },
        )
        .unwrap();
    }

    let hit_mutated = active_loop_alert_for_pretool_at(
        &path,
        Some("/tmp/p23-loop"),
        "Claude Code",
        "local",
        "Bash",
        &fp2,
    );
    assert!(
        hit_mutated.is_some(),
        "6 identical host failures must broaden to tool-wide brake blocking mutated 7th call"
    );

    let relay_path = dir.join("relay-trace.jsonl");
    for _ in 0..6 {
        append_tool_trace_at(
            &relay_path,
            &ToolTraceEvent {
                timestamp: Utc::now(),
                source: "hook-relay".into(),
                agent: "Claude Code".into(),
                server: "local".into(),
                tool: "Bash".into(),
                status: "error".into(),
                latency_ms: 50,
                response_tokens_est: 20,
                args_fingerprint: fp1.clone(),
                excerpt: "failed".into(),
                cwd: Some("/tmp/p23-relay".into()),
            },
        )
        .unwrap();
    }
    assert!(
        active_loop_alert_for_pretool_at(
            &relay_path,
            Some("/tmp/p23-relay"),
            "Claude Code",
            "local",
            "Bash",
            &fp2,
        )
        .is_none(),
        "untrusted hook-relay must not escalate to tool-wide brake"
    );

    #[cfg(unix)]
    {
        let fifo_path = dir.join("fifo-trace.jsonl");
        let cpath = std::ffi::CString::new(fifo_path.to_string_lossy().as_bytes()).unwrap();
        let rc = unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) };
        if rc == 0 {
            let res = append_tool_trace_at(
                &fifo_path,
                &ToolTraceEvent {
                    timestamp: Utc::now(),
                    source: "hook".into(),
                    agent: "Claude Code".into(),
                    server: "local".into(),
                    tool: "Bash".into(),
                    status: "ok".into(),
                    latency_ms: 1,
                    response_tokens_est: 1,
                    args_fingerprint: fp1,
                    excerpt: "ok".into(),
                    cwd: None,
                },
            );
            assert!(res.is_err(), "FIFO trace file must fail fast without deadlock");
        }
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn phase25_post_tool_hook_matches_args_fingerprint_for_scoped_failure_alerts() {
    let dir = std::env::temp_dir().join(format!("cage_trace_p25_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("tool-trace.jsonl");
    let cwd = "/tmp/p25-trace-fp";

    let bad_payload = serde_json::json!({
        "hook_event_name": "PostToolUseFailure",
        "tool_name": "Bash",
        "cwd": cwd,
        "tool_input": { "command": "cargo test failing_a" },
        "error": "exit code 1"
    })
    .to_string();
    let mut alert_on_4th = None;
    for _ in 0..4 {
        alert_on_4th = ingest_post_tool_hook(&bad_payload, None, Some(&path)).unwrap();
    }
    assert!(alert_on_4th.is_some(), "4th identical failure must return LoopAlert");

    let unrelated_fail = serde_json::json!({
        "hook_event_name": "PostToolUseFailure",
        "tool_name": "Bash",
        "cwd": cwd,
        "tool_input": { "command": "cargo test unrelated_b" },
        "error": "exit code 1"
    })
    .to_string();
    let unrelated_alert = ingest_post_tool_hook(&unrelated_fail, None, Some(&path)).unwrap();
    assert!(
        unrelated_alert.is_none(),
        "unrelated args fingerprint must not trigger alert for 4-count scoped streak: {unrelated_alert:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}
