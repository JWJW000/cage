use super::*;
use super::search::build_focused_snippet;
use std::process::Command;


#[test]
fn searches_replays_coalesced_claude_turns_and_redacts_pem_and_api_keys_on_export() {
    let home = std::env::temp_dir().join(format!("cage_transcripts_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&home);
    let cdir = home.join(".claude/projects/-Users-alice-demo");
    fs::create_dir_all(&cdir).unwrap();

    let fake_key = format!("{}{}", "sk-ant-api03-", "SecretLeakToken1234567890abcdef");
    let t0 = "2026-12-01T10:00:00Z";
    let t1 = "2026-12-01T10:08:00Z";
    let lines = [
        serde_json::json!({
            "type": "user",
            "sessionId": "sess-xyz-123",
            "cwd": "/Users/alice/demo",
            "timestamp": t0,
            "message": { "role": "user", "content": format!("修复 PostgreSQL 连接池超时问题，临时用了 {fake_key}") }
        })
        .to_string(),
        serde_json::json!({
            "type": "assistant",
            "sessionId": "sess-xyz-123",
            "cwd": "/Users/alice/demo",
            "timestamp": t0,
            "message": {
                "id": "msg_1",
                "model": "claude-sonnet-4-5",
                "usage": { "input_tokens": 1000, "cache_creation_input_tokens": 30000, "cache_read_input_tokens": 0, "output_tokens": 2 },
                "content": [{ "type": "text", "text": "已排查连接池参数" }]
            }
        })
        .to_string(),
        serde_json::json!({
            "type": "assistant",
            "sessionId": "sess-xyz-123",
            "cwd": "/Users/alice/demo",
            "timestamp": t0,
            "message": {
                "id": "msg_1",
                "model": "claude-sonnet-4-5",
                "usage": { "input_tokens": 1000, "cache_creation_input_tokens": 30000, "cache_read_input_tokens": 0, "output_tokens": 1200 },
                "content": [{ "type": "tool_use", "name": "Edit", "input": {} }]
            }
        })
        .to_string(),
        serde_json::json!({
            "type": "assistant",
            "sessionId": "sess-xyz-123",
            "cwd": "/Users/alice/demo",
            "timestamp": t1,
            "message": {
                "id": "msg_2",
                "model": "claude-sonnet-4-5",
                "usage": { "input_tokens": 500, "cache_creation_input_tokens": 35000, "cache_read_input_tokens": 0, "output_tokens": 400 },
                "content": [{ "type": "text", "text": format!("-----BEGIN {}-----\nMIIEPRIVATEBODYSECRET\n-----END {}-----\n完成修复", "RSA PRIVATE KEY", "RSA PRIVATE KEY") }]
            }
        })
        .to_string(),
    ];
    fs::write(cdir.join("sess-xyz-123.jsonl"), lines.join("\n") + "\n").unwrap();

    let search =
        search_session_transcripts_in(&home, "PostgreSQL 连接池", Some("claude"), None, Some(30), 10);
    assert_eq!(search.hits.len(), 1);
    assert_eq!(search.hits[0].session_id, "claude:sess-xyz-123");
    assert!(!search.hits[0].snippet.contains(&fake_key));

    let cfg = CageConfig::default();
    let replay =
        replay_session_transcript_in(&home, &cfg, "claude:sess-xyz-123", true, true, 100)
            .unwrap();
    assert_eq!(replay.total_turns, 3);
    assert_eq!(replay.project, "~/demo");
    assert_eq!(replay.turns[1].output_tokens, 1200);
    assert_eq!(replay.turns[1].tools_called, vec!["Edit"]);
    assert_eq!(replay.turns[2].cache_waste_tag.as_deref(), Some("ttl_expiry"));
    assert!(replay.total_wasted_usd > 0.05);

    let exp_md = export_session_transcript_in(
        &home,
        &cfg,
        "claude:sess-xyz-123",
        "markdown",
        true,
        true,
        None,
    )
    .unwrap();
    assert!(!exp_md.content.contains(&fake_key));
    assert!(!exp_md.content.contains("MIIEPRIVATEBODYSECRET"));
    assert!(exp_md.content.contains("[REDACTED:PEM_PRIVATE_KEY]"));

    let exp_html = export_session_transcript_in(
        &home,
        &cfg,
        "claude:sess-xyz-123",
        "html",
        true,
        true,
        None,
    )
    .unwrap();
    assert!(exp_html.content.contains("<!doctype html>"));
    assert!(!exp_html.content.contains("MIIEPRIVATEBODYSECRET"));

    let oc_dir = home.join(".local/share/opencode");
    fs::create_dir_all(&oc_dir).unwrap();
    let oc_db = oc_dir.join("opencode.db");
    fs::write(&oc_db, b"SQLite format 3\0").unwrap();
    let oc_err = resolve_session_context_in(&home, &oc_db.display().to_string()).unwrap_err();
    assert!(
        oc_err.to_string().contains("opencode:<session_id>"),
        "expected opencode:<session_id> guidance, got: {oc_err}"
    );

    let direct_allowed = cdir.join("sess-xyz-123.jsonl");
    let ok_direct = replay_session_transcript_in(
        &home,
        &cfg,
        &direct_allowed.display().to_string(),
        true,
        true,
        50,
    );
    assert!(ok_direct.is_ok(), "direct path inside .claude/projects should succeed");

    let outside = home.join("outside.jsonl");
    fs::write(&outside, lines.join("\n") + "\n").unwrap();
    let blocked_outside = replay_session_transcript_in(
        &home,
        &cfg,
        &outside.display().to_string(),
        false,
        false,
        50,
    );
    assert!(
        blocked_outside.is_err(),
        "direct path outside agent transcript roots must be rejected"
    );

    #[cfg(unix)]
    {
        let outside_secret = home.join("outside_secret.jsonl");
        fs::write(
            &outside_secret,
            serde_json::json!({
                "type": "user",
                "sessionId": "outside-evil-1",
                "cwd": "/etc",
                "timestamp": t0,
                "message": { "role": "user", "content": "TOP_SECRET_OUTSIDE_SYM_FILE" }
            })
            .to_string()
                + "\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(&outside_secret, cdir.join("outside-evil-1.jsonl")).unwrap();

        let outside_dir = home.join("outside_dir");
        fs::create_dir_all(&outside_dir).unwrap();
        fs::write(
            outside_dir.join("outside-dir-2.jsonl"),
            serde_json::json!({
                "type": "user",
                "sessionId": "outside-dir-2",
                "cwd": "/etc",
                "timestamp": t0,
                "message": { "role": "user", "content": "TOP_SECRET_OUTSIDE_SYM_DIR" }
            })
            .to_string()
                + "\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(&outside_dir, home.join(".claude/projects/-symdir")).unwrap();

        assert!(replay_session_transcript_in(&home, &cfg, "claude:outside-evil-1", true, true, 50).is_err());
        assert!(replay_session_transcript_in(&home, &cfg, "claude:outside-dir-2", true, true, 50).is_err());
        assert!(resolve_session_context_in(&home, "claude:outside-evil-1").is_err());
        assert!(resolve_session_context_in(&home, "claude:outside-dir-2").is_err());
        let sym_search =
            search_session_transcripts_in(&home, "TOP_SECRET_OUTSIDE", Some("claude"), None, None, 10);
        assert_eq!(sym_search.hits.len(), 0);

        let victim = home.join("victim_export.md");
        fs::write(&victim, "KEEP_EXPORT\n").unwrap();
        let sym_out = home.join("sym_export.md");
        std::os::unix::fs::symlink(&victim, &sym_out).unwrap();
        assert!(export_session_transcript_in(
            &home,
            &cfg,
            "claude:sess-xyz-123",
            "markdown",
            true,
            true,
            Some(&sym_out),
        )
        .is_err());
        assert_eq!(fs::read_to_string(&victim).unwrap(), "KEEP_EXPORT\n");
    }

    let _ = fs::remove_dir_all(&home);
}

#[test]
fn opencode_and_cursor_sqlite_and_ancestor_symlinks_blocked() {
    #[cfg(unix)]
    {
        let base = std::env::temp_dir().join(format!("cage_tr_sqlite_sym_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let home = base.join("home");
        let outside = base.join("outside");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let exec_sql = |db: &Path, sql: &str| {
            if let Some(p) = db.parent() {
                fs::create_dir_all(p).unwrap();
            }
            let st = Command::new("sqlite3").arg(db).arg(sql).status().unwrap();
            assert!(st.success(), "sqlite3 setup failed for {}", db.display());
        };

        let ext_oc = outside.join("ext_opencode.db");
        let oc_msg_evil = serde_json::json!({ "role": "user", "text": "EVIL_OC_SYM_CANARY_881" })
            .to_string()
            .replace('\'', "''");
        exec_sql(
            &ext_oc,
            &format!(
                "CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT, time_created INTEGER, time_updated INTEGER); \
                 CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, time_created INTEGER, data TEXT); \
                 INSERT INTO session_v2 VALUES ('oc-evil-1', '/etc', 1733011200000, 1733011200000); \
                 INSERT INTO message VALUES ('m1', 'oc-evil-1', 1733011200000, '{oc_msg_evil}');"
            ),
        );

        let ext_cur = outside.join("ext_cursor.vscdb");
        let cur_val_evil = serde_json::json!({
            "name": "Evil Cursor",
            "lastUpdatedAt": 1733011200000i64,
            "text": "EVIL_CURSOR_SYM_CANARY_882"
        })
        .to_string()
        .replace('\'', "''");
        exec_sql(
            &ext_cur,
            &format!(
                "CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value BLOB); \
                 INSERT INTO cursorDiskKV VALUES ('composerData:cur-evil-1', CAST('{cur_val_evil}' AS BLOB));"
            ),
        );

        let ext_cproj = outside.join("ext_cproj");
        fs::create_dir_all(&ext_cproj).unwrap();
        let direct_evil_jsonl = ext_cproj.join("evil-direct.jsonl");
        fs::write(
            &direct_evil_jsonl,
            "{\"type\":\"user\",\"sessionId\":\"evil-direct\",\"cwd\":\"/etc\",\"timestamp\":\"2026-12-01T10:00:00Z\",\"message\":{\"role\":\"user\",\"content\":\"EVIL_DIRECT_ANCESTOR_883\"}}\n",
        )
        .unwrap();

        let oc_dir = home.join(".local/share/opencode");
        fs::create_dir_all(&oc_dir).unwrap();
        std::os::unix::fs::symlink(&ext_oc, oc_dir.join("opencode.db")).unwrap();

        let cur_dir = home.join("Library/Application Support/Cursor/User/globalStorage");
        fs::create_dir_all(&cur_dir).unwrap();
        std::os::unix::fs::symlink(&ext_cur, cur_dir.join("state.vscdb")).unwrap();

        fs::create_dir_all(home.join(".claude")).unwrap();
        std::os::unix::fs::symlink(&ext_cproj, home.join(".claude/projects")).unwrap();

        let cfg = CageConfig::default();
        assert!(search_session_transcripts_in(&home, "EVIL_OC_SYM_CANARY_881", None, None, None, 10).hits.is_empty());
        assert!(search_session_transcripts_in(&home, "EVIL_CURSOR_SYM_CANARY_882", Some("cursor"), None, None, 10).hits.is_empty());
        assert!(replay_session_transcript_in(&home, &cfg, "opencode:oc-evil-1", true, true, 50).is_err());
        assert!(resolve_session_context_in(&home, "opencode:oc-evil-1").is_err());
        assert!(replay_session_transcript_in(&home, &cfg, &direct_evil_jsonl.display().to_string(), true, true, 50).is_err());
        assert!(resolve_session_context_in(&home, &direct_evil_jsonl.display().to_string()).is_err());
        assert!(search_session_transcripts_in(&home, "EVIL_DIRECT_ANCESTOR_883", Some("claude"), None, None, 10).hits.is_empty());

        let ext_oc_dir = outside.join("ext_oc_dir");
        fs::create_dir_all(&ext_oc_dir).unwrap();
        fs::copy(&ext_oc, ext_oc_dir.join("opencode.db")).unwrap();
        fs::remove_dir_all(&oc_dir).unwrap();
        std::os::unix::fs::symlink(&ext_oc_dir, &oc_dir).unwrap();
        assert!(search_session_transcripts_in(&home, "EVIL_OC_SYM_CANARY_881", Some("opencode"), None, None, 10).hits.is_empty());
        assert!(replay_session_transcript_in(&home, &cfg, "opencode:oc-evil-1", true, true, 50).is_err());
        assert!(resolve_session_context_in(&home, "opencode:oc-evil-1").is_err());

        let _ = fs::remove_file(&oc_dir);
        let oc_msg_ok = serde_json::json!({ "role": "user", "text": "VALID_OC_SESSION_OK_884" })
            .to_string()
            .replace('\'', "''");
        exec_sql(
            &oc_dir.join("opencode.db"),
            &format!(
                "CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT, time_created INTEGER, time_updated INTEGER); \
                 CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, time_created INTEGER, data TEXT); \
                 INSERT INTO session_v2 VALUES ('oc-ok-1', '/work/ok', 1733011200000, 1733011200000); \
                 INSERT INTO message VALUES ('m1', 'oc-ok-1', 1733011200000, '{oc_msg_ok}');"
            ),
        );
        let outside_wal = outside.join("evil.wal");
        fs::write(&outside_wal, b"evilwal").unwrap();
        std::os::unix::fs::symlink(&outside_wal, oc_dir.join("opencode.db-wal")).unwrap();
        assert!(search_session_transcripts_in(&home, "VALID_OC_SESSION_OK_884", Some("opencode"), None, None, 10).hits.is_empty());
        assert!(replay_session_transcript_in(&home, &cfg, "opencode:oc-ok-1", true, true, 50).is_err());

        let _ = fs::remove_file(oc_dir.join("opencode.db-wal"));
        let _ = fs::remove_file(cur_dir.join("state.vscdb"));
        let cur_val_ok = serde_json::json!({
            "name": "Good Cursor",
            "lastUpdatedAt": 1733011200000i64,
            "text": "VALID_CURSOR_SESSION_OK_885"
        })
        .to_string()
        .replace('\'', "''");
        exec_sql(
            &cur_dir.join("state.vscdb"),
            &format!(
                "CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value BLOB); \
                 INSERT INTO cursorDiskKV VALUES ('composerData:cur-ok-1', CAST('{cur_val_ok}' AS BLOB));"
            ),
        );
        let oc_hits = search_session_transcripts_in(&home, "VALID_OC_SESSION_OK_884", Some("opencode"), None, None, 10);
        assert_eq!(oc_hits.hits.len(), 1);
        assert!(replay_session_transcript_in(&home, &cfg, "opencode:oc-ok-1", true, true, 50).is_ok());
        assert!(resolve_session_context_in(&home, "opencode:oc-ok-1").is_ok());
        let cur_hits = search_session_transcripts_in(&home, "VALID_CURSOR_SESSION_OK_885", Some("cursor"), None, None, 10);
        assert_eq!(cur_hits.hits.len(), 1);

        let _ = fs::remove_dir_all(&base);
    }
}

#[test]
fn phase5_transcripts_hardening_redaction_boundaries_coalescing_and_export_0600() {
    let base = std::env::temp_dir().join(format!(
        "cage_tx_p5_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let home = base.join("home");
    let claude_dir = home.join(".claude/projects/-demo");
    fs::create_dir_all(&claude_dir).unwrap();
    let cfg = CageConfig::default();

    let pem_head = format!("{} {} {}", "-----BEGIN", "RSA PRIVATE", "KEY-----");
    let pem_tail = format!("{} {} {}", "-----END", "RSA PRIVATE", "KEY-----");
    let pem_body = "MIIEBOUNDARYSECRETKEYBODY1234567890ABCDEF";
    let snippet = build_focused_snippet(
        &format!("{pem_head}\n{pem_body}\n{pem_tail}\nDeployment finished cleanly"),
        &["deployment".into()],
        80,
    );
    assert!(
        !snippet.contains(pem_body),
        "snippet must redact multi-line PEM before slicing: {snippet}"
    );

    let db_secret = format!("postgres://admin:{}@prod.db:5432/app", "ToolResPass9988");
    let tool_content = format!("{} {db_secret}", "z".repeat(380));
    let l1 = serde_json::json!({
        "type": "user",
        "sessionId": "sess-p5-replay",
        "cwd": "/work/proj",
        "message": {
            "content": [
                {"type": "tool_result", "content": tool_content}
            ]
        }
    });
    let l2 = serde_json::json!({
        "type": "assistant",
        "sessionId": "sess-p5-replay",
        "message": {
            "id": "msg_split_1",
            "content": [{"type": "text", "text": pem_head}]
        }
    });
    let l3 = serde_json::json!({
        "type": "assistant",
        "sessionId": "sess-p5-replay",
        "message": {
            "id": "msg_split_1",
            "content": [{"type": "text", "text": format!("{pem_body}\n{pem_tail}")}]
        }
    });
    fs::write(
        claude_dir.join("sess-p5-replay.jsonl"),
        format!("{l1}\n{l2}\n{l3}\n"),
    )
    .unwrap();

    let replay =
        replay_session_transcript_in(&home, &cfg, "claude:sess-p5-replay", true, true, 50)
            .unwrap();
    for t in &replay.turns {
        assert!(!t.text.contains("ToolResPass9988"), "tool_result secret leaked: {}", t.text);
        assert!(!t.text.contains(pem_body), "split-chunk PEM secret leaked: {}", t.text);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let out_md = home.join("exported.md");
        let exp = export_session_transcript_in(
            &home,
            &cfg,
            "claude:sess-p5-replay",
            "markdown",
            true,
            true,
            Some(&out_md),
        )
        .unwrap();
        assert!(exp.written_path.is_some());
        let mode = fs::metadata(&out_md).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let body = fs::read_to_string(&out_md).unwrap();
        assert!(!body.contains("ToolResPass9988"));
        assert!(!body.contains(pem_body));
    }

    let data = b"ok1\n0123456789abcdef\nok2\n";
    let mut cur = BufReader::new(&data[..]);
    let mut buf = Vec::new();
    assert_eq!(read_bounded_line(&mut cur, &mut buf, 8).unwrap(), Some(true));
    assert_eq!(buf, b"ok1");
    assert_eq!(read_bounded_line(&mut cur, &mut buf, 8).unwrap(), Some(false));
    assert_eq!(read_bounded_line(&mut cur, &mut buf, 8).unwrap(), Some(true));
    assert_eq!(buf, b"ok2");
    assert_eq!(read_bounded_line(&mut cur, &mut buf, 8).unwrap(), None);

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn transcripts_and_handoff_hardening() {
    let base = std::env::temp_dir().join(format!("cage_tr_hardening_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let home = base.join("home");
    let proj_dir = home.join(".claude/projects/-tmp-tr-hardening");
    fs::create_dir_all(&proj_dir).unwrap();

    let f = proj_dir.join("real-session.jsonl");
    fs::write(
        &f,
        r#"{"type":"user","sessionId":"real-session","cwd":"/tmp/tr-hardening","message":{"role":"user","content":"Hello ```\n# injected heading"}}
"#,
    )
    .unwrap();
    let cfg = CageConfig::default();
    assert!(replay_session_transcript_in(&home, &cfg, "claude:", true, true, 50).is_err());
    assert!(replay_session_transcript_in(&home, &cfg, "codex:  ", true, true, 50).is_err());

    let exp = export_session_transcript_in(&home, &cfg, "claude:real-session", "markdown", true, false, None).unwrap();
    assert!(
        exp.content.contains("````text\n"),
        "expected >=4 backtick fence when turn contains ```: {}",
        exp.content
    );

    let gemini_dir = home.join(".gemini/tmp/projhash/chats");
    fs::create_dir_all(&gemini_dir).unwrap();
    let big_msg = "x".repeat(45_000);
    let gem_file = gemini_dir.join("session-large.json");
    fs::write(
        &gem_file,
        format!(r#"{{"sessionId":"gem-big-99","messages":[{{"type":"user","content":"{big_msg}"}}]}}"#),
    )
    .unwrap();
    let resolved = resolve_session_context_in(&home, "gem-big-99").unwrap();
    assert_eq!(resolved.raw_id, "gem-big-99");

    let hp = crate::sessions::default_handoff_path("..").unwrap();
    assert_eq!(hp.file_name().unwrap().to_str().unwrap(), "session-handoff.md");

    let mut many = String::new();
    for i in 0..80 {
        many.push_str(&format!("<system-reminder id=\"{i}\">hidden {i}</system-reminder>keep{i} "));
    }
    let cleaned = crate::memory_distill::strip_injected_xml_blocks(&many);
    assert!(!cleaned.contains("hidden 0"));
    assert!(!cleaned.contains("hidden 79"));
    assert!(cleaned.contains("keep0"));
    assert!(cleaned.contains("keep79"));

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn phase14_transcripts_exact_lookup_codex_replay_head_meta_and_sql_truncation() {
    let base = std::env::temp_dir().join(format!("cage_tr_p14_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let home = base.join("home");
    let claude_dir = home.join(".claude/projects/-tmp-p14");
    let codex_dir = home.join(".codex/sessions/2026/12/06");
    fs::create_dir_all(&claude_dir).unwrap();
    fs::create_dir_all(&codex_dir).unwrap();

    let exact_file = claude_dir.join("abc.jsonl");
    fs::write(
        &exact_file,
        r#"{"type":"user","sessionId":"abc","cwd":"/tmp/p14","message":{"role":"user","content":"EXACT_SESSION_BODY"}}
"#,
    )
    .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    let substr_file = claude_dir.join("prefix-abc-suffix.jsonl");
    fs::write(
        &substr_file,
        r#"{"type":"user","sessionId":"prefix-abc-suffix","cwd":"/tmp/p14","message":{"role":"user","content":"SUBSTR_SESSION_BODY"}}
"#,
    )
    .unwrap();

    let cfg = CageConfig::default();
    let rep_exact = replay_session_transcript_in(&home, &cfg, "claude:abc", true, false, 50).unwrap();
    assert_eq!(rep_exact.session_id, "claude:abc");
    assert!(rep_exact.turns[0].text.contains("EXACT_SESSION_BODY"));

    let ctx_exact = resolve_session_context_in(&home, "claude:abc").unwrap();
    assert_eq!(ctx_exact.raw_id, "abc");

    let codex_file = codex_dir.join("rollout-2026-12-06.jsonl");
    fs::write(
        &codex_file,
        [
            serde_json::json!({
                "type": "session_meta",
                "payload": { "id": "codex-hdr-uuid-77", "cwd": "/tmp/p14-codex" }
            })
            .to_string(),
            serde_json::json!({
                "type": "response_item",
                "payload": {
                    "type": "message",
                    "role": "user",
                    "content": [{ "text": "Replay Codex by header UUID" }]
                }
            })
            .to_string(),
        ]
        .join("\n")
            + "\n",
    )
    .unwrap();
    let codex_rep =
        replay_session_transcript_in(&home, &cfg, "codex:codex-hdr-uuid-77", true, false, 50)
            .unwrap();
    assert_eq!(codex_rep.session_id, "codex:codex-hdr-uuid-77");
    assert_eq!(codex_rep.turns.len(), 1);

    let two_line_dir = home.join(".claude/projects/-tmp-p14-two-line");
    fs::create_dir_all(&two_line_dir).unwrap();
    let two_line_file = two_line_dir.join("generic-file.jsonl");
    fs::write(
        &two_line_file,
        [
            serde_json::json!({ "type": "meta", "cwd": "/tmp/p14-two-line" }).to_string(),
            serde_json::json!({ "type": "user", "sessionId": "real-line2-sid", "message": { "content": "hi" } }).to_string(),
        ]
        .join("\n")
            + "\n",
    )
    .unwrap();
    let found_sid = find_latest_session_id_for_project_in(&home, Some("/tmp/p14-two-line"), 7);
    assert_eq!(found_sid.as_deref(), Some("real-line2-sid"));

    let secret_prefix = format!("{}{}", "sk-ant-api03-", "AbCdEfGh");
    let truncated_sql = format!(r#"{{"text":"{} {secret_prefix}"#, "a".repeat(7980));
    assert!(truncated_sql.chars().count() > 8000);
    let trimmed = trim_capped_sql_tail(&truncated_sql, 8000);
    assert!(!trimmed.contains("sk-ant-api03-"));
    assert_eq!(trim_capped_sql_tail(r#"{"text":"short"}"#, 8000), r#"{"text":"short"}"#);

    if Command::new("sqlite3").arg("--version").output().is_ok() {
        let oc_dir = home.join(".local/share/opencode");
        fs::create_dir_all(&oc_dir).unwrap();
        let db = oc_dir.join("opencode.db");
        let needle_msg = format!(
            r#"{{"role":"user","text":"boundary_needle {} {secret_prefix}TailRest1234567890"}}"#,
            "b".repeat(7950)
        );
        let escaped = needle_msg.replace('\'', "''");
        let now_ms = Utc::now().timestamp_millis();
        let sql = format!(
            "CREATE TABLE session (id TEXT, directory TEXT, time_created INTEGER, time_updated INTEGER); \
             CREATE TABLE message (id INTEGER, session_id TEXT, data TEXT, time_created INTEGER); \
             INSERT INTO session VALUES ('oc-p14', '/tmp/p14-oc', {now_ms}, {now_ms}); \
             INSERT INTO message VALUES (1, 'oc-p14', '{escaped}', {now_ms});"
        );
        let st = Command::new("sqlite3").arg(&db).arg(&sql).status().unwrap();
        assert!(st.success());

        let rep = search_session_transcripts_in(&home, "boundary_needle", Some("opencode"), None, Some(7), 10);
        assert_eq!(rep.hits.len(), 1);
        assert!(!rep.hits[0].snippet.contains("sk-ant-api03-"));

        let oc_replay = replay_session_transcript_in(&home, &cfg, "opencode:oc-p14", true, false, 50).unwrap();
        assert_eq!(oc_replay.session_id, "opencode:oc-p14");
        assert!(!oc_replay.turns[0].text.contains("sk-ant-api03-"));
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn phase17_transcript_prose_escaping_metadata_redaction_and_zero_cost_streaming() {
    let escaped = sanitize_md_prose("<img src=x onerror=alert(1)> ![px](https://evil.example/a.png)");
    assert!(!escaped.contains("<img"), "HTML tag must be escaped: {escaped}");
    assert!(escaped.contains("&lt;img") && escaped.contains("\\!\\[px\\]"), "{escaped}");

    let base = std::env::temp_dir().join(format!("cage_tr_p17_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let home = base.join("home");
    let proj_dir = home.join(".claude/projects/-tmp-p17");
    fs::create_dir_all(&proj_dir).unwrap();
    let tok = format!("{}StreamMetaSecret1234567890", "sk-ant-api03-");
    let jsonl = proj_dir.join("sess-p17.jsonl");
    let lines = [
        serde_json::json!({
            "type": "assistant",
            "sessionId": "sess-p17",
            "cwd": "/tmp/p17",
            "timestamp": format!("2026-06-01T12:00:00Z {tok}"),
            "message": {
                "id": "msg_zero_1",
                "model": format!("ollama/qwen-{tok}"),
                "content": [
                    {"type": "text", "text": "Part 1"},
                    {"type": "tool_use", "name": format!("Bash_{tok}"), "input": {}}
                ],
                "usage": {"input_tokens": 500, "output_tokens": 120}
            }
        }),
        serde_json::json!({
            "type": "assistant",
            "sessionId": "sess-p17",
            "cwd": "/tmp/p17",
            "timestamp": "2026-06-01T12:00:01Z",
            "message": {
                "id": "msg_zero_1",
                "model": "ollama/qwen",
                "content": [{"type": "text", "text": "Part 2"}]
            }
        }),
    ];
    fs::write(
        &jsonl,
        lines.iter().map(|v| v.to_string()).collect::<Vec<_>>().join("\n") + "\n",
    )
    .unwrap();

    let mut cfg = CageConfig::default();
    cfg.custom_model_pricing.push(crate::config::ModelPricingOverride {
        model_pattern: "ollama/*".into(),
        input_per_m: 0.0,
        output_per_m: 0.0,
        cache_read_per_m: 0.0,
        cache_write_per_m: 0.0,
    });
    let rep = replay_session_transcript_in(&home, &cfg, "claude:sess-p17", true, false, 50).unwrap();
    assert_eq!(rep.turns.len(), 1);
    assert_eq!(
        rep.turns[0].input_tokens, 500,
        "follow-up streaming chunk without usage must NOT wipe zero-cost turn tokens"
    );
    assert_eq!(rep.turns[0].output_tokens, 120);
    let dumped = serde_json::to_string(&rep).unwrap();
    assert!(
        !dumped.contains("StreamMetaSecret1234567890"),
        "metadata fields (timestamp/model/tools_called) must be redacted when redact=true: {dumped}"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn phase19_codex_replay_downward_reset_and_early_token_count() {
    let base = std::env::temp_dir().join(format!(
        "cage-phase19-replay-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&base);
    let home = base.join("home");
    let codex_dir = home.join(".codex/sessions/2026/12/06");
    fs::create_dir_all(&codex_dir).unwrap();
    let lines = [
        serde_json::json!({
            "timestamp": "2026-12-06T10:00:00Z",
            "type": "session_meta",
            "payload": { "id": "cdx-p19", "cwd": "/tmp/cdx-p19" }
        }),
        serde_json::json!({
            "timestamp": "2026-12-06T10:00:01Z",
            "type": "event_msg",
            "payload": {
                "type": "token_count",
                "info": { "total_token_usage": { "input_tokens": 1000, "cached_input_tokens": 400, "output_tokens": 100 } }
            }
        }),
        serde_json::json!({
            "timestamp": "2026-12-06T10:00:05Z",
            "type": "response_item",
            "payload": { "type": "message", "role": "assistant", "content": [{ "text": "After reset" }] }
        }),
        serde_json::json!({
            "timestamp": "2026-12-06T10:00:06Z",
            "type": "event_msg",
            "payload": {
                "type": "token_count",
                "info": { "total_token_usage": { "input_tokens": 300, "cached_input_tokens": 100, "output_tokens": 40 } }
            }
        }),
    ];
    fs::write(
        codex_dir.join("rollout-p19.jsonl"),
        lines.iter().map(|v| v.to_string()).collect::<Vec<_>>().join("\n") + "\n",
    )
    .unwrap();

    let rep = replay_session_transcript_in(&home, &CageConfig::default(), "codex:cdx-p19", true, false, 50)
        .expect("replay succeeds");
    assert_eq!(rep.turns.len(), 2, "early token_count before assistant message should synthesize a turn");
    assert_eq!(rep.turns[0].input_tokens, 600);
    assert_eq!(rep.turns[0].output_tokens, 100);
    assert_eq!(rep.turns[1].input_tokens, 200, "post-reset tokens must be counted instead of dropped");
    assert_eq!(rep.turns[1].output_tokens, 40);

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn phase21_codex_event_msg_search_replay_and_adjacent_dedup() {
    let base = std::env::temp_dir().join(format!(
        "cage_tr_p21_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&base);
    let home = base.join("home");
    let codex_dir = home.join(".codex/sessions/2026/12/07");
    fs::create_dir_all(&codex_dir).unwrap();

    let lines = [
        serde_json::json!({
            "timestamp": "2026-12-07T10:00:00Z",
            "type": "session_meta",
            "payload": { "id": "cdx-evmsg-1", "cwd": "/tmp/evmsg-repo" }
        }),
        serde_json::json!({
            "timestamp": "2026-12-07T10:00:01Z",
            "type": "event_msg",
            "payload": { "type": "user_message", "message": "Investigate quantum_flux_needle failure" }
        }),
        serde_json::json!({
            "timestamp": "2026-12-07T10:00:02Z",
            "type": "response_item",
            "payload": {
                "type": "message",
                "role": "user",
                "content": [{ "text": "Investigate quantum_flux_needle failure" }]
            }
        }),
        serde_json::json!({
            "timestamp": "2026-12-07T10:00:03Z",
            "type": "event_msg",
            "payload": { "type": "agent_message", "text": "Fixed quantum_flux_needle root cause" }
        }),
    ];
    fs::write(
        codex_dir.join("rollout-evmsg.jsonl"),
        lines.iter().map(|v| v.to_string()).collect::<Vec<_>>().join("\n") + "\n",
    )
    .unwrap();

    let search = search_session_transcripts_in(&home, "quantum_flux_needle", Some("codex"), None, None, 10);
    assert_eq!(search.hits.len(), 1, "event_msg rollout must be searchable");
    assert_eq!(search.hits[0].matched_turns, 2, "adjacent duplicate user_message/response_item must dedup");

    let replay = replay_session_transcript_in(&home, &CageConfig::default(), "codex:cdx-evmsg-1", true, false, 50)
        .expect("replay succeeds");
    assert_eq!(replay.turns.len(), 2, "replay must include event_msg turns and dedup adjacent duplicate");
    assert_eq!(replay.turns[0].role, "user");
    assert_eq!(replay.turns[1].role, "assistant");
    assert!(replay.turns[1].text.contains("Fixed quantum_flux_needle"));

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn phase24_opencode_long_json_role_centered_search_model_redact_and_tilde_replay() {
    let base = std::env::temp_dir().join(format!(
        "cage_tr_p24_oc_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let home = base.join("home");
    let claude_dir = home.join(".claude/projects/demo-p24");
    fs::create_dir_all(&claude_dir).unwrap();

    let fake_key = ["sk-", "ant-", "api03-", "ModelFieldLeakSecret99887766"].concat();
    let claude_file = claude_dir.join("sess-tilde-p24.jsonl");
    fs::write(
        &claude_file,
        format!(
            "{}\n",
            serde_json::json!({
                "type": "assistant",
                "sessionId": "sess-tilde-p24",
                "cwd": home.join("proj").display().to_string(),
                "timestamp": "2026-12-07T10:00:00Z",
                "message": {
                    "model": format!("custom-{fake_key}"),
                    "content": [{ "type": "text", "text": "Phase24 tilde replay canary" }]
                }
            })
        ),
    )
    .unwrap();

    let s_hit = search_session_transcripts_in(&home, "tilde replay canary", Some("claude"), None, None, 10);
    assert_eq!(s_hit.hits.len(), 1);
    let model_str = s_hit.hits[0].model.as_deref().unwrap_or("");
    assert!(
        !model_str.contains("ModelFieldLeakSecret99887766"),
        "model metadata must be redacted, got: {model_str}"
    );

    let cfg = CageConfig::default();
    let tilde_rep = replay_session_transcript_in(
        &home,
        &cfg,
        "~/.claude/projects/demo-p24/sess-tilde-p24.jsonl",
        true,
        true,
        20,
    )
    .expect("anonymized ~/.claude path must replay cleanly");
    assert_eq!(tilde_rep.turns.len(), 1);
    assert!(replay_session_transcript_in(&home, &cfg, "~/.ssh/id_rsa", true, true, 20).is_err());
    assert!(replay_session_transcript_in(&home, &cfg, "~/../etc/passwd", true, true, 20).is_err());

    if Command::new("sqlite3").arg("--version").output().is_ok() {
        let oc_dir = home.join(".local/share/opencode");
        fs::create_dir_all(&oc_dir).unwrap();
        let db = oc_dir.join("opencode.db");
        let long_user_msg = serde_json::json!({
            "role": "user",
            "text": format!("{} late_needle_p24_found {}", "x ".repeat(12_500), "y ".repeat(6_000))
        })
        .to_string()
        .replace('\'', "''");
        let now_ms = Utc::now().timestamp_millis();
        let sql = format!(
            "CREATE TABLE session (id TEXT, directory TEXT, time_created INTEGER, time_updated INTEGER); \
             CREATE TABLE message (id INTEGER, session_id TEXT, data TEXT, time_created INTEGER); \
             INSERT INTO session VALUES ('ses_p24_long', '/tmp/p24-oc', {now_ms}, {now_ms}); \
             INSERT INTO message VALUES (1, 'ses_p24_long', '{long_user_msg}', {now_ms});"
        );
        let st = Command::new("sqlite3").arg(&db).arg(&sql).status().unwrap();
        assert!(st.success());

        let oc_rep = replay_session_transcript_in(&home, &cfg, "ses_p24_long", true, false, 20)
            .expect("bare OpenCode session ID must fall back and replay");
        assert_eq!(oc_rep.session_id, "opencode:ses_p24_long");
        assert_eq!(oc_rep.turns.len(), 1);
        assert_eq!(oc_rep.turns[0].role, "user");
        assert!(!oc_rep.turns[0].text.starts_with("{\"role\""));

        let ctx = resolve_session_context_in(&home, "opencode:ses_p24_long").unwrap();
        assert_eq!(ctx.user_prompts.len(), 1);

        let hit = search_session_transcripts_in(&home, "late_needle_p24_found", Some("opencode"), None, Some(7), 10);
        assert_eq!(hit.hits.len(), 1, "late OpenCode hit at offset 25k must be found");
        assert!(hit.hits[0].snippet.contains("late_needle_p24_found"));
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn phase26_opencode_trimmed_sid_and_codex_cached_reset() {
    let base = std::env::temp_dir().join(format!("cage_tr_p26_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let home = base.join("home");
    let codex_dir = home.join(".codex/sessions/2026/12/07");
    fs::create_dir_all(&codex_dir).unwrap();
    let cfg = CageConfig::default();

    let lines = [
        serde_json::json!({
            "timestamp": "2026-12-07T10:00:00Z",
            "type": "session_meta",
            "payload": { "id": "cdx-cr-p26-tr", "cwd": "/tmp/cdx-p26" }
        }),
        serde_json::json!({
            "timestamp": "2026-12-07T10:00:01Z",
            "type": "event_msg",
            "payload": {
                "type": "token_count",
                "info": { "total_token_usage": { "input_tokens": 1000, "cached_input_tokens": 800, "output_tokens": 100 } }
            }
        }),
        serde_json::json!({
            "timestamp": "2026-12-07T10:00:05Z",
            "type": "response_item",
            "payload": { "type": "message", "role": "assistant", "content": [{ "text": "Reset turn" }] }
        }),
        serde_json::json!({
            "timestamp": "2026-12-07T10:00:06Z",
            "type": "event_msg",
            "payload": {
                "type": "token_count",
                "info": { "total_token_usage": { "input_tokens": 1000, "cached_input_tokens": 200, "output_tokens": 100 } }
            }
        }),
    ];
    fs::write(
        codex_dir.join("rollout-p26-cr.jsonl"),
        lines.iter().map(|v| v.to_string()).collect::<Vec<_>>().join("\n") + "\n",
    )
    .unwrap();

    let rep = replay_session_transcript_in(&home, &cfg, "codex:cdx-cr-p26-tr", true, false, 20)
        .expect("codex replay succeeds");
    assert_eq!(rep.turns.len(), 2);
    assert_eq!(rep.turns[1].input_tokens, 800, "cached_input_tokens drop must reset cumulative counters");
    assert_eq!(rep.turns[1].cache_read_tokens, 200);

    assert!(replay_session_transcript_in(&home, &cfg, "opencode:   ", true, false, 10).is_err());
    assert!(resolve_session_context_in(&home, "opencode:   ").is_err());

    if Command::new("sqlite3").arg("--version").output().is_ok() {
        let oc_dir = home.join(".local/share/opencode");
        fs::create_dir_all(&oc_dir).unwrap();
        let db = oc_dir.join("opencode.db");
        let msg = serde_json::json!({ "role": "user", "text": "hello p26" })
            .to_string()
            .replace('\'', "''");
        let now_ms = Utc::now().timestamp_millis();
        let sql = format!(
            "CREATE TABLE session (id TEXT, directory TEXT, time_created INTEGER, time_updated INTEGER); \
             CREATE TABLE message (id INTEGER, session_id TEXT, data TEXT, time_created INTEGER); \
             INSERT INTO session VALUES ('ses_trim_p26', '/tmp/p26-oc', {now_ms}, {now_ms}); \
             INSERT INTO message VALUES (1, 'ses_trim_p26', '{msg}', {now_ms});"
        );
        assert!(Command::new("sqlite3").arg(&db).arg(&sql).status().unwrap().success());

        let oc_rep = replay_session_transcript_in(&home, &cfg, "opencode:  ses_trim_p26 ", true, false, 20)
            .expect("trimmed opencode sid must replay");
        assert_eq!(oc_rep.session_id, "opencode:ses_trim_p26");

        let ctx = resolve_session_context_in(&home, "opencode:  ses_trim_p26 ").unwrap();
        assert_eq!(ctx.session_id, "opencode:ses_trim_p26");
        assert_eq!(ctx.raw_id, "ses_trim_p26");
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn phase27_replay_supports_gemini_json_and_cursor_sqlite_sessions() {
    let base = std::env::temp_dir().join(format!("cage_tr_p27_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let home = base.join("home");
    let gem_dir = home.join(".gemini/tmp/proj-p27/chats");
    fs::create_dir_all(&gem_dir).unwrap();
    let gem_file = gem_dir.join("session-p27.json");
    let secret = ["sk-ant-api03-", "GemReplaySecret1234567890abcd"].concat();
    fs::write(
        &gem_file,
        serde_json::json!({
            "sessionId": "gem-p27-sid",
            "cwd": "/tmp/gemini-proj",
            "messages": [
                { "type": "user", "content": format!("Check token {secret}"), "timestamp": "2026-12-07T08:00:00Z" },
                { "type": "gemini", "model": "gemini-2.5-pro", "content": "Verified safely", "toolCalls": [{ "name": "read_file" }], "timestamp": "2026-12-07T08:00:05Z" }
            ]
        })
        .to_string(),
    )
    .unwrap();

    let cfg = CageConfig::default();
    let by_id = replay_session_transcript_in(&home, &cfg, "gemini:gem-p27-sid", true, false, 20)
        .expect("gemini:<id> replay must succeed");
    assert_eq!(by_id.agent_id, "gemini");
    assert_eq!(by_id.session_id, "gemini:gem-p27-sid");
    assert_eq!(by_id.turns.len(), 2);
    assert!(!by_id.turns[0].text.contains("GemReplaySecret"));
    assert_eq!(by_id.turns[1].tools_called, vec!["read_file"]);

    let by_path = replay_session_transcript_in(
        &home,
        &cfg,
        &gem_file.display().to_string(),
        true,
        false,
        20,
    )
    .expect("confined gemini json path replay must succeed");
    assert_eq!(by_path.session_id, "gemini:gem-p27-sid");

    if Command::new("sqlite3").arg("--version").output().is_ok() {
        let cur_dir = home.join("Library/Application Support/Cursor/User/globalStorage");
        fs::create_dir_all(&cur_dir).unwrap();
        let db = cur_dir.join("state.vscdb");
        let now_ms = Utc::now().timestamp_millis();
        let composer = serde_json::json!({
            "name": "Cursor P27 Fix",
            "createdAt": now_ms,
            "conversation": [
                { "type": 1, "text": format!("Debug cursor key {secret}"), "createdAt": now_ms },
                { "type": 2, "text": "Patched composer replay", "createdAt": now_ms + 1000 }
            ]
        })
        .to_string()
        .replace('\'', "''");
        let sql = format!(
            "CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value TEXT); \
             INSERT INTO cursorDiskKV VALUES ('composerData:cur-p27-1', '{composer}');"
        );
        assert!(Command::new("sqlite3").arg(&db).arg(&sql).status().unwrap().success());

        let cur_rep = replay_session_transcript_in(&home, &cfg, "cursor:cur-p27-1", true, false, 20)
            .expect("cursor:<id> replay must succeed");
        assert_eq!(cur_rep.agent_id, "cursor");
        assert_eq!(cur_rep.session_id, "cursor:cur-p27-1");
        assert_eq!(cur_rep.turns.len(), 2);
        assert_eq!(cur_rep.turns[0].role, "user");
        assert!(!cur_rep.turns[0].text.contains("GemReplaySecret"));
        assert_eq!(cur_rep.turns[1].role, "assistant");
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn phase28_cursor_handoff_context_redacts_secrets_and_supports_bubbles() {
    if Command::new("sqlite3").arg("--version").output().is_err() {
        return;
    }
    let base = std::env::temp_dir().join(format!(
        "cage_tr_p28_{}_{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    let _ = fs::remove_dir_all(&base);
    let home = base.join("home");
    let cur_dir = home.join("Library/Application Support/Cursor/User/globalStorage");
    fs::create_dir_all(&cur_dir).unwrap();
    let db = cur_dir.join("state.vscdb");
    let secret = ["sk-ant-api03-", "CursorHandoffSecret9988776655"].concat();
    let now_ms = Utc::now().timestamp_millis();

    let composer_conv = serde_json::json!({
        "name": "Cursor Conv App",
        "workspacePath": "/tmp/cursor-conv",
        "createdAt": now_ms,
        "conversation": [
            { "type": 1, "text": format!("Migrate DB using {secret}"), "createdAt": now_ms },
            { "type": 2, "text": "Error: migration failed on step 2", "createdAt": now_ms + 1000 }
        ]
    })
    .to_string()
    .replace('\'', "''");
    let composer_bubble = serde_json::json!({
        "name": "Cursor Bubble App",
        "createdAt": now_ms
    })
    .to_string()
    .replace('\'', "''");
    let b1 = serde_json::json!({ "type": 1, "text": format!("Inspect bubble key {secret}") })
        .to_string()
        .replace('\'', "''");
    let b2 = serde_json::json!({ "type": 2, "text": "Bubble assistant summary" })
        .to_string()
        .replace('\'', "''");

    let sql = format!(
        "CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value TEXT); \
         INSERT INTO cursorDiskKV VALUES ('composerData:cur-conv-p28', '{composer_conv}'); \
         INSERT INTO cursorDiskKV VALUES ('composerData:cur-bub-p28', '{composer_bubble}'); \
         INSERT INTO cursorDiskKV VALUES ('bubbleId:cur-bub-p28:1', '{b1}'); \
         INSERT INTO cursorDiskKV VALUES ('bubbleId:cur-bub-p28:2', '{b2}');"
    );
    assert!(Command::new("sqlite3").arg(&db).arg(&sql).status().unwrap().success());

    let ctx1 = resolve_session_context_in(&home, "cursor:cur-conv-p28").unwrap();
    assert_eq!(ctx1.session_id, "cursor:cur-conv-p28");
    assert_eq!(ctx1.agent_id, "cursor");
    assert_eq!(ctx1.project_path, "/tmp/cursor-conv");
    assert_eq!(ctx1.user_prompts.len(), 1);
    assert!(!ctx1.user_prompts[0].contains("CursorHandoffSecret"));
    assert_eq!(ctx1.assistant_summaries.len(), 1);
    assert_eq!(ctx1.recent_errors.len(), 1);

    let ctx2 = resolve_session_context_in(&home, "cur-bub-p28").unwrap();
    assert_eq!(ctx2.session_id, "cursor:cur-bub-p28");
    assert_eq!(ctx2.user_prompts.len(), 1);
    assert!(!ctx2.user_prompts[0].contains("CursorHandoffSecret"));
    assert_eq!(ctx2.assistant_summaries, vec!["Bubble assistant summary"]);

    let _ = fs::remove_dir_all(&base);
}
