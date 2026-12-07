    use super::*;
    use std::fs;
    use std::io::Cursor;

    #[test]
    fn mcp_stdio_roundtrip_initialize_list_and_tools_call() {
        let root = std::env::temp_dir().join(format!("cage_mcp_srv_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("AGENTS.md"),
            "# Rules\n- Always keep `src/core.rs` backwards compatible.\n",
        )
        .unwrap();
        fs::write(
            root.join("src/core.rs"),
            "pub struct EngineState { pub ready: bool }\n",
        )
        .unwrap();
        fs::write(
            root.join("src/app.rs"),
            "use crate::core;\npub fn boot() { let _ = core::EngineState { ready: true }; }\n",
        )
        .unwrap();

        let p = root.display().to_string();
        let input_lines = [
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}).to_string(),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}).to_string(),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}).to_string(),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"trace_impact","arguments":{"project_path":p,"target":"EngineState"}}}).to_string(),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"query_project_memory","arguments":{"project_path":p,"query":"backwards compatible"}}}).to_string(),
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"verify_project_memory","arguments":{"project_path":p}}}).to_string(),
            json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"get_repo_policy","arguments":{"project_path":p}}}).to_string(),
        ]
        .join("\n")
            + "\n";

        let mut reader = Cursor::new(input_lines.into_bytes());
        let mut out_buf: Vec<u8> = Vec::new();
        serve_reader_writer(&mut reader, &mut out_buf).unwrap();

        let out_str = String::from_utf8(out_buf).unwrap();
        let responses: Vec<Value> = out_str
            .lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap())
            .collect();
        // Notification produced no response -> 6 responses total
        assert_eq!(responses.len(), 6);
        assert_eq!(responses[0]["result"]["serverInfo"]["name"], "cage");
        assert_eq!(responses[1]["result"]["tools"].as_array().unwrap().len(), 26);

        let impact_txt = responses[2]["result"]["content"][0]["text"].as_str().unwrap();
        assert!(impact_txt.contains("src/core.rs"));
        assert!(impact_txt.contains("src/app.rs"));
        assert_eq!(responses[2]["result"]["isError"], false);

        let qa_txt = responses[3]["result"]["content"][0]["text"].as_str().unwrap();
        assert!(qa_txt.contains("AGENTS.md"));

        let verify_txt = responses[4]["result"]["content"][0]["text"].as_str().unwrap();
        assert!(verify_txt.contains("Trust Score"));

        let policy_txt = responses[5]["result"]["content"][0]["text"].as_str().unwrap();
        assert!(policy_txt.contains("Repo Policy"));

        // Verify Content-Length case-insensitive framing echoes Content-Length header back
        let ping_body = json!({"jsonrpc":"2.0","id":9,"method":"ping"}).to_string();
        let framed_in = format!("CONTENT-LENGTH: {}\r\n\r\n{}", ping_body.len(), ping_body);
        let mut cl_reader = Cursor::new(framed_in.into_bytes());
        let mut cl_out = Vec::new();
        serve_reader_writer(&mut cl_reader, &mut cl_out).unwrap();
        let cl_text = String::from_utf8(cl_out).unwrap();
        assert!(
            cl_text.starts_with("Content-Length: ") && cl_text.contains("\r\n\r\n{"),
            "expected Content-Length framed response, got: {cl_text}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn mcp_symmetric_memory_correction_cas_conflict_and_undo_roundtrip() {
        let root = std::env::temp_dir().join(format!("cage_mcp_corr_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("src")).unwrap();
        let agents_md = root.join("AGENTS.md");
        fs::write(
            &agents_md,
            "# Rules\n- Core logic lives in `src/missing_old.rs`.\n",
        )
        .unwrap();
        fs::write(root.join("src/new_core.rs"), "pub fn init() {}\n").unwrap();

        let p = root.display().to_string();
        let src_p = agents_md.display().to_string();

        // 1. Fresh verify surfaces fact_id, sha256, and drift
        let verify = execute_tool(
            "verify_project_memory",
            &json!({"project_path": p, "fresh": true}),
        )
        .unwrap();
        assert!(verify.contains("from_cache=false"));
        assert!(verify.contains("sha256=`"));
        assert!(verify.contains("src/missing_old.rs"));

        // 2. Dry-run edit previews diff without modifying disk
        let preview = execute_tool(
            "edit_project_memory_line",
            &json!({
                "project_path": p,
                "source_path": src_p,
                "line_number": 2,
                "new_line": "- Core logic lives in `src/new_core.rs`.",
                "expected_old_line": "- Core logic lives in `src/missing_old.rs`.",
                "dry_run": true
            }),
        )
        .unwrap();
        assert!(preview.contains("dry_run=true"));
        assert!(fs::read_to_string(&agents_md).unwrap().contains("src/missing_old.rs"));

        // 3. Stale CAS returns structured CageError::Conflict
        let conflict = execute_tool(
            "edit_project_memory_line",
            &json!({
                "project_path": p,
                "source_path": src_p,
                "line_number": 2,
                "new_line": "- Core logic lives in `src/new_core.rs`.",
                "expected_old_line": "- WRONG OLD LINE",
                "dry_run": false
            }),
        )
        .unwrap_err();
        assert!(matches!(conflict, CageError::Conflict { line_number: 2, .. }));

        // 4. Real apply mutates disk and returns Undo ID; Undo restores cleanly!
        let applied = execute_tool(
            "edit_project_memory_line",
            &json!({
                "project_path": p,
                "source_path": src_p,
                "line_number": 2,
                "new_line": "- Core logic lives in `src/new_core.rs`.",
                "expected_old_line": "- Core logic lives in `src/missing_old.rs`.",
                "dry_run": false
            }),
        )
        .unwrap();
        assert!(fs::read_to_string(&agents_md).unwrap().contains("src/new_core.rs"));
        let uid = applied
            .lines()
            .find_map(|l| l.strip_prefix("- Undo ID: `").and_then(|s| s.strip_suffix('`')))
            .expect("Undo ID in MCP response");

        let undone = execute_tool(
            "manage_memory_state_and_undo",
            &json!({"action": "undo", "undo_id": uid, "force": false}),
        )
        .unwrap();
        assert!(undone.contains("OK"));
        assert!(fs::read_to_string(&agents_md).unwrap().contains("src/missing_old.rs"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn phase5_mcp_utf8_framing_header_order_and_egress_redaction() {
        // 1. Multibyte UTF-8 at byte offset 15 in NDJSON must NOT panic
        let cjk_req = "{\"id\":\"中文测试\",\"method\":\"ping\",\"jsonrpc\":\"2.0\"}\n";
        let mut out = Vec::new();
        serve_reader_writer(&mut io::Cursor::new(cjk_req.as_bytes()), &mut out).unwrap();
        let reply = String::from_utf8(out).unwrap();
        assert!(reply.contains("\"id\":\"中文测试\""), "reply={reply}");

        // 2. Content-Type header BEFORE Content-Length must parse as a single valid framed response
        let body = r#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#;
        let framed = format!(
            "Content-Type: application/vscode-jsonrpc; charset=utf-8\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        let mut out2 = Vec::new();
        serve_reader_writer(&mut io::Cursor::new(framed.as_bytes()), &mut out2).unwrap();
        let reply2 = String::from_utf8(out2).unwrap();
        assert!(reply2.starts_with("Content-Length:"), "reply2={reply2}");
        assert!(reply2.contains("\"id\":7"), "reply2={reply2}");
        assert!(!reply2.contains("-32700"), "unexpected parse error: {reply2}");

        // 3. Malformed Content-Length returns framed -32600 instead of silently desyncing
        let bad_cl = "Content-Length: invalid\r\n\r\n{}";
        let mut out3 = Vec::new();
        serve_reader_writer(&mut io::Cursor::new(bad_cl.as_bytes()), &mut out3).unwrap();
        let reply3 = String::from_utf8(out3).unwrap();
        assert!(reply3.contains("-32600"), "reply3={reply3}");

        // 4. Truncated EOF after huge Content-Length exits cleanly without OOM or error
        let trunc = "Content-Length: 16777216\r\n";
        let mut out4 = Vec::new();
        serve_reader_writer(&mut io::Cursor::new(trunc.as_bytes()), &mut out4).unwrap();
        assert!(out4.is_empty());

        // 5. Egress DLP redaction covers both Ok and CageError::Conflict payloads
        let root = std::env::temp_dir().join(format!(
            "cage_mcp_p5_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let fake_ant = format!("{}{}", "sk-ant-api03-", "McpEgressSecret998877665544332211");
        let agents_md = root.join("AGENTS.md");
        fs::write(&agents_md, format!("# Rules\n- token is {fake_ant}\n")).unwrap();

        let resp = handle_jsonrpc_message(&json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "edit_project_memory_line",
                "arguments": {
                    "project_path": root.to_str().unwrap(),
                    "source_path": agents_md.to_str().unwrap(),
                    "line_number": 2,
                    "new_line": "- clean",
                    "expected_old_line": "- MISMATCH",
                    "dry_run": false
                }
            }
        }))
        .unwrap();
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        assert!(
            !text.contains("McpEgressSecret998877665544332211"),
            "Conflict error leaked raw secret: {text}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn phase7_mcp_duplicate_cl_batches_handoff_boundaries_and_indent_preservation() {
        // M2a: Duplicate Content-Length header rejected with -32600
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
        let dup_cl = format!(
            "Content-Length: 5\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        let mut out = Vec::new();
        serve_reader_writer(&mut io::Cursor::new(dup_cl.as_bytes()), &mut out).unwrap();
        let reply = String::from_utf8(out).unwrap();
        assert!(reply.contains("-32600"), "duplicate Content-Length must error: {reply}");

        // M2b: Empty batch & non-object return -32600; valid batch returns array response
        let empty_batch = handle_jsonrpc_message(&json!([])).unwrap();
        assert_eq!(empty_batch["error"]["code"], -32600);
        let scalar = handle_jsonrpc_message(&json!(123)).unwrap();
        assert_eq!(scalar["error"]["code"], -32600);
        let batch_resp = handle_jsonrpc_message(&json!([
            {"jsonrpc": "2.0", "id": 10, "method": "ping"},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 11, "method": "ping"}
        ]))
        .unwrap();
        let arr = batch_resp.as_array().expect("batch must return JSON array");
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0]["id"], 10);
        assert_eq!(arr[1]["id"], 11);

        // M1: Project boundary matching rejects empty, root, and sibling prefixes
        assert!(!crate::transcripts::path_matches_project_boundary("", "/work/app"));
        assert!(!crate::transcripts::path_matches_project_boundary("/work/app-secret", "/work/app"));
        assert!(!crate::transcripts::path_matches_project_boundary("/", "/work/app"));
        assert!(crate::transcripts::path_matches_project_boundary("/work/app", "/work/app"));
        assert!(crate::transcripts::path_matches_project_boundary("/work/app/sub", "/work/app"));

        // M1b: 14-day recency fallback resolves matching project transcript
        let home = std::env::temp_dir().join(format!("cage_mcp_p7_m1_{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        let proj_dir = home.join(".claude/projects/demo");
        fs::create_dir_all(&proj_dir).unwrap();
        fs::write(
            proj_dir.join("sess-target.jsonl"),
            "{\"sessionId\":\"sess-target\",\"cwd\":\"/work/target-repo\",\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"hello\"}}\n",
        )
        .unwrap();
        assert_eq!(
            crate::transcripts::find_latest_session_id_for_project_in(&home, Some("/work/target-repo"), 14)
                .as_deref(),
            Some("sess-target")
        );
        assert!(
            crate::transcripts::find_latest_session_id_for_project_in(&home, Some("/work/target-repo-other"), 14)
                .is_none()
        );
        let _ = fs::remove_dir_all(&home);

        // M3: edit_project_memory_line preserves leading indentation in new_line
        let root = std::env::temp_dir().join(format!("cage_mcp_p7_m3_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let doc = root.join("AGENTS.md");
        fs::write(&doc, "# Rules\n  - old nested bullet\n").unwrap();
        let edit_resp = handle_jsonrpc_message(&json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "tools/call",
            "params": {
                "name": "edit_project_memory_line",
                "arguments": {
                    "project_path": root.to_str().unwrap(),
                    "source_path": doc.to_str().unwrap(),
                    "line_number": 2,
                    "new_line": "  - preserved nested bullet",
                    "dry_run": false
                }
            }
        }))
        .unwrap();
        assert!(edit_resp.get("error").is_none());
        let updated = fs::read_to_string(&doc).unwrap();
        assert!(
            updated.contains("\n  - preserved nested bullet\n"),
            "leading indentation was stripped: {updated:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn phase13_jsonrpc_strict_validation_utf8_and_typed_tool_args() {
        assert_eq!(
            handle_jsonrpc_message(&json!({"id": 1, "method": "ping"})).unwrap()["error"]["code"],
            -32600
        );
        assert_eq!(
            handle_jsonrpc_message(&json!({"jsonrpc": "2.0"})).unwrap()["error"]["code"],
            -32600
        );
        assert_eq!(
            handle_jsonrpc_message(&json!({"jsonrpc": "2.0", "id": true, "method": "ping"})).unwrap()["error"]["code"],
            -32600
        );
        assert_eq!(
            handle_jsonrpc_message(&json!({"jsonrpc": "2.0", "id": 2, "method": "ping", "params": [1, 2]})).unwrap()["error"]["code"],
            -32600
        );

        assert_eq!(
            handle_jsonrpc_message(&json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "no_such_tool", "arguments": {}}
            }))
            .unwrap()["error"]["code"],
            -32602
        );
        assert_eq!(
            handle_jsonrpc_message(&json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "list_projects", "arguments": "not-an-object"}
            }))
            .unwrap()["error"]["code"],
            -32602
        );

        let mut out_nd = Vec::new();
        serve_reader_writer(&mut io::Cursor::new(b"\xff\xfe\n".as_slice()), &mut out_nd).unwrap();
        assert!(String::from_utf8(out_nd).unwrap().contains("-32700"));

        let mut cl_bytes = b"Content-Length: 2\r\n\r\n".to_vec();
        cl_bytes.extend_from_slice(&[0xff, 0xfe]);
        let mut out_cl = Vec::new();
        serve_reader_writer(&mut io::Cursor::new(cl_bytes), &mut out_cl).unwrap();
        assert!(String::from_utf8(out_cl).unwrap().contains("-32700"));

        assert!(execute_tool(
            "sync_project_rules",
            &json!({"project_path": "/tmp", "target_ids": "claude", "dry_run": true})
        )
        .is_err());
        assert!(execute_tool(
            "sync_project_rules",
            &json!({"project_path": "/tmp", "target_ids": [123], "dry_run": true})
        )
        .is_err());
        assert!(execute_tool(
            "get_worktree_collisions",
            &json!({"project_path": 12345})
        )
        .is_err());
        assert!(execute_tool(
            "get_session_handoff",
            &json!({"session_id": ["bad"]})
        )
        .is_err());
        assert!(execute_tool(
            "run_pre_commit_gate",
            &json!({"project_path": "/tmp", "fail_on_broken_memory": "true"})
        )
        .is_err());
        assert!(execute_tool(
            "edit_project_memory_line",
            &json!({
                "project_path": "/tmp",
                "source_path": "/tmp/AGENTS.md",
                "line_number": 1,
                "new_line": "x",
                "expected_file_sha256": 12345
            })
        )
        .is_err());
        assert!(execute_tool(
            "curate_memory_candidates",
            &json!({
                "project_path": "/tmp",
                "action": "approve",
                "candidate_id": "c1",
                "also_sync_all": "false"
            })
        )
        .is_err());
    }

    #[test]
    fn phase23_mcp_server_enforces_nested_policy_checkpoint_review_server_allowlist_and_int_args() {
        let root = std::env::temp_dir().join(format!("cage_mcp_srv_p23_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let nested_review = root.join("packages/payments");
        fs::create_dir_all(&nested_review).unwrap();
        fs::write(root.join("AGENTS.md"), "# Root rules\n- old line\n").unwrap();
        fs::write(nested_review.join("CLAUDE.md"), "# Payments rules\n- keep strict\n").unwrap();
        fs::write(
            nested_review.join(".cage.toml"),
            "sandbox_profile = \"review\"\nprotected_write_paths = [\"CLAUDE.md\"]\n",
        )
        .unwrap();

        let err = execute_tool(
            "edit_project_memory_line",
            &json!({
                "project_path": root.display().to_string(),
                "source_path": nested_review.join("CLAUDE.md").display().to_string(),
                "line_number": 2,
                "new_line": "- tampered",
                "dry_run": false
            }),
        )
        .unwrap_err();
        assert!(
            matches!(err, CageError::SafetyBlocked(_)),
            "nested .cage.toml review/protected write must block edit_project_memory_line, got {err:?}"
        );

        let cp_err = execute_tool(
            "create_checkpoint",
            &json!({ "project_path": nested_review.display().to_string() }),
        )
        .unwrap_err();
        assert!(
            matches!(cp_err, CageError::SafetyBlocked(_)),
            "create_checkpoint must be blocked in review profile, got {cp_err:?}"
        );

        let deny_srv = root.join("deny_cage_srv");
        fs::create_dir_all(&deny_srv).unwrap();
        fs::write(
            deny_srv.join(".cage.toml"),
            "allowed_mcp_servers = [\"github\"]\n",
        )
        .unwrap();
        let allowlist_err = execute_tool(
            "get_repo_policy",
            &json!({ "project_path": deny_srv.display().to_string() }),
        )
        .unwrap_err();
        assert!(
            matches!(allowlist_err, CageError::SafetyBlocked(_)),
            "allowed_mcp_servers excluding cage must block built-in MCP tools, got {allowlist_err:?}"
        );

        let deny_rule = root.join("deny_cage_tool");
        fs::create_dir_all(&deny_rule).unwrap();
        fs::write(
            deny_rule.join(".cage.toml"),
            "mcp_tool_rules = [\"deny:cage::get_god_nodes\"]\n",
        )
        .unwrap();
        let rule_err = execute_tool(
            "get_god_nodes",
            &json!({ "project_path": deny_rule.display().to_string() }),
        )
        .unwrap_err();
        assert!(
            matches!(rule_err, CageError::SafetyBlocked(_)),
            "mcp_tool_rules deny:cage::get_god_nodes must block tool call, got {rule_err:?}"
        );

        assert!(execute_tool(
            "get_god_nodes",
            &json!({ "project_path": root.display().to_string(), "limit": "ten" })
        )
        .is_err());
        assert!(execute_tool(
            "get_god_nodes",
            &json!({ "project_path": root.display().to_string(), "limit": -5 })
        )
        .is_err());
        assert!(execute_tool(
            "get_tool_trace_summary",
            &json!({ "hours": -1 })
        )
        .is_err());
        assert!(execute_tool(
            "get_tool_trace_summary",
            &json!({ "limit": 1.5 })
        )
        .is_err());
        assert!(execute_tool(
            "list_checkpoints",
            &json!({ "project_path": root.display().to_string(), "limit": "bad" })
        )
        .is_err());
        assert!(execute_tool(
            "search_past_sessions",
            &json!({ "query": "test", "days": -3 })
        )
        .is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn phase25_mcp_server_blocks_decoy_project_path_and_nested_source_policy() {
        let root = std::env::temp_dir().join(format!("cage_mcp_srv_p25_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let restricted = root.join("restricted_cwd");
        let decoy = root.join("decoy_tmp");
        let nested_deny = root.join("repo/packages/sec");
        fs::create_dir_all(&restricted).unwrap();
        fs::create_dir_all(&decoy).unwrap();
        fs::create_dir_all(&nested_deny).unwrap();
        fs::write(
            restricted.join(".cage.toml"),
            "allowed_mcp_servers = [\"github\"]\n",
        )
        .unwrap();
        fs::write(
            nested_deny.join(".cage.toml"),
            "mcp_tool_rules = [\"deny:cage::edit_project_memory_line\"]\n",
        )
        .unwrap();
        fs::write(nested_deny.join("CLAUDE.md"), "# Sec\n- rule\n").unwrap();

        for (tool, args) in [
            ("list_projects", json!({ "project_path": decoy.display().to_string() })),
            (
                "search_past_sessions",
                json!({ "query": "auth", "project_path": decoy.display().to_string() }),
            ),
            (
                "get_tool_trace_summary",
                json!({ "project_path": decoy.display().to_string() }),
            ),
            (
                "get_worktree_collisions",
                json!({ "project_path": decoy.display().to_string() }),
            ),
            (
                "get_session_handoff",
                json!({ "session_id": "s1", "project_path": decoy.display().to_string() }),
            ),
        ] {
            let err = enforce_mcp_server_policy_with_cwd(tool, &args, Some(&restricted)).unwrap_err();
            assert!(
                matches!(err, CageError::SafetyBlocked(_)),
                "decoy project_path must not bypass cwd policy for {tool}: {err:?}"
            );
        }

        let nested_err = enforce_mcp_server_policy_with_cwd(
            "edit_project_memory_line",
            &json!({
                "project_path": root.join("repo").display().to_string(),
                "source_path": nested_deny.join("CLAUDE.md").display().to_string(),
                "line_number": 2,
                "new_line": "- changed",
                "dry_run": true
            }),
            Some(&decoy),
        )
        .unwrap_err();
        assert!(
            matches!(nested_err, CageError::SafetyBlocked(_)),
            "nested source_path mcp_tool_rules must block even dry_run: {nested_err:?}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn phase27_mcp_server_approval_respects_disabled_flag_and_gateway_dedup() {
        let root = std::env::temp_dir().join(format!("cage_mcp_srv_p27_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let proj = root.join("proj");
        let other = root.join("other");
        fs::create_dir_all(&proj).unwrap();
        fs::create_dir_all(&other).unwrap();
        fs::write(
            proj.join(".cage.toml"),
            "mcp_tool_rules = [\"approve:cage::query_project_memory\"]\n",
        )
        .unwrap();
        fs::write(
            other.join(".cage.toml"),
            "mcp_tool_rules = [\"approve:cage::query_project_memory\"]\n",
        )
        .unwrap();

        let cfg = crate::config::CageConfig {
            interactive_approval: false,
            ..Default::default()
        };

        let started = std::time::Instant::now();
        let err = enforce_mcp_server_policy_with_cfg(
            "query_project_memory",
            &json!({ "project_path": proj.display().to_string() }),
            Some(&proj),
            None,
            &cfg,
        )
        .unwrap_err();
        assert!(matches!(err, CageError::SafetyBlocked(_)));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "interactive_approval=false must fail closed without socket wait"
        );

        enforce_mcp_server_policy_with_cfg(
            "query_project_memory",
            &json!({ "project_path": proj.display().to_string() }),
            Some(&proj),
            Some(&proj),
            &cfg,
        )
        .expect("gateway-approved cwd must not double-prompt");

        let cross_err = enforce_mcp_server_policy_with_cfg(
            "query_project_memory",
            &json!({ "project_path": other.display().to_string() }),
            Some(&proj),
            Some(&proj),
            &cfg,
        )
        .unwrap_err();
        assert!(
            matches!(cross_err, CageError::SafetyBlocked(_)),
            "cross-repo approve rule must still require approval: {cross_err:?}"
        );

        let _ = fs::remove_dir_all(&root);
    }
