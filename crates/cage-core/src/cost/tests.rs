use super::aggregate::*;
use super::parsers_cli::*;
use super::parsers_ide::*;
use super::pricing::*;
use super::scan::*;
use super::*;
use crate::config::CageConfig;
use chrono::{Duration, Local, Utc};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::io::Write;

#[test]
fn deduplicates_claude_streaming_chunks_by_message_id() {
    let dir = std::env::temp_dir().join(format!("cage_cost_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let proj = dir.join("projA");
    std::fs::create_dir_all(&proj).unwrap();
    let file_path = proj.join("sess.jsonl");
    let mut f = File::create(&file_path).unwrap();
    writeln!(f, r#"{{"type":"assistant","timestamp":"2026-11-28T01:00:00Z","cwd":"/work/myapp","message":{{"id":"msg_1","model":"claude-sonnet-4-5","usage":{{"input_tokens":1000,"cache_creation_input_tokens":0,"cache_read_input_tokens":500,"output_tokens":10}}}}}}"#).unwrap();
    writeln!(f, r#"{{"type":"assistant","timestamp":"2026-11-28T01:00:02Z","cwd":"/work/myapp","message":{{"id":"msg_1","model":"claude-sonnet-4-5","usage":{{"input_tokens":1000,"cache_creation_input_tokens":0,"cache_read_input_tokens":500,"output_tokens":200}}}}}}"#).unwrap();

    let report = analyze_costs_from_paths(Some(&dir), None, None);
    assert_eq!(report.total.turns, 1);
    assert_eq!(report.total.input_tokens, 1000);
    assert_eq!(report.total.output_tokens, 200);
    assert_eq!(report.by_project[0].project, "myapp");
    assert_eq!(report.by_source[0].source, "Claude Code");
    let r = lookup_model_rates("claude-sonnet-4-5");
    assert!((r.input - 3.0).abs() < 0.01);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn computes_codex_monotonic_deltas_without_double_counting() {
    let dir = std::env::temp_dir().join(format!("cage_codex_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let file_path = dir.join("rollout.jsonl");
    let mut f = File::create(&file_path).unwrap();
    writeln!(f, r#"{{"type":"turn_context","timestamp":"2026-11-28T01:00:00Z","payload":{{"cwd":"/work/demo","model":"deepseek-flash"}}}}"#).unwrap();
    writeln!(f, r#"{{"type":"event_msg","timestamp":"2026-11-28T01:00:01Z","payload":{{"type":"token_count","info":{{"total_token_usage":{{"input_tokens":10000,"cached_input_tokens":8000,"output_tokens":500}}}}}}}}"#).unwrap();
    writeln!(f, r#"{{"type":"event_msg","timestamp":"2026-11-28T01:00:02Z","payload":{{"type":"token_count","info":{{"total_token_usage":{{"input_tokens":10000,"cached_input_tokens":8000,"output_tokens":500}}}}}}}}"#).unwrap();
    writeln!(f, r#"{{"type":"event_msg","timestamp":"2026-11-28T01:01:00Z","payload":{{"type":"token_count","info":{{"total_token_usage":{{"input_tokens":15000,"cached_input_tokens":12000,"output_tokens":1000}}}}}}}}"#).unwrap();

    let report = analyze_costs_from_paths(None, Some(&dir), None);
    assert_eq!(report.total.turns, 2);
    assert_eq!(report.total.input_tokens, 3000);
    assert_eq!(report.total.cache_read_tokens, 12000);
    assert_eq!(report.total.output_tokens, 1000);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn parses_multi_agent_sources_and_avoids_magpie_double_counting() {
    let root = std::env::temp_dir().join(format!("cage_multi_cost_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let omp_dir = root.join("omp");
    let zcode_dir = root.join("zcode");
    let wb_dir = root.join("workbuddy");
    let om_dir = root.join("openmausbot");
    let gemini_dir = root.join("gemini").join("proj1").join("chats");
    std::fs::create_dir_all(&omp_dir).unwrap();
    std::fs::create_dir_all(&zcode_dir).unwrap();
    std::fs::create_dir_all(&wb_dir).unwrap();
    std::fs::create_dir_all(&om_dir).unwrap();
    std::fs::create_dir_all(&gemini_dir).unwrap();

    let mut f = File::create(omp_dir.join("s1.jsonl")).unwrap();
    writeln!(f, r#"{{"type":"session","id":"omp1","cwd":"/work/repoA"}}"#).unwrap();
    writeln!(f, r#"{{"type":"message","id":"m1","timestamp":"2026-11-28T02:00:00Z","message":{{"role":"assistant","model":"newapi-5wjw/gemini-3.8-flash-high","usage":{{"input":10000,"output":500,"cacheRead":2000,"cacheWrite":0,"totalTokens":12500}}}}}}"#).unwrap();

    let mut f = File::create(zcode_dir.join("model-io-1.jsonl")).unwrap();
    writeln!(f, r#"{{"completedAt":"2026-11-28T03:00:00Z","sessionId":"zc1","model":{{"modelId":"GLM-5.3-Flash"}},"response":{{"usage":{{"inputTokens":18000,"outputTokens":200,"totalTokens":18200,"cacheReadTokens":0,"cacheWriteTokens":0}}}}}}"#).unwrap();

    let mut f = File::create(wb_dir.join("wb1.jsonl")).unwrap();
    writeln!(f, r#"{{"id":"w1","timestamp":1795834800000,"role":"assistant","sessionId":"wbs1","cwd":"/work/wbproj","providerData":{{"requestModelId":"custom-local:newapi/gemini-3.8-flash-high","usage":{{"inputTokens":20000,"outputTokens":400,"totalTokens":20400,"inputTokensDetails":[{{"cached_tokens":5000}}]}}}}}}"#).unwrap();

    let mut f = File::create(om_dir.join("2026-11.jsonl")).unwrap();
    writeln!(f, r#"{{"botName":"MausBot","threadId":"t1","model":"gemini-3.8-flash-high","input":5000,"output":300,"startedAt":"2026-11-28T04:00:00Z"}}"#).unwrap();

    let mut f = File::create(gemini_dir.join("session-1.json")).unwrap();
    writeln!(f, r#"{{"sessionId":"g1","messages":[{{"type":"gemini","model":"gemini-2.5-pro","timestamp":"2026-11-28T05:00:00Z","tokens":{{"input":4000,"cached":1000,"output":200,"thoughts":100}}}}]}}"#).unwrap();

    let mp_path = root.join("magpie-usage.jsonl");
    let mut f = File::create(&mp_path).unwrap();
    writeln!(f, r#"{{"t":"2026-11-28T02:00:01+08:00","agent":"omp","model":"gemini-3.8-flash-high","in":10000,"out":500,"cache_read":0,"cache_write":0}}"#).unwrap();
    writeln!(f, r#"{{"t":"2026-11-28T06:00:00+08:00","agent":"orca_desktop","served":"GLM-5.3-Flash","in":12000,"out":300,"cache_read":0,"cache_write":0}}"#).unwrap();
    writeln!(f, r#"{{"t":"2026-11-28T06:01:00+08:00","agent":"node","kind":"mcp","in":0,"out":0}}"#).unwrap();

    let scan = CostScanPaths {
        omp_dirs: vec![omp_dir],
        zcode_dir: Some(zcode_dir),
        workbuddy_dir: Some(wb_dir),
        openmausbot_dir: Some(om_dir),
        gemini_dir: Some(root.join("gemini")),
        magpie_usage: Some(mp_path),
        ..Default::default()
    };
    let (events, files_scanned) = load_events_from_scan_with_cache(&scan, true);
    let report = aggregate_events(&events, files_scanned, None, &CageConfig::default());

    assert_eq!(report.total.turns, 6);
    let sources: HashSet<String> = report.by_source.iter().map(|s| s.source.clone()).collect();
    assert!(sources.contains("Pi / Oh-My-Pi"));
    assert!(sources.contains("ZCode"));
    assert!(sources.contains("WorkBuddy AI"));
    assert!(sources.contains("OpenMausBot"));
    assert!(sources.contains("Gemini CLI"));
    assert!(sources.contains("Orca"));
    let wb = report.by_source.iter().find(|s| s.source == "WorkBuddy AI").unwrap();
    assert_eq!(wb.usage.input_tokens, 15000);
    assert_eq!(wb.usage.cache_read_tokens, 5000);
    assert_eq!(normalize_model_name("mwbt8qyxxhvkn95sbhs:auto/glm-5.4"), "glm-5.4");
    assert_eq!(normalize_model_name("qwen2.5:14b"), "qwen2.5:14b");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn floors_5h_block_to_utc_hour_and_computes_burn() {
    let ts = DateTime::parse_from_rfc3339("2026-11-28T10:45:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let now = DateTime::parse_from_rfc3339("2026-11-28T11:45:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let ev = UsageEvent {
        session_id: "s1".into(),
        source: "Claude Code".into(),
        model: "claude-sonnet-4-5".into(),
        raw_model: None,
        project: "moves".into(),
        timestamp: ts,
        date: ts.date_naive(),
        input_tokens: 1_000_000,
        cache_write_tokens: 0,
        cache_read_tokens: 0,
        output_tokens: 0,
        dedup_id: None,
    };
    let block = compute_active_5h_block(&[ev], now, &CageConfig::default());
    assert!(block.active);
    assert_eq!(block.block_start.unwrap().to_rfc3339(), "2026-11-28T10:00:00+00:00");
    assert_eq!(block.reset_in_minutes, 195);
    assert!((block.cost_usd - 3.0).abs() < 0.01);
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let id = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("{prefix}_{}_{}", std::process::id(), id));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn exec_sqlite(db: &Path, sql: &str) {
    if let Some(p) = db.parent() {
        std::fs::create_dir_all(p).unwrap();
    }
    let st = Command::new(find_sqlite3_bin().expect("sqlite3 binary required for tests"))
        .arg(db)
        .arg(sql)
        .status()
        .unwrap();
    assert!(st.success(), "sqlite3 setup failed for {}", db.display());
}

#[test]
fn parses_five_new_native_sources_and_deduplicates_magpie() {
    let home = TempDirGuard::new("cage_m2_five_parsers");
    let now = Utc::now() - Duration::minutes(15);
    let now_ms = now.timestamp_millis();
    let now_iso = now.to_rfc3339();
    let now_local = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();

    let cursor_db = home
        .0
        .join("Library/Application Support/Cursor/User/globalStorage/state.vscdb");
    let comp_json = serde_json::json!({
        "composerId": "comp-1",
        "workspaceUris": ["file:///work/cursor-proj"],
        "createdAt": now_ms
    })
    .to_string()
    .replace('\'', "''");
    let bub_json = serde_json::json!({
        "type": 2,
        "bubbleId": "bub-1",
        "composerId": "comp-1",
        "modelName": "claude-sonnet-4-5",
        "createdAt": now_ms,
        "tokenCount": {
            "inputTokens": 10000,
            "outputTokens": 1000,
            "cacheReadTokens": 2000,
            "cacheWriteTokens": 0
        }
    })
    .to_string()
    .replace('\'', "''");
    let cur_sql = format!(
        "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value BLOB); \
         CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value BLOB); \
         INSERT INTO cursorDiskKV VALUES ('composerData:comp-1', CAST('{comp_json}' AS BLOB)); \
         INSERT INTO cursorDiskKV VALUES ('bubbleId:comp-1:bub-1', CAST('{bub_json}' AS BLOB));"
    );
    exec_sqlite(&cursor_db, &cur_sql);

    let ag_db = home.0.join(".gemini/antigravity/conversation_summaries.db");
    let ag_ts_sql = now.format("%Y-%m-%d %H:%M:%S%.6f+00:00").to_string();
    let ag_sql = format!(
        "CREATE TABLE conversation_summaries (conversation_id text PRIMARY KEY, last_modified_time datetime, workspace_uris text, agent_name text, project_id text, step_count integer); \
         INSERT INTO conversation_summaries VALUES ('ag-1', '{ag_ts_sql}', '[\"file:///work/ag-proj\"]', 'self', 'ag-proj', 99); \
         INSERT INTO conversation_summaries VALUES ('ag-no-usage', '{ag_ts_sql}', '[\"file:///work/ag-empty\"]', 'teamwork_explorer', 'ag-empty', 5000);"
    );
    exec_sqlite(&ag_db, &ag_sql);
    let ag_brain = home.0.join(".gemini/antigravity/brain/ag-1");
    std::fs::create_dir_all(&ag_brain).unwrap();
    std::fs::write(
        ag_brain.join("usage.json"),
        serde_json::json!({
            "conversation_id": "ag-1",
            "model": "gemini-2.5-pro",
            "timestamp": now_iso,
            "input_tokens": 20000,
            "output_tokens": 2000,
            "cache_read_tokens": 0,
            "cache_write_tokens": 0
        })
        .to_string(),
    )
    .unwrap();

    let cline_dir = home
        .0
        .join("Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev/tasks/t-cline");
    std::fs::create_dir_all(&cline_dir).unwrap();
    let cline_items = serde_json::json!([
        {
            "ts": now_ms,
            "type": "say",
            "say": "api_req_started",
            "text": "{broken_inner_json"
        },
        {
            "ts": now_ms,
            "type": "say",
            "say": "api_req_started",
            "text": serde_json::json!({
                "tokensIn": 20000,
                "tokensOut": 4000,
                "cacheWrites": 5000,
                "cacheReads": 10000,
                "model": "claude-sonnet-4-5"
            }).to_string()
        }
    ]);
    std::fs::write(cline_dir.join("ui_messages.json"), cline_items.to_string()).unwrap();

    let roo_dir = home
        .0
        .join("Library/Application Support/Cursor/User/globalStorage/rooveterinaryinc.roo-cline/tasks/t-roo");
    std::fs::create_dir_all(&roo_dir).unwrap();
    let roo_items = serde_json::json!([
        {
            "ts": now_ms,
            "type": "say",
            "say": "api_req_started",
            "text": serde_json::json!({
                "tokensIn": 15000,
                "tokensOut": 3000,
                "cacheWrites": 0,
                "cacheReads": 5000,
                "model": "claude-sonnet-4-5"
            }).to_string()
        }
    ]);
    std::fs::write(roo_dir.join("ui_messages.json"), roo_items.to_string()).unwrap();

    let ws = home.0.join("aider_ws");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(
        ws.join(".aider.chat.history.md"),
        format!(
            "# aider chat started at {now_local}\n\n\
             #### /model claude-sonnet-4-5\n\n\
             > Tokens: 12k sent, 1.5k received. Cost: $0.0585 message, $0.0585 session.\n\n\
             > Tokens: 0 sent, 0 received.\n"
        ),
    )
    .unwrap();

    let mag_dir = home.0.join(".config/magpie");
    std::fs::create_dir_all(&mag_dir).unwrap();
    let mut mag_file = File::create(mag_dir.join("usage.jsonl")).unwrap();
    for ag in ["cursor", "agy", "claude-dev", "roocode", "aider"] {
        writeln!(
            mag_file,
            "{}",
            serde_json::json!({"t": now_iso, "agent": ag, "model": "claude-sonnet-4-5", "in": 999999, "out": 999999})
        )
        .unwrap();
    }
    writeln!(
        mag_file,
        "{}",
        serde_json::json!({"t": now_iso, "agent": "windsurf", "model": "claude-sonnet-4-5", "in": 2000, "out": 400})
    )
    .unwrap();

    let cfg = CageConfig {
        memory_watch_roots: vec![ws.display().to_string()],
        ..CageConfig::default()
    };
    let report = collect_cost_report_in(&home.0, &cfg, std::slice::from_ref(&ws), Some(30));

    let by_source: HashMap<String, &SourceCostRow> = report
        .by_source
        .iter()
        .map(|r| (r.source.clone(), r))
        .collect();

    for expected in ["Cursor", "Antigravity", "Cline", "Roo Code", "Aider", "Windsurf"] {
        assert!(
            by_source.contains_key(expected),
            "missing source {expected} in {:?}",
            by_source.keys().collect::<Vec<_>>()
        );
    }

    assert_eq!(by_source["Cursor"].usage.input_tokens, 10000);
    assert_eq!(by_source["Antigravity"].usage.input_tokens, 20000);
    assert_eq!(by_source["Antigravity"].usage.turns, 1);
    assert_eq!(by_source["Cline"].usage.input_tokens, 20000);
    assert_eq!(by_source["Roo Code"].usage.input_tokens, 15000);
    assert_eq!(by_source["Aider"].usage.input_tokens, 12000);
    assert_eq!(by_source["Aider"].usage.output_tokens, 1500);
    assert_eq!(by_source["Aider"].usage.turns, 1);
    assert_eq!(by_source["Windsurf"].usage.input_tokens, 2000);

    let projects: HashSet<&str> = report.by_project.iter().map(|p| p.project.as_str()).collect();
    assert!(projects.contains("cursor-proj"));
    assert!(projects.contains("ag-proj"));
    assert!(projects.contains("aider_ws"));
}

#[test]
fn handles_corrupt_cursor_db_and_antigravity_without_usage_json() {
    let home = TempDirGuard::new("cage_m2_corrupt_cursor");
    let cursor_db = home
        .0
        .join("Library/Application Support/Cursor/User/globalStorage/state.vscdb");
    std::fs::create_dir_all(cursor_db.parent().unwrap()).unwrap();
    std::fs::write(&cursor_db, b"NOT_A_VALID_SQLITE_DB_0000").unwrap();

    let ag_db = home.0.join(".gemini/antigravity/conversation_summaries.db");
    exec_sqlite(
        &ag_db,
        "CREATE TABLE conversation_summaries (conversation_id text PRIMARY KEY, last_modified_time datetime, workspace_uris text, agent_name text, project_id text, step_count integer); \
         INSERT INTO conversation_summaries VALUES ('c1', '2026-12-01 07:25:11.441717+00:00', '[\"file:///tmp/x\"]', 'teamwork_explorer', 'x', 4241);",
    );

    let report = collect_cost_report_in(&home.0, &CageConfig::default(), &[], Some(30));
    assert_eq!(report.total.cost_usd, 0.0);
    assert_eq!(report.total.turns, 0);
    assert!(report.by_source.is_empty());
}

#[test]
fn custom_pricing_override_precedence_sanitization_and_block_propagation() {
    let home = TempDirGuard::new("cage_m2_pricing");
    let now = Utc::now();
    let claude_proj = home.0.join(".claude/projects/ov");
    std::fs::create_dir_all(&claude_proj).unwrap();
    let line = serde_json::json!({
        "type": "assistant",
        "timestamp": now.to_rfc3339(),
        "cwd": "/tmp/ovproj",
        "message": {
            "id": "m1",
            "model": "Anthropic/Claude-Sonnet-4-5",
            "usage": {
                "input_tokens": 500_000,
                "cache_read_input_tokens": 500_000,
                "output_tokens": 0
            }
        }
    });
    std::fs::write(claude_proj.join("s.jsonl"), format!("{line}\n")).unwrap();

    let cfg = CageConfig {
        disable_cache_discount: true,
        custom_model_pricing: vec![
            crate::config::ModelPricingOverride {
                model_pattern: "claude-sonnet".into(),
                input_per_m: 1.0,
                output_per_m: 2.0,
                cache_read_per_m: 0.1,
                cache_write_per_m: 1.0,
            },
            crate::config::ModelPricingOverride {
                model_pattern: "claude-sonnet-*".into(),
                input_per_m: 2.0,
                output_per_m: 4.0,
                cache_read_per_m: 0.2,
                cache_write_per_m: 2.0,
            },
            crate::config::ModelPricingOverride {
                model_pattern: "claude-sonnet-4-5".into(),
                input_per_m: 10.0,
                output_per_m: 20.0,
                cache_read_per_m: 1.0,
                cache_write_per_m: 12.5,
            },
            crate::config::ModelPricingOverride {
                model_pattern: "neg-model".into(),
                input_per_m: -5.0,
                output_per_m: -10.0,
                cache_read_per_m: -1.0,
                cache_write_per_m: -1.0,
            },
        ],
        ..CageConfig::default()
    };

    let report = collect_cost_report_in(&home.0, &cfg, &[], Some(7));
    assert!((report.total.cost_usd - 10.0).abs() < 1e-4);
    assert!((report.total.no_cache_penalty_usd - 4.5).abs() < 1e-4);
    assert!(!report.by_model[0].estimated_pricing);

    let (today_rpt, _, _, block) = analyze_cost_windows_in(&home.0, &cfg, &[]);
    assert!((today_rpt.total.cost_usd - 10.0).abs() < 1e-4);
    assert!((block.cost_usd - 10.0).abs() < 1e-4);

    let (today_tray, _) = analyze_today_and_5h_block_in(&home.0, &cfg, &[]);
    assert!((today_tray - 10.0).abs() < 1e-4);

    let neg_rates = lookup_model_rates_with_config("neg-model", &cfg);
    assert_eq!(neg_rates.input, 0.0);
    assert_eq!(neg_rates.output, 0.0);
    assert!(!neg_rates.estimated);
}

#[test]
fn exports_rectangular_rfc4180_csv_with_formula_safety_and_json() {
    let empty = aggregate_events(&[], 0, Some(30), &CageConfig::default());
    let empty_csv = export_cost_csv(&empty);
    assert_eq!(empty_csv.lines().count(), 1);
    assert_eq!(empty_csv.lines().next().unwrap().split(',').count(), 15);

    let ts = Utc::now();
    let ev = UsageEvent {
        session_id: "=HYPERLINK(\"http://evil\")".into(),
        source: "Claude Code".into(),
        model: "claude-sonnet-4-5".into(),
        raw_model: None,
        project: r#"/tmp/proj, "quoted", name"#.into(),
        timestamp: ts,
        date: ts.date_naive(),
        input_tokens: 10_000_000_000,
        cache_write_tokens: 0,
        cache_read_tokens: 0,
        output_tokens: 2_000_000_000,
        dedup_id: None,
    };
    let report = aggregate_events(&[ev], 1, Some(30), &CageConfig::default());
    let csv_out = export_cost_csv(&report);
    assert!(!csv_out.contains("NaN"));
    assert!(!csv_out.contains("Infinity"));
    assert!(csv_out.contains("'=HYPERLINK("));
    assert!(csv_out.contains(r#""/tmp/proj, ""quoted"", name""#));
    for line in csv_out.lines() {
        let mut cols = 1usize;
        let mut in_quotes = false;
        for ch in line.chars() {
            match ch {
                '"' => in_quotes = !in_quotes,
                ',' if !in_quotes => cols += 1,
                _ => {}
            }
        }
        assert_eq!(cols, 15, "non-uniform CSV row: {line}");
    }

    let json_out = export_cost_json(&report).unwrap();
    let parsed: Value = serde_json::from_str(&json_out).unwrap();
    assert_eq!(parsed["total"]["input_tokens"], 10_000_000_000u64);
}

#[test]
fn parses_antigravity_and_aider_timestamps() {
    assert!(parse_timestamp_utc(Some("2026-12-01 07:25:11.441717+00:00")).is_some());
    assert!(parse_timestamp_utc(Some("2026-12-01 10:00:00")).is_some());
    assert!(parse_timestamp_utc(Some("2026-12-01T10:00:00Z")).is_some());
}

#[test]
fn parses_aider_comma_formatted_and_suffix_tokens() {
    assert_eq!(
        parse_aider_tokens_line(
            "> Tokens: 12,345 sent, 1,234 cache write, 5,678 cache read, 2,345 received. Cost: $0.10 message, $0.10 session."
        ),
        Some((12345, 1234, 5678, 2345))
    );
    assert_eq!(
        parse_aider_tokens_line("> Tokens: 1.5k sent, 0.25M cache read, 500 received."),
        Some((1500, 0, 250_000, 500))
    );
    assert_eq!(
        parse_aider_tokens_line("> Tokens: 12,345 sent,1,234 received."),
        Some((12345, 0, 0, 1234))
    );
}

#[test]
fn pricing_override_provider_prefix_wildcard_does_not_hijack_other_models() {
    let cfg = CageConfig {
        custom_model_pricing: vec![
            crate::config::ModelPricingOverride {
                model_pattern: "anthropic/*".into(),
                input_per_m: 99.0,
                output_per_m: 199.0,
                cache_read_per_m: 9.0,
                cache_write_per_m: 99.0,
            },
            crate::config::ModelPricingOverride {
                model_pattern: "deepseek-r1".into(),
                input_per_m: 0.55,
                output_per_m: 2.19,
                cache_read_per_m: 0.14,
                cache_write_per_m: 0.55,
            },
            crate::config::ModelPricingOverride {
                model_pattern: "claude-sonnet-4-5".into(),
                input_per_m: 6.0,
                output_per_m: 12.0,
                cache_read_per_m: 0.6,
                cache_write_per_m: 6.0,
            },
        ],
        ..CageConfig::default()
    };

    let gpt4o = lookup_model_rates_with_config("gpt-4o", &cfg);
    assert!((gpt4o.input - 2.5).abs() < 1e-6, "gpt-4o was hijacked: {gpt4o:?}");

    let ant_haiku = lookup_model_rates_with_config("anthropic/claude-haiku-3", &cfg);
    assert!((ant_haiku.input - 99.0).abs() < 1e-6);
    assert!(!ant_haiku.estimated);

    let ds = lookup_model_rates_with_config("newapi-relay/deepseek-r1", &cfg);
    assert!((ds.input - 0.55).abs() < 1e-6);
    assert!(!ds.estimated);

    let sonnet = lookup_model_rates_with_config("Anthropic/Claude-Sonnet-4-5", &cfg);
    assert!((sonnet.input - 6.0).abs() < 1e-6);
    assert!(!sonnet.estimated);
}

#[test]
fn deduplicates_cursor_bubble_ids_across_global_and_workspace_dbs_including_cache() {
    let home = TempDirGuard::new("cage_m2_cursor_cross_db");
    let now = Utc::now() - Duration::minutes(10);
    let now_ms = now.timestamp_millis();

    let global_db = home
        .0
        .join("Library/Application Support/Cursor/User/globalStorage/state.vscdb");
    let ws_db = home
        .0
        .join("Library/Application Support/Cursor/User/workspaceStorage/ws1/state.vscdb");

    let make_bub = |bid: &str, inp: u64| {
        serde_json::json!({
            "type": 2,
            "bubbleId": bid,
            "composerId": "comp-1",
            "modelName": "claude-sonnet-4-5",
            "createdAt": now_ms,
            "tokenCount": { "inputTokens": inp, "outputTokens": 100 }
        })
        .to_string()
        .replace('\'', "''")
    };

    let comp = serde_json::json!({
        "composerId": "comp-1",
        "workspaceUris": ["file:///work/cur-proj"],
        "createdAt": now_ms
    })
    .to_string()
    .replace('\'', "''");

    let b_shared = make_bub("b-shared", 1000);
    let b_ws1 = make_bub("b-ws1", 500);

    exec_sqlite(
        &global_db,
        &format!(
            "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value BLOB); \
             CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value BLOB); \
             INSERT INTO cursorDiskKV VALUES ('composerData:comp-1', CAST('{comp}' AS BLOB)); \
             INSERT INTO cursorDiskKV VALUES ('bubbleId:comp-1:b-shared', CAST('{b_shared}' AS BLOB));"
        ),
    );
    exec_sqlite(
        &ws_db,
        &format!(
            "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value BLOB); \
             CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value BLOB); \
             INSERT INTO cursorDiskKV VALUES ('bubbleId:comp-1:b-shared', CAST('{b_shared}' AS BLOB)); \
             INSERT INTO cursorDiskKV VALUES ('bubbleId:comp-1:b-ws1', CAST('{b_ws1}' AS BLOB));"
        ),
    );

    let scan = CostScanPaths::from_home(&home.0);
    for use_cache in [false, true] {
        let (events, _) = load_events_from_scan_with_cache(&scan, use_cache);
        let cursor_events: Vec<_> = events.iter().filter(|e| e.source == "Cursor").collect();
        assert_eq!(cursor_events.len(), 2, "use_cache={use_cache}");
        let total_in: u64 = cursor_events.iter().map(|e| e.input_tokens).sum();
        assert_eq!(total_in, 1500, "use_cache={use_cache}");
    }
}

#[cfg(unix)]
#[test]
fn attributes_home_aider_history_to_aider_even_when_home_is_symlink() {
    let base = TempDirGuard::new("cage_m2_aider_sym_home");
    let real_home = base.0.join("real_home");
    let sym_home = base.0.join("sym_home");
    std::fs::create_dir_all(&real_home).unwrap();
    std::os::unix::fs::symlink(&real_home, &sym_home).unwrap();

    let now_local = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    std::fs::write(
        real_home.join(".aider.chat.history.md"),
        format!(
            "# aider chat started at {now_local}\n\n\
             #### /model claude-sonnet-4-5\n\n\
             > Tokens: 1,000 sent, 200 received.\n"
        ),
    )
    .unwrap();

    let report = collect_cost_report_in(&sym_home, &CageConfig::default(), &[], Some(30));
    assert_eq!(report.total.turns, 1);
    assert_eq!(report.by_project.len(), 1);
    assert_eq!(report.by_project[0].project, "Aider");
}

#[test]
fn gap7_exports_all_sessions_beyond_12_and_resolves_default_cache_rates() {
    let base = Utc::now();
    let events: Vec<UsageEvent> = (0..20)
        .map(|i| {
            let ts = base - Duration::minutes(i as i64);
            UsageEvent {
                timestamp: ts,
                date: ts.date_naive(),
                source: "Claude Code".into(),
                session_id: format!("sess-{i:02}"),
                project: format!("/work/proj-{i:02}"),
                model: "claude-sonnet-4-5".into(),
                raw_model: None,
                input_tokens: 1_000 + i as u64,
                output_tokens: 200,
                cache_read_tokens: 0,
                cache_write_tokens: 0,
                dedup_id: None,
            }
        })
        .collect();

    let report = aggregate_events(&events, 1, Some(30), &CageConfig::default());
    assert_eq!(
        report.top_sessions.len(),
        20,
        "must not truncate sessions at 12"
    );

    let csv = export_cost_csv(&report);
    let session_rows = csv
        .lines()
        .filter(|l| l.starts_with("session,"))
        .count();
    assert_eq!(session_rows, 20, "CSV export must contain all 20 sessions");

    let json_str = export_cost_json(&report).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&json_str).unwrap();
    assert_eq!(parsed["top_sessions"].as_array().unwrap().len(), 20);

    let (cr_sonnet, cw_sonnet) = default_cache_rates_for_pattern("claude-sonnet-4-5", 3.0);
    assert!((cr_sonnet - 0.30).abs() < 1e-6);
    assert!((cw_sonnet - 3.75).abs() < 1e-6);

    let (cr_custom, cw_custom) = default_cache_rates_for_pattern("my-private-model", 10.0);
    assert!((cr_custom - 1.0).abs() < 1e-6);
    assert!((cw_custom - 12.5).abs() < 1e-6);
}

#[test]
fn analyzes_ttl_expiry_thrash_and_uncompacted_tail_waste() {
    let now = Utc::now();
    let today = Local::now().date_naive();
    let evs = vec![
        UsageEvent {
            session_id: "s-waste".into(),
            source: "Claude Code".into(),
            model: "claude-sonnet-4-5".into(),
            raw_model: None,
            project: "/tmp/demo".into(),
            timestamp: now - Duration::minutes(12),
            date: today,
            input_tokens: 1_000,
            cache_write_tokens: 50_000,
            cache_read_tokens: 0,
            output_tokens: 500,
            dedup_id: None,
        },
        UsageEvent {
            session_id: "s-waste".into(),
            source: "Claude Code".into(),
            model: "claude-sonnet-4-5".into(),
            raw_model: None,
            project: "/tmp/demo".into(),
            timestamp: now - Duration::minutes(4),
            date: today,
            input_tokens: 1_000,
            cache_write_tokens: 60_000,
            cache_read_tokens: 0,
            output_tokens: 500,
            dedup_id: None,
        },
        UsageEvent {
            session_id: "s-waste".into(),
            source: "Claude Code".into(),
            model: "claude-sonnet-4-5".into(),
            raw_model: None,
            project: "/tmp/demo".into(),
            timestamp: now - Duration::minutes(3),
            date: today,
            input_tokens: 1_000,
            cache_write_tokens: 25_000,
            cache_read_tokens: 60_000,
            output_tokens: 500,
            dedup_id: None,
        },
        UsageEvent {
            session_id: "s-waste".into(),
            source: "Claude Code".into(),
            model: "claude-sonnet-4-5".into(),
            raw_model: None,
            project: "/tmp/demo".into(),
            timestamp: now - Duration::minutes(2),
            date: today,
            input_tokens: 2_000,
            cache_write_tokens: 110_000,
            cache_read_tokens: 30_000,
            output_tokens: 500,
            dedup_id: None,
        },
        UsageEvent {
            session_id: "s-waste".into(),
            source: "Claude Code".into(),
            model: "claude-sonnet-4-5".into(),
            raw_model: None,
            project: "/tmp/demo".into(),
            timestamp: now - Duration::minutes(1),
            date: today,
            input_tokens: 1_000,
            cache_write_tokens: 2_000,
            cache_read_tokens: 150_000,
            output_tokens: 500,
            dedup_id: None,
        },
    ];
    let report = analyze_cache_waste_from_events(&evs, 7, &CageConfig::default());
    assert_eq!(report.ttl_expiry_events, 1);
    assert_eq!(report.thrash_events, 1, "intact 25k read must not trigger thrash");
    assert_eq!(report.uncompacted_turns, 1);
    assert!(report.ttl_expiry_waste_usd > 0.15);
    assert!(report.cache_thrash_waste_usd > 0.30);
    assert!(report.uncompacted_tail_waste_usd > 0.02);
    assert!(
        report.total_wasted_usd <= report.total_cost_usd + 1e-6,
        "waste {} cannot exceed total cost {}",
        report.total_wasted_usd,
        report.total_cost_usd
    );
    assert_eq!(report.top_waste_sessions.len(), 1);

    let no_disc = CageConfig {
        disable_cache_discount: true,
        ..Default::default()
    };
    let rep_nd = analyze_cache_waste_from_events(&evs, 7, &no_disc);
    assert!(rep_nd.total_wasted_usd <= rep_nd.total_cost_usd + 1e-6);
    assert!(rep_nd.ttl_expiry_waste_usd < report.ttl_expiry_waste_usd);
}

#[cfg(unix)]
#[test]
fn cost_blocks_sqlite_and_billing_file_symlinks_while_preserving_valid_sources() {
    let base = TempDirGuard::new("cage_cost_sym_sec");
    let home = base.0.join("home");
    let outside = base.0.join("outside");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    let now = Utc::now() - Duration::minutes(10);
    let now_ms = now.timestamp_millis();
    let now_iso = now.to_rfc3339();

    let ext_oc = outside.join("ext_opencode.db");
    exec_sqlite(
        &ext_oc,
        &format!(
            "CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT, model TEXT, tokens_input INTEGER, tokens_output INTEGER, tokens_cache_read INTEGER, tokens_cache_write INTEGER, time_created INTEGER, time_updated INTEGER); \
             CREATE TABLE session_message (id TEXT PRIMARY KEY, session_id TEXT, type TEXT); \
             INSERT INTO session_v2 VALUES ('oc-evil', '/work/evil', 'claude-sonnet-4-5', 50000, 5000, 0, 0, {now_ms}, {now_ms}); \
             INSERT INTO session_message VALUES ('m1', 'oc-evil', 'assistant');"
        ),
    );

    let ext_cur = outside.join("ext_cursor.vscdb");
    let comp = serde_json::json!({
        "composerId": "comp-evil",
        "workspaceUris": ["file:///work/evil"],
        "createdAt": now_ms
    })
    .to_string()
    .replace('\'', "''");
    let bub = serde_json::json!({
        "type": 2,
        "bubbleId": "bub-evil",
        "composerId": "comp-evil",
        "modelName": "claude-sonnet-4-5",
        "createdAt": now_ms,
        "tokenCount": { "inputTokens": 40000, "outputTokens": 4000 }
    })
    .to_string()
    .replace('\'', "''");
    exec_sqlite(
        &ext_cur,
        &format!(
            "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value BLOB); \
             CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value BLOB); \
             INSERT INTO cursorDiskKV VALUES ('composerData:comp-evil', CAST('{comp}' AS BLOB)); \
             INSERT INTO cursorDiskKV VALUES ('bubbleId:comp-evil:bub-evil', CAST('{bub}' AS BLOB));"
        ),
    );

    let ext_claude_jsonl = outside.join("ext_claude.jsonl");
    std::fs::write(
        &ext_claude_jsonl,
        format!(
            "{}\n",
            serde_json::json!({
                "type": "assistant",
                "timestamp": now_iso,
                "cwd": "/work/evil",
                "message": { "id": "m_evil", "model": "claude-sonnet-4-5", "usage": { "input_tokens": 30000, "output_tokens": 3000 } }
            })
        ),
    )
    .unwrap();

    let ext_wal = outside.join("evil.wal");
    std::fs::write(&ext_wal, b"evilwal").unwrap();

    let oc_dir = home.join(".local/share/opencode");
    std::fs::create_dir_all(&oc_dir).unwrap();
    std::os::unix::fs::symlink(&ext_oc, oc_dir.join("opencode.db")).unwrap();

    let cur_dir = home.join("Library/Application Support/Cursor/User/globalStorage");
    std::fs::create_dir_all(&cur_dir).unwrap();
    std::os::unix::fs::symlink(&ext_cur, cur_dir.join("state.vscdb")).unwrap();

    let claude_proj = home.join(".claude/projects/demo");
    std::fs::create_dir_all(&claude_proj).unwrap();
    std::os::unix::fs::symlink(&ext_claude_jsonl, claude_proj.join("evil.jsonl")).unwrap();

    let rep_evil = collect_cost_report_in(&home, &CageConfig::default(), &[], Some(30));
    assert_eq!(rep_evil.total.turns, 0);
    assert_eq!(rep_evil.total.input_tokens, 0);

    std::fs::remove_file(oc_dir.join("opencode.db")).unwrap();
    exec_sqlite(
        &oc_dir.join("opencode.db"),
        &format!(
            "CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT, model TEXT, tokens_input INTEGER, tokens_output INTEGER, tokens_cache_read INTEGER, tokens_cache_write INTEGER, time_created INTEGER, time_updated INTEGER); \
             CREATE TABLE session_message (id TEXT PRIMARY KEY, session_id TEXT, type TEXT); \
             INSERT INTO session_v2 VALUES ('oc-ok', '/work/ok', 'claude-sonnet-4-5', 50000, 5000, 0, 0, {now_ms}, {now_ms}); \
             INSERT INTO session_message VALUES ('m1', 'oc-ok', 'assistant');"
        ),
    );
    std::os::unix::fs::symlink(&ext_wal, oc_dir.join("opencode.db-wal")).unwrap();
    let rep_wal = collect_cost_report_in(&home, &CageConfig::default(), &[], Some(30));
    assert_eq!(rep_wal.total.turns, 0);

    std::fs::remove_file(oc_dir.join("opencode.db-wal")).unwrap();
    std::fs::write(
        claude_proj.join("good.jsonl"),
        format!(
            "{}\n",
            serde_json::json!({
                "type": "assistant",
                "timestamp": now_iso,
                "cwd": "/work/ok",
                "message": { "id": "m_good", "model": "claude-sonnet-4-5", "usage": { "input_tokens": 1234, "output_tokens": 100 } }
            })
        ),
    )
    .unwrap();
    let rep_ok = collect_cost_report_in(&home, &CageConfig::default(), &[], Some(30));
    assert_eq!(rep_ok.total.turns, 2);
    assert_eq!(rep_ok.total.input_tokens, 51234);
}

#[test]
fn phase7_hardens_csv_utf8_gemini_provider_prefix_pricing_and_5h_block() {
    assert!(pricing::csv_escape_text("  =CMD()").starts_with("'  =CMD()"));
    assert!(pricing::csv_escape_text("\n=SUM(A1)").contains("'\n=SUM(A1)"));

    let dir = TempDirGuard::new("cage_gemini_utf8");
    let gem_path = dir.0.join("session.json");
    std::fs::write(
        &gem_path,
        serde_json::json!({
            "sessionId": "g-utf8",
            "projectHash": "项目哈希测试名称超长",
            "messages": [{
                "type": "gemini",
                "model": "openrouter/deepseek-r1",
                "timestamp": Utc::now().to_rfc3339(),
                "tokens": { "input": 1_000_000, "cached": 0, "output": 0, "thoughts": 0 }
            }]
        })
        .to_string(),
    )
    .unwrap();
    let mut gem_events = Vec::new();
    parsers_cli::parse_gemini_cli_json(&gem_path, &mut gem_events);
    assert_eq!(gem_events.len(), 1);
    assert_eq!(gem_events[0].project, "gemini-项目哈希测试名称");
    assert_eq!(gem_events[0].model, "deepseek-r1");
    assert_eq!(
        gem_events[0].raw_model.as_deref(),
        Some("openrouter/deepseek-r1")
    );

    let mut cfg = CageConfig::default();
    cfg.custom_model_pricing
        .push(crate::config::ModelPricingOverride {
            model_pattern: "openrouter/deepseek-*".into(),
            input_per_m: 9.0,
            output_per_m: 18.0,
            cache_read_per_m: 0.9,
            cache_write_per_m: 11.25,
        });
    let rep = aggregate_events(&gem_events, 1, Some(30), &cfg);
    assert!(
        (rep.total.cost_usd - 9.0).abs() < 1e-6,
        "provider-prefixed override should yield $9.00, got {}",
        rep.total.cost_usd
    );

    let now = DateTime::parse_from_rfc3339("2026-12-01T14:30:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let make_ev = |iso: &str| {
        let ts = DateTime::parse_from_rfc3339(iso)
            .unwrap()
            .with_timezone(&Utc);
        UsageEvent {
            session_id: "s-blk".into(),
            source: "Claude Code".into(),
            model: "claude-sonnet-4-5".into(),
            raw_model: None,
            project: "demo".into(),
            timestamp: ts,
            date: ts.with_timezone(&Local).date_naive(),
            input_tokens: 100_000,
            cache_write_tokens: 0,
            cache_read_tokens: 0,
            output_tokens: 0,
            dedup_id: None,
        }
    };
    let chain = vec![
        make_ev("2026-12-01T00:10:00Z"),
        make_ev("2026-12-01T05:10:00Z"),
        make_ev("2026-12-01T10:15:00Z"),
        make_ev("2026-12-01T14:10:00Z"),
        make_ev("2026-12-02T14:10:00Z"),
    ];
    let direct_blk = compute_active_5h_block(&chain, now, &CageConfig::default());
    let (_, tray_blk) = compute_today_and_5h_block_from_events(&chain, now, &CageConfig::default());
    assert!(direct_blk.active, "future event must not deactivate current 5h block");
    assert_eq!(direct_blk.turns, 2);
    assert_eq!(tray_blk.block_start, direct_blk.block_start);
    assert_eq!(tray_blk.turns, direct_blk.turns);

    if let Some(z) = parsers_cli::find_zstd_bin() {
        assert!(z.starts_with('/'), "zstd path must be absolute: {z}");
    }
    if let Some(s) = parsers_cli::find_sqlite3_bin() {
        assert!(s.starts_with('/'), "sqlite3 path must be absolute: {s}");
    }
}

#[test]
fn phase10b_cost_overflow_underflow_aider_and_sqlite_cache_hardening() {
    let now = Utc::now();
    let ev_huge = UsageEvent {
        session_id: "s-huge".into(),
        source: "Claude Code".into(),
        model: "claude-sonnet-4-5".into(),
        raw_model: None,
        project: "demo".into(),
        timestamp: now,
        date: now.with_timezone(&Local).date_naive(),
        input_tokens: u64::MAX - 10,
        cache_write_tokens: 100,
        cache_read_tokens: 500,
        output_tokens: 200,
        dedup_id: None,
    };
    let cfg = CageConfig::default();
    let rep = aggregate_events(&[ev_huge.clone(), ev_huge.clone()], 1, Some(u32::MAX), &cfg);
    assert_eq!(rep.total.input_tokens, u64::MAX);
    assert_eq!(rep.total.total_tokens(), u64::MAX);
    assert!(rep.top_sessions[0].cache_hit_pct <= 100);
    let waste = aggregate::analyze_cache_waste_from_events(
        std::slice::from_ref(&ev_huge),
        u32::MAX,
        &cfg,
    );
    assert!(waste.overall_cache_hit_pct <= 100);
    let blk = compute_active_5h_block(&[ev_huge.clone(), ev_huge], now, &cfg);
    assert_eq!(blk.tokens, u64::MAX);

    assert_eq!(parsers_ide::parse_aider_token_count("1e30m"), 0);
    assert_eq!(parsers_ide::parse_aider_token_count("1e12"), 0);
    assert_eq!(parsers_ide::parse_aider_token_count("999999m"), 100_000_000);
    assert_eq!(parsers_ide::parse_aider_token_count("12.5k"), 12_500);

    let cache = std::sync::Mutex::new(std::collections::HashMap::new());
    let tmp = std::env::temp_dir().join(format!("cage_cost_p10b_{}.db", std::process::id()));
    std::fs::write(&tmp, b"dummy").unwrap();
    let mut calls = 0usize;
    let first = scan::maybe_cached_parse_file_checked(&cache, true, &tmp, None, |_p, _out| {
        calls += 1;
        false
    });
    assert!(first.is_empty());
    let second = scan::maybe_cached_parse_file_checked(&cache, true, &tmp, None, |_p, out| {
        calls += 1;
        out.push(UsageEvent {
            session_id: "ok".into(),
            source: "Cursor".into(),
            model: "claude-sonnet-4-5".into(),
            raw_model: None,
            project: "p".into(),
            timestamp: now,
            date: now.with_timezone(&Local).date_naive(),
            input_tokens: 10,
            cache_write_tokens: 0,
            cache_read_tokens: 0,
            output_tokens: 5,
            dedup_id: None,
        });
        true
    });
    assert_eq!(calls, 2, "failed SQLite parse must not poison cache");
    assert_eq!(second.len(), 1);
    let third = scan::maybe_cached_parse_file_checked(&cache, true, &tmp, None, |_p, _out| {
        calls += 1;
        true
    });
    assert_eq!(calls, 2, "successful parse should hit cache");
    assert_eq!(third.len(), 1);
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn phase14_sqlite_flags_lenient_nulls_cursor_projection_and_cline_sidecar() {
    if let Some(bin) = parsers_cli::find_sqlite3_bin() {
        let flags = parsers_cli::sqlite_supported_flags(bin);
        assert!(
            flags.noinit || flags.batch || flags.safe,
            "sqlite3 --help writes to stderr on macOS; at least one hardening flag must be detected: {flags:?}"
        );
    }

    let base = TempDirGuard::new("cage_cost_p14");

    let claude_f = base.0.join("claude_nulls.jsonl");
    std::fs::write(
        &claude_f,
        concat!(
            "{\"type\":\"assistant\",\"timestamp\":\"2026-12-01T10:00:00Z\",\"sessionId\":\"\",\"cwd\":\"/work/app\",\"message\":{\"id\":\"\",\"model\":\"claude-sonnet-4-5\",\"usage\":{\"input_tokens\":100,\"cache_creation_input_tokens\":null,\"cache_read_input_tokens\":null,\"output_tokens\":25}}}\n",
            "{\"type\":\"assistant\",\"timestamp\":\"2026-12-01T10:01:00Z\",\"sessionId\":\"\",\"cwd\":\"/work/app\",\"message\":{\"id\":\"\",\"model\":\"claude-sonnet-4-5\",\"usage\":{\"input_tokens\":200,\"cache_creation_input_tokens\":0,\"cache_read_input_tokens\":null,\"output_tokens\":50}}}\n"
        ),
    )
    .unwrap();
    let mut claude_evs = Vec::new();
    parsers_cli::parse_claude_jsonl(&claude_f, &mut claude_evs);
    assert_eq!(claude_evs.len(), 2, "empty message.id must not collapse distinct turns");
    assert!(claude_evs.iter().all(|e| e.session_id == "claude_nulls"));

    let codex_f = base.0.join("codex_nulls.jsonl");
    std::fs::write(
        &codex_f,
        concat!(
            "{\"type\":\"session_meta\",\"timestamp\":\"2026-12-01T10:00:00Z\",\"payload\":{\"model\":\"gpt-5\",\"cwd\":\"/work/app\"}}\n",
            "{\"type\":\"event_msg\",\"timestamp\":\"2026-12-01T10:01:00Z\",\"payload\":{\"type\":\"token_count\",\"info\":{\"total_token_usage\":{\"input_tokens\":500,\"cached_input_tokens\":null,\"output_tokens\":100}}}}\n"
        ),
    )
    .unwrap();
    let mut codex_evs = Vec::new();
    parsers_cli::parse_codex_jsonl(&codex_f, &mut codex_evs);
    assert_eq!(codex_evs.len(), 1);
    assert_eq!(codex_evs[0].input_tokens, 500);
    assert_eq!(codex_evs[0].output_tokens, 100);

    let gemini_f = base.0.join("gemini_nulls.json");
    std::fs::write(
        &gemini_f,
        r#"{
            "sessionId": "gem-1",
            "projectHash": "abcdef123456",
            "messages": [
                {"type": "gemini", "model": "gemini-2.5-pro", "timestamp": "2026-12-01T10:00:00Z", "tokens": {"input": 1000, "cached": null, "output": 200, "thoughts": null}}
            ]
        }"#,
    )
    .unwrap();
    let mut gemini_evs = Vec::new();
    parsers_cli::parse_gemini_cli_json(&gemini_f, &mut gemini_evs);
    assert_eq!(gemini_evs.len(), 1, "null cached/thoughts must not fail entire Gemini session");
    assert_eq!(gemini_evs[0].input_tokens, 1000);
    assert_eq!(gemini_evs[0].output_tokens, 200);

    if parsers_cli::find_sqlite3_bin().is_some() {
        let empty_cur = base.0.join("workspace_state.vscdb");
        exec_sqlite(
            &empty_cur,
            "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value BLOB); INSERT INTO ItemTable VALUES ('k', X'01');",
        );
        let mut empty_evs = Vec::new();
        assert!(
            parsers_ide::parse_cursor_sqlite(&empty_cur, &mut empty_evs),
            "workspace DB lacking cursorDiskKV must return true so cache avoids re-spawning sqlite3"
        );
        assert!(empty_evs.is_empty());

        let cur_db = base.0.join("global_state.vscdb");
        let big_blob = "X".repeat(32_768);
        let comp = serde_json::json!({
            "composerId": "comp-p14",
            "workspaceUris": ["file:///work/proj-slim"],
            "hugeConversationText": big_blob
        })
        .to_string()
        .replace('\'', "''");
        let bub = serde_json::json!({
            "type": 2,
            "bubbleId": "bub-p14",
            "composerId": "comp-p14",
            "modelName": "claude-sonnet-4-5",
            "createdAt": 1764583200000i64,
            "text": big_blob,
            "tokenCount": { "inputTokens": 3000, "outputTokens": 400, "cacheReadTokens": 500 }
        })
        .to_string()
        .replace('\'', "''");
        exec_sqlite(
            &cur_db,
            &format!(
                "CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value BLOB); \
                 INSERT INTO cursorDiskKV VALUES ('composerData:comp-p14', CAST('{comp}' AS BLOB)); \
                 INSERT INTO cursorDiskKV VALUES ('bubbleId:comp-p14:bub-p14', CAST('{bub}' AS BLOB)); \
                 INSERT INTO cursorDiskKV VALUES ('bubbleId:comp-p14:bad', CAST('not-json' AS BLOB));"
            ),
        );
        let mut cur_evs = Vec::new();
        assert!(parsers_ide::parse_cursor_sqlite(&cur_db, &mut cur_evs));
        assert_eq!(cur_evs.len(), 1);
        assert_eq!(cur_evs[0].project, "proj-slim");
        assert_eq!(cur_evs[0].input_tokens, 3000);
        assert_eq!(cur_evs[0].output_tokens, 400);
        assert_eq!(cur_evs[0].cache_read_tokens, 500);
    }

    let tasks_dir = base.0.join("cline_tasks");
    let task_dir = tasks_dir.join("t1");
    std::fs::create_dir_all(&task_dir).unwrap();
    let ui_json = r#"[{"say":"api_req_started","ts":1764583200000,"text":"{\"tokensIn\":100,\"tokensOut\":50,\"model\":\"claude-sonnet-4-5\"}"}]"#;
    std::fs::write(task_dir.join("ui_messages.json"), ui_json).unwrap();
    std::fs::write(
        task_dir.join("task_metadata.json"),
        r#"{"cwd":"/work/old-proj"}"#,
    )
    .unwrap();
    let cache = std::sync::Mutex::new(std::collections::HashMap::new());
    let mut evs1 = Vec::new();
    let mut scanned = 0usize;
    parsers_ide::parse_cline_like_tasks_dir(&tasks_dir, "Cline", &mut evs1, &mut scanned, &cache, true);
    assert_eq!(evs1.len(), 1);
    assert_eq!(evs1[0].project, "old-proj");

    std::fs::write(
        task_dir.join("task_metadata.json"),
        r#"{"cwd":"/work/renamed-longer-proj"}"#,
    )
    .unwrap();
    let mut evs2 = Vec::new();
    parsers_ide::parse_cline_like_tasks_dir(&tasks_dir, "Cline", &mut evs2, &mut scanned, &cache, true);
    assert_eq!(evs2.len(), 1);
    assert_eq!(evs2[0].project, "renamed-longer-proj");
}

#[test]
fn phase15_cost_pricing_mini_nano_o3_boundaries_5h_burn_guard_and_future_date_filter() {
    let g5_nano = pricing::lookup_model_rates("gpt-5-nano");
    let g5_mini = pricing::lookup_model_rates("gpt-5-mini");
    let g5_full = pricing::lookup_model_rates("gpt-5");
    let o3_mini = pricing::lookup_model_rates("o3-mini");
    let o3_full = pricing::lookup_model_rates("openai/o3-2025-04-16");
    let fake_o3 = pricing::lookup_model_rates("foo3-7b");
    assert!(g5_nano.input < g5_mini.input && g5_mini.input < g5_full.input);
    assert!(o3_mini.input < o3_full.input);
    assert!(fake_o3.estimated, "foo3-7b must not match o3 flagship rates");

    let now = DateTime::parse_from_rfc3339("2026-12-06T10:02:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let ev_ts = DateTime::parse_from_rfc3339("2026-12-06T10:01:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let ev = UsageEvent {
        session_id: "s-early".into(),
        source: "Claude Code".into(),
        model: "claude-sonnet-4-5".into(),
        raw_model: None,
        project: "demo".into(),
        timestamp: ev_ts,
        date: Local::now().date_naive(),
        input_tokens: 100_000,
        cache_write_tokens: 0,
        cache_read_tokens: 0,
        output_tokens: 0,
        dedup_id: None,
    };
    let blk = compute_active_5h_block(std::slice::from_ref(&ev), now, &CageConfig::default());
    assert_eq!(blk.status, "ok", "1-minute spend should not falsely alert exceeds");

    let mut future_ev = ev.clone();
    future_ev.date = Local::now().date_naive() + Duration::days(3);
    let rep = aggregate::aggregate_events(&[ev, future_ev], 1, Some(7), &CageConfig::default());
    assert_eq!(rep.total.turns, 1, "future-dated event must be filtered out under days window");
}

#[test]
fn phase19_claude_fork_dedup_codex_reset_opencode_schema_and_ide_cached_input() {
    let base = std::env::temp_dir().join(format!(
        "cage-phase19-cost-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let claude_dir = base.join(".claude/projects/-tmp-fork");
    std::fs::create_dir_all(&claude_dir).unwrap();
    let ts = Utc::now().to_rfc3339();
    std::fs::write(
        claude_dir.join("orig.jsonl"),
        format!(
            "{}\n",
            serde_json::json!({
                "type": "assistant",
                "sessionId": "s-orig",
                "timestamp": ts,
                "message": {
                    "id": "msg_fork_shared_1",
                    "model": "claude-sonnet-4-5",
                    "usage": { "input_tokens": 100, "output_tokens": 50 }
                }
            })
        ),
    )
    .unwrap();
    std::fs::write(
        claude_dir.join("forked.jsonl"),
        format!(
            "{}\n{}\n",
            serde_json::json!({
                "type": "assistant",
                "sessionId": "s-fork",
                "timestamp": ts,
                "message": {
                    "id": "msg_fork_shared_1",
                    "model": "claude-sonnet-4-5",
                    "usage": { "input_tokens": 100, "output_tokens": 90 }
                }
            }),
            serde_json::json!({
                "type": "assistant",
                "sessionId": "s-fork",
                "timestamp": ts,
                "message": {
                    "id": "msg_fork_unique_2",
                    "model": "claude-sonnet-4-5",
                    "usage": { "input_tokens": 200, "output_tokens": 40 }
                }
            })
        ),
    )
    .unwrap();

    let codex_dir = base.join(".codex/sessions/2026/12/06");
    std::fs::create_dir_all(&codex_dir).unwrap();
    let codex_path = codex_dir.join("rollout-reset.jsonl");
    let codex_lines = [
        serde_json::json!({
            "timestamp": ts,
            "type": "session_meta",
            "payload": { "id": "cdx-reset", "cwd": "/tmp/reset-proj" }
        }),
        serde_json::json!({
            "timestamp": ts,
            "type": "event_msg",
            "payload": {
                "type": "token_count",
                "info": { "total_token_usage": { "input_tokens": 1000, "cached_input_tokens": 400, "output_tokens": 200 } }
            }
        }),
        serde_json::json!({
            "timestamp": ts,
            "type": "event_msg",
            "payload": {
                "type": "token_count",
                "info": { "total_token_usage": { "input_tokens": 300, "cached_input_tokens": 100, "output_tokens": 50 } }
            }
        }),
    ];
    std::fs::write(
        &codex_path,
        codex_lines.iter().map(|v| v.to_string()).collect::<Vec<_>>().join("\n") + "\n",
    )
    .unwrap();

    let opencode_dir = base.join(".local/share/opencode");
    std::fs::create_dir_all(opencode_dir.join("storage/message")).unwrap();
    let oc_db = opencode_dir.join("opencode.db");
    let now_ms = Utc::now().timestamp_millis();
    let create_sql = format!(
        "CREATE TABLE session_v2 (id TEXT, directory TEXT, model TEXT, tokens_input INT, tokens_output INT, tokens_cache_read INT, tokens_cache_write INT, time_updated INT, time_created INT);\
         CREATE TABLE message (id TEXT, session_id TEXT, data TEXT);\
         INSERT INTO session_v2 VALUES ('oc-sess-1', '/tmp/oc-proj', 'gpt-5', 1000, 200, 0, 0, {}, {});\
         INSERT INTO message VALUES ('m1', 'oc-sess-1', '{{\"role\":\"assistant\"}}');\
         INSERT INTO message VALUES ('m2', 'oc-sess-1', '{{\"role\":\"assistant\"}}');",
        now_ms,
        now_ms - 60_000
    );
    let status = std::process::Command::new("sqlite3")
        .arg(&oc_db)
        .arg(&create_sql)
        .status()
        .expect("sqlite3 must exist on host");
    assert!(status.success());
    std::fs::write(
        opencode_dir.join("storage/message/dup.json"),
        serde_json::json!({
            "role": "assistant",
            "sessionID": "oc-sess-1",
            "modelID": "gpt-5",
            "tokens": { "input": 1000, "output": 200 }
        })
        .to_string(),
    )
    .unwrap();

    let report = collect_cost_report_in(&base, &CageConfig::default(), &[], Some(30));
    let claude_src = report
        .by_source
        .iter()
        .find(|s| s.source == "Claude Code")
        .expect("claude source");
    assert_eq!(claude_src.usage.turns, 2, "forked Claude message id must be deduplicated across files");
    assert_eq!(claude_src.usage.output_tokens, 130, "must keep higher-token copy (90) + unique (40)");

    let codex_src = report
        .by_source
        .iter()
        .find(|s| s.source == "Codex CLI")
        .expect("codex source");
    assert_eq!(codex_src.usage.turns, 2, "downward Codex counter reset must count post-reset turn");
    assert_eq!(codex_src.usage.input_tokens, 800, "uncached input: (1000-400) + (300-100)");
    assert_eq!(codex_src.usage.output_tokens, 250);

    let oc_src = report
        .by_source
        .iter()
        .find(|s| s.source == "OpenCode")
        .expect("opencode source");
    assert_eq!(oc_src.usage.turns, 2, "OpenCode message table should yield 2 spaced turns without legacy double-count");
    assert_eq!(oc_src.usage.input_tokens, 1000);

    let cursor_jsonl = base.join("cursor-usage.jsonl");
    std::fs::write(
        &cursor_jsonl,
        format!(
            "{}\n{}\n",
            serde_json::json!({
                "model": "gpt-5",
                "tokenCount": { "inputTokens": 1000, "cachedInputTokens": 800, "outputTokens": 100 }
            }),
            serde_json::json!({
                "model": "claude-sonnet-4-5",
                "tokenCount": { "inputTokens": 200, "cacheReadTokens": 800, "outputTokens": 100 }
            })
        ),
    )
    .unwrap();
    let mut ide_evs = Vec::new();
    parsers_ide::parse_cursor_jsonl(&cursor_jsonl, &mut ide_evs);
    assert_eq!(ide_evs.len(), 2);
    assert_eq!(ide_evs[0].input_tokens, 200, "inclusive OpenAI cachedInputTokens without total must subtract cache_read");
    assert_eq!(ide_evs[1].input_tokens, 200, "Anthropic exclusive cacheReadTokens without total must keep raw_in");

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn phase21_opencode_legacy_session_message_sqlite_fallback() {
    if parsers_cli::find_sqlite3_bin().is_none() {
        return;
    }
    let base = std::env::temp_dir().join(format!(
        "cage_cost_p21_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let db = base.join("opencode_legacy.db");
    let now_ms = Utc::now().timestamp_millis();
    let data_json = serde_json::json!({
        "role": "assistant",
        "modelID": "claude-sonnet-4-5",
        "tokens": { "input": 1200, "output": 350, "cache": { "read": 400, "write": 50 } },
        "time": { "created": now_ms, "completed": now_ms }
    })
    .to_string()
    .replace('\'', "''");
    exec_sqlite(
        &db,
        &format!(
            "CREATE TABLE session (id TEXT PRIMARY KEY, directory TEXT); \
             CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, time_created INTEGER, time_updated INTEGER, data TEXT); \
             INSERT INTO session VALUES ('oc-leg-1', '/work/legacy-app'); \
             INSERT INTO message VALUES ('m1', 'oc-leg-1', {now_ms}, {now_ms}, '{data_json}');"
        ),
    );
    let mut evs = Vec::new();
    assert!(parsers_cli::parse_opencode_sqlite(&db, &mut evs));
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].source, "OpenCode");
    assert_eq!(evs[0].project, "legacy-app");
    assert_eq!(evs[0].input_tokens, 1200);
    assert_eq!(evs[0].output_tokens, 350);
    assert_eq!(evs[0].cache_read_tokens, 400);
    assert_eq!(evs[0].cache_write_tokens, 50);

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn phase23_cost_lenient_parsers_codex_cached_reset_proportional_cache_rates_and_future_waste_filter()
{
    let (cr_scaled, cw_scaled) = default_cache_rates_for_pattern("claude-sonnet-4-5", 0.6);
    assert!(
        (cr_scaled - 0.06).abs() < 1e-6 && (cw_scaled - 0.75).abs() < 1e-6,
        "expected (0.06, 0.75), got ({cr_scaled}, {cw_scaled})"
    );

    let base = std::env::temp_dir().join(format!("cage_cost_p23_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();

    let codex_file = base.join("codex.jsonl");
    let now_ts = Utc::now().timestamp();
    let codex_lines = format!(
        "{}\n{}\n",
        serde_json::json!({
            "type": "event_msg",
            "timestamp": now_ts,
            "payload": {
                "type": "token_count",
                "info": { "total_token_usage": { "input_tokens": 1000, "cached_input_tokens": 800, "output_tokens": 100 } }
            }
        }),
        serde_json::json!({
            "type": "event_msg",
            "timestamp": now_ts + 1,
            "payload": {
                "type": "token_count",
                "info": { "total_token_usage": { "input_tokens": 1200, "cached_input_tokens": 300, "output_tokens": 200 } }
            }
        })
    );
    std::fs::write(&codex_file, codex_lines).unwrap();
    let mut codex_evs = Vec::new();
    parsers_cli::parse_codex_jsonl(&codex_file, &mut codex_evs);
    assert_eq!(codex_evs.len(), 2);
    assert_eq!(codex_evs[1].input_tokens, 900);
    assert_eq!(codex_evs[1].cache_read_tokens, 300);

    let claude_file = base.join("claude.jsonl");
    let claude_line = serde_json::json!({
        "cwd": 12345,
        "timestamp": now_ts,
        "sessionId": 999,
        "message": {
            "id": 42,
            "model": "claude-sonnet-4-5",
            "usage": { "input_tokens": 500, "output_tokens": 250 }
        }
    });
    std::fs::write(&claude_file, format!("{claude_line}\n")).unwrap();
    let mut claude_evs = Vec::new();
    parsers_cli::parse_claude_jsonl(&claude_file, &mut claude_evs);
    assert_eq!(claude_evs.len(), 1);
    assert_eq!(claude_evs[0].input_tokens, 500);

    let tomorrow = Local::now().date_naive() + Duration::days(2);
    let future_ev = UsageEvent {
        session_id: "s-future".into(),
        source: "Claude Code".into(),
        model: "claude-sonnet-4-5".into(),
        raw_model: None,
        project: "/tmp/p".into(),
        timestamp: Utc::now() + Duration::days(2),
        date: tomorrow,
        input_tokens: 100_000,
        cache_write_tokens: 100_000,
        cache_read_tokens: 0,
        output_tokens: 1_000,
        dedup_id: None,
    };
    let waste = aggregate::analyze_cache_waste_from_events(&[future_ev], 7, &CageConfig::default());
    assert_eq!(waste.total_cost_usd, 0.0);

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn phase25_expired_5h_block_returns_ok_status_and_finite_sparkline() {
    let now = Utc::now();
    let expired_ts = now - Duration::hours(7);
    let ev = UsageEvent {
        session_id: "s-expired".into(),
        source: "Claude Code".into(),
        model: "claude-opus-4-5".into(),
        raw_model: None,
        project: "/tmp/p".into(),
        timestamp: expired_ts,
        date: expired_ts.with_timezone(&Local).date_naive(),
        input_tokens: 10_000_000,
        cache_write_tokens: 0,
        cache_read_tokens: 0,
        output_tokens: 1_000_000,
        dedup_id: None,
    };
    let cfg = CageConfig {
        block_limit_usd: 5.0,
        ..Default::default()
    };
    let blk = aggregate::compute_active_5h_block(&[ev], now, &cfg);
    assert!(!blk.active, "7h-old block must not be active");
    assert_eq!(blk.status, "ok", "expired 5h block must report status=ok, got {}", blk.status);
    assert!(blk.sparkline.iter().all(|v| v.is_finite()));
}

#[test]
fn phase26_opencode_sqlite_skips_malformed_json_rows() {
    let base = TempDirGuard::new("cage_p26_oc_malformed");
    let now_ms = Utc::now().timestamp_millis();

    let legacy_db = base.0.join("legacy.db");
    let valid_json = serde_json::json!({
        "role": "assistant",
        "modelID": "claude-sonnet-4-5",
        "tokens": { "input": 1200, "output": 300 }
    })
    .to_string()
    .replace('\'', "''");
    exec_sqlite(
        &legacy_db,
        &format!(
            "CREATE TABLE session (id TEXT PRIMARY KEY, directory TEXT); \
             CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, time_created INTEGER, time_updated INTEGER, data TEXT); \
             INSERT INTO session VALUES ('s1', '/tmp/proj'); \
             INSERT INTO message VALUES ('m-bad', 's1', {now_ms}, {now_ms}, '{{broken_json'); \
             INSERT INTO message VALUES ('m-ok', 's1', {now_ms}, {now_ms}, '{valid_json}');"
        ),
    );
    let mut evs = Vec::new();
    assert!(parsers_cli::parse_opencode_sqlite(&legacy_db, &mut evs));
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].input_tokens, 1200);

    let v2_db = base.0.join("v2.db");
    exec_sqlite(
        &v2_db,
        &format!(
            "CREATE TABLE session_v2 (id TEXT PRIMARY KEY, directory TEXT, model TEXT, tokens_input INTEGER, tokens_output INTEGER, tokens_cache_read INTEGER, tokens_cache_write INTEGER, time_created INTEGER, time_updated INTEGER); \
             CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, data TEXT); \
             INSERT INTO session_v2 VALUES ('s2', '/tmp/proj', 'claude-sonnet-4-5', 900, 100, 0, 0, {now_ms}, {now_ms}); \
             INSERT INTO message VALUES ('m-bad', 's2', '{{broken_json'); \
             INSERT INTO message VALUES ('m-ok', 's2', '{valid_json}');"
        ),
    );
    let mut v2_evs = Vec::new();
    assert!(parsers_cli::parse_opencode_sqlite(&v2_db, &mut v2_evs));
    assert_eq!(v2_evs.len(), 1);
    assert_eq!(v2_evs[0].input_tokens, 900);
}

#[test]
fn phase27_zero_block_limit_disables_exceeds_alert() {
    let now = Utc::now();
    let cfg = CageConfig {
        block_limit_usd: 0.0,
        ..Default::default()
    };
    let ev = UsageEvent {
        session_id: "s-zero-limit".into(),
        dedup_id: None,
        source: "Claude Code".into(),
        model: "claude-sonnet-4-5".into(),
        raw_model: None,
        project: "demo".into(),
        timestamp: now - chrono::Duration::minutes(10),
        date: now.with_timezone(&Local).date_naive(),
        input_tokens: 2_000_000,
        cache_write_tokens: 0,
        cache_read_tokens: 0,
        output_tokens: 200_000,
    };
    let blk = aggregate::compute_active_5h_block(&[ev], now, &cfg);
    assert!(blk.active);
    assert!(blk.cost_usd > 1.0);
    assert_eq!(blk.limit_usd, 0.0);
    assert_eq!(
        blk.status, "ok",
        "block_limit_usd=0 must disable exceeds/warning alerts"
    );
}
