use super::parsers_cli::{
    bytes_as_cow_str, bytes_contains, normalize_non_cached_input, open_cost_file_nofollow,
    parse_any_timestamp_utc, read_bounded_line, read_bounded_line_bytes,
    read_cost_file_capped_nofollow, run_sqlite_json_checked, split_model_names,
    FlexibleTimestamp,
    LenientStr, LenientU64, LocalDateCache, MAX_COST_JSON_BYTES, MAX_COST_LINE_BYTES,
};
use super::pricing::{file_mtime_utc, parse_timestamp_utc, short_project_name};
use super::scan::{
    confined_cost_dir, confined_cost_sqlite_db, maybe_cached_parse_file,
    maybe_cached_parse_file_checked, CachedJsonlFile, CostScanPaths,
};
use super::UsageEvent;
use chrono::{DateTime, Local, Utc};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use walkdir::WalkDir;

pub(super) fn strip_file_uri_project(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let path_str = trimmed
        .strip_prefix("file://")
        .unwrap_or(trimmed);
    if path_str.is_empty() {
        return None;
    }
    Some(short_project_name(path_str))
}

fn value_as_json_object(v: Option<&Value>) -> Option<serde_json::Map<String, Value>> {
    match v? {
        Value::Object(m) => Some(m.clone()),
        Value::String(s) => serde_json::from_str::<Value>(s).ok()?.as_object().cloned(),
        _ => None,
    }
}

fn normalize_ide_input_tokens(
    raw_in: u64,
    cache_read: u64,
    cache_write: u64,
    output: u64,
    total: u64,
    explicit_inclusive_cache_key: bool,
    model_hint: &str,
) -> u64 {
    if total > 0 {
        return normalize_non_cached_input(raw_in, cache_read, cache_write, output, total);
    }
    if cache_read == 0 || raw_in < cache_read {
        return raw_in;
    }
    let lc = model_hint.to_ascii_lowercase();
    let is_inclusive_family = explicit_inclusive_cache_key
        || (cache_write == 0
            && (lc.contains("gpt")
                || lc.contains("codex")
                || lc.contains("gemini")
                || lc.starts_with("o1")
                || lc.starts_with("o3")
                || lc.starts_with("o4")
                || lc.contains("/o1")
                || lc.contains("/o3")
                || lc.contains("/o4")));
    if is_inclusive_family {
        raw_in.saturating_sub(cache_read)
    } else {
        raw_in
    }
}

pub(super) fn parse_cursor_sqlite(db_path: &Path, out: &mut Vec<UsageEvent>) -> bool {
    let Some(table_rows) = run_sqlite_json_checked(
        db_path,
        "SELECT 1 AS ok FROM sqlite_master WHERE type='table' AND name='cursorDiskKV' LIMIT 1",
    ) else {
        return false;
    };
    if table_rows.is_empty() {
        return true;
    }

    let bub_sql = "SELECT key, \
        json_extract(CAST(value AS TEXT), '$.type') AS btype, \
        COALESCE(\
            json_extract(CAST(value AS TEXT), '$.tokenCount'), \
            json_extract(CAST(value AS TEXT), '$.usage'), \
            json_extract(CAST(value AS TEXT), '$.usageData')\
        ) AS tokens_json, \
        json_extract(CAST(value AS TEXT), '$.bubbleId') AS bid, \
        json_extract(CAST(value AS TEXT), '$.composerId') AS cid, \
        COALESCE(\
            json_extract(CAST(value AS TEXT), '$.cwd'), \
            json_extract(CAST(value AS TEXT), '$.workspaceUri')\
        ) AS proj, \
        COALESCE(\
            json_extract(CAST(value AS TEXT), '$.modelName'), \
            json_extract(CAST(value AS TEXT), '$.modelInfo.modelName'), \
            json_extract(CAST(value AS TEXT), '$.model')\
        ) AS model, \
        COALESCE(\
            json_extract(CAST(value AS TEXT), '$.createdAt'), \
            json_extract(CAST(value AS TEXT), '$.timestamp'), \
            json_extract(CAST(value AS TEXT), '$.unixMs')\
        ) AS ts \
        FROM cursorDiskKV \
        WHERE key LIKE 'bubbleId:%' \
          AND (instr(CAST(value AS TEXT), 'tokenCount') > 0 OR instr(CAST(value AS TEXT), 'usage') > 0) \
          AND json_valid(CAST(value AS TEXT))";
    let Some(bub_rows) = run_sqlite_json_checked(db_path, bub_sql) else {
        return false;
    };
    if bub_rows.is_empty() {
        return true;
    }

    let mut composer_projects: HashMap<String, String> = HashMap::new();
    let comp_sql = "SELECT key, \
        json_extract(CAST(value AS TEXT), '$.composerId') AS cid, \
        COALESCE(\
            json_extract(CAST(value AS TEXT), '$.workspaceUris[0]'), \
            json_extract(CAST(value AS TEXT), '$.workspaceUri'), \
            json_extract(CAST(value AS TEXT), '$.cwd'), \
            json_extract(CAST(value AS TEXT), '$.projectPath')\
        ) AS proj \
        FROM cursorDiskKV \
        WHERE key LIKE 'composerData:%' AND json_valid(CAST(value AS TEXT))";
    let Some(comp_rows) = run_sqlite_json_checked(db_path, comp_sql) else {
        return false;
    };
    for row in comp_rows {
        let key = row.get("key").and_then(|v| v.as_str()).unwrap_or("");
        let fallback_cid = key.strip_prefix("composerData:").unwrap_or("");
        let cid = row
            .get("cid")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(fallback_cid);
        if cid.is_empty() {
            continue;
        }
        let proj = row
            .get("proj")
            .and_then(|v| v.as_str())
            .and_then(strip_file_uri_project);
        if let Some(p) = proj {
            composer_projects.insert(cid.to_string(), p);
        }
    }

    let mut seen_bubbles: HashSet<String> = HashSet::new();
    for row in bub_rows {
        let key = row.get("key").and_then(|v| v.as_str()).unwrap_or("");
        if row.get("btype").and_then(|v| v.as_i64()) == Some(1) {
            continue;
        }
        let Some(tokens) = value_as_json_object(row.get("tokens_json")) else {
            continue;
        };

        let raw_in = tokens
            .get("inputTokens")
            .or_else(|| tokens.get("input_tokens"))
            .or_else(|| tokens.get("promptTokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let output = tokens
            .get("outputTokens")
            .or_else(|| tokens.get("output_tokens"))
            .or_else(|| tokens.get("completionTokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let explicit_inclusive_cache = tokens.contains_key("cachedInputTokens")
            || tokens.contains_key("cached_input_tokens")
            || tokens.contains_key("cached_tokens");
        let cache_read = tokens
            .get("cacheReadTokens")
            .or_else(|| tokens.get("cache_read_tokens"))
            .or_else(|| tokens.get("cachedInputTokens"))
            .or_else(|| tokens.get("cached_input_tokens"))
            .or_else(|| tokens.get("cached_tokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let cache_write = tokens
            .get("cacheWriteTokens")
            .or_else(|| tokens.get("cache_write_tokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let total = tokens
            .get("totalTokens")
            .or_else(|| tokens.get("total_tokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);

        let (model, raw_model) = row
            .get("model")
            .and_then(|v| v.as_str())
            .map(split_model_names)
            .unwrap_or_else(|| ("unknown".to_string(), None));

        let input_tokens = normalize_ide_input_tokens(
            raw_in,
            cache_read,
            cache_write,
            output,
            total,
            explicit_inclusive_cache,
            &model,
        );
        if input_tokens == 0 && cache_write == 0 && cache_read == 0 && output == 0 {
            continue;
        }

        let bubble_id = row
            .get("bid")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                key.strip_prefix("bubbleId:")
                    .and_then(|rest| rest.rsplit(':').next())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or(key);
        if !bubble_id.is_empty() && !seen_bubbles.insert(bubble_id.to_string()) {
            continue;
        }

        let composer_id = row
            .get("cid")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .or_else(|| {
                let mut parts = key.splitn(3, ':');
                let _ = parts.next();
                parts.next().filter(|s| !s.is_empty()).map(|s| s.to_string())
            })
            .unwrap_or_else(|| "cursor-session".to_string());

        let project = composer_projects
            .get(&composer_id)
            .cloned()
            .or_else(|| {
                row.get("proj")
                    .and_then(|v| v.as_str())
                    .and_then(strip_file_uri_project)
            })
            .unwrap_or_else(|| "Cursor".to_string());

        let timestamp = parse_any_timestamp_utc(row.get("ts"), db_path);
        let date = timestamp.with_timezone(&Local).date_naive();

        out.push(UsageEvent {
            session_id: composer_id,
            source: "Cursor".to_string(),
            model,
            raw_model,
            project,
            timestamp,
            date,
            input_tokens,
            cache_write_tokens: cache_write,
            cache_read_tokens: cache_read,
            output_tokens: output,
            dedup_id: (!bubble_id.is_empty()).then(|| bubble_id.to_string()),
        });
    }
    true
}

pub(super) fn parse_cursor_jsonl(path: &Path, out: &mut Vec<UsageEvent>) {
    let Some(file) = open_cost_file_nofollow(path) else {
        return;
    };
    let mut reader = BufReader::new(file);
    let fallback_sid = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "cursor-jsonl".into());
    let mut line = String::new();

    while let Some(ok_len) = read_bounded_line(&mut reader, &mut line, MAX_COST_LINE_BYTES) {
        if !ok_len {
            continue;
        }
        let Ok(obj) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let tokens = obj
            .get("tokenCount")
            .or_else(|| obj.get("usage"))
            .unwrap_or(&obj);
        let raw_in = tokens
            .get("inputTokens")
            .or_else(|| tokens.get("input_tokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let output = tokens
            .get("outputTokens")
            .or_else(|| tokens.get("output_tokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let explicit_inclusive_cache = tokens.get("cachedInputTokens").is_some()
            || tokens.get("cached_input_tokens").is_some()
            || tokens.get("cached_tokens").is_some();
        let cache_read = tokens
            .get("cacheReadTokens")
            .or_else(|| tokens.get("cache_read_tokens"))
            .or_else(|| tokens.get("cachedInputTokens"))
            .or_else(|| tokens.get("cached_input_tokens"))
            .or_else(|| tokens.get("cached_tokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let cache_write = tokens
            .get("cacheWriteTokens")
            .or_else(|| tokens.get("cache_write_tokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let total = tokens
            .get("totalTokens")
            .or_else(|| tokens.get("total_tokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let (model, raw_model) = obj
            .get("model")
            .or_else(|| obj.get("modelName"))
            .and_then(|v| v.as_str())
            .map(split_model_names)
            .unwrap_or_else(|| ("unknown".to_string(), None));
        let input_tokens = normalize_ide_input_tokens(
            raw_in,
            cache_read,
            cache_write,
            output,
            total,
            explicit_inclusive_cache,
            &model,
        );
        if input_tokens == 0 && cache_write == 0 && cache_read == 0 && output == 0 {
            continue;
        }
        let project = obj
            .get("cwd")
            .or_else(|| obj.get("project"))
            .and_then(|v| v.as_str())
            .and_then(strip_file_uri_project)
            .unwrap_or_else(|| "Cursor".to_string());
        let session_id = obj
            .get("composerId")
            .or_else(|| obj.get("sessionId"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(&fallback_sid)
            .to_string();
        let timestamp = parse_any_timestamp_utc(
            obj.get("timestamp").or_else(|| obj.get("createdAt")),
            path,
        );
        let date = timestamp.with_timezone(&Local).date_naive();
        out.push(UsageEvent {
            session_id,
            source: "Cursor".to_string(),
            model,
            raw_model,
            project,
            timestamp,
            date,
            input_tokens,
            cache_write_tokens: cache_write,
            cache_read_tokens: cache_read,
            output_tokens: output,
            dedup_id: None,
        });
    }
}

pub(super) struct AntigravityConvMeta {
    project: Option<String>,
    timestamp: Option<DateTime<Utc>>,
    model_hint: Option<String>,
}

pub(super) fn looks_like_model_name(raw: &str) -> bool {
    let lc = raw.trim().to_ascii_lowercase();
    if lc.is_empty() {
        return false;
    }
    [
        "gemini", "claude", "gpt", "deepseek", "qwen", "glm", "o1", "o3", "o4", "grok", "llama",
        "mistral", "sonnet", "opus", "haiku", "flash",
    ]
    .iter()
    .any(|kw| lc.contains(kw))
}

pub(super) fn parse_antigravity_record_into(
    obj: &Value,
    path: &Path,
    fallback_cid: &str,
    ag_meta: &HashMap<String, AntigravityConvMeta>,
    seen_keys: &mut HashSet<String>,
    out: &mut Vec<UsageEvent>,
) {
    let tokens = obj.get("usage").unwrap_or(obj);
    let raw_in = tokens
        .get("input_tokens")
        .or_else(|| tokens.get("inputTokens"))
        .or_else(|| tokens.get("input"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let output = tokens
        .get("output_tokens")
        .or_else(|| tokens.get("outputTokens"))
        .or_else(|| tokens.get("output"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let explicit_inclusive_cache = tokens.get("cachedInputTokens").is_some()
        || tokens.get("cached_input_tokens").is_some()
        || tokens.get("cached_tokens").is_some();
    let cache_read = tokens
        .get("cache_read_tokens")
        .or_else(|| tokens.get("cacheReadTokens"))
        .or_else(|| tokens.get("cacheRead"))
        .or_else(|| tokens.get("cachedInputTokens"))
        .or_else(|| tokens.get("cached_input_tokens"))
        .or_else(|| tokens.get("cached_tokens"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let cache_write = tokens
        .get("cache_write_tokens")
        .or_else(|| tokens.get("cacheWriteTokens"))
        .or_else(|| tokens.get("cacheWrite"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let total = tokens
        .get("total_tokens")
        .or_else(|| tokens.get("totalTokens"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);

    let cid = obj
        .get("conversation_id")
        .or_else(|| obj.get("session_id"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_cid)
        .to_string();
    let meta = ag_meta.get(&cid);

    let (model, raw_model) = obj
        .get("model")
        .or_else(|| obj.get("modelName"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(split_model_names)
        .or_else(|| meta.and_then(|m| m.model_hint.as_deref()).map(split_model_names))
        .unwrap_or_else(|| ("unknown".to_string(), None));

    let input_tokens = normalize_ide_input_tokens(
        raw_in,
        cache_read,
        cache_write,
        output,
        total,
        explicit_inclusive_cache,
        &model,
    );
    if input_tokens == 0 && cache_write == 0 && cache_read == 0 && output == 0 {
        return;
    }

    let project = obj
        .get("project")
        .or_else(|| obj.get("cwd"))
        .or_else(|| obj.get("workspace_uri"))
        .and_then(|v| v.as_str())
        .and_then(strip_file_uri_project)
        .or_else(|| meta.and_then(|m| m.project.clone()))
        .unwrap_or_else(|| "Antigravity".to_string());

    let timestamp = if let Some(ts_val) = obj
        .get("timestamp")
        .or_else(|| obj.get("created_at"))
        .or_else(|| obj.get("ts"))
    {
        parse_any_timestamp_utc(Some(ts_val), path)
    } else if let Some(ts) = meta.and_then(|m| m.timestamp) {
        ts
    } else {
        file_mtime_utc(path)
    };
    let date = timestamp.with_timezone(&Local).date_naive();

    let dedup_key = format!(
        "{}:{}:{}:{}:{}",
        cid,
        timestamp.timestamp_millis(),
        input_tokens,
        output,
        cache_read
    );
    if !seen_keys.insert(dedup_key) {
        return;
    }

    out.push(UsageEvent {
        session_id: cid,
        source: "Antigravity".to_string(),
        model,
        raw_model,
        project,
        timestamp,
        date,
        input_tokens,
        cache_write_tokens: cache_write,
        cache_read_tokens: cache_read,
        output_tokens: output,
        dedup_id: None,
    });
}

pub(super) fn parse_antigravity(
    scan: &CostScanPaths,
    out: &mut Vec<UsageEvent>,
    files_scanned: &mut usize,
    cache: &Mutex<HashMap<PathBuf, CachedJsonlFile>>,
    use_cache: bool,
) {
    let mut ag_meta: HashMap<String, AntigravityConvMeta> = HashMap::new();
    let mut ag_db_sidecar: Option<PathBuf> = None;
    let mut ag_db_ok = true;

    if let Some(db_path) = scan.antigravity_db.as_deref() {
        if let Some(canon_db) = confined_cost_sqlite_db(scan, db_path) {
            *files_scanned += 1;
            let sql = "SELECT conversation_id, last_modified_time, workspace_uris, agent_name, project_id FROM conversation_summaries";
            if let Some(rows) = run_sqlite_json_checked(&canon_db, sql) {
                for row in rows {
                    let Some(cid) = row
                        .get("conversation_id")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                    else {
                        continue;
                    };
                    let project = row
                        .get("workspace_uris")
                        .and_then(|v| v.as_str())
                        .and_then(|s| {
                            serde_json::from_str::<Vec<String>>(s)
                                .ok()
                                .and_then(|arr| arr.into_iter().next())
                                .or_else(|| Some(s.to_string()))
                        })
                        .and_then(|uri| strip_file_uri_project(&uri))
                        .or_else(|| {
                            row.get("project_id")
                                .and_then(|v| v.as_str())
                                .filter(|s| !s.is_empty())
                                .map(|s| s.to_string())
                        });
                    let timestamp = row
                        .get("last_modified_time")
                        .and_then(|v| v.as_str())
                        .and_then(|s| parse_timestamp_utc(Some(s)));
                    let model_hint = row
                        .get("agent_name")
                        .and_then(|v| v.as_str())
                        .filter(|s| looks_like_model_name(s))
                        .map(|s| s.trim().to_string());

                    ag_meta.insert(
                        cid.to_string(),
                        AntigravityConvMeta {
                            project,
                            timestamp,
                            model_hint,
                        },
                    );
                }
            } else {
                ag_db_ok = false;
            }
            ag_db_sidecar = Some(canon_db);
        }
    }

    let mut seen_keys: HashSet<String> = HashSet::new();
    let parse_ag_file = |canon_p: &Path,
                         is_json: bool,
                         fallback_cid: &str,
                         ag_meta: &HashMap<String, AntigravityConvMeta>,
                         ag_sidecar: Option<&Path>,
                         seen_keys: &mut HashSet<String>,
                         out: &mut Vec<UsageEvent>| {
        let parsed = maybe_cached_parse_file_checked(cache, use_cache, canon_p, ag_sidecar, |cp, local_out| {
            let mut tmp_seen: HashSet<String> = HashSet::new();
            if is_json {
                if let Some(txt) = read_cost_file_capped_nofollow(cp, MAX_COST_JSON_BYTES) {
                    if let Ok(val) = serde_json::from_str::<Value>(&txt) {
                        match val {
                            Value::Array(arr) => {
                                for item in &arr {
                                    parse_antigravity_record_into(item, cp, fallback_cid, ag_meta, &mut tmp_seen, local_out);
                                }
                            }
                            Value::Object(_) => {
                                parse_antigravity_record_into(&val, cp, fallback_cid, ag_meta, &mut tmp_seen, local_out);
                            }
                            _ => {}
                        }
                    }
                }
            } else if let Some(f) = open_cost_file_nofollow(cp) {
                let mut reader = BufReader::new(f);
                let mut line = String::new();
                while let Some(ok_len) = read_bounded_line(&mut reader, &mut line, MAX_COST_LINE_BYTES) {
                    if !ok_len {
                        continue;
                    }
                    if let Ok(val) = serde_json::from_str::<Value>(&line) {
                        parse_antigravity_record_into(&val, cp, fallback_cid, ag_meta, &mut tmp_seen, local_out);
                    }
                }
            }
            ag_db_ok
        });
        for ev in parsed {
            let dk = format!(
                "{}:{}:{}:{}:{}",
                ev.session_id,
                ev.timestamp.timestamp_millis(),
                ev.input_tokens,
                ev.output_tokens,
                ev.cache_read_tokens
            );
            if seen_keys.insert(dk) {
                out.push(ev);
            }
        }
    };

    if let Some(brain_dir) = scan.antigravity_brain_dir.as_deref() {
        if let Some(canon_brain) = confined_cost_dir(scan, brain_dir) {
            for entry in WalkDir::new(&canon_brain)
                .follow_links(false)
                .max_depth(3)
                .into_iter()
                .filter_entry(|e| {
                    let name = e.file_name().to_str().unwrap_or("");
                    !matches!(
                        name,
                        ".system_generated"
                            | "scratch"
                            | "browser_sandbox"
                            | ".tempmediaStorage"
                            | "node_modules"
                            | ".git"
                    )
                })
                .filter_map(|e| e.ok())
            {
                let p = entry.path();
                if entry.file_type().is_symlink() || !entry.file_type().is_file() {
                    continue;
                }
                let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if fname != "usage.json" && fname != "usage.jsonl" {
                    continue;
                }
                let Some(canon_p) = crate::system::confined_non_symlink_under(&canon_brain, p, false) else {
                    continue;
                };
                let fallback_cid = canon_p
                    .parent()
                    .and_then(|d| d.file_name())
                    .and_then(|s| s.to_str())
                    .unwrap_or("antigravity-session");
                *files_scanned += 1;
                parse_ag_file(
                    &canon_p,
                    fname == "usage.json",
                    fallback_cid,
                    &ag_meta,
                    ag_db_sidecar.as_deref(),
                    &mut seen_keys,
                    out,
                );
            }
        }
    }

    if let Some(app_dir) = scan.antigravity_app_dir.as_deref() {
        if let Some(canon_app) = confined_cost_dir(scan, app_dir) {
            let walker = WalkDir::new(&canon_app)
                .follow_links(false)
                .max_depth(4)
                .into_iter()
                .filter_entry(|e| {
                    let name = e.file_name().to_str().unwrap_or("");
                    !matches!(
                        name,
                        "Cache"
                            | "GPUCache"
                            | "DawnGraphiteCache"
                            | "DawnWebGPUCache"
                            | "Code Cache"
                            | "blob_storage"
                            | "Session Storage"
                            | "Local Storage"
                            | "IndexedDB"
                            | "Service Worker"
                            | "Shared Dictionary"
                    )
                });
            for entry in walker.filter_map(|e| e.ok()) {
                let p = entry.path();
                if entry.file_type().is_symlink() || !entry.file_type().is_file() {
                    continue;
                }
                let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if !fname.starts_with("usage") || (!fname.ends_with(".json") && !fname.ends_with(".jsonl")) {
                    continue;
                }
                let Some(canon_p) = crate::system::confined_non_symlink_under(&canon_app, p, false) else {
                    continue;
                };
                *files_scanned += 1;
                parse_ag_file(
                    &canon_p,
                    fname.ends_with(".json"),
                    "antigravity-app",
                    &ag_meta,
                    ag_db_sidecar.as_deref(),
                    &mut seen_keys,
                    out,
                );
            }
        }
    }
}

pub(super) fn parse_cline_ui_messages(
    path: &Path,
    source_label: &str,
    task_id: &str,
    task_project: &Option<String>,
    out: &mut Vec<UsageEvent>,
) {
    let Some(txt) = read_cost_file_capped_nofollow(path, MAX_COST_JSON_BYTES) else {
        return;
    };
    let Ok(Value::Array(items)) = serde_json::from_str::<Value>(&txt) else {
        return;
    };
    for item in items {
        if item.get("say").and_then(|v| v.as_str()) != Some("api_req_started") {
            continue;
        }
        let inner = match item.get("text") {
            Some(Value::String(s)) => match serde_json::from_str::<Value>(s) {
                Ok(v) => v,
                Err(_) => continue,
            },
            Some(v @ Value::Object(_)) => v.clone(),
            _ => continue,
        };

        let input_tokens = inner
            .get("tokensIn")
            .or_else(|| inner.get("inputTokens"))
            .or_else(|| inner.get("input_tokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let output_tokens = inner
            .get("tokensOut")
            .or_else(|| inner.get("outputTokens"))
            .or_else(|| inner.get("output_tokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let cache_write_tokens = inner
            .get("cacheWrites")
            .or_else(|| inner.get("cacheWriteTokens"))
            .or_else(|| inner.get("cache_write_tokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let cache_read_tokens = inner
            .get("cacheReads")
            .or_else(|| inner.get("cacheReadTokens"))
            .or_else(|| inner.get("cache_read_tokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);

        if input_tokens == 0 && output_tokens == 0 && cache_write_tokens == 0 && cache_read_tokens == 0 {
            continue;
        }

        let (model, raw_model) = inner
            .get("model")
            .or_else(|| inner.get("modelId"))
            .or_else(|| inner.get("model_id"))
            .or_else(|| inner.get("apiModel"))
            .or_else(|| inner.get("apiProtocol"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(split_model_names)
            .unwrap_or_else(|| ("unknown".to_string(), None));

        let timestamp =
            parse_any_timestamp_utc(item.get("ts").or_else(|| item.get("timestamp")), path);
        let date = timestamp.with_timezone(&Local).date_naive();
        let project = task_project
            .clone()
            .unwrap_or_else(|| source_label.to_string());

        out.push(UsageEvent {
            session_id: task_id.to_string(),
            source: source_label.to_string(),
            model,
            raw_model,
            project,
            timestamp,
            date,
            input_tokens,
            cache_write_tokens,
            cache_read_tokens,
            output_tokens,
            dedup_id: None,
        });
    }
}

pub(super) fn parse_cline_api_history(
    path: &Path,
    source_label: &str,
    task_id: &str,
    task_project: &Option<String>,
    out: &mut Vec<UsageEvent>,
) {
    let Some(txt) = read_cost_file_capped_nofollow(path, MAX_COST_JSON_BYTES) else {
        return;
    };
    let Ok(Value::Array(items)) = serde_json::from_str::<Value>(&txt) else {
        return;
    };
    for item in items {
        if item.get("role").and_then(|v| v.as_str()) != Some("assistant") {
            continue;
        }
        let Some(usage) = item
            .get("usage")
            .or_else(|| item.get("metrics"))
            .and_then(|v| v.as_object())
        else {
            continue;
        };
        let input_tokens = usage
            .get("input_tokens")
            .or_else(|| usage.get("inputTokens"))
            .or_else(|| usage.get("tokensIn"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let output_tokens = usage
            .get("output_tokens")
            .or_else(|| usage.get("outputTokens"))
            .or_else(|| usage.get("tokensOut"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let cache_write_tokens = usage
            .get("cache_creation_input_tokens")
            .or_else(|| usage.get("cacheWrites"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let cache_read_tokens = usage
            .get("cache_read_input_tokens")
            .or_else(|| usage.get("cacheReads"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        if input_tokens == 0 && output_tokens == 0 && cache_write_tokens == 0 && cache_read_tokens == 0 {
            continue;
        }
        let (model, raw_model) = item
            .get("model")
            .or_else(|| item.get("modelId"))
            .and_then(|v| v.as_str())
            .map(split_model_names)
            .unwrap_or_else(|| ("unknown".to_string(), None));
        let timestamp =
            parse_any_timestamp_utc(item.get("ts").or_else(|| item.get("timestamp")), path);
        let date = timestamp.with_timezone(&Local).date_naive();
        let project = task_project
            .clone()
            .unwrap_or_else(|| source_label.to_string());
        out.push(UsageEvent {
            session_id: task_id.to_string(),
            source: source_label.to_string(),
            model,
            raw_model,
            project,
            timestamp,
            date,
            input_tokens,
            cache_write_tokens,
            cache_read_tokens,
            output_tokens,
            dedup_id: None,
        });
    }
}

pub(super) fn parse_cline_like_tasks_dir(
    tasks_dir: &Path,
    source_label: &str,
    out: &mut Vec<UsageEvent>,
    files_scanned: &mut usize,
    cache: &Mutex<HashMap<PathBuf, CachedJsonlFile>>,
    use_cache: bool,
) {
    let Ok(rd) = std::fs::read_dir(tasks_dir) else {
        return;
    };
    for entry in rd.flatten() {
        let Some(task_dir) =
            crate::system::confined_non_symlink_under(tasks_dir, &entry.path(), true)
        else {
            continue;
        };
        let task_id = entry.file_name().to_string_lossy().into_owned();
        let meta_path = crate::system::confined_non_symlink_under(
            &task_dir,
            &task_dir.join("task_metadata.json"),
            false,
        );
        let load_task_project = || -> Option<String> {
            meta_path
                .as_deref()
                .and_then(|mp| read_cost_file_capped_nofollow(mp, 256 * 1024))
                .and_then(|t| serde_json::from_str::<Value>(&t).ok())
                .and_then(|v| {
                    v.get("cwd")
                        .or_else(|| v.get("workspace"))
                        .or_else(|| v.get("workspacePath"))
                        .or_else(|| v.get("project"))
                        .and_then(|x| x.as_str())
                        .and_then(strip_file_uri_project)
                })
        };

        let mut yielded = 0usize;
        if let Some(ui_path) = crate::system::confined_non_symlink_under(
            &task_dir,
            &task_dir.join("ui_messages.json"),
            false,
        ) {
            *files_scanned += 1;
            let parsed = maybe_cached_parse_file(
                cache,
                use_cache,
                &ui_path,
                meta_path.as_deref(),
                |p, buf| {
                    let task_project = load_task_project();
                    parse_cline_ui_messages(p, source_label, &task_id, &task_project, buf);
                },
            );
            yielded = parsed.len();
            out.extend(parsed);
        }

        if yielded == 0 {
            if let Some(api_path) = crate::system::confined_non_symlink_under(
                &task_dir,
                &task_dir.join("api_conversation_history.json"),
                false,
            ) {
                *files_scanned += 1;
                let parsed = maybe_cached_parse_file(
                    cache,
                    use_cache,
                    &api_path,
                    meta_path.as_deref(),
                    |p, buf| {
                        let task_project = load_task_project();
                        parse_cline_api_history(p, source_label, &task_id, &task_project, buf);
                    },
                );
                out.extend(parsed);
            }
        }
    }
}

const MAX_AIDER_TURN_TOKENS: u64 = 100_000_000;

pub(super) fn parse_aider_token_count(raw: &str) -> u64 {
    let cleaned = raw
        .trim()
        .trim_end_matches('.')
        .replace(',', "")
        .to_ascii_lowercase();
    if cleaned.is_empty() || cleaned.contains('e') || cleaned.contains('+') || cleaned.contains('-') {
        return 0;
    }
    let (num_str, mult) = if let Some(num) = cleaned.strip_suffix('k') {
        (num, 1_000.0)
    } else if let Some(num) = cleaned.strip_suffix('m') {
        (num, 1_000_000.0)
    } else {
        (cleaned.as_str(), 1.0)
    };
    if num_str.is_empty() {
        return 0;
    }
    num_str
        .parse::<f64>()
        .ok()
        .map(|v| v * mult)
        .filter(|v| v.is_finite() && *v >= 0.0)
        .map(|v| (v.round().min(MAX_AIDER_TURN_TOKENS as f64)) as u64)
        .unwrap_or(0)
}

pub(super) fn parse_aider_tokens_line(line: &str) -> Option<(u64, u64, u64, u64)> {
    let trimmed = line.trim().trim_start_matches('>').trim();
    let rest = trimmed.strip_prefix("Tokens:")?.trim();
    let token_section = rest.split("Cost:").next().unwrap_or(rest).trim();

    let mut sent = 0u64;
    let mut received = 0u64;
    let mut cache_write = 0u64;
    let mut cache_read = 0u64;

    let mut parts: Vec<&str> = Vec::new();
    let bytes = token_section.as_bytes();
    let mut start = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b',' {
            let prev_digit = i > 0 && bytes[i - 1].is_ascii_digit();
            let next_digit = i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit();
            if !(prev_digit && next_digit) {
                parts.push(&token_section[start..i]);
                start = i + 1;
            }
        }
    }
    parts.push(&token_section[start..]);

    for part in parts {
        let seg = part.trim().trim_end_matches('.').trim();
        if seg.is_empty() {
            continue;
        }
        let mut iter = seg.splitn(2, char::is_whitespace);
        let Some(num_tok) = iter.next() else {
            continue;
        };
        let label = iter.next().unwrap_or("").trim().to_ascii_lowercase();
        let val = parse_aider_token_count(num_tok);
        if label.contains("sent") {
            sent = sent.saturating_add(val);
        } else if label.contains("received") {
            received = received.saturating_add(val);
        } else if label.contains("cache write") {
            cache_write = cache_write.saturating_add(val);
        } else if label.contains("cache read") {
            cache_read = cache_read.saturating_add(val);
        }
    }

    if sent == 0 && received == 0 && cache_write == 0 && cache_read == 0 {
        None
    } else {
        Some((sent, cache_write, cache_read, received))
    }
}

pub(super) fn parse_aider_history_md(path: &Path, home: Option<&Path>, out: &mut Vec<UsageEvent>) {
    let Some(file) = open_cost_file_nofollow(path) else {
        return;
    };
    let mut reader = BufReader::new(file);

    let home_canon = home.map(|h| std::fs::canonicalize(h).unwrap_or_else(|_| h.to_path_buf()));
    let project = if path.file_name().and_then(|s| s.to_str()) == Some(".aider.chat.history.md") {
        match path.parent() {
            Some(parent) => {
                let parent_canon =
                    std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
                let is_home = home.map(|h| h == parent).unwrap_or(false)
                    || home_canon.as_deref() == Some(parent_canon.as_path());
                if is_home {
                    "Aider".to_string()
                } else {
                    short_project_name(&parent.display().to_string())
                }
            }
            _ => "Aider".to_string(),
        }
    } else {
        "Aider".to_string()
    };

    let mut cur_ts: Option<DateTime<Utc>> = None;
    let mut cur_model_raw = "unknown".to_string();
    let mut block_idx = 0usize;
    let mut line = String::new();

    while let Some(ok_len) = read_bounded_line(&mut reader, &mut line, MAX_COST_LINE_BYTES) {
        if !ok_len {
            continue;
        }
        let trimmed = line.trim();
        if let Some(ts_str) = trimmed.strip_prefix("# aider chat started at ") {
            if let Some(dt) = parse_timestamp_utc(Some(ts_str.trim())) {
                cur_ts = Some(dt);
                block_idx += 1;
            }
            continue;
        }
        if let Some(m) = trimmed.strip_prefix("#### /model ") {
            let model_tok = m.split_whitespace().next().unwrap_or("").trim();
            if !model_tok.is_empty() {
                cur_model_raw = model_tok.to_string();
            }
            continue;
        }
        if let Some(m) = trimmed
            .strip_prefix("#### Main model:")
            .or_else(|| trimmed.strip_prefix("Main model:"))
        {
            let first = m.split(',').next().unwrap_or("").trim();
            let model_tok = first.split_whitespace().next().unwrap_or("").trim();
            if !model_tok.is_empty() {
                cur_model_raw = model_tok.to_string();
            }
            continue;
        }

        if trimmed.starts_with("> Tokens:") || trimmed.starts_with("Tokens:") {
            let Some((input_tokens, cache_write_tokens, cache_read_tokens, output_tokens)) =
                parse_aider_tokens_line(trimmed)
            else {
                continue;
            };
            let timestamp = cur_ts.unwrap_or_else(|| file_mtime_utc(path));
            let date = timestamp.with_timezone(&Local).date_naive();
            let session_id = format!("aider-{}-{}", project, block_idx.max(1));
            let (model, raw_model) = split_model_names(&cur_model_raw);

            out.push(UsageEvent {
                session_id,
                source: "Aider".to_string(),
                model,
                raw_model,
                project: project.clone(),
                timestamp,
                date,
                input_tokens,
                cache_write_tokens,
                cache_read_tokens,
                output_tokens,
                dedup_id: None,
            });
        }
    }
}

pub(super) fn parse_aider_jsonl(path: &Path, out: &mut Vec<UsageEvent>) {
    let Some(file) = open_cost_file_nofollow(path) else {
        return;
    };
    let mut reader = BufReader::new(file);
    let fallback_sid = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "aider-jsonl".into());
    let mut line = String::new();

    while let Some(ok_len) = read_bounded_line(&mut reader, &mut line, MAX_COST_LINE_BYTES) {
        if !ok_len {
            continue;
        }
        let Ok(obj) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let input_tokens = obj
            .get("prompt_tokens")
            .or_else(|| obj.get("input_tokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let output_tokens = obj
            .get("completion_tokens")
            .or_else(|| obj.get("output_tokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let cache_read_tokens = obj
            .get("cache_read_tokens")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let cache_write_tokens = obj
            .get("cache_write_tokens")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        if input_tokens == 0 && output_tokens == 0 && cache_read_tokens == 0 && cache_write_tokens == 0 {
            continue;
        }
        let (model, raw_model) = obj
            .get("model")
            .and_then(|v| v.as_str())
            .map(split_model_names)
            .unwrap_or_else(|| ("unknown".to_string(), None));
        let project = obj
            .get("project")
            .or_else(|| obj.get("cwd"))
            .and_then(|v| v.as_str())
            .and_then(strip_file_uri_project)
            .unwrap_or_else(|| "Aider".to_string());
        let timestamp = parse_any_timestamp_utc(obj.get("timestamp"), path);
        let date = timestamp.with_timezone(&Local).date_naive();
        out.push(UsageEvent {
            session_id: fallback_sid.clone(),
            source: "Aider".to_string(),
            model,
            raw_model,
            project,
            timestamp,
            date,
            input_tokens,
            cache_write_tokens,
            cache_read_tokens,
            output_tokens,
            dedup_id: None,
        });
    }
}

pub(super) fn map_magpie_agent_to_source(raw: &str) -> Option<String> {
    let lc = raw.trim().to_ascii_lowercase();
    if lc.is_empty() || matches!(lc.as_str(), "node" | "curl" | "python" | "unknown") {
        return None;
    }
    let mapped = match lc.as_str() {
        "claude" | "claude-code" | "claudecode" => "Claude Code",
        "claude-desktop" | "claudedesktop" => "Claude Desktop",
        "codex" | "codex-cli" => "Codex CLI",
        "omp" | "pi" | "oh-my-pi" => "Pi / Oh-My-Pi",
        "alma" => "Alma",
        "orca" | "orca_desktop" | "orca-desktop" => "Orca",
        "workbuddy" | "workbuddy-ai" => "WorkBuddy AI",
        "zcode" => "ZCode",
        "opencode" => "OpenCode",
        "dsh" | "deepseek-harness" => "DeepSeek Harness",
        "cue" | "cue-dsh" => "Cue",
        "openmausbot" | "mausbot" => "OpenMausBot",
        "gemini" | "gemini-cli" => "Gemini CLI",
        "cursor" => "Cursor",
        "windsurf" => "Windsurf",
        "trae" => "Trae",
        "antigravity" | "agy" => "Antigravity",
        "aider" => "Aider",
        "cline" | "claude-dev" => "Cline",
        "roo" | "roo-code" | "roocode" | "roo_code" => "Roo Code",
        "copilot" | "github-copilot" => "GitHub Copilot",
        _ => return Some(raw.trim().to_string()),
    };
    Some(mapped.to_string())
}

#[derive(Deserialize)]
struct MagpieUsageLine<'a> {
    #[serde(default, borrow)]
    kind: LenientStr<'a>,
    #[serde(default, rename = "in")]
    raw_in: LenientU64,
    #[serde(default, rename = "out")]
    output: LenientU64,
    #[serde(default)]
    cache_read: LenientU64,
    #[serde(default)]
    cache_write: LenientU64,
    #[serde(default, borrow)]
    agent: LenientStr<'a>,
    #[serde(default, borrow)]
    served: LenientStr<'a>,
    #[serde(default, borrow)]
    model: LenientStr<'a>,
    #[serde(default)]
    t: FlexibleTimestamp,
}

fn parse_magpie_line_bytes(
    raw: &[u8],
    path: &Path,
    cached_mtime: &mut Option<DateTime<Utc>>,
    date_cache: &mut LocalDateCache,
    out: &mut Vec<UsageEvent>,
) {
    if raw.is_empty() || raw.len() > MAX_COST_LINE_BYTES || bytes_contains(raw, b"\"kind\":\"mcp\"") {
        return;
    }
    let parsed_obj: Option<MagpieUsageLine<'_>> = match serde_json::from_slice(raw) {
        Ok(v) => Some(v),
        Err(_) => {
            let line = bytes_as_cow_str(raw);
            serde_json::from_str(&line).ok().map(|v: MagpieUsageLine<'_>| MagpieUsageLine {
                kind: LenientStr(v.kind.0.map(|c| std::borrow::Cow::Owned(c.into_owned()))),
                raw_in: v.raw_in,
                output: v.output,
                cache_read: v.cache_read,
                cache_write: v.cache_write,
                agent: LenientStr(v.agent.0.map(|c| std::borrow::Cow::Owned(c.into_owned()))),
                served: LenientStr(v.served.0.map(|c| std::borrow::Cow::Owned(c.into_owned()))),
                model: LenientStr(v.model.0.map(|c| std::borrow::Cow::Owned(c.into_owned()))),
                t: v.t,
            })
        }
    };
    let Some(obj) = parsed_obj else {
        return;
    };
    if obj.kind.as_deref() == Some("mcp") {
        return;
    }
    let raw_in = obj.raw_in.0.unwrap_or(0);
    let output = obj.output.0.unwrap_or(0);
    let cache_read = obj.cache_read.0.unwrap_or(0);
    let cache_write = obj.cache_write.0.unwrap_or(0);
    let input_tokens = raw_in.saturating_sub(cache_read);
    if input_tokens == 0 && cache_read == 0 && cache_write == 0 && output == 0 {
        return;
    }
    let Some(source) = obj.agent.as_deref().and_then(map_magpie_agent_to_source) else {
        return;
    };
    let (model, raw_model) = obj
        .served
        .as_deref()
        .filter(|s| !s.is_empty())
        .or_else(|| obj.model.as_deref().filter(|s| !s.is_empty()))
        .map(split_model_names)
        .unwrap_or_else(|| ("unknown".into(), None));
    let timestamp = obj
        .t
        .0
        .unwrap_or_else(|| *cached_mtime.get_or_insert_with(|| file_mtime_utc(path)));
    let date = date_cache.date_naive(timestamp);
    let session_id = format!("magpie-{source}-{date}");

    out.push(UsageEvent {
        session_id,
        source: source.clone(),
        model,
        raw_model,
        project: source,
        timestamp,
        date,
        input_tokens,
        cache_write_tokens: cache_write,
        cache_read_tokens: cache_read,
        output_tokens: output,
        dedup_id: None,
    });
}

pub(super) fn parse_magpie_usage_jsonl(path: &Path, out: &mut Vec<UsageEvent>) {
    use std::io::{Seek, SeekFrom};
    let Some(mut file) = open_cost_file_nofollow(path) else {
        return;
    };
    let file_len = file.metadata().map(|m| m.len()).unwrap_or(0);
    if (512 * 1024..=128 * 1024 * 1024).contains(&file_len) {
        let mut buf = Vec::with_capacity(file_len as usize);
        if file
            .by_ref()
            .take(128 * 1024 * 1024 + 1)
            .read_to_end(&mut buf)
            .is_ok()
            && buf.len() <= 128 * 1024 * 1024
        {
            let workers = std::thread::available_parallelism()
                .map(|n| n.get().clamp(2, 8))
                .unwrap_or(4);
            let mut ranges: Vec<(usize, usize)> = Vec::with_capacity(workers);
            let target = buf.len() / workers;
            let mut start = 0usize;
            for i in 0..workers {
                if start >= buf.len() {
                    break;
                }
                let end = if i + 1 == workers {
                    buf.len()
                } else {
                    let approx = (start + target).min(buf.len());
                    match buf[approx..].iter().position(|&b| b == b'\n') {
                        Some(rel) => approx + rel + 1,
                        None => buf.len(),
                    }
                };
                if end > start {
                    ranges.push((start, end));
                }
                start = end;
            }
            let data = &buf[..];
            let mtime_shared = file_mtime_utc(path);
            let parts: Vec<Vec<UsageEvent>> = std::thread::scope(|s| {
                let handles: Vec<_> = ranges
                    .into_iter()
                    .map(|(lo, hi)| {
                        s.spawn(move || {
                            let mut local = Vec::new();
                            let mut cached_mt = Some(mtime_shared);
                            let mut date_cache = LocalDateCache::default();
                            for line in data[lo..hi].split(|&b| b == b'\n') {
                                let clean = line.strip_suffix(b"\r").unwrap_or(line);
                                parse_magpie_line_bytes(
                                    clean,
                                    path,
                                    &mut cached_mt,
                                    &mut date_cache,
                                    &mut local,
                                );
                            }
                            local
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|h| h.join().unwrap_or_default())
                    .collect()
            });
            for part in parts {
                out.extend(part);
            }
            return;
        }
        if file.seek(SeekFrom::Start(0)).is_err() {
            return;
        }
    }

    let mut reader = BufReader::with_capacity(128 * 1024, file);
    let mut raw = Vec::with_capacity(4 * 1024);
    let mut cached_mtime: Option<DateTime<Utc>> = None;
    let mut date_cache = LocalDateCache::default();

    while let Some(ok_len) = read_bounded_line_bytes(&mut reader, &mut raw, MAX_COST_LINE_BYTES) {
        if !ok_len {
            continue;
        }
        parse_magpie_line_bytes(&raw, path, &mut cached_mtime, &mut date_cache, out);
    }
}

