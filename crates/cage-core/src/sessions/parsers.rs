use super::LiveAgentSession;
use crate::config::CageConfig;
use crate::cost::lookup_model_rates_with_config;
use chrono::{DateTime, TimeZone, Utc};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::UNIX_EPOCH;

const MAX_SESSION_STREAM_BYTES: u64 = 64 * 1024 * 1024;
const MAX_SESSION_LINE_BYTES: usize = 2 * 1024 * 1024;
const SESSION_HEAD_LINES: usize = 8;
const SESSION_HEAD_MAX_BYTES: usize = 2 * 1024 * 1024;
const SESSION_TAIL_BYTES: u64 = 160_000;

pub(super) fn unwrap_opencode_model_name(v: &Value) -> Option<String> {
    if let Some(s) = v.as_str() {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return None;
        }
        if trimmed.starts_with('{') {
            if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
                return unwrap_opencode_model_name(&parsed);
            }
        }
        return Some(trimmed.to_string());
    }
    if let Some(obj) = v.as_object() {
        for key in ["id", "model", "name"] {
            if let Some(s) = obj.get(key).and_then(|x| x.as_str()).map(str::trim) {
                if !s.is_empty() {
                    return Some(s.to_string());
                }
            }
        }
    }
    None
}

fn infer_context_limit(model: Option<&str>) -> u64 {
    let m = model.unwrap_or("").to_ascii_lowercase();
    if m.contains("gemini") {
        1_000_000
    } else if m.contains("gpt-5") || m.contains("o3") || m.contains("o4") || m.contains("codex") {
        272_000
    } else if m.contains("gpt-4o") || m.contains("deepseek") || m.contains("qwen") {
        128_000
    } else {
        200_000
    }
}


fn file_mtime_utc(path: &Path) -> Option<DateTime<Utc>> {
    let modified = fs::metadata(path).ok()?.modified().ok()?;
    let dur = modified.duration_since(UNIX_EPOCH).ok()?;
    Utc.timestamp_opt(dur.as_secs() as i64, dur.subsec_nanos())
        .single()
}

pub(super) fn project_name_from_path(path: &str) -> String {
    Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown")
        .to_string()
}

pub(super) fn collect_recent_jsonl_files(
    home: &Path,
    rel: &str,
    cutoff: DateTime<Utc>,
    max_depth: usize,
) -> Vec<(PathBuf, DateTime<Utc>)> {
    let Some(canon_root) =
        crate::system::confined_non_symlink_under(home, &home.join(rel), true)
    else {
        return Vec::new();
    };
    let mut found = Vec::new();
    let mut stack = vec![(canon_root.clone(), 0usize)];
    while let Some((curr, depth)) = stack.pop() {
        let Ok(rd) = fs::read_dir(&curr) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                if depth < max_depth {
                    stack.push((p, depth + 1));
                }
            } else if meta.is_file() && p.extension().and_then(|e| e.to_str()) == Some("jsonl") {
                // Fast pre-cutoff mtime check BEFORE canonicalize/re-stat on 1000+ historical transcripts
                let Some(mt) = meta.modified().ok().map(DateTime::<Utc>::from) else {
                    continue;
                };
                if mt < cutoff {
                    continue;
                }
                let Ok(canon_p) = fs::canonicalize(&p) else {
                    continue;
                };
                if !canon_p.starts_with(&canon_root) {
                    continue;
                }
                found.push((canon_p, mt));
            }
        }
    }
    found.sort_by_key(|a| std::cmp::Reverse(a.1));
    found.truncate(40);
    found
}

fn read_head_lines_and_tail_utf8(
    path: &Path,
    max_head_lines: usize,
    max_head_bytes: usize,
    tail_bytes: u64,
) -> Option<(String, bool)> {
    let mut f = crate::system::open_regular_nofollow(path)?;
    let len = f.metadata().ok()?.len();
    let small_threshold = tail_bytes.saturating_add(64 * 1024);
    if len <= small_threshold {
        let mut buf = Vec::new();
        f.take(small_threshold.saturating_add(4096))
            .read_to_end(&mut buf)
            .ok()?;
        return Some((String::from_utf8_lossy(&buf).into_owned(), false));
    }

    let mut head_lines: Vec<String> = Vec::new();
    let mut head_bytes_used = 0usize;
    let mut saw_eof = false;
    let mut skipped_head_line = false;
    {
        let mut reader = BufReader::new(f.by_ref());
        let mut line_buf = Vec::new();
        while head_lines.len() < max_head_lines && head_bytes_used < max_head_bytes {
            match crate::transcripts::read_bounded_line(
                &mut reader,
                &mut line_buf,
                MAX_SESSION_LINE_BYTES,
            ) {
                Ok(Some(true)) => {
                    let line_len = line_buf.len().saturating_add(1);
                    if !head_lines.is_empty()
                        && head_bytes_used.saturating_add(line_len) > max_head_bytes
                    {
                        break;
                    }
                    head_bytes_used = head_bytes_used.saturating_add(line_len);
                    head_lines.push(String::from_utf8_lossy(&line_buf).into_owned());
                }
                Ok(Some(false)) => {
                    skipped_head_line = true;
                    break;
                }
                Ok(None) => {
                    saw_eof = true;
                    break;
                }
                Err(_) => return None,
            }
        }
    }

    if saw_eof && !skipped_head_line {
        return Some((head_lines.join("\n"), false));
    }

    f.seek(SeekFrom::End(-(tail_bytes as i64))).ok()?;
    let mut tail_buf = Vec::new();
    f.take(tail_bytes.saturating_add(4096))
        .read_to_end(&mut tail_buf)
        .ok()?;
    let tail_str = String::from_utf8_lossy(&tail_buf);
    let tail_clean = tail_str
        .find('\n')
        .map(|i| &tail_str[i + 1..])
        .unwrap_or(&tail_str);
    let head_str = head_lines.join("\n");
    Some((format!("{head_str}\n{tail_clean}"), true))
}

#[derive(Clone)]
struct CachedSessionFile {
    mtime_nanos: i64,
    len: u64,
    pricing_fp: u64,
    session: LiveAgentSession,
    effective_last: DateTime<Utc>,
    awaiting_tool: bool,
}

fn config_pricing_fingerprint(cfg: &CageConfig) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    cfg.disable_cache_discount.hash(&mut h);
    cfg.custom_model_pricing.len().hash(&mut h);
    for p in &cfg.custom_model_pricing {
        p.model_pattern.hash(&mut h);
        p.input_per_m.to_bits().hash(&mut h);
        p.output_per_m.to_bits().hash(&mut h);
        p.cache_write_per_m.to_bits().hash(&mut h);
        p.cache_read_per_m.to_bits().hash(&mut h);
    }
    h.finish()
}

pub fn invalidate_sessions_cache() {
    super::scan::LIVE_SESSIONS_REPORT_CACHE.invalidate();
    if let Some(m) = SESSION_FILE_CACHE.get() {
        if let Ok(mut g) = m.lock() {
            g.clear();
        }
    }
}


static SESSION_FILE_CACHE: OnceLock<Mutex<HashMap<PathBuf, CachedSessionFile>>> = OnceLock::new();

fn refresh_cached_session_times(
    cached: &CachedSessionFile,
    now: DateTime<Utc>,
) -> LiveAgentSession {
    let mut s = cached.session.clone();
    let idle_secs = now
        .signed_duration_since(cached.effective_last)
        .num_seconds()
        .max(0) as u64;
    s.idle_secs = idle_secs;
    s.state = if idle_secs <= 90 {
        "working".into()
    } else if cached.awaiting_tool && idle_secs > 180 {
        "stalled".into()
    } else {
        "idle".into()
    };
    s
}

pub(super) fn parse_claude_session_file(
    path: &Path,
    mtime: DateTime<Utc>,
    now: DateTime<Utc>,
    cfg: &CageConfig,
) -> Option<LiveAgentSession> {
    let file = crate::system::open_regular_nofollow(path)?;
    let file_len = file.metadata().ok()?.len();
    let mtime_nanos = mtime.timestamp_nanos_opt().unwrap_or(0);
    let pricing_fp = config_pricing_fingerprint(cfg);
    let cache = SESSION_FILE_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(g) = cache.lock() {
        if let Some(hit) = g.get(path) {
            if hit.mtime_nanos == mtime_nanos
                && hit.len == file_len
                && hit.pricing_fp == pricing_fp
            {
                return Some(refresh_cached_session_times(hit, now));
            }
        }
    }

    let mut session_id = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("claude-session")
        .to_string();
    let mut cwd = String::new();
    let mut git_branch: Option<String> = None;
    let mut model: Option<String> = None;
    let mut last_tool: Option<String> = None;
    let mut first_ts: Option<DateTime<Utc>> = None;
    let mut last_ts: Option<DateTime<Utc>> = None;
    let mut context_tokens: u64 = 0;
    let mut awaiting_tool_result = false;
    // Keep final/max streaming usage per message.id so early output_tokens=1 chunks don't undercount cost.
    let mut msg_usage_by_id: HashMap<String, (f64, u64, u64, u64)> = HashMap::new();
    let mut unkeyed_cost_usd: f64 = 0.0;
    let mut unkeyed_turns: u32 = 0;
    let mut unkeyed_inp: u64 = 0;
    let mut unkeyed_cr: u64 = 0;
    let mut unkeyed_cw: u64 = 0;

    let mut process_line = |line: &str| {
        let trimmed = line.trim();
        if trimmed.is_empty() || !trimmed.starts_with('{') {
            return;
        }
        let Ok(v) = serde_json::from_str::<Value>(trimmed) else {
            return;
        };
        if let Some(sid) = v.get("sessionId").and_then(|x| x.as_str()) {
            if !sid.is_empty() {
                session_id = sid.to_string();
            }
        }
        if let Some(c) = v.get("cwd").and_then(|x| x.as_str()) {
            if !c.is_empty() {
                cwd = c.to_string();
            }
        }
        if let Some(b) = v.get("gitBranch").and_then(|x| x.as_str()) {
            if !b.is_empty() {
                git_branch = Some(b.to_string());
            }
        }
        if let Some(ts_str) = v.get("timestamp").and_then(|x| x.as_str()) {
            if let Ok(dt) = DateTime::parse_from_rfc3339(ts_str) {
                let utc = dt.with_timezone(&Utc);
                first_ts = Some(first_ts.map_or(utc, |cur| cur.min(utc)));
                last_ts = Some(last_ts.map_or(utc, |cur| cur.max(utc)));
            }
        }

        let entry_type = v.get("type").and_then(|x| x.as_str()).unwrap_or("");
        if entry_type == "assistant" {
            if let Some(msg) = v.get("message") {
                if let Some(m) = msg.get("model").and_then(|x| x.as_str()) {
                    if !m.is_empty() && m != "<synthetic>" {
                        model = Some(m.to_string());
                    }
                }
                if let Some(usage) = msg.get("usage") {
                    let msg_id = msg.get("id").and_then(|x| x.as_str()).unwrap_or("");
                    let inp = usage.get("input_tokens").and_then(|x| x.as_u64()).unwrap_or(0);
                    let out = usage.get("output_tokens").and_then(|x| x.as_u64()).unwrap_or(0);
                    let cr = usage
                        .get("cache_read_input_tokens")
                        .and_then(|x| x.as_u64())
                        .unwrap_or(0);
                    let cw = usage
                        .get("cache_creation_input_tokens")
                        .and_then(|x| x.as_u64())
                        .unwrap_or(0);
                    let ctx = inp.saturating_add(cr).saturating_add(cw);
                    if ctx > 0 {
                        context_tokens = ctx;
                    }
                    if ctx > 0 || out > 0 {
                        let rates = lookup_model_rates_with_config(
                            model.as_deref().unwrap_or("claude-sonnet-4-5"),
                            cfg,
                        );
                        let cost = (inp as f64 * rates.input
                            + out as f64 * rates.output
                            + cr as f64
                                * if cfg.disable_cache_discount {
                                    rates.input
                                } else {
                                    rates.cache_read
                                }
                            + cw as f64 * rates.cache_write)
                            / 1_000_000.0;
                        if msg_id.is_empty() {
                            unkeyed_turns = unkeyed_turns.saturating_add(1);
                            unkeyed_cost_usd += cost;
                            unkeyed_inp = unkeyed_inp.saturating_add(inp);
                            unkeyed_cr = unkeyed_cr.saturating_add(cr);
                            unkeyed_cw = unkeyed_cw.saturating_add(cw);
                        } else {
                            let entry = msg_usage_by_id
                                .entry(msg_id.to_string())
                                .or_insert((0.0, 0, 0, 0));
                            if cost >= entry.0 {
                                *entry = (cost, inp, cr, cw);
                            }
                        }
                    }
                }
                let stop_reason = msg.get("stop_reason").and_then(|x| x.as_str()).unwrap_or("");
                awaiting_tool_result = stop_reason == "tool_use";
                if let Some(arr) = msg.get("content").and_then(|x| x.as_array()) {
                    for blk in arr {
                        if blk.get("type").and_then(|x| x.as_str()) == Some("tool_use") {
                            if let Some(tname) = blk.get("name").and_then(|x| x.as_str()) {
                                last_tool = Some(tname.to_string());
                                awaiting_tool_result = true;
                            }
                        }
                    }
                }
            }
        } else if entry_type == "user" {
            awaiting_tool_result = false;
        }
    };

    let mut had_skipped_line = false;
    if file_len <= MAX_SESSION_STREAM_BYTES {
        let mut reader = BufReader::new(file.take(MAX_SESSION_STREAM_BYTES));
        let mut line_buf = Vec::new();
        while let Ok(Some(within_limit)) =
            crate::transcripts::read_bounded_line(&mut reader, &mut line_buf, MAX_SESSION_LINE_BYTES)
        {
            if !within_limit {
                had_skipped_line = true;
                continue;
            }
            let line = String::from_utf8_lossy(&line_buf);
            process_line(&line);
        }
    } else {
        had_skipped_line = true;
        drop(file);
        let (text, _) = read_head_lines_and_tail_utf8(
            path,
            SESSION_HEAD_LINES,
            SESSION_HEAD_MAX_BYTES,
            SESSION_TAIL_BYTES,
        )?;
        for line in text.lines() {
            process_line(line);
        }
    }

    if cwd.is_empty() {
        cwd = path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            .unwrap_or("unknown")
            .to_string();
    }

    let effective_last = if had_skipped_line {
        last_ts.map(|ts| ts.max(mtime)).unwrap_or(mtime)
    } else {
        last_ts.unwrap_or(mtime)
    };
    let idle_secs = now
        .signed_duration_since(effective_last)
        .num_seconds()
        .max(0) as u64;
    let active_duration_secs = first_ts
        .map(|ft| effective_last.signed_duration_since(ft).num_seconds().max(0) as u64)
        .unwrap_or(0);

    let mut session_cost_usd = unkeyed_cost_usd;
    let mut total_inp = unkeyed_inp;
    let mut total_cr = unkeyed_cr;
    let mut total_cw = unkeyed_cw;
    for (c, inp, cr, cw) in msg_usage_by_id.values() {
        session_cost_usd += *c;
        total_inp = total_inp.saturating_add(*inp);
        total_cr = total_cr.saturating_add(*cr);
        total_cw = total_cw.saturating_add(*cw);
    }
    let turns = unkeyed_turns.saturating_add(msg_usage_by_id.len() as u32);

    let limit = infer_context_limit(model.as_deref());
    let context_pct = ((context_tokens.saturating_mul(100)) / limit.max(1)).min(100) as u8;
    let denom = total_inp.saturating_add(total_cr).saturating_add(total_cw);
    let cache_hit_pct = total_cr
        .saturating_mul(100)
        .checked_div(denom)
        .unwrap_or(0)
        .min(100) as u8;
    let state = if idle_secs <= 90 {
        "working"
    } else if awaiting_tool_result && idle_secs > 180 {
        "stalled"
    } else {
        "idle"
    };

    let sess = LiveAgentSession {
        id: format!("claude:{session_id}"),
        agent_id: "claude".into(),
        agent_name: "Claude Code".into(),
        project_name: project_name_from_path(&cwd),
        project_path: cwd,
        state: state.into(),
        model,
        last_tool,
        git_branch,
        attention_message: None,
        last_activity_at: effective_last.to_rfc3339(),
        active_duration_secs,
        idle_secs,
        turns,
        context_tokens,
        context_limit_tokens: limit,
        context_pct,
        pid: None,
        start_time: None,
        memory_bytes: 0,
        session_cost_usd,
        cache_hit_pct,
        transcript_path: Some(path.display().to_string()),
    };
    if let Ok(mut g) = cache.lock() {
        if g.len() > 256 {
            g.clear();
        }
        g.insert(
            path.to_path_buf(),
            CachedSessionFile {
                mtime_nanos,
                len: file_len,
                pricing_fp,
                session: sess.clone(),
                effective_last,
                awaiting_tool: awaiting_tool_result,
            },
        );
    }
    Some(sess)
}

pub(super) fn parse_codex_session_file(
    path: &Path,
    mtime: DateTime<Utc>,
    now: DateTime<Utc>,
    cfg: &CageConfig,
) -> Option<LiveAgentSession> {
    let file = crate::system::open_regular_nofollow(path)?;
    let file_len = file.metadata().ok()?.len();
    let mtime_nanos = mtime.timestamp_nanos_opt().unwrap_or(0);
    let pricing_fp = config_pricing_fingerprint(cfg);
    let cache = SESSION_FILE_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(g) = cache.lock() {
        if let Some(hit) = g.get(path) {
            if hit.mtime_nanos == mtime_nanos
                && hit.len == file_len
                && hit.pricing_fp == pricing_fp
            {
                return Some(refresh_cached_session_times(hit, now));
            }
        }
    }

    let mut session_id = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("codex-session")
        .to_string();
    let mut cwd = String::new();
    let mut git_branch: Option<String> = None;
    let mut model: Option<String> = None;
    let mut last_tool: Option<String> = None;
    let mut first_ts: Option<DateTime<Utc>> = None;
    let mut last_ts: Option<DateTime<Utc>> = None;
    let mut turns: u32 = 0;
    let mut prev_total_inp: u64 = 0;
    let mut prev_total_cr: u64 = 0;
    let mut prev_total_out: u64 = 0;
    let mut cum_input_denom: u64 = 0;
    let mut cum_cache_read: u64 = 0;
    let mut context_tokens: u64 = 0;
    let mut context_limit: Option<u64> = None;
    let mut awaiting_tool_output = false;
    let mut session_cost_usd: f64 = 0.0;
    let mut cache_hit_pct: u8 = 0;

    let mut process_line = |line: &str| {
        let trimmed = line.trim();
        if trimmed.is_empty() || !trimmed.starts_with('{') {
            return;
        }
        let Ok(v) = serde_json::from_str::<Value>(trimmed) else {
            return;
        };
        if let Some(ts_str) = v.get("timestamp").and_then(|x| x.as_str()) {
            if let Ok(dt) = DateTime::parse_from_rfc3339(ts_str) {
                let utc = dt.with_timezone(&Utc);
                first_ts = Some(first_ts.map_or(utc, |cur| cur.min(utc)));
                last_ts = Some(last_ts.map_or(utc, |cur| cur.max(utc)));
            }
        }
        let etype = v.get("type").and_then(|x| x.as_str()).unwrap_or("");
        let payload = v.get("payload");
        match etype {
            "session_meta" => {
                if let Some(p) = payload {
                    if let Some(id) = p.get("id").and_then(|x| x.as_str()) {
                        if !id.is_empty() {
                            session_id = id.to_string();
                        }
                    }
                    if let Some(c) = p.get("cwd").and_then(|x| x.as_str()) {
                        if !c.is_empty() {
                            cwd = c.to_string();
                        }
                    }
                    if let Some(b) = p.get("git").and_then(|g| g.get("branch")).and_then(|x| x.as_str()) {
                        if !b.is_empty() {
                            git_branch = Some(b.to_string());
                        }
                    }
                }
            }
            "turn_context" => {
                if let Some(p) = payload {
                    if let Some(m) = p.get("model").and_then(|x| x.as_str()) {
                        if !m.is_empty() {
                            model = Some(m.to_string());
                        }
                    }
                    if let Some(c) = p.get("cwd").and_then(|x| x.as_str()) {
                        if !c.is_empty() {
                            cwd = c.to_string();
                        }
                    }
                }
            }
            "response_item" => {
                if let Some(p) = payload {
                    let ptype = p.get("type").and_then(|x| x.as_str()).unwrap_or("");
                    if ptype == "function_call" || ptype == "custom_tool_call" {
                        if let Some(name) = p.get("name").and_then(|x| x.as_str()) {
                            last_tool = Some(name.to_string());
                            awaiting_tool_output = true;
                        }
                    } else if ptype == "function_call_output" || ptype == "custom_tool_call_output" {
                        awaiting_tool_output = false;
                    }
                }
            }
            "event_msg" => {
                if let Some(p) = payload {
                    if p.get("type").and_then(|x| x.as_str()) == Some("token_count") {
                        if let Some(info) = p.get("info") {
                            if let Some(win) = info.get("model_context_window").and_then(|x| x.as_u64()) {
                                if win > 0 {
                                    context_limit = Some(win);
                                }
                            }
                            if let Some(lu) = info.get("last_token_usage") {
                                // OpenAI/Codex `input_tokens` normally includes `cached_input_tokens`;
                                // avoid 2x double-count while still handling split legacy payloads.
                                let inp = lu.get("input_tokens").and_then(|x| x.as_u64()).unwrap_or(0);
                                let cr = lu
                                    .get("cached_input_tokens")
                                    .and_then(|x| x.as_u64())
                                    .unwrap_or(0);
                                let tot = lu.get("total_tokens").and_then(|x| x.as_u64()).unwrap_or(0);
                                let ctx = if inp >= cr && inp > 0 {
                                    inp
                                } else if tot > 0 {
                                    tot
                                } else {
                                    inp.saturating_add(cr)
                                };
                                if ctx > 0 {
                                    context_tokens = ctx;
                                }
                            }
                            if let Some(tu) = info.get("total_token_usage") {
                                let inp = tu.get("input_tokens").and_then(|x| x.as_u64()).unwrap_or(0);
                                let cr = tu
                                    .get("cached_input_tokens")
                                    .and_then(|x| x.as_u64())
                                    .unwrap_or(0);
                                let out = tu.get("output_tokens").and_then(|x| x.as_u64()).unwrap_or(0);
                                if inp < prev_total_inp || cr < prev_total_cr || out < prev_total_out {
                                    prev_total_inp = 0;
                                    prev_total_cr = 0;
                                    prev_total_out = 0;
                                }
                                let d_inp = inp.saturating_sub(prev_total_inp);
                                let d_cr = cr.saturating_sub(prev_total_cr);
                                let d_out = out.saturating_sub(prev_total_out);
                                if d_inp > 0 || d_cr > 0 || d_out > 0 {
                                    prev_total_inp = inp;
                                    prev_total_cr = cr;
                                    prev_total_out = out;
                                    turns = turns.saturating_add(1);
                                    let (uncached, input_denom) = if d_inp >= d_cr {
                                        (d_inp - d_cr, d_inp)
                                    } else {
                                        (d_inp, d_inp.saturating_add(d_cr))
                                    };
                                    let rates = lookup_model_rates_with_config(
                                        model.as_deref().unwrap_or("gpt-5-codex"),
                                        cfg,
                                    );
                                    let delta_usd = (uncached as f64 * rates.input
                                        + d_cr as f64
                                            * if cfg.disable_cache_discount {
                                                rates.input
                                            } else {
                                                rates.cache_read
                                            }
                                        + d_out as f64 * rates.output)
                                        / 1_000_000.0;
                                    session_cost_usd += delta_usd;
                                    cum_input_denom = cum_input_denom.saturating_add(input_denom);
                                    cum_cache_read = cum_cache_read.saturating_add(d_cr);
                                    if let Some(pct) =
                                        cum_cache_read.saturating_mul(100).checked_div(cum_input_denom)
                                    {
                                        cache_hit_pct = pct.min(100) as u8;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    };

    let mut had_skipped_line = false;
    if file_len <= MAX_SESSION_STREAM_BYTES {
        let mut reader = BufReader::new(file.take(MAX_SESSION_STREAM_BYTES));
        let mut line_buf = Vec::new();
        while let Ok(Some(within_limit)) =
            crate::transcripts::read_bounded_line(&mut reader, &mut line_buf, MAX_SESSION_LINE_BYTES)
        {
            if !within_limit {
                had_skipped_line = true;
                continue;
            }
            let line = String::from_utf8_lossy(&line_buf);
            process_line(&line);
        }
    } else {
        had_skipped_line = true;
        drop(file);
        let (text, _) = read_head_lines_and_tail_utf8(
            path,
            SESSION_HEAD_LINES,
            SESSION_HEAD_MAX_BYTES,
            SESSION_TAIL_BYTES,
        )?;
        for line in text.lines() {
            process_line(line);
        }
    }

    if cwd.is_empty() {
        cwd = "unknown".into();
    }

    let effective_last = if had_skipped_line {
        last_ts.map(|ts| ts.max(mtime)).unwrap_or(mtime)
    } else {
        last_ts.unwrap_or(mtime)
    };
    let idle_secs = now
        .signed_duration_since(effective_last)
        .num_seconds()
        .max(0) as u64;
    let active_duration_secs = first_ts
        .map(|ft| effective_last.signed_duration_since(ft).num_seconds().max(0) as u64)
        .unwrap_or(0);
    let limit = context_limit.unwrap_or_else(|| infer_context_limit(model.as_deref()));
    let context_pct = ((context_tokens.saturating_mul(100)) / limit.max(1)).min(100) as u8;
    let state = if idle_secs <= 90 {
        "working"
    } else if awaiting_tool_output && idle_secs > 180 {
        "stalled"
    } else {
        "idle"
    };

    let sess = LiveAgentSession {
        id: format!("codex:{session_id}"),
        agent_id: "codex".into(),
        agent_name: "Codex CLI".into(),
        project_name: project_name_from_path(&cwd),
        project_path: cwd,
        state: state.into(),
        model,
        last_tool,
        git_branch,
        attention_message: None,
        last_activity_at: effective_last.to_rfc3339(),
        active_duration_secs,
        idle_secs,
        turns,
        context_tokens,
        context_limit_tokens: limit,
        context_pct,
        pid: None,
        start_time: None,
        memory_bytes: 0,
        session_cost_usd,
        cache_hit_pct,
        transcript_path: Some(path.display().to_string()),
    };
    if let Ok(mut g) = cache.lock() {
        if g.len() > 256 {
            g.clear();
        }
        g.insert(
            path.to_path_buf(),
            CachedSessionFile {
                mtime_nanos,
                len: file_len,
                pricing_fp,
                session: sess.clone(),
                effective_last,
                awaiting_tool: awaiting_tool_output,
            },
        );
    }
    Some(sess)
}

pub(super) fn scan_opencode_recent_sessions(
    home: &Path,
    cutoff: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Vec<LiveAgentSession> {
    let Some(db_path) = crate::system::resolve_confined_home_sqlite_db(
        home,
        Path::new(".local/share/opencode/opencode.db"),
    ) else {
        return Vec::new();
    };
    // Skip spawning sqlite3 when neither opencode.db nor its WAL has been modified since cutoff.
    let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));
    let newest_mtime = [file_mtime_utc(&db_path), file_mtime_utc(&wal_path)]
        .into_iter()
        .flatten()
        .max();
    if newest_mtime.is_some_and(|mt| mt < cutoff) {
        return Vec::new();
    }
    let cutoff_ms = cutoff.timestamp_millis();
    let queries = [
        format!(
            "SELECT id, directory, time_created, time_updated, model, tokens_input, tokens_cache_read, tokens_cache_write, cost FROM session_v2 WHERE time_updated >= {cutoff_ms} ORDER BY time_updated DESC LIMIT 12;"
        ),
        format!(
            "SELECT id, directory, time_created, time_updated, model, tokens_input, tokens_cache_read, tokens_cache_write FROM session_v2 WHERE time_updated >= {cutoff_ms} ORDER BY time_updated DESC LIMIT 12;"
        ),
        format!(
            "SELECT id, directory, time_created, time_updated FROM session_v2 WHERE time_updated >= {cutoff_ms} ORDER BY time_updated DESC LIMIT 12;"
        ),
        format!(
            "SELECT id, directory, time_created, time_updated FROM session WHERE time_updated >= {cutoff_ms} ORDER BY time_updated DESC LIMIT 12;"
        ),
    ];

    let mut rows: Vec<Value> = Vec::new();
    for sql in &queries {
        if let Some(parsed) = crate::cost::run_sqlite_json_checked(&db_path, sql) {
            rows = parsed;
            break;
        }
    }

    let mut out = Vec::new();
    for row in rows {
        let Some(sid) = row.get("id").and_then(|v| v.as_str()) else {
            continue;
        };
        let dir = row
            .get("directory")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let created_ms = row.get("time_created").and_then(|v| v.as_i64()).unwrap_or(0);
        let updated_ms = row.get("time_updated").and_then(|v| v.as_i64()).unwrap_or(0);
        let last_dt = Utc
            .timestamp_millis_opt(updated_ms)
            .single()
            .unwrap_or(now);
        let idle_secs = now.signed_duration_since(last_dt).num_seconds().max(0) as u64;
        let active_secs = if created_ms > 0 && updated_ms >= created_ms {
            (updated_ms.saturating_sub(created_ms) / 1000) as u64
        } else {
            0
        };
        let cwd = if dir.is_empty() { "unknown".into() } else { dir.to_string() };
        let state = if idle_secs <= 90 { "working" } else { "idle" };
        let model = row.get("model").and_then(unwrap_opencode_model_name);
        let inp = row.get("tokens_input").and_then(|v| v.as_u64()).unwrap_or(0);
        let cr = row
            .get("tokens_cache_read")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let cw = row
            .get("tokens_cache_write")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let ctx_tokens = inp.saturating_add(cr).saturating_add(cw);
        let limit = infer_context_limit(model.as_deref());
        let context_pct = ((ctx_tokens.saturating_mul(100)) / limit.max(1)).min(100) as u8;
        let cache_hit_pct = cr
            .saturating_mul(100)
            .checked_div(ctx_tokens)
            .unwrap_or(0)
            .min(100) as u8;
        let session_cost_usd = row.get("cost").and_then(|v| v.as_f64()).unwrap_or(0.0);
        out.push(LiveAgentSession {
            id: format!("opencode:{sid}"),
            agent_id: "opencode".into(),
            agent_name: "OpenCode".into(),
            project_name: project_name_from_path(&cwd),
            project_path: cwd,
            state: state.into(),
            model,
            last_tool: None,
            git_branch: None,
            attention_message: None,
            last_activity_at: last_dt.to_rfc3339(),
            active_duration_secs: active_secs,
            idle_secs,
            turns: 0,
            context_tokens: ctx_tokens,
            context_limit_tokens: limit,
            context_pct,
            pid: None,
            start_time: None,
            memory_bytes: 0,
            session_cost_usd,
            cache_hit_pct,
            transcript_path: Some(db_path.display().to_string()),
        });
    }
    out
}

