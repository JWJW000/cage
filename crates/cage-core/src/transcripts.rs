use crate::config::{load_config, CageConfig};
use crate::cost::lookup_model_rates_with_config;
use crate::guard::redact_secrets_in_text;
use crate::memory_distill::strip_injected_xml_blocks;
use crate::report::escape_html;
use crate::{CageError, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

const MAX_TURN_TEXT_CHARS: usize = 3_500;
const MAX_LINE_BYTES: usize = 2 * 1024 * 1024; // 2 MB cap against giant screenshot tool_result lines
const MAX_GEMINI_JSON_BYTES: u64 = 16 * 1024 * 1024;

/// Read one newline-delimited line without allocating beyond `max_bytes`.
/// Returns `Ok(Some(true))` for a line within limit, `Ok(Some(false))` if skipped
/// because it exceeded `max_bytes`, or `Ok(None)` at EOF.
fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<Option<bool>> {
    buf.clear();
    let mut exceeded = false;
    let mut any_bytes = false;
    loop {
        let avail = reader.fill_buf()?;
        if avail.is_empty() {
            return Ok(if any_bytes { Some(!exceeded) } else { None });
        }
        any_bytes = true;
        if let Some(nl) = avail.iter().position(|&b| b == b'\n') {
            if !exceeded {
                if buf.len() + nl > max_bytes {
                    exceeded = true;
                    buf.clear();
                } else {
                    buf.extend_from_slice(&avail[..nl]);
                }
            }
            reader.consume(nl + 1);
            if !exceeded && buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return Ok(Some(!exceeded));
        }
        let n = avail.len();
        if !exceeded {
            if buf.len() + n > max_bytes {
                exceeded = true;
                buf.clear();
            } else {
                buf.extend_from_slice(avail);
            }
        }
        reader.consume(n);
    }
}

fn read_file_to_string_bounded(path: &Path, max_bytes: u64) -> Result<String> {
    let meta = fs::metadata(path)?;
    if meta.len() > max_bytes {
        return Err(CageError::SafetyBlocked(format!(
            "会话文件超过安全大小上限 ({} MB)：{}",
            max_bytes / (1024 * 1024),
            path.display()
        )));
    }
    let f = File::open(path)?;
    let mut bytes = Vec::with_capacity(meta.len().min(max_bytes) as usize);
    f.take(max_bytes + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Err(CageError::SafetyBlocked(format!(
            "会话文件超过安全大小上限：{}",
            path.display()
        )));
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionSearchHit {
    pub session_id: String,
    pub agent_id: String,
    pub agent_name: String,
    pub project: String,
    pub model: Option<String>,
    pub timestamp: String,
    pub matched_turns: usize,
    pub score: u32,
    pub snippet: String,
    pub source_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionSearchReport {
    pub query: String,
    pub total_files_scanned: usize,
    pub total_hits: usize,
    pub latency_ms: u64,
    pub hits: Vec<SessionSearchHit>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayTurn {
    pub turn_index: usize,
    /// "user" | "assistant" | "tool"
    pub role: String,
    pub timestamp: Option<String>,
    pub model: Option<String>,
    pub text: String,
    pub tools_called: Vec<String>,
    pub input_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
    pub output_tokens: u64,
    pub turn_cost_usd: f64,
    /// "ttl_expiry" | "thrash" | "uncompacted_tail"
    pub cache_waste_tag: Option<String>,
    pub cache_waste_usd: f64,
    pub cache_waste_hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionReplayReport {
    pub session_id: String,
    pub agent_id: String,
    pub agent_name: String,
    pub project: String,
    pub model: Option<String>,
    pub started_at: Option<String>,
    pub ended_at: Option<String>,
    pub total_turns: usize,
    pub total_cost_usd: f64,
    pub total_wasted_usd: f64,
    pub cache_hit_pct: u8,
    pub redacted: bool,
    pub source_path: String,
    pub turns: Vec<ReplayTurn>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionExportResult {
    pub session_id: String,
    pub format: String,
    pub redacted: bool,
    pub anonymized_paths: bool,
    pub written_path: Option<String>,
    pub content: String,
    pub summary: String,
}

#[derive(Debug, Clone)]
struct CandidateTranscriptFile {
    agent_id: &'static str,
    agent_name: &'static str,
    path: PathBuf,
    mtime: DateTime<Utc>,
}

fn anonymize_home_paths(text: &str) -> String {
    let mut out = text.to_string();
    if let Some(home) = dirs::home_dir() {
        let hs = home.display().to_string();
        if hs.len() > 2 {
            out = out.replace(&hs, "~");
        }
    }
    // Also anonymize generic `/Users/<name>/` patterns
    static RE_USER_PATH: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = RE_USER_PATH
        .get_or_init(|| regex::Regex::new(r"/(?:Users|home)/[A-Za-z0-9._-]+").unwrap());
    re.replace_all(&out, "~").into_owned()
}

fn sanitize_turn_text(raw: &str, redact: bool, anonymize: bool, max_chars: usize) -> String {
    let cleaned = strip_injected_xml_blocks(raw);
    let mut s = cleaned.trim().to_string();
    if redact {
        s = redact_secrets_in_text(&s);
    }
    if anonymize {
        s = anonymize_home_paths(&s);
    }
    if s.chars().count() > max_chars {
        let truncated: String = s.chars().take(max_chars).collect();
        format!("{truncated}\n…（内容已截断）")
    } else {
        s
    }
}

fn extract_search_terms(query: &str) -> Vec<String> {
    let mut terms = Vec::new();
    let mut seen = HashSet::new();
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return terms;
    }
    for part in trimmed.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '，' | '；')) {
        let lc = part.trim().to_ascii_lowercase();
        if lc.chars().count() >= 2 && seen.insert(lc.clone()) {
            terms.push(lc);
        }
    }
    if terms.is_empty() {
        terms.push(trimmed.to_ascii_lowercase());
    }
    terms
}

fn build_focused_snippet(text: &str, terms: &[String], max_chars: usize) -> String {
    // Always redact BEFORE collapsing newlines or slicing so multi-line PEM blocks and boundary
    // secrets can never lose their DLP regex anchors.
    let redacted = redact_secrets_in_text(text);
    let collapsed = redacted
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let lower = collapsed.to_ascii_lowercase();
    let match_byte = terms
        .iter()
        .filter_map(|t| lower.find(t.as_str()))
        .min()
        .unwrap_or(0);
    // Walk back ~40 chars safely on char boundaries
    let chars: Vec<(usize, char)> = collapsed.char_indices().collect();
    let match_ci = chars
        .iter()
        .position(|(b, _)| *b >= match_byte)
        .unwrap_or(0);
    let start_ci = match_ci.saturating_sub(36);
    let end_ci = (start_ci + max_chars).min(chars.len());
    let start_b = chars.get(start_ci).map(|(b, _)| *b).unwrap_or(0);
    let end_b = chars
        .get(end_ci)
        .map(|(b, _)| *b)
        .unwrap_or(collapsed.len());
    let mut out = collapsed[start_b..end_b].trim().to_string();
    if start_ci > 0 {
        out.insert(0, '…');
    }
    if end_ci < chars.len() {
        out.push('…');
    }
    redact_secrets_in_text(&out)
}

fn collect_transcript_files(
    home: &Path,
    agent_filter: Option<&str>,
    cutoff: Option<DateTime<Utc>>,
) -> Vec<CandidateTranscriptFile> {
    let norm_agent = agent_filter
        .map(|a| a.trim().to_ascii_lowercase())
        .filter(|a| !a.is_empty() && a != "all");
    let allow_agent = |id: &str| norm_agent.as_deref().is_none_or(|f| f == id || id.contains(f));

    let mut files = Vec::new();
    let mut walk_ext = |rel: &str,
                        max_depth: usize,
                        ext: &str,
                        agent_id: &'static str,
                        agent_name: &'static str| {
        let Some(canon_root) =
            crate::system::confined_non_symlink_under(home, &home.join(rel), true)
        else {
            return;
        };
        let mut stack = vec![(canon_root.clone(), 0usize)];
        while let Some((dir, depth)) = stack.pop() {
            let Ok(rd) = fs::read_dir(&dir) else {
                continue;
            };
            for ent in rd.flatten() {
                let p = ent.path();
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
                } else if meta.is_file()
                    && p.extension().and_then(|e| e.to_str()) == Some(ext)
                {
                    // Fast pre-cutoff mtime check BEFORE canonicalize/re-stat
                    let Some(mt) = meta.modified().ok().map(DateTime::<Utc>::from) else {
                        continue;
                    };
                    if let Some(c) = cutoff {
                        if mt < c {
                            continue;
                        }
                    }
                    let Ok(canon_p) = fs::canonicalize(&p) else {
                        continue;
                    };
                    if !canon_p.starts_with(&canon_root) {
                        continue;
                    }
                    files.push(CandidateTranscriptFile {
                        agent_id,
                        agent_name,
                        path: canon_p,
                        mtime: mt,
                    });
                }
            }
        }
    };

    if allow_agent("claude") {
        walk_ext(".claude/projects", 3, "jsonl", "claude", "Claude Code");
    }
    if allow_agent("codex") {
        walk_ext(".codex/sessions", 5, "jsonl", "codex", "Codex CLI");
    }
    if allow_agent("gemini") {
        walk_ext(".gemini/tmp", 4, "json", "gemini", "Gemini CLI");
        walk_ext(".gemini/sessions", 3, "json", "gemini", "Gemini CLI");
    }

    files.sort_by_key(|a| std::cmp::Reverse(a.mtime));
    // Keep up to 1500 files when unfiltered so older sessions remain resolvable by ID/handoff
    let cap = if cutoff.is_none() { 1500 } else { 500 };
    files.truncate(cap);
    files
}

fn extract_claude_content_text_and_tools(content: &Value, redact: bool) -> (String, Vec<String>) {
    let mut parts = Vec::new();
    let mut tools = Vec::new();
    if let Some(s) = content.as_str() {
        parts.push(s.to_string());
    } else if let Some(arr) = content.as_array() {
        for blk in arr {
            let btype = blk.get("type").and_then(|x| x.as_str()).unwrap_or("");
            match btype {
                "text" => {
                    if let Some(t) = blk.get("text").and_then(|x| x.as_str()) {
                        parts.push(t.to_string());
                    }
                }
                "tool_use" => {
                    if let Some(name) = blk.get("name").and_then(|x| x.as_str()) {
                        tools.push(name.to_string());
                    }
                }
                "tool_result" => {
                    if let Some(t) = blk.get("content").and_then(|x| x.as_str()) {
                        let safe = if redact {
                            redact_secrets_in_text(t)
                        } else {
                            t.to_string()
                        };
                        let snippet: String = safe.chars().take(400).collect();
                        if !snippet.trim().is_empty() {
                            parts.push(snippet);
                        }
                    }
                }
                // Drop base64 image blocks cleanly
                "image" => {}
                _ => {}
            }
        }
    }
    (parts.join("\n"), tools)
}

fn search_single_jsonl_file(
    cand: &CandidateTranscriptFile,
    terms: &[String],
    project_filter: Option<&str>,
) -> Option<SessionSearchHit> {
    let f = File::open(&cand.path).ok()?;
    let mut reader = BufReader::new(f);

    let mut session_id = cand
        .path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("session")
        .to_string();
    let mut project = String::new();
    let mut model: Option<String> = None;
    let mut last_ts: Option<String> = None;
    let mut matched_turns = 0usize;
    let mut score = 0u32;
    let mut best_snippet = String::new();
    let mut best_line_score = 0u32;

    let mut line_buf = Vec::new();
    while let Ok(Some(within_limit)) = read_bounded_line(&mut reader, &mut line_buf, MAX_LINE_BYTES) {
        if !within_limit {
            continue;
        }
        let Ok(line) = std::str::from_utf8(&line_buf) else {
            continue;
        };
        if line.trim().is_empty() {
            continue;
        }
        // Extract lightweight metadata from first lines without deserializing everything
        if project.is_empty() && (line.contains("\"cwd\"") || line.contains("\"session_meta\"")) {
            if let Ok(v) = serde_json::from_str::<Value>(line) {
                if let Some(c) = v
                    .get("cwd")
                    .or_else(|| v.get("payload").and_then(|p| p.get("cwd")))
                    .and_then(|x| x.as_str())
                {
                    if !c.is_empty() {
                        project = c.to_string();
                    }
                }
                if let Some(sid) = v
                    .get("sessionId")
                    .or_else(|| v.get("payload").and_then(|p| p.get("id")))
                    .and_then(|x| x.as_str())
                {
                    if !sid.is_empty() {
                        session_id = sid.to_string();
                    }
                }
            }
        }

        // Fast raw-string pre-filter BEFORE JSON deserialization!
        let lc_raw = line.to_ascii_lowercase();
        let raw_hits = terms.iter().filter(|t| lc_raw.contains(t.as_str())).count();
        if raw_hits == 0 {
            continue;
        }

        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if let Some(ts) = v.get("timestamp").and_then(|x| x.as_str()) {
            last_ts = Some(ts.to_string());
        }
        if let Some(c) = v
            .get("cwd")
            .or_else(|| v.get("payload").and_then(|p| p.get("cwd")))
            .and_then(|x| x.as_str())
        {
            if !c.is_empty() {
                project = c.to_string();
            }
        }
        if let Some(m) = v
            .get("message")
            .and_then(|m| m.get("model"))
            .or_else(|| v.get("payload").and_then(|p| p.get("model")))
            .and_then(|x| x.as_str())
        {
            if !m.is_empty() && m != "<synthetic>" {
                model = Some(m.to_string());
            }
        }

        // Extract visible text from Claude or Codex entry
        let text = if let Some(msg) = v.get("message") {
            let (t, _) =
                extract_claude_content_text_and_tools(msg.get("content").unwrap_or(&Value::Null), true);
            t
        } else if v.get("type").and_then(|x| x.as_str()) == Some("response_item") {
            let p = v.get("payload").unwrap_or(&Value::Null);
            let mut buf = Vec::new();
            if let Some(arr) = p.get("content").and_then(|x| x.as_array()) {
                for item in arr {
                    if let Some(t) = item.get("text").and_then(|x| x.as_str()) {
                        buf.push(t.to_string());
                    }
                }
            } else if let Some(args) = p.get("arguments").and_then(|x| x.as_str()) {
                buf.push(args.to_string());
            }
            buf.join("\n")
        } else {
            continue;
        };

        let cleaned = redact_secrets_in_text(&strip_injected_xml_blocks(&text));
        let lc_clean = cleaned.to_ascii_lowercase();
        let hit_terms = terms
            .iter()
            .filter(|t| lc_clean.contains(t.as_str()))
            .count() as u32;
        if hit_terms == 0 {
            continue;
        }
        matched_turns += 1;
        let line_score = hit_terms * 10 + if hit_terms as usize == terms.len() { 25 } else { 0 };
        score = score.saturating_add(line_score);
        if line_score > best_line_score {
            best_line_score = line_score;
            best_snippet = build_focused_snippet(&cleaned, terms, 200);
        }
    }

    if matched_turns == 0 {
        return None;
    }
    if project.is_empty() {
        project = cand
            .path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            .unwrap_or("unknown")
            .to_string();
    }
    let project = redact_secrets_in_text(&project);
    if let Some(pf) = project_filter.map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()) {
        if !project.to_ascii_lowercase().contains(&pf) {
            return None;
        }
    }

    Some(SessionSearchHit {
        session_id: redact_secrets_in_text(&format!("{}:{session_id}", cand.agent_id)),
        agent_id: cand.agent_id.into(),
        agent_name: cand.agent_name.into(),
        project,
        model,
        timestamp: last_ts.unwrap_or_else(|| cand.mtime.to_rfc3339()),
        matched_turns,
        score,
        snippet: best_snippet,
        source_path: redact_secrets_in_text(&cand.path.display().to_string()),
    })
}

fn search_gemini_json_file(
    cand: &CandidateTranscriptFile,
    terms: &[String],
    project_filter: Option<&str>,
) -> Option<SessionSearchHit> {
    let raw = read_file_to_string_bounded(&cand.path, MAX_GEMINI_JSON_BYTES).ok()?;
    let lc_raw = raw.to_ascii_lowercase();
    if !terms.iter().any(|t| lc_raw.contains(t.as_str())) {
        return None;
    }
    let val: Value = serde_json::from_str(&raw).ok()?;
    let msgs = val.get("messages").and_then(|v| v.as_array())?;
    let mut matched_turns = 0usize;
    let mut score = 0u32;
    let mut best_snippet = String::new();
    for m in msgs {
        let text = m
            .get("content")
            .and_then(|c| c.as_str())
            .unwrap_or("");
        let redacted_text = redact_secrets_in_text(text);
        let lc = redacted_text.to_ascii_lowercase();
        let hits = terms.iter().filter(|t| lc.contains(t.as_str())).count() as u32;
        if hits > 0 {
            matched_turns += 1;
            score = score.saturating_add(hits * 10);
            if best_snippet.is_empty() {
                best_snippet = build_focused_snippet(&redacted_text, terms, 200);
            }
        }
    }
    if matched_turns == 0 {
        return None;
    }
    let project = redact_secrets_in_text(
        val.get("projectHash")
            .or_else(|| val.get("cwd"))
            .and_then(|v| v.as_str())
            .unwrap_or("gemini"),
    );
    if let Some(pf) = project_filter.map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()) {
        if !project.to_ascii_lowercase().contains(&pf) {
            return None;
        }
    }
    let sid = val
        .get("sessionId")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .unwrap_or_else(|| {
            cand.path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("gemini")
                .to_string()
        });
    Some(SessionSearchHit {
        session_id: redact_secrets_in_text(&format!("gemini:{sid}")),
        agent_id: "gemini".into(),
        agent_name: "Gemini CLI".into(),
        project,
        model: None,
        timestamp: cand.mtime.to_rfc3339(),
        matched_turns,
        score,
        snippet: best_snippet,
        source_path: redact_secrets_in_text(&cand.path.display().to_string()),
    })
}

fn sqlite_tables(db_path: &Path) -> HashSet<String> {
    let Ok(out) = Command::new("sqlite3")
        .args(["-readonly", "-json", "-cmd", ".timeout 1500"])
        .arg(db_path)
        .arg("SELECT name FROM sqlite_master WHERE type='table';")
        .output()
    else {
        return HashSet::new();
    };
    if !out.status.success() || out.stdout.iter().all(|b| b.is_ascii_whitespace()) {
        return HashSet::new();
    }
    serde_json::from_slice::<Vec<Value>>(&out.stdout)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|v| v.get("name").and_then(|s| s.as_str()).map(|s| s.to_string()))
        .collect()
}

fn search_opencode_db(
    home: &Path,
    terms: &[String],
    project_filter: Option<&str>,
    cutoff: Option<DateTime<Utc>>,
) -> Vec<SessionSearchHit> {
    if terms.is_empty() {
        return Vec::new();
    }
    let Some(db_path) = crate::system::resolve_confined_home_sqlite_db(
        home,
        Path::new(".local/share/opencode/opencode.db"),
    ) else {
        return Vec::new();
    };
    let tables = sqlite_tables(&db_path);
    let sess_tbl = if tables.contains("session_v2") {
        "session_v2"
    } else if tables.contains("session") {
        "session"
    } else {
        return Vec::new();
    };
    let msg_tbl = if tables.contains("message") {
        "message"
    } else if tables.contains("session_message") {
        "session_message"
    } else {
        return Vec::new();
    };

    let primary = terms[0]
        .replace('\'', "''")
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_");
    let cutoff_clause = cutoff
        .map(|c| format!(" AND s.time_updated >= {}", c.timestamp_millis()))
        .unwrap_or_default();
    let sql = format!(
        "SELECT s.id AS sid, s.directory AS dir, s.time_updated AS tu, substr(CAST(m.data AS TEXT), 1, 8000) AS data FROM {sess_tbl} s JOIN {msg_tbl} m ON m.session_id = s.id WHERE lower(CAST(m.data AS TEXT)) LIKE '%{primary}%' ESCAPE '\\'{cutoff_clause} ORDER BY s.time_updated DESC LIMIT 60;"
    );

    let Ok(out) = Command::new("sqlite3")
        .args(["-readonly", "-json", "-cmd", ".timeout 2000"])
        .arg(&db_path)
        .arg(&sql)
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() || out.stdout.iter().all(|b| b.is_ascii_whitespace()) {
        return Vec::new();
    }
    let Ok(rows) = serde_json::from_slice::<Vec<Value>>(&out.stdout) else {
        return Vec::new();
    };

    let mut by_sid: HashMap<String, SessionSearchHit> = HashMap::new();
    for row in rows {
        let Some(sid) = row.get("sid").and_then(|v| v.as_str()) else {
            continue;
        };
        let dir = row.get("dir").and_then(|v| v.as_str()).unwrap_or("unknown");
        if let Some(pf) = project_filter.map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()) {
            if !dir.to_ascii_lowercase().contains(&pf) {
                continue;
            }
        }
        let raw_data = row.get("data").and_then(|v| v.as_str()).unwrap_or("");
        let visible_text = serde_json::from_str::<Value>(raw_data)
            .ok()
            .and_then(|dv| {
                dv.get("text")
                    .or_else(|| dv.get("content"))
                    .and_then(|x| x.as_str())
                    .map(|s| s.to_string())
            })
            .unwrap_or_else(|| raw_data.to_string());
        let safe_visible = redact_secrets_in_text(&visible_text);
        let lc = safe_visible.to_ascii_lowercase();
        let hit_terms = terms.iter().filter(|t| lc.contains(t.as_str())).count() as u32;
        if hit_terms == 0 {
            continue;
        }
        let tu = row.get("tu").and_then(|v| v.as_i64()).unwrap_or(0);
        let ts = DateTime::from_timestamp_millis(tu)
            .unwrap_or_else(Utc::now)
            .to_rfc3339();
        let entry = by_sid
            .entry(sid.to_string())
            .or_insert_with(|| SessionSearchHit {
                session_id: redact_secrets_in_text(&format!("opencode:{sid}")),
                agent_id: "opencode".into(),
                agent_name: "OpenCode".into(),
                project: redact_secrets_in_text(dir),
                model: None,
                timestamp: ts.clone(),
                matched_turns: 0,
                score: 0,
                snippet: build_focused_snippet(&safe_visible, terms, 200),
                source_path: redact_secrets_in_text(&db_path.display().to_string()),
            });
        entry.matched_turns += 1;
        entry.score = entry.score.saturating_add(hit_terms * 12);
    }
    by_sid.into_values().collect()
}

fn search_cursor_db(
    home: &Path,
    terms: &[String],
    project_filter: Option<&str>,
) -> Vec<SessionSearchHit> {
    if terms.is_empty() {
        return Vec::new();
    }
    let Some(db_path) = crate::system::resolve_confined_home_sqlite_db(
        home,
        Path::new("Library/Application Support/Cursor/User/globalStorage/state.vscdb"),
    ) else {
        return Vec::new();
    };
    let tables = sqlite_tables(&db_path);
    if !tables.contains("cursorDiskKV") {
        return Vec::new();
    }
    let primary = terms[0]
        .replace('\'', "''")
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_");
    // Bounded metadata-first query so >1GB state.vscdb never OOMs stdout.
    let sql = format!(
        "SELECT key, substr(CAST(value AS TEXT), 1, 16000) AS val FROM cursorDiskKV WHERE key LIKE 'composerData:%' AND lower(substr(CAST(value AS TEXT), 1, 16000)) LIKE '%{primary}%' ESCAPE '\\' LIMIT 25;"
    );
    let Ok(out) = Command::new("sqlite3")
        .args(["-readonly", "-json", "-cmd", ".timeout 1500"])
        .arg(&db_path)
        .arg(&sql)
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() || out.stdout.iter().all(|b| b.is_ascii_whitespace()) {
        return Vec::new();
    }
    let Ok(rows) = serde_json::from_slice::<Vec<Value>>(&out.stdout) else {
        return Vec::new();
    };
    let mut hits = Vec::new();
    for row in rows {
        let Some(key) = row.get("key").and_then(|v| v.as_str()) else {
            continue;
        };
        let sid = key.strip_prefix("composerData:").unwrap_or(key);
        let val_str = row.get("val").and_then(|v| v.as_str()).unwrap_or("");
        let parsed = serde_json::from_str::<Value>(val_str).ok();
        let name = parsed
            .as_ref()
            .and_then(|v| v.get("name"))
            .and_then(|s| s.as_str())
            .unwrap_or("Cursor Composer");
        let safe_name = redact_secrets_in_text(name);
        let safe_val = redact_secrets_in_text(val_str);
        if let Some(pf) = project_filter.map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()) {
            if !safe_name.to_ascii_lowercase().contains(&pf)
                && !safe_val.to_ascii_lowercase().contains(&pf)
            {
                continue;
            }
        }
        let ts = parsed
            .as_ref()
            .and_then(|v| v.get("lastUpdatedAt").or_else(|| v.get("createdAt")))
            .and_then(|n| n.as_i64())
            .and_then(DateTime::from_timestamp_millis)
            .unwrap_or_else(Utc::now)
            .to_rfc3339();
        hits.push(SessionSearchHit {
            session_id: redact_secrets_in_text(&format!("cursor:{sid}")),
            agent_id: "cursor".into(),
            agent_name: "Cursor".into(),
            project: safe_name,
            model: None,
            timestamp: ts,
            matched_turns: 1,
            score: 12,
            snippet: build_focused_snippet(&safe_val, terms, 200),
            source_path: redact_secrets_in_text(&db_path.display().to_string()),
        });
    }
    hits
}

/// Parallel full-text search across Claude Code, Codex CLI, OpenCode, Gemini CLI, and Cursor
/// session transcripts without duplicating unredacted secrets into an extra index DB.
pub fn search_session_transcripts(
    query: &str,
    agent_filter: Option<&str>,
    project_filter: Option<&str>,
    days: Option<u32>,
    limit: usize,
) -> SessionSearchReport {
    let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("/"));
    search_session_transcripts_in(&home, query, agent_filter, project_filter, days, limit)
}

pub(crate) fn search_session_transcripts_in(
    home: &Path,
    query: &str,
    agent_filter: Option<&str>,
    project_filter: Option<&str>,
    days: Option<u32>,
    limit: usize,
) -> SessionSearchReport {
    let t0 = Instant::now();
    let terms = extract_search_terms(query);
    if terms.is_empty() {
        return SessionSearchReport {
            query: query.into(),
            total_files_scanned: 0,
            total_hits: 0,
            latency_ms: 0,
            hits: Vec::new(),
        };
    }

    let cutoff = days.map(|d| Utc::now() - chrono::Duration::days(d.clamp(1, 365) as i64));
    let files = collect_transcript_files(home, agent_filter, cutoff);
    let total_files_scanned = files.len();

    let norm_agent = agent_filter
        .map(|a| a.trim().to_ascii_lowercase())
        .filter(|a| !a.is_empty() && a != "all");
    let allow_opencode = norm_agent.as_deref().is_none_or(|f| f == "opencode");
    let allow_cursor = norm_agent.as_deref().is_none_or(|f| f == "cursor");

    let chunk_size = (files.len() / 4).max(1);
    let mut hits: Vec<SessionSearchHit> = std::thread::scope(|s| {
        let mut handles = Vec::new();
        for chunk in files.chunks(chunk_size) {
            let terms_ref = &terms;
            handles.push(s.spawn(move || {
                let mut local = Vec::new();
                for cand in chunk {
                    let hit = if cand.agent_id == "gemini" {
                        search_gemini_json_file(cand, terms_ref, project_filter)
                    } else {
                        search_single_jsonl_file(cand, terms_ref, project_filter)
                    };
                    if let Some(h) = hit {
                        local.push(h);
                    }
                }
                local
            }));
        }
        let h_oc = if allow_opencode {
            let terms_ref = &terms;
            Some(s.spawn(move || search_opencode_db(home, terms_ref, project_filter, cutoff)))
        } else {
            None
        };
        let h_cur = if allow_cursor {
            let terms_ref = &terms;
            Some(s.spawn(move || search_cursor_db(home, terms_ref, project_filter)))
        } else {
            None
        };

        let mut all = Vec::new();
        for h in handles {
            if let Ok(v) = h.join() {
                all.extend(v);
            }
        }
        if let Some(h) = h_oc {
            if let Ok(v) = h.join() {
                all.extend(v);
            }
        }
        if let Some(h) = h_cur {
            if let Ok(v) = h.join() {
                all.extend(v);
            }
        }
        all
    });

    hits.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then(b.timestamp.cmp(&a.timestamp))
    });
    let total_hits = hits.len();
    hits.truncate(limit.clamp(1, 50));

    SessionSearchReport {
        query: query.into(),
        total_files_scanned,
        total_hits,
        latency_ms: t0.elapsed().as_millis() as u64,
        hits,
    }
}

fn annotate_turn_cache_waste(turns: &mut [ReplayTurn], cfg: &CageConfig) -> (f64, u8) {
    let mut prev_ts: Option<DateTime<Utc>> = None;
    let mut prev_ctx: u64 = 0;
    let mut total_wasted = 0.0f64;
    let mut total_prompt = 0u64;
    let mut total_cr = 0u64;

    for turn in turns.iter_mut() {
        let turn_ctx = turn
            .input_tokens
            .saturating_add(turn.cache_write_tokens)
            .saturating_add(turn.cache_read_tokens);
        if turn_ctx == 0 {
            continue;
        }
        total_prompt = total_prompt.saturating_add(turn_ctx);
        total_cr = total_cr.saturating_add(turn.cache_read_tokens);

        let cur_ts = turn
            .timestamp
            .as_deref()
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.with_timezone(&Utc));
        let model = turn.model.as_deref().unwrap_or("claude-sonnet-4-5");
        let rates = lookup_model_rates_with_config(model, cfg);
        let eff_cr_rate = if cfg.disable_cache_discount {
            rates.input
        } else {
            rates.cache_read
        };
        let cw_delta = (rates.cache_write - eff_cr_rate).max(0.0);

        let mut waste = 0.0f64;
        let mut tag: Option<&str> = None;
        let mut hint: Option<String> = None;

        if let (Some(prev), Some(cur)) = (prev_ts, cur_ts) {
            let gap_secs = cur.signed_duration_since(prev).num_seconds();
            let prefix_dropped =
                prev_ctx >= 8_000 && turn.cache_read_tokens < prev_ctx.saturating_mul(7) / 10;
            if prefix_dropped && gap_secs > 300 && turn.cache_write_tokens >= 8_000 {
                waste = ((turn.cache_write_tokens as f64 * cw_delta) / 1_000_000.0)
                    .min(turn.turn_cost_usd);
                tag = Some("ttl_expiry");
                hint = Some(format!(
                    "停顿 {} 分钟后 5m 缓存过期，重写 {}K Token",
                    gap_secs / 60,
                    turn.cache_write_tokens / 1000
                ));
            } else if prefix_dropped
                && (0..=300).contains(&gap_secs)
                && turn.cache_write_tokens >= 20_000
            {
                waste = ((turn.cache_write_tokens as f64 * cw_delta) / 1_000_000.0)
                    .min(turn.turn_cost_usd);
                tag = Some("thrash");
                hint = Some(format!(
                    "短间隔前缀失效重写 {}K Token（疑似动态工具/提示抖动）",
                    turn.cache_write_tokens / 1000
                ));
            }
        }
        if tag.is_none() && turn_ctx >= 120_000 {
            let excess = turn_ctx.saturating_sub(60_000);
            waste = ((excess as f64 * eff_cr_rate) / 1_000_000.0).min(turn.turn_cost_usd);
            tag = Some("uncompacted_tail");
            hint = Some(format!(
                "上下文达 {}K Token 未压缩，建议提前 /compact",
                turn_ctx / 1000
            ));
        }

        if let Some(t) = tag {
            turn.cache_waste_tag = Some(t.into());
            turn.cache_waste_usd = waste;
            turn.cache_waste_hint = hint;
            total_wasted += waste;
        }
        if cur_ts.is_some() {
            prev_ts = cur_ts;
        }
        prev_ctx = turn_ctx;
    }

    let hit_pct = total_cr
        .saturating_mul(100)
        .checked_div(total_prompt)
        .unwrap_or(0)
        .min(100) as u8;
    (total_wasted, hit_pct)
}

fn replay_claude_jsonl(
    path: &Path,
    cfg: &CageConfig,
    redact: bool,
    anonymize: bool,
    max_turns: usize,
) -> Result<SessionReplayReport> {
    let f = File::open(path)?;
    let mut reader = BufReader::new(f);

    let mut session_id = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("claude-session")
        .to_string();
    let mut project = String::new();
    let mut last_model: Option<String> = None;
    let mut turns: Vec<ReplayTurn> = Vec::new();
    let mut raw_assistant_texts: Vec<Option<String>> = Vec::new();
    // Coalesce streaming assistant lines sharing the same `message.id` into a single turn.
    let mut msg_id_to_turn_idx: HashMap<String, usize> = HashMap::new();

    let mut line_buf = Vec::new();
    while let Ok(Some(within_limit)) = read_bounded_line(&mut reader, &mut line_buf, MAX_LINE_BYTES) {
        if !within_limit {
            continue;
        }
        let Ok(line) = std::str::from_utf8(&line_buf) else {
            continue;
        };
        if line.trim().is_empty() {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if let Some(sid) = v.get("sessionId").and_then(|x| x.as_str()) {
            if !sid.is_empty() {
                session_id = sid.to_string();
            }
        }
        if let Some(c) = v.get("cwd").and_then(|x| x.as_str()) {
            if !c.is_empty() {
                project = c.to_string();
            }
        }
        let ts = v
            .get("timestamp")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string());
        let etype = v.get("type").and_then(|x| x.as_str()).unwrap_or("");

        if etype == "user" {
            let content = v
                .get("message")
                .and_then(|m| m.get("content"))
                .unwrap_or(&Value::Null);
            let (raw_text, _) = extract_claude_content_text_and_tools(content, redact);
            let text = sanitize_turn_text(&raw_text, redact, anonymize, MAX_TURN_TEXT_CHARS);
            if text.is_empty() {
                continue;
            }
            let is_tool_res = content
                .as_array()
                .is_some_and(|arr| arr.iter().all(|b| b.get("type").and_then(|x| x.as_str()) == Some("tool_result")));
            turns.push(ReplayTurn {
                turn_index: turns.len() + 1,
                role: if is_tool_res { "tool".into() } else { "user".into() },
                timestamp: ts,
                model: None,
                text,
                tools_called: Vec::new(),
                input_tokens: 0,
                cache_read_tokens: 0,
                cache_write_tokens: 0,
                output_tokens: 0,
                turn_cost_usd: 0.0,
                cache_waste_tag: None,
                cache_waste_usd: 0.0,
                cache_waste_hint: None,
            });
            raw_assistant_texts.push(None);
        } else if etype == "assistant" {
            let Some(msg) = v.get("message") else {
                continue;
            };
            let msg_id = msg.get("id").and_then(|x| x.as_str()).unwrap_or("");
            let model = msg
                .get("model")
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty() && *s != "<synthetic>")
                .map(|s| s.to_string());
            if let Some(ref m) = model {
                last_model = Some(m.clone());
            }
            // Coalesce assistant text chunks per `msg_id` before running full-turn redaction so
            // multi-line secrets split across chunks are caught (`tool_result` blocks redact inline).
            let (raw_text, tools) = extract_claude_content_text_and_tools(
                msg.get("content").unwrap_or(&Value::Null),
                redact,
            );
            let raw_trimmed = raw_text.trim();

            let (inp, out, cr, cw, cost) = if let Some(u) = msg.get("usage") {
                let inp = u.get("input_tokens").and_then(|n| n.as_u64()).unwrap_or(0);
                let out = u.get("output_tokens").and_then(|n| n.as_u64()).unwrap_or(0);
                let cr = u
                    .get("cache_read_input_tokens")
                    .and_then(|n| n.as_u64())
                    .unwrap_or(0);
                let cw = u
                    .get("cache_creation_input_tokens")
                    .and_then(|n| n.as_u64())
                    .unwrap_or(0);
                let rates = lookup_model_rates_with_config(
                    model
                        .as_deref()
                        .or(last_model.as_deref())
                        .unwrap_or("claude-sonnet-4-5"),
                    cfg,
                );
                let c = (inp as f64 * rates.input
                    + out as f64 * rates.output
                    + cr as f64
                        * if cfg.disable_cache_discount {
                            rates.input
                        } else {
                            rates.cache_read
                        }
                    + cw as f64 * rates.cache_write)
                    / 1_000_000.0;
                (inp, out, cr, cw, c)
            } else {
                (0, 0, 0, 0, 0.0)
            };

            if !msg_id.is_empty() {
                if let Some(&idx) = msg_id_to_turn_idx.get(msg_id) {
                    let existing = &mut turns[idx];
                    if !raw_trimmed.is_empty() {
                        let slot = raw_assistant_texts[idx].get_or_insert_with(String::new);
                        if slot.is_empty() {
                            *slot = raw_trimmed.to_string();
                        } else if !slot.contains(raw_trimmed) {
                            slot.push('\n');
                            slot.push_str(raw_trimmed);
                        }
                    }
                    for t in tools {
                        if !existing.tools_called.contains(&t) {
                            existing.tools_called.push(t);
                        }
                    }
                    if cost >= existing.turn_cost_usd {
                        existing.input_tokens = inp;
                        existing.output_tokens = out;
                        existing.cache_read_tokens = cr;
                        existing.cache_write_tokens = cw;
                        existing.turn_cost_usd = cost;
                    }
                    if ts.is_some() {
                        existing.timestamp = ts;
                    }
                    continue;
                }
            }

            if raw_trimmed.is_empty() && tools.is_empty() && cost == 0.0 {
                continue;
            }
            let idx = turns.len();
            if !msg_id.is_empty() {
                msg_id_to_turn_idx.insert(msg_id.to_string(), idx);
            }
            turns.push(ReplayTurn {
                turn_index: idx + 1,
                role: "assistant".into(),
                timestamp: ts,
                model: model.or_else(|| last_model.clone()),
                text: String::new(),
                tools_called: tools,
                input_tokens: inp,
                cache_read_tokens: cr,
                cache_write_tokens: cw,
                output_tokens: out,
                turn_cost_usd: cost,
                cache_waste_tag: None,
                cache_waste_usd: 0.0,
                cache_waste_hint: None,
            });
            raw_assistant_texts.push(Some(raw_trimmed.to_string()));
        }
    }

    for (turn, raw_opt) in turns.iter_mut().zip(raw_assistant_texts) {
        if let Some(raw) = raw_opt {
            turn.text = sanitize_turn_text(&raw, redact, anonymize, MAX_TURN_TEXT_CHARS);
        }
    }

    let (total_wasted_usd, cache_hit_pct) = annotate_turn_cache_waste(&mut turns, cfg);
    let total_cost_usd: f64 = turns.iter().map(|t| t.turn_cost_usd).sum();
    let total_turns = turns.len();
    let started_at = turns.first().and_then(|t| t.timestamp.clone());
    let ended_at = turns.last().and_then(|t| t.timestamp.clone());
    if turns.len() > max_turns {
        turns.truncate(max_turns);
    }
    if project.is_empty() {
        project = "unknown".into();
    } else if anonymize {
        project = anonymize_home_paths(&project);
    }
    let mut source_path = if anonymize {
        anonymize_home_paths(&path.display().to_string())
    } else {
        path.display().to_string()
    };
    let mut full_sid = format!("claude:{session_id}");
    if redact {
        project = redact_secrets_in_text(&project);
        source_path = redact_secrets_in_text(&source_path);
        full_sid = redact_secrets_in_text(&full_sid);
    }

    Ok(SessionReplayReport {
        session_id: full_sid,
        agent_id: "claude".into(),
        agent_name: "Claude Code".into(),
        project,
        model: last_model,
        started_at,
        ended_at,
        total_turns,
        total_cost_usd,
        total_wasted_usd,
        cache_hit_pct,
        redacted: redact,
        source_path,
        turns,
    })
}

fn replay_codex_jsonl(
    path: &Path,
    cfg: &CageConfig,
    redact: bool,
    anonymize: bool,
    max_turns: usize,
) -> Result<SessionReplayReport> {
    let f = File::open(path)?;
    let mut reader = BufReader::new(f);

    let mut session_id = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("codex-session")
        .to_string();
    let mut project = String::new();
    let mut cur_model: Option<String> = None;
    let mut turns: Vec<ReplayTurn> = Vec::new();
    let mut prev_total_inp = 0u64;
    let mut prev_total_cr = 0u64;
    let mut prev_total_out = 0u64;

    let mut line_buf = Vec::new();
    while let Ok(Some(within_limit)) = read_bounded_line(&mut reader, &mut line_buf, MAX_LINE_BYTES) {
        if !within_limit {
            continue;
        }
        let Ok(line) = std::str::from_utf8(&line_buf) else {
            continue;
        };
        if line.trim().is_empty() {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let ts = v
            .get("timestamp")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string());
        let etype = v.get("type").and_then(|x| x.as_str()).unwrap_or("");
        let payload = v.get("payload").unwrap_or(&Value::Null);

        match etype {
            "session_meta" => {
                if let Some(id) = payload.get("id").and_then(|x| x.as_str()) {
                    if !id.is_empty() {
                        session_id = id.to_string();
                    }
                }
                if let Some(c) = payload.get("cwd").and_then(|x| x.as_str()) {
                    if !c.is_empty() {
                        project = c.to_string();
                    }
                }
            }
            "turn_context" => {
                if let Some(m) = payload.get("model").and_then(|x| x.as_str()) {
                    if !m.is_empty() {
                        cur_model = Some(m.to_string());
                    }
                }
                if let Some(c) = payload.get("cwd").and_then(|x| x.as_str()) {
                    if !c.is_empty() {
                        project = c.to_string();
                    }
                }
            }
            "response_item" => {
                let ptype = payload.get("type").and_then(|x| x.as_str()).unwrap_or("");
                if ptype == "message" {
                    let role = payload
                        .get("role")
                        .and_then(|x| x.as_str())
                        .unwrap_or("assistant");
                    let mut parts = Vec::new();
                    if let Some(arr) = payload.get("content").and_then(|x| x.as_array()) {
                        for item in arr {
                            if let Some(t) = item.get("text").and_then(|x| x.as_str()) {
                                parts.push(t.to_string());
                            }
                        }
                    }
                    let text =
                        sanitize_turn_text(&parts.join("\n"), redact, anonymize, MAX_TURN_TEXT_CHARS);
                    if !text.is_empty() {
                        turns.push(ReplayTurn {
                            turn_index: turns.len() + 1,
                            role: if role == "user" {
                                "user".into()
                            } else {
                                "assistant".into()
                            },
                            timestamp: ts,
                            model: if role == "user" {
                                None
                            } else {
                                cur_model.clone()
                            },
                            text,
                            tools_called: Vec::new(),
                            input_tokens: 0,
                            cache_read_tokens: 0,
                            cache_write_tokens: 0,
                            output_tokens: 0,
                            turn_cost_usd: 0.0,
                            cache_waste_tag: None,
                            cache_waste_usd: 0.0,
                            cache_waste_hint: None,
                        });
                    }
                } else if ptype == "function_call" || ptype == "custom_tool_call" {
                    if let Some(name) = payload.get("name").and_then(|x| x.as_str()) {
                        if let Some(last) = turns.last_mut().filter(|t| t.role == "assistant") {
                            if !last.tools_called.iter().any(|x| x == name) {
                                last.tools_called.push(name.to_string());
                            }
                        } else {
                            turns.push(ReplayTurn {
                                turn_index: turns.len() + 1,
                                role: "assistant".into(),
                                timestamp: ts,
                                model: cur_model.clone(),
                                text: String::new(),
                                tools_called: vec![name.to_string()],
                                input_tokens: 0,
                                cache_read_tokens: 0,
                                cache_write_tokens: 0,
                                output_tokens: 0,
                                turn_cost_usd: 0.0,
                                cache_waste_tag: None,
                                cache_waste_usd: 0.0,
                                cache_waste_hint: None,
                            });
                        }
                    }
                }
            }
            "event_msg"
                if payload.get("type").and_then(|x| x.as_str()) == Some("token_count") =>
            {
                if let Some(tu) = payload
                    .get("info")
                    .and_then(|i| i.get("total_token_usage"))
                {
                    let tot_inp = tu.get("input_tokens").and_then(|n| n.as_u64()).unwrap_or(0);
                    let tot_cr = tu
                        .get("cached_input_tokens")
                        .and_then(|n| n.as_u64())
                        .unwrap_or(0);
                    let tot_out =
                        tu.get("output_tokens").and_then(|n| n.as_u64()).unwrap_or(0);
                    let d_inp = tot_inp.saturating_sub(prev_total_inp);
                    let d_cr = tot_cr.saturating_sub(prev_total_cr);
                    let d_out = tot_out.saturating_sub(prev_total_out);
                    if d_inp > 0 || d_out > 0 {
                        prev_total_inp = tot_inp;
                        prev_total_cr = tot_cr;
                        prev_total_out = tot_out;
                        let uncached = d_inp.saturating_sub(d_cr);
                        let rates = lookup_model_rates_with_config(
                            cur_model.as_deref().unwrap_or("gpt-5-codex"),
                            cfg,
                        );
                        let cost = (uncached as f64 * rates.input
                            + d_cr as f64
                                * if cfg.disable_cache_discount {
                                    rates.input
                                } else {
                                    rates.cache_read
                                }
                            + d_out as f64 * rates.output)
                            / 1_000_000.0;
                        if let Some(last) =
                            turns.iter_mut().rev().find(|t| t.role == "assistant")
                        {
                            last.input_tokens = last.input_tokens.saturating_add(uncached);
                            last.cache_read_tokens = last.cache_read_tokens.saturating_add(d_cr);
                            last.output_tokens = last.output_tokens.saturating_add(d_out);
                            last.turn_cost_usd += cost;
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let (total_wasted_usd, cache_hit_pct) = annotate_turn_cache_waste(&mut turns, cfg);
    let total_cost_usd: f64 = turns.iter().map(|t| t.turn_cost_usd).sum();
    let total_turns = turns.len();
    let started_at = turns.first().and_then(|t| t.timestamp.clone());
    let ended_at = turns.last().and_then(|t| t.timestamp.clone());
    if turns.len() > max_turns {
        turns.truncate(max_turns);
    }
    if project.is_empty() {
        project = "unknown".into();
    } else if anonymize {
        project = anonymize_home_paths(&project);
    }
    let mut source_path = if anonymize {
        anonymize_home_paths(&path.display().to_string())
    } else {
        path.display().to_string()
    };
    let mut full_sid = format!("codex:{session_id}");
    if redact {
        project = redact_secrets_in_text(&project);
        source_path = redact_secrets_in_text(&source_path);
        full_sid = redact_secrets_in_text(&full_sid);
    }

    Ok(SessionReplayReport {
        session_id: full_sid,
        agent_id: "codex".into(),
        agent_name: "Codex CLI".into(),
        project,
        model: cur_model,
        started_at,
        ended_at,
        total_turns,
        total_cost_usd,
        total_wasted_usd,
        cache_hit_pct,
        redacted: redact,
        source_path,
        turns,
    })
}

fn replay_opencode_session(
    home: &Path,
    raw_sid: &str,
    redact: bool,
    anonymize: bool,
    max_turns: usize,
) -> Result<SessionReplayReport> {
    let Some(db_path) = crate::system::resolve_confined_home_sqlite_db(
        home,
        Path::new(".local/share/opencode/opencode.db"),
    ) else {
        return Err(CageError::NotFound("未找到 OpenCode 数据库".into()));
    };
    let tables = sqlite_tables(&db_path);
    let sess_tbl = if tables.contains("session_v2") {
        "session_v2"
    } else {
        "session"
    };
    let msg_tbl = if tables.contains("message") {
        "message"
    } else {
        "session_message"
    };
    let esc_sid = raw_sid.replace('\'', "''");
    let sql = format!(
        "SELECT s.directory AS dir, substr(CAST(m.data AS TEXT), 1, 32000) AS data, m.time_created AS tc FROM {sess_tbl} s JOIN {msg_tbl} m ON m.session_id = s.id WHERE s.id = '{esc_sid}' ORDER BY m.time_created ASC LIMIT {};",
        max_turns.clamp(1, 300)
    );
    let out = Command::new("sqlite3")
        .args(["-readonly", "-json", "-cmd", ".timeout 2000"])
        .arg(&db_path)
        .arg(&sql)
        .output()?;
    if !out.status.success() {
        return Err(CageError::Command("读取 OpenCode 会话失败".into()));
    }
    let rows: Vec<Value> = if out.stdout.iter().all(|b| b.is_ascii_whitespace()) {
        Vec::new()
    } else {
        serde_json::from_slice(&out.stdout).unwrap_or_default()
    };
    if rows.is_empty() {
        return Err(CageError::NotFound(format!(
            "未找到 OpenCode 会话：{raw_sid}"
        )));
    }
    let mut project = rows[0]
        .get("dir")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();
    if anonymize {
        project = anonymize_home_paths(&project);
    }
    let mut turns = Vec::new();
    for row in rows {
        let data_str = row.get("data").and_then(|v| v.as_str()).unwrap_or("");
        let dv = serde_json::from_str::<Value>(data_str).ok();
        let role = dv
            .as_ref()
            .and_then(|v| v.get("role").and_then(|s| s.as_str()))
            .unwrap_or("assistant");
        let raw_text = dv
            .as_ref()
            .and_then(|v| v.get("text").or_else(|| v.get("content")).and_then(|s| s.as_str()))
            .unwrap_or(data_str);
        let text = sanitize_turn_text(raw_text, redact, anonymize, MAX_TURN_TEXT_CHARS);
        if text.is_empty() {
            continue;
        }
        let ts = row
            .get("tc")
            .and_then(|v| v.as_i64())
            .and_then(DateTime::from_timestamp_millis)
            .map(|dt| dt.to_rfc3339());
        turns.push(ReplayTurn {
            turn_index: turns.len() + 1,
            role: if role == "user" {
                "user".into()
            } else {
                "assistant".into()
            },
            timestamp: ts,
            model: None,
            text,
            tools_called: Vec::new(),
            input_tokens: 0,
            cache_read_tokens: 0,
            cache_write_tokens: 0,
            output_tokens: 0,
            turn_cost_usd: 0.0,
            cache_waste_tag: None,
            cache_waste_usd: 0.0,
            cache_waste_hint: None,
        });
    }
    let started_at = turns.first().and_then(|t| t.timestamp.clone());
    let ended_at = turns.last().and_then(|t| t.timestamp.clone());
    let mut source_path = if anonymize {
        anonymize_home_paths(&db_path.display().to_string())
    } else {
        db_path.display().to_string()
    };
    let mut full_sid = format!("opencode:{raw_sid}");
    if redact {
        project = redact_secrets_in_text(&project);
        source_path = redact_secrets_in_text(&source_path);
        full_sid = redact_secrets_in_text(&full_sid);
    }
    Ok(SessionReplayReport {
        session_id: full_sid,
        agent_id: "opencode".into(),
        agent_name: "OpenCode".into(),
        project,
        model: None,
        started_at,
        ended_at,
        total_turns: turns.len(),
        total_cost_usd: 0.0,
        total_wasted_usd: 0.0,
        cache_hit_pct: 0,
        redacted: redact,
        source_path,
        turns,
    })
}

/// Replay a session turn-by-turn with cost & cache-waste forensics.
/// `session_ref` may be a canonical ID (`claude:<id>`, `codex:<id>`, `opencode:<id>`),
/// a bare session UUID/prefix, or a direct transcript file path.
pub fn replay_session_transcript(
    session_ref: &str,
    redact: bool,
    anonymize_paths: bool,
    max_turns: usize,
) -> Result<SessionReplayReport> {
    let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("/"));
    let cfg = load_config();
    replay_session_transcript_in(&home, &cfg, session_ref, redact, anonymize_paths, max_turns)
}

fn is_confined_transcript_file(
    path: &Path,
    allowed_roots: &[(&'static str, PathBuf, PathBuf)],
) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return false;
    }
    allowed_roots.iter().any(|(_, raw, canon)| {
        crate::system::confined_non_symlink_under(raw, path, false).is_some()
            || crate::system::confined_non_symlink_under(canon, path, false).is_some()
    })
}

pub(crate) fn replay_session_transcript_in(
    home: &Path,
    cfg: &CageConfig,
    session_ref: &str,
    redact: bool,
    anonymize_paths: bool,
    max_turns: usize,
) -> Result<SessionReplayReport> {
    let trimmed = session_ref.trim();
    if trimmed.is_empty() {
        return Err(CageError::NotFound("请提供会话 ID 或转录文件路径".into()));
    }
    let limit = max_turns.clamp(1, 500);

    let allowed_roots: Vec<(&'static str, PathBuf, PathBuf)> = [
        ("claude", home.join(".claude/projects")),
        ("codex", home.join(".codex/sessions")),
    ]
    .into_iter()
    .filter_map(|(agent, raw)| {
        crate::system::confined_non_symlink_under(home, &raw, true)
            .map(|canon| (agent, raw, canon))
    })
    .collect();

    // 1. Direct file path (confined to canonicalized agent transcript roots)
    let looks_like_path = Path::new(trimmed).is_absolute()
        || trimmed.contains('/')
        || trimmed.contains('\\');
    if looks_like_path {
        if trimmed.contains("..") || trimmed.chars().any(|c| c.is_control()) {
            return Err(CageError::SafetyBlocked("非法的会话文件路径".into()));
        }

        let p = Path::new(trimmed);
        if fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(CageError::SafetyBlocked(format!(
                "拒绝读取符号链接会话文件：{trimmed}"
            )));
        }
        let canon = fs::canonicalize(p).map_err(|_| {
            CageError::SafetyBlocked(format!("拒绝读取未授权的会话文件路径：{trimmed}"))
        })?;
        if !canon.is_file() {
            return Err(CageError::NotFound(format!("会话文件不存在：{trimmed}")));
        }
        let Some((agent_id, _, _)) = allowed_roots.iter().find(|(_, raw, r_canon)| {
            crate::system::confined_non_symlink_under(raw, p, false).is_some()
                || crate::system::confined_non_symlink_under(r_canon, p, false).is_some()
        }) else {
            return Err(CageError::SafetyBlocked(format!(
                "拒绝读取代理日志目录之外的文件：{trimmed}"
            )));
        };
        if *agent_id == "codex" {
            return replay_codex_jsonl(&canon, cfg, redact, anonymize_paths, limit);
        }
        return replay_claude_jsonl(&canon, cfg, redact, anonymize_paths, limit);
    }

    // 2. OpenCode canonical ID
    if let Some(raw_sid) = trimmed.strip_prefix("opencode:") {
        return replay_opencode_session(home, raw_sid, redact, anonymize_paths, limit);
    }

    // 3. Locate matching Claude or Codex JSONL file by prefix/stem
    let (hint_agent, needle) = if let Some(rest) = trimmed.strip_prefix("claude:") {
        (Some("claude"), rest)
    } else if let Some(rest) = trimmed.strip_prefix("codex:") {
        (Some("codex"), rest)
    } else {
        (None, trimmed)
    };
    let needle_lc = needle.to_ascii_lowercase();
    let files = collect_transcript_files(home, hint_agent, None);
    for cand in files {
        let fname = cand
            .path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if fname.contains(&needle_lc) {
            if !is_confined_transcript_file(&cand.path, &allowed_roots) {
                continue;
            }
            return if cand.agent_id == "codex" {
                replay_codex_jsonl(&cand.path, cfg, redact, anonymize_paths, limit)
            } else {
                replay_claude_jsonl(&cand.path, cfg, redact, anonymize_paths, limit)
            };
        }
    }

    Err(CageError::NotFound(format!(
        "未找到匹配的会话记录：{trimmed}"
    )))
}

#[derive(Debug, Clone)]
pub(crate) struct ResolvedSessionContext {
    pub session_id: String,
    pub raw_id: String,
    pub agent_id: String,
    pub agent_name: String,
    pub project_path: String,
    pub branch: Option<String>,
    pub user_prompts: Vec<String>,
    pub assistant_summaries: Vec<String>,
    pub touched_files: Vec<String>,
    pub recent_errors: Vec<String>,
}

fn push_unique_capped(vec: &mut Vec<String>, item: String, cap: usize) {
    let clean = item.trim().to_string();
    if clean.is_empty() {
        return;
    }
    if !vec.contains(&clean) {
        if vec.len() >= cap {
            vec.remove(0);
        }
        vec.push(clean);
    }
}

fn looks_like_error_text(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.contains("error:")
        || lower.contains("failed")
        || lower.contains("panicked")
        || lower.contains("exit code")
        || lower.contains("err!")
        || lower.contains("traceback")
}

fn collect_file_paths_from_json(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Object(map) => {
            for key in ["file_path", "path", "target_file", "notebook_path"] {
                if let Some(s) = map.get(key).and_then(|x| x.as_str()) {
                    push_unique_capped(out, s.to_string(), 40);
                }
            }
        }
        Value::String(s) => {
            if let Ok(parsed) = serde_json::from_str::<Value>(s) {
                collect_file_paths_from_json(&parsed, out);
            }
        }
        _ => {}
    }
}

fn extract_head_session_id(path: &Path, agent_id: &str) -> Option<String> {
    let Ok(f) = File::open(path) else {
        return None;
    };
    if agent_id == "gemini" {
        let mut buf = String::new();
        let mut rdr = BufReader::new(f);
        let _ = std::io::Read::read_to_string(&mut std::io::Read::take(&mut rdr, 32 * 1024), &mut buf);
        if let Ok(v) = serde_json::from_str::<Value>(&buf) {
            return v
                .get("sessionId")
                .or_else(|| v.get("id"))
                .and_then(|x| x.as_str())
                .map(|s| s.to_string());
        }
        return None;
    }
    let mut reader = BufReader::new(f);
    let mut line_buf = Vec::new();
    for _ in 0..25 {
        match read_bounded_line(&mut reader, &mut line_buf, MAX_LINE_BYTES) {
            Ok(Some(true)) => {}
            Ok(Some(false)) => continue,
            _ => break,
        }
        let Ok(line) = std::str::from_utf8(&line_buf) else {
            continue;
        };
        if line.trim().is_empty() {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if let Some(sid) = v.get("sessionId").and_then(|x| x.as_str()) {
            if !sid.is_empty() {
                return Some(sid.to_string());
            }
        }
        if v.get("type").and_then(|x| x.as_str()) == Some("session_meta") {
            if let Some(id) = v
                .get("payload")
                .and_then(|p| p.get("id"))
                .and_then(|x| x.as_str())
            {
                if !id.is_empty() {
                    return Some(id.to_string());
                }
            }
        }
    }
    None
}

fn extract_claude_session_context(path: &Path) -> Result<ResolvedSessionContext> {
    let f = File::open(path)?;
    let mut reader = BufReader::new(f);
    let mut raw_id = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("claude-session")
        .to_string();
    let mut project_path = String::new();
    let mut branch: Option<String> = None;
    let mut user_prompts: Vec<String> = Vec::new();
    let mut assistant_summaries: Vec<String> = Vec::new();
    let mut touched_files: Vec<String> = Vec::new();
    let mut recent_errors: Vec<String> = Vec::new();

    let mut line_buf = Vec::new();
    while let Ok(Some(within_limit)) = read_bounded_line(&mut reader, &mut line_buf, MAX_LINE_BYTES) {
        if !within_limit {
            continue;
        }
        let Ok(line) = std::str::from_utf8(&line_buf) else {
            continue;
        };
        if line.trim().is_empty() {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if let Some(sid) = v.get("sessionId").and_then(|x| x.as_str()) {
            if !sid.is_empty() {
                raw_id = sid.to_string();
            }
        }
        if let Some(c) = v.get("cwd").and_then(|x| x.as_str()) {
            if !c.is_empty() {
                project_path = c.to_string();
            }
        }
        if let Some(b) = v.get("gitBranch").and_then(|x| x.as_str()) {
            if !b.is_empty() {
                branch = Some(b.to_string());
            }
        }
        let etype = v.get("type").and_then(|x| x.as_str()).unwrap_or("");
        if etype == "user" {
            let content = v
                .get("message")
                .and_then(|m| m.get("content"))
                .unwrap_or(&Value::Null);
            if let Some(arr) = content.as_array() {
                let mut text_parts = Vec::new();
                for block in arr {
                    let btype = block.get("type").and_then(|x| x.as_str()).unwrap_or("");
                    if btype == "tool_result" {
                        let is_err = block.get("is_error").and_then(|x| x.as_bool()).unwrap_or(false);
                        let res_text = block
                            .get("content")
                            .and_then(|c| c.as_str())
                            .unwrap_or("");
                        if (is_err || looks_like_error_text(res_text)) && !res_text.trim().is_empty() {
                            let redacted = redact_secrets_in_text(res_text);
                            push_unique_capped(
                                &mut recent_errors,
                                redacted.chars().take(300).collect(),
                                8,
                            );
                        }
                    } else if let Some(t) = block.get("text").and_then(|x| x.as_str()) {
                        if !t.trim().is_empty() {
                            text_parts.push(t.trim().to_string());
                        }
                    }
                }
                if !text_parts.is_empty() {
                    push_unique_capped(&mut user_prompts, text_parts.join("\n"), 12);
                }
            } else if let Some(s) = content.as_str() {
                if !s.trim().is_empty() {
                    push_unique_capped(&mut user_prompts, s.trim().to_string(), 12);
                }
            }
        } else if etype == "assistant" {
            let content = v
                .get("message")
                .and_then(|m| m.get("content"))
                .unwrap_or(&Value::Null);
            if let Some(arr) = content.as_array() {
                let mut text_parts = Vec::new();
                for block in arr {
                    let btype = block.get("type").and_then(|x| x.as_str()).unwrap_or("");
                    if btype == "text" {
                        if let Some(t) = block.get("text").and_then(|x| x.as_str()) {
                            if !t.trim().is_empty() {
                                text_parts.push(t.trim().to_string());
                            }
                        }
                    } else if btype == "tool_use" {
                        if let Some(inp) = block.get("input") {
                            collect_file_paths_from_json(inp, &mut touched_files);
                        }
                    }
                }
                if !text_parts.is_empty() {
                    let redacted = redact_secrets_in_text(&text_parts.join("\n"));
                    push_unique_capped(
                        &mut assistant_summaries,
                        redacted.chars().take(500).collect(),
                        8,
                    );
                }
            }
        }
    }

    Ok(ResolvedSessionContext {
        session_id: format!("claude:{raw_id}"),
        raw_id,
        agent_id: "claude".into(),
        agent_name: "Claude Code".into(),
        project_path: if project_path.is_empty() {
            "unknown".into()
        } else {
            project_path
        },
        branch,
        user_prompts,
        assistant_summaries,
        touched_files,
        recent_errors,
    })
}

fn extract_codex_session_context(path: &Path) -> Result<ResolvedSessionContext> {
    let f = File::open(path)?;
    let mut reader = BufReader::new(f);
    let mut raw_id = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("codex-session")
        .to_string();
    let mut project_path = String::new();
    let mut branch: Option<String> = None;
    let mut user_prompts: Vec<String> = Vec::new();
    let mut assistant_summaries: Vec<String> = Vec::new();
    let mut touched_files: Vec<String> = Vec::new();
    let mut recent_errors: Vec<String> = Vec::new();

    let mut line_buf = Vec::new();
    while let Ok(Some(within_limit)) = read_bounded_line(&mut reader, &mut line_buf, MAX_LINE_BYTES) {
        if !within_limit {
            continue;
        }
        let Ok(line) = std::str::from_utf8(&line_buf) else {
            continue;
        };
        if line.trim().is_empty() {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let etype = v.get("type").and_then(|x| x.as_str()).unwrap_or("");
        let payload = v.get("payload").unwrap_or(&Value::Null);
        match etype {
            "session_meta" => {
                if let Some(id) = payload.get("id").and_then(|x| x.as_str()) {
                    if !id.is_empty() {
                        raw_id = id.to_string();
                    }
                }
                if let Some(c) = payload.get("cwd").and_then(|x| x.as_str()) {
                    if !c.is_empty() {
                        project_path = c.to_string();
                    }
                }
                if let Some(b) = payload
                    .get("git")
                    .and_then(|g| g.get("branch"))
                    .and_then(|x| x.as_str())
                {
                    if !b.is_empty() {
                        branch = Some(b.to_string());
                    }
                }
            }
            "turn_context" => {
                if let Some(c) = payload.get("cwd").and_then(|x| x.as_str()) {
                    if !c.is_empty() {
                        project_path = c.to_string();
                    }
                }
            }
            "event_msg" => {
                let ptype = payload.get("type").and_then(|x| x.as_str()).unwrap_or("");
                let txt = payload
                    .get("message")
                    .or_else(|| payload.get("text"))
                    .and_then(|x| x.as_str())
                    .unwrap_or("");
                if !txt.trim().is_empty() {
                    if ptype == "user_message" {
                        push_unique_capped(&mut user_prompts, txt.trim().to_string(), 12);
                    } else if ptype == "agent_message" {
                        let redacted = redact_secrets_in_text(txt.trim());
                        push_unique_capped(
                            &mut assistant_summaries,
                            redacted.chars().take(500).collect(),
                            8,
                        );
                    }
                }
            }
            "response_item" => {
                let ptype = payload.get("type").and_then(|x| x.as_str()).unwrap_or("");
                if ptype == "message" {
                    let role = payload.get("role").and_then(|x| x.as_str()).unwrap_or("");
                    let mut parts = Vec::new();
                    if let Some(arr) = payload.get("content").and_then(|x| x.as_array()) {
                        for item in arr {
                            if let Some(t) = item.get("text").and_then(|x| x.as_str()) {
                                parts.push(t.to_string());
                            }
                        }
                    } else if let Some(t) = payload.get("content").and_then(|x| x.as_str()) {
                        parts.push(t.to_string());
                    }
                    let text = parts.join("\n");
                    if !text.trim().is_empty() {
                        if role == "user" {
                            push_unique_capped(&mut user_prompts, text, 12);
                        } else if role == "assistant" {
                            let redacted = redact_secrets_in_text(&text);
                            push_unique_capped(
                                &mut assistant_summaries,
                                redacted.chars().take(500).collect(),
                                8,
                            );
                        }
                    }
                } else if matches!(ptype, "function_call" | "custom_tool_call") {
                    if let Some(args) = payload.get("arguments").or_else(|| payload.get("input")) {
                        collect_file_paths_from_json(args, &mut touched_files);
                    }
                } else if matches!(ptype, "function_call_output" | "custom_tool_call_output") {
                    let out_txt = payload
                        .get("output")
                        .and_then(|x| x.as_str())
                        .unwrap_or("");
                    if looks_like_error_text(out_txt) {
                        let redacted = redact_secrets_in_text(out_txt);
                        push_unique_capped(
                            &mut recent_errors,
                            redacted.chars().take(300).collect(),
                            8,
                        );
                    }
                }
            }
            _ => {}
        }
    }

    Ok(ResolvedSessionContext {
        session_id: format!("codex:{raw_id}"),
        raw_id,
        agent_id: "codex".into(),
        agent_name: "Codex CLI".into(),
        project_path: if project_path.is_empty() {
            "unknown".into()
        } else {
            project_path
        },
        branch,
        user_prompts,
        assistant_summaries,
        touched_files,
        recent_errors,
    })
}

fn extract_gemini_session_context(path: &Path) -> Result<ResolvedSessionContext> {
    let raw = read_file_to_string_bounded(path, MAX_GEMINI_JSON_BYTES)?;
    let v: Value = serde_json::from_str(&raw)?;
    let raw_id = v
        .get("sessionId")
        .or_else(|| v.get("id"))
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| {
            path.file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("gemini-session")
                .to_string()
        });
    let project_path = v
        .get("cwd")
        .or_else(|| v.get("projectPath"))
        .or_else(|| v.get("projectHash"))
        .and_then(|x| x.as_str())
        .unwrap_or("unknown")
        .to_string();

    let mut user_prompts: Vec<String> = Vec::new();
    let mut assistant_summaries: Vec<String> = Vec::new();
    let mut touched_files: Vec<String> = Vec::new();
    let mut recent_errors: Vec<String> = Vec::new();

    if let Some(msgs) = v.get("messages").and_then(|x| x.as_array()) {
        for m in msgs {
            let role = m
                .get("type")
                .or_else(|| m.get("role"))
                .and_then(|x| x.as_str())
                .unwrap_or("");
            let text = m
                .get("content")
                .and_then(|c| c.as_str())
                .unwrap_or("");
            if !text.trim().is_empty() {
                if role.eq_ignore_ascii_case("user") {
                    push_unique_capped(&mut user_prompts, text.trim().to_string(), 12);
                } else {
                    let redacted = redact_secrets_in_text(text.trim());
                    push_unique_capped(
                        &mut assistant_summaries,
                        redacted.chars().take(500).collect(),
                        8,
                    );
                }
            }
            if let Some(tc) = m.get("toolCalls").and_then(|x| x.as_array()) {
                for call in tc {
                    collect_file_paths_from_json(call.get("args").unwrap_or(&Value::Null), &mut touched_files);
                    if let Some(err) = call.get("error").and_then(|x| x.as_str()) {
                        let redacted = redact_secrets_in_text(err);
                        push_unique_capped(&mut recent_errors, redacted.chars().take(300).collect(), 8);
                    }
                }
            }
        }
    }

    Ok(ResolvedSessionContext {
        session_id: format!("gemini:{raw_id}"),
        raw_id,
        agent_id: "gemini".into(),
        agent_name: "Gemini CLI".into(),
        project_path,
        branch: None,
        user_prompts,
        assistant_summaries,
        touched_files,
        recent_errors,
    })
}

fn extract_opencode_session_context(home: &Path, raw_sid: &str) -> Result<ResolvedSessionContext> {
    let Some(db_path) = crate::system::resolve_confined_home_sqlite_db(
        home,
        Path::new(".local/share/opencode/opencode.db"),
    ) else {
        return Err(CageError::NotFound(
            "未找到 OpenCode 本地会话数据库".into(),
        ));
    };
    let tables = sqlite_tables(&db_path);
    let sess_tbl = if tables.contains("session_v2") {
        "session_v2"
    } else if tables.contains("session") {
        "session"
    } else {
        return Err(CageError::NotFound("OpenCode 会话表不存在".into()));
    };
    let msg_tbl = if tables.contains("message") {
        "message"
    } else if tables.contains("session_message") {
        "session_message"
    } else {
        return Err(CageError::NotFound("OpenCode 消息表不存在".into()));
    };

    let escaped = raw_sid.trim().replace('\'', "''");
    let sql = format!(
        "SELECT s.id AS sid, s.directory AS dir, substr(CAST(m.data AS TEXT), 1, 16000) AS data \
         FROM {sess_tbl} s JOIN {msg_tbl} m ON m.session_id = s.id \
         WHERE s.id = '{escaped}' ORDER BY m.id ASC LIMIT 120;"
    );
    let out = Command::new("sqlite3")
        .args(["-readonly", "-json", "-cmd", ".timeout 2000"])
        .arg(&db_path)
        .arg(&sql)
        .output()?;
    if !out.status.success() {
        return Err(CageError::Command("查询 OpenCode 数据库失败".into()));
    }
    let rows: Vec<Value> = serde_json::from_slice(&out.stdout).unwrap_or_default();
    if rows.is_empty() {
        return Err(CageError::NotFound(format!(
            "未找到 OpenCode 会话：{raw_sid}"
        )));
    }
    let project_path = rows[0]
        .get("dir")
        .and_then(|x| x.as_str())
        .unwrap_or("unknown")
        .to_string();
    let mut user_prompts = Vec::new();
    let mut assistant_summaries = Vec::new();
    let mut recent_errors = Vec::new();

    for row in rows {
        let raw_data = row.get("data").and_then(|v| v.as_str()).unwrap_or("");
        let Ok(dv) = serde_json::from_str::<Value>(raw_data) else {
            continue;
        };
        let role = dv.get("role").and_then(|x| x.as_str()).unwrap_or("");
        let txt = dv
            .get("text")
            .or_else(|| dv.get("content"))
            .and_then(|x| x.as_str())
            .unwrap_or("");
        if !txt.trim().is_empty() {
            if role == "user" {
                push_unique_capped(&mut user_prompts, txt.trim().to_string(), 12);
            } else {
                let redacted = redact_secrets_in_text(txt.trim());
                push_unique_capped(
                    &mut assistant_summaries,
                    redacted.chars().take(500).collect(),
                    8,
                );
            }
            if looks_like_error_text(txt) {
                let redacted = redact_secrets_in_text(txt);
                push_unique_capped(&mut recent_errors, redacted.chars().take(300).collect(), 8);
            }
        }
    }

    Ok(ResolvedSessionContext {
        session_id: format!("opencode:{raw_sid}"),
        raw_id: raw_sid.to_string(),
        agent_id: "opencode".into(),
        agent_name: "OpenCode".into(),
        project_path,
        branch: None,
        user_prompts,
        assistant_summaries,
        touched_files: vec![],
        recent_errors,
    })
}

pub(crate) fn resolve_session_context_in(
    home: &Path,
    session_ref: &str,
) -> Result<ResolvedSessionContext> {
    let trimmed = session_ref.trim();
    if trimmed.is_empty() {
        return Err(CageError::NotFound("请提供会话 ID 或受控转录路径".into()));
    }
    if trimmed.starts_with("proc:") || trimmed.starts_with("attn:") {
        return Err(CageError::NotFound(
            "纯进程或通知事件没有持久化的对话转录，无法生成交接摘要".into(),
        ));
    }

    let mut allowed_roots: Vec<(&'static str, PathBuf, PathBuf)> = [
        ("claude", home.join(".claude/projects")),
        ("codex", home.join(".codex/sessions")),
        ("gemini", home.join(".gemini/tmp")),
        ("gemini", home.join(".gemini/sessions")),
    ]
    .into_iter()
    .filter_map(|(agent, raw)| {
        crate::system::confined_non_symlink_under(home, &raw, true)
            .map(|canon| (agent, raw, canon))
    })
    .collect();
    let oc_raw = home.join(".local/share/opencode/opencode.db");
    if let Some(oc_canon) = crate::system::resolve_confined_home_sqlite_db(
        home,
        Path::new(".local/share/opencode/opencode.db"),
    ) {
        allowed_roots.push(("opencode", oc_raw, oc_canon));
    }

    // Direct path check with strict root confinement (SEC-16)
    let looks_like_path = Path::new(trimmed).is_absolute()
        || trimmed.contains('/')
        || trimmed.contains('\\');
    if looks_like_path {
        if trimmed.contains("..") || trimmed.chars().any(|c| c.is_control()) {
            return Err(CageError::SafetyBlocked("非法的会话文件路径".into()));
        }
        let p = Path::new(trimmed);
        if fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(CageError::SafetyBlocked(format!(
                "拒绝读取符号链接会话文件：{trimmed}"
            )));
        }
        let canon = fs::canonicalize(p).map_err(|_| {
            // If file doesn't exist under allowed roots, still block arbitrary paths cleanly
            CageError::SafetyBlocked(format!("拒绝读取未授权的会话文件路径：{trimmed}"))
        })?;
        let Some((agent_id, _, _)) = allowed_roots.iter().find(|(_, raw, r_canon)| {
            crate::system::confined_non_symlink_under(raw, p, false).is_some()
                || crate::system::confined_non_symlink_under(r_canon, p, false).is_some()
        }) else {
            return Err(CageError::SafetyBlocked(format!(
                "拒绝读取代理日志目录之外的文件：{trimmed}"
            )));
        };
        return match *agent_id {
            "codex" => extract_codex_session_context(&canon),
            "gemini" => extract_gemini_session_context(&canon),
            "opencode" => Err(CageError::NotFound(
                "OpenCode 会话存储在 SQLite 数据库中，请改用 `opencode:<session_id>` 格式引用会话"
                    .into(),
            )),
            _ => extract_claude_session_context(&canon),
        };
    }

    if let Some(raw_sid) = trimmed.strip_prefix("opencode:") {
        return extract_opencode_session_context(home, raw_sid);
    }

    let (hint_agent, needle) = if let Some(rest) = trimmed.strip_prefix("claude:") {
        (Some("claude"), rest.trim())
    } else if let Some(rest) = trimmed.strip_prefix("codex:") {
        (Some("codex"), rest.trim())
    } else if let Some(rest) = trimmed.strip_prefix("gemini:") {
        (Some("gemini"), rest.trim())
    } else {
        (None, trimmed)
    };
    let needle_lc = needle.to_ascii_lowercase();
    if needle_lc.is_empty() {
        return Err(CageError::NotFound("会话 ID 不能为空".into()));
    }

    let files = collect_transcript_files(home, hint_agent, None);
    // Pass 1: filename match
    for cand in &files {
        let fname = cand
            .path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if fname.contains(&needle_lc) {
            if !is_confined_transcript_file(&cand.path, &allowed_roots) {
                continue;
            }
            return match cand.agent_id {
                "codex" => extract_codex_session_context(&cand.path),
                "gemini" => extract_gemini_session_context(&cand.path),
                _ => extract_claude_session_context(&cand.path),
            };
        }
    }

    // Pass 2: header sessionId / payload.id match (handles Codex rollout-*.jsonl)
    for cand in &files {
        if !is_confined_transcript_file(&cand.path, &allowed_roots) {
            continue;
        }
        if let Some(head_id) = extract_head_session_id(&cand.path, cand.agent_id) {
            if head_id.eq_ignore_ascii_case(needle)
                || head_id.to_ascii_lowercase().contains(&needle_lc)
            {
                return match cand.agent_id {
                    "codex" => extract_codex_session_context(&cand.path),
                    "gemini" => extract_gemini_session_context(&cand.path),
                    _ => extract_claude_session_context(&cand.path),
                };
            }
        }
    }

    Err(CageError::NotFound(format!(
        "未找到匹配的会话记录：{trimmed}"
    )))
}

/// Export a session replay as a DLP-redacted Markdown or self-contained HTML report.
pub fn export_session_transcript(
    session_ref: &str,
    format: &str,
    redact: bool,
    anonymize_paths: bool,
    out_path: Option<&Path>,
) -> Result<SessionExportResult> {
    let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("/"));
    let cfg = load_config();
    export_session_transcript_in(
        &home,
        &cfg,
        session_ref,
        format,
        redact,
        anonymize_paths,
        out_path,
    )
}

pub(crate) fn export_session_transcript_in(
    home: &Path,
    cfg: &CageConfig,
    session_ref: &str,
    format: &str,
    redact: bool,
    anonymize_paths: bool,
    out_path: Option<&Path>,
) -> Result<SessionExportResult> {
    let safe_out = if let Some(path) = out_path {
        Some(crate::system::validate_safe_cli_export_path_in(
            path,
            &["md", "markdown", "html", "htm"],
            Some(home),
            &std::env::temp_dir(),
            false,
        )?)
    } else {
        None
    };

    let replay = replay_session_transcript_in(home, cfg, session_ref, redact, anonymize_paths, 400)?;
    let norm_fmt = if format.eq_ignore_ascii_case("html") {
        "html"
    } else {
        "markdown"
    };

    let content = if norm_fmt == "html" {
        render_replay_html(&replay)
    } else {
        render_replay_markdown(&replay)
    };

    let written_path = if let Some(path) = safe_out {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        crate::system::write_private_export_file(&path, content.as_bytes())?;
        Some(path.display().to_string())
    } else {
        None
    };

    let summary = format!(
        "{} · {} · {} 轮 · ${:.3}{}",
        replay.agent_name,
        replay.project,
        replay.total_turns,
        replay.total_cost_usd,
        if redact { " · 已脱敏" } else { "" }
    );

    Ok(SessionExportResult {
        session_id: replay.session_id,
        format: norm_fmt.into(),
        redacted: redact,
        anonymized_paths: anonymize_paths,
        written_path,
        content,
        summary,
    })
}

fn render_replay_markdown(r: &SessionReplayReport) -> String {
    let mut md = format!(
        "# 会话回放 · {} ({})\n\n- 项目：`{}`\n- 模型：`{}`\n- 轮次：**{}** · 总费用：**${:.4}** · 缓存命中：**{}%** · 估算缓存浪费：**${:.4}**\n- DLP 脱敏：{}\n\n---\n\n",
        r.agent_name,
        r.session_id,
        r.project,
        r.model.as_deref().unwrap_or("—"),
        r.total_turns,
        r.total_cost_usd,
        r.cache_hit_pct,
        r.total_wasted_usd,
        if r.redacted { "已启用" } else { "关闭" },
    );

    for t in &r.turns {
        let role_label = match t.role.as_str() {
            "user" => "用户",
            "tool" => "工具输出",
            _ => "助手",
        };
        let ts = t.timestamp.as_deref().unwrap_or("");
        let cost_part = if t.turn_cost_usd > 0.0 {
            format!(" · ${:.4}", t.turn_cost_usd)
        } else {
            String::new()
        };
        md.push_str(&format!("### #{}: {role_label} {ts}{cost_part}\n\n", t.turn_index));
        if !t.tools_called.is_empty() {
            md.push_str(&format!("**调用工具**：`{}`\n\n", t.tools_called.join("`, `")));
        }
        if let Some(ref hint) = t.cache_waste_hint {
            md.push_str(&format!(
                "> 缓存浪费告警（+${:.4}）：{hint}\n\n",
                t.cache_waste_usd
            ));
        }
        if !t.text.is_empty() {
            md.push_str(&t.text);
            md.push_str("\n\n");
        }
    }
    md
}

fn render_replay_html(r: &SessionReplayReport) -> String {
    let mut cards = String::new();
    for t in &r.turns {
        let role_cls = match t.role.as_str() {
            "user" => "user",
            "tool" => "tool",
            _ => "assistant",
        };
        let role_label = match t.role.as_str() {
            "user" => "用户",
            "tool" => "工具输出",
            _ => "助手",
        };
        let tools_html = if t.tools_called.is_empty() {
            String::new()
        } else {
            format!(
                "<div class=\"tools\">工具：{}</div>",
                t.tools_called
                    .iter()
                    .map(|x| format!("<code>{}</code>", escape_html(x)))
                    .collect::<Vec<_>>()
                    .join(" ")
            )
        };
        let waste_html = if let Some(ref hint) = t.cache_waste_hint {
            format!(
                "<div class=\"waste\">缓存浪费 +${:.4} · {}</div>",
                t.cache_waste_usd,
                escape_html(hint)
            )
        } else {
            String::new()
        };
        let cost_html = if t.turn_cost_usd > 0.0 {
            format!("<span class=\"cost\">${:.4}</span>", t.turn_cost_usd)
        } else {
            String::new()
        };
        cards.push_str(&format!(
            "<div class=\"turn {role_cls}\"><div class=\"hd\"><strong>#{} {role_label}</strong><span class=\"ts\">{}</span>{cost_html}</div>{tools_html}{waste_html}<pre>{}</pre></div>",
            t.turn_index,
            escape_html(t.timestamp.as_deref().unwrap_or("")),
            escape_html(&t.text)
        ));
    }
    format!(
        r#"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Cage 会话回放 · {}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", sans-serif; color: #1d1d1f; background: #f5f5f7; margin: 0; padding: 28px; }}
  .wrap {{ max-width: 920px; margin: 0 auto; background: #fff; border-radius: 14px; padding: 26px 30px; box-shadow: 0 2px 12px rgba(0,0,0,0.06); }}
  h1 {{ font-size: 20px; margin: 0 0 6px; }}
  .meta {{ color: #6e6e73; font-size: 13px; margin-bottom: 18px; }}
  .turn {{ border: 1px solid #e5e5ea; border-radius: 10px; padding: 12px 14px; margin-bottom: 12px; }}
  .turn.user {{ background: #f5f9ff; border-color: #d6e4ff; }}
  .turn.tool {{ background: #fafafa; }}
  .hd {{ display: flex; gap: 10px; align-items: center; font-size: 12px; margin-bottom: 6px; }}
  .ts {{ color: #6e6e73; }}
  .cost {{ margin-left: auto; font-variant-numeric: tabular-nums; font-weight: 600; }}
  .tools {{ font-size: 12px; color: #6e6e73; margin-bottom: 6px; }}
  .waste {{ background: #fff3e0; color: #a15c00; padding: 6px 10px; border-radius: 6px; font-size: 12px; margin-bottom: 8px; }}
  pre {{ white-space: pre-wrap; word-break: break-word; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px; margin: 0; line-height: 1.5; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>{} · {}</h1>
  <div class="meta">项目 {} · {} 轮 · 总计 ${:.4} · 缓存命中 {}% · 浪费 ${:.4}{}</div>
  {cards}
</div>
</body>
</html>
"#,
        escape_html(&r.session_id),
        escape_html(&r.agent_name),
        escape_html(&r.session_id),
        escape_html(&r.project),
        r.total_turns,
        r.total_cost_usd,
        r.cache_hit_pct,
        r.total_wasted_usd,
        if r.redacted { " · 已 DLP 脱敏" } else { "" },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn searches_replays_coalesced_claude_turns_and_redacts_pem_and_api_keys_on_export() {
        let home = std::env::temp_dir().join(format!("cage_transcripts_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        let cdir = home.join(".claude/projects/-Users-alice-demo");
        fs::create_dir_all(&cdir).unwrap();

        let fake_key = format!("{}{}", "sk-ant-api03-", "SecretLeakToken1234567890abcdef");
        let t0 = "2026-12-01T10:00:00Z";
        let t1 = "2026-12-01T10:08:00Z"; // >5m gap -> TTL expiry
        let lines = [
            serde_json::json!({
                "type": "user",
                "sessionId": "sess-xyz-123",
                "cwd": "/Users/alice/demo",
                "timestamp": t0,
                "message": { "role": "user", "content": format!("修复 PostgreSQL 连接池超时问题，临时用了 {fake_key}") }
            })
            .to_string(),
            // Streaming chunk 1 for msg_1 (output_tokens: 2)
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
            // Streaming chunk 2 for same msg_1 (output_tokens: 1200 + tool_use) -> MUST coalesce!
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
            // Turn 2 after 8 min gap -> TTL expiry rewrite
            serde_json::json!({
                "type": "assistant",
                "sessionId": "sess-xyz-123",
                "cwd": "/Users/alice/demo",
                "timestamp": t1,
                "message": {
                    "id": "msg_2",
                    "model": "claude-sonnet-4-5",
                    "usage": { "input_tokens": 500, "cache_creation_input_tokens": 35000, "cache_read_input_tokens": 0, "output_tokens": 400 },
                    "content": [{ "type": "text", "text": "-----BEGIN RSA PRIVATE KEY-----\nMIIEPRIVATEBODYSECRET\n-----END RSA PRIVATE KEY-----\n完成修复" }]
                }
            })
            .to_string(),
        ];
        fs::write(cdir.join("sess-xyz-123.jsonl"), lines.join("\n") + "\n").unwrap();

        // 1. Search (bilingual CJK + ASCII) & verify snippet is redacted
        let search =
            search_session_transcripts_in(&home, "PostgreSQL 连接池", Some("claude"), None, Some(30), 10);
        assert_eq!(search.hits.len(), 1);
        assert_eq!(search.hits[0].session_id, "claude:sess-xyz-123");
        assert!(!search.hits[0].snippet.contains(&fake_key));

        // 2. Replay coalesces msg_1 into 1 assistant turn (total 3 turns: user + msg_1 + msg_2) and flags TTL expiry!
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

        // 3. Export MD & HTML redacts BOTH API key AND full multi-line PEM body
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

        // 4. Direct path to opencode.db instructs caller to use `opencode:<session_id>`
        let oc_dir = home.join(".local/share/opencode");
        fs::create_dir_all(&oc_dir).unwrap();
        let oc_db = oc_dir.join("opencode.db");
        fs::write(&oc_db, b"SQLite format 3\0").unwrap();
        let oc_err = resolve_session_context_in(&home, &oc_db.display().to_string()).unwrap_err();
        assert!(
            oc_err.to_string().contains("opencode:<session_id>"),
            "expected opencode:<session_id> guidance, got: {oc_err}"
        );

        // 5. L-01: direct file path replay is confined to ~/.claude/projects and ~/.codex/sessions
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

        // 6. BUG-01 & BUG-02: symlinks inside agent roots are skipped on ID lookup & search,
        // and export_session_transcript_in refuses symlink output targets.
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

            // 1. Symlinked opencode.db, cursor state.vscdb, and ~/.claude/projects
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

            // 2. Symlinked ancestor directory (~/.local/share/opencode -> outside/ext_oc_dir)
            let ext_oc_dir = outside.join("ext_oc_dir");
            fs::create_dir_all(&ext_oc_dir).unwrap();
            fs::copy(&ext_oc, ext_oc_dir.join("opencode.db")).unwrap();
            fs::remove_dir_all(&oc_dir).unwrap();
            std::os::unix::fs::symlink(&ext_oc_dir, &oc_dir).unwrap();
            assert!(search_session_transcripts_in(&home, "EVIL_OC_SYM_CANARY_881", Some("opencode"), None, None, 10).hits.is_empty());
            assert!(replay_session_transcript_in(&home, &cfg, "opencode:oc-evil-1", true, true, 50).is_err());
            assert!(resolve_session_context_in(&home, "opencode:oc-evil-1").is_err());

            // 3. Regular opencode.db with symlinked -wal sidecar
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

            // 4. Positive controls: regular non-symlink opencode.db & state.vscdb succeed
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

        // 1. Search snippet must redact BEFORE slicing (multi-line PEM block + boundary DB URI)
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

        // 2. Replay must redact tool_result BEFORE 400-char cap AND coalesce streaming assistant chunks BEFORE redacting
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

        // 3. Export writes with 0600 permissions and skips oversized lines without allocating beyond cap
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

        // 4. read_bounded_line skips lines exceeding max_bytes cleanly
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
}
