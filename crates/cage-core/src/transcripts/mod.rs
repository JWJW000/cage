use crate::config::{load_config, CageConfig};
use crate::guard::redact_secrets_in_text;
use crate::sqlite::estimate_model_rates;
use crate::{CageError, Result};

pub(super) fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

pub(super) fn strip_injected_xml_blocks(raw: &str) -> String {
    if !raw.contains('<') {
        return raw.to_string();
    }
    let mut out = raw.to_string();
    for tag in [
        "system-reminder",
        "user-prompt-submit-hook",
        "environment_context",
        "INSTRUCTIONS",
        "available_skills",
        "claudeMd",
        "telemetry_context",
        "SYSTEM_MESSAGE",
        "ADDITIONAL_METADATA",
    ] {
        let tag_lc = tag.to_ascii_lowercase();
        let open_prefix = format!("<{tag_lc}");
        let close_tag = format!("</{tag_lc}>");
        let lower = out.to_ascii_lowercase();
        let bytes = lower.as_bytes();
        let mut open_stack: Vec<usize> = Vec::new();
        let mut ranges: Vec<(usize, usize)> = Vec::new();
        let mut pos = 0usize;

        while pos < lower.len() {
            let Some(rel_lt) = lower[pos..].find('<') else {
                break;
            };
            let lt = pos + rel_lt;
            if lower[lt..].starts_with(&close_tag) {
                let close_end = lt + close_tag.len();
                if let Some(open_start) = open_stack.pop() {
                    ranges.push((open_start, close_end));
                }
                pos = close_end;
                continue;
            }
            if lower[lt..].starts_with(&open_prefix) {
                let after_name = lt + open_prefix.len();
                let valid_open = bytes
                    .get(after_name)
                    .is_some_and(|&b| b == b'>' || b.is_ascii_whitespace() || b == b'/');
                if valid_open {
                    if let Some(rel_gt) = lower[after_name..].find('>') {
                        let open_end = after_name + rel_gt + 1;
                        if bytes.get(open_end.saturating_sub(2)) == Some(&b'/') {
                            ranges.push((lt, open_end));
                        } else {
                            open_stack.push(lt);
                        }
                        pos = open_end;
                        continue;
                    }
                    break;
                }
            }
            pos = lt + 1;
        }

        if ranges.is_empty() {
            continue;
        }
        ranges.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(ranges.len());
        for (s, e) in ranges {
            if let Some(last) = merged.last_mut() {
                if s <= last.1 {
                    if e > last.1 {
                        last.1 = e;
                    }
                    continue;
                }
            }
            merged.push((s, e));
        }

        let mut next = String::with_capacity(out.len());
        let mut cursor = 0usize;
        for (s, e) in merged {
            next.push_str(&out[cursor..s]);
            next.push(' ');
            cursor = e;
        }
        next.push_str(&out[cursor..]);
        out = next;
    }
    out
}
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};

pub(super) const MAX_TURN_TEXT_CHARS: usize = 3_500;
pub(super) const MAX_LINE_BYTES: usize = 2 * 1024 * 1024; // 2 MB cap against giant screenshot tool_result lines
pub(super) const MAX_GEMINI_JSON_BYTES: u64 = 16 * 1024 * 1024;

/// Read one newline-delimited line without allocating beyond `max_bytes`.
/// Returns `Ok(Some(true))` for a line within limit, `Ok(Some(false))` if skipped
/// because it exceeded `max_bytes`, or `Ok(None)` at EOF.
pub(crate) fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<Option<bool>> {
    buf.clear();
    let mut exceeded = false;
    let mut any_bytes = false;
    loop {
        let avail = match reader.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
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

pub(super) const MAX_TRANSCRIPT_STREAM_BYTES: u64 = 64 * 1024 * 1024;

pub(super) fn open_transcript_reader(path: &Path) -> Result<BufReader<std::io::Take<File>>> {
    let f = crate::system::open_regular_nofollow(path).ok_or_else(|| {
        CageError::SafetyBlocked(format!(
            "拒绝读取符号链接或非普通会话文件：{}",
            path.display()
        ))
    })?;
    Ok(BufReader::new(f.take(MAX_TRANSCRIPT_STREAM_BYTES)))
}

pub(super) fn read_file_to_string_bounded(path: &Path, max_bytes: u64) -> Result<String> {
    let f = crate::system::open_regular_nofollow(path).ok_or_else(|| {
        CageError::SafetyBlocked(format!(
            "拒绝读取符号链接或非普通会话文件：{}",
            path.display()
        ))
    })?;
    let meta = f.metadata()?;
    if meta.len() > max_bytes {
        return Err(CageError::SafetyBlocked(format!(
            "会话文件超过安全大小上限 ({} MB)：{}",
            max_bytes / (1024 * 1024),
            path.display()
        )));
    }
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
pub(super) struct CandidateTranscriptFile {
    agent_id: &'static str,
    agent_name: &'static str,
    path: PathBuf,
    mtime: DateTime<Utc>,
}

pub(super) fn anonymize_home_paths(text: &str) -> String {
    let mut out = text.to_string();
    if let Some(home) = dirs::home_dir() {
        let hs = home.display().to_string();
        if hs.len() > 2 {
            out = out.replace(&hs, "~");
        }
    }
    static RE_USER_PATH: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = RE_USER_PATH
        .get_or_init(|| regex::Regex::new(r"/(?:Users|home)/[A-Za-z0-9._-]+").unwrap());
    re.replace_all(&out, "~").into_owned()
}

fn trim_to_token_boundary(capped: &str) -> &str {
    match capped.rfind(|c: char| {
        c.is_whitespace() || matches!(c, '"' | '\'' | '{' | '}' | '[' | ']' | ',' | ';' | '<' | '>')
    }) {
        Some(idx) => &capped[..idx],
        None => "",
    }
}

pub(super) fn trim_capped_sql_tail(raw: &str, cap_chars: usize) -> &str {
    let Some((slice_end, _)) = raw.char_indices().nth(cap_chars) else {
        return raw;
    };
    trim_to_token_boundary(&raw[..slice_end])
}

pub(super) const OPENCODE_MSG_ROLE_EXPR: &str =
    "CASE WHEN json_valid(m.data) THEN json_extract(m.data, '$.role') ELSE NULL END";

pub(super) const OPENCODE_MSG_TEXT_EXPR: &str = "CASE \
    WHEN json_valid(m.data) AND json_extract(m.data, '$.text') IS NOT NULL \
        THEN CAST(json_extract(m.data, '$.text') AS TEXT) \
    WHEN json_valid(m.data) AND json_extract(m.data, '$.content') IS NOT NULL \
        THEN CAST(json_extract(m.data, '$.content') AS TEXT) \
    ELSE CAST(m.data AS TEXT) \
END";

pub(super) const OPENCODE_MSG_IS_ARRAY_EXPR: &str = "CASE \
    WHEN json_valid(m.data) AND json_extract(m.data, '$.text') IS NULL AND json_type(m.data, '$.content') = 'array' \
        THEN 1 \
    ELSE 0 \
END";

pub(super) fn extract_opencode_row_text(
    row: &Value,
    cap_chars: usize,
    trim_leading_partial: bool,
) -> String {
    let raw = trim_capped_sql_tail(
        row.get("content_text")
            .and_then(|v| v.as_str())
            .unwrap_or(""),
        cap_chars,
    );
    let raw = if trim_leading_partial {
        match raw.find(|c: char| c.is_whitespace()) {
            Some(idx) => raw[idx..].trim_start(),
            None => raw,
        }
    } else {
        raw
    };
    let is_array = row
        .get("content_is_array")
        .and_then(|v| v.as_i64())
        .unwrap_or(0)
        != 0;
    if is_array || raw.trim_start().starts_with('[') {
        if let Ok(Value::Array(items)) = serde_json::from_str::<Value>(raw) {
            let mut parts = Vec::new();
            for item in items {
                if let Some(s) = item.as_str() {
                    if !s.trim().is_empty() {
                        parts.push(s.to_string());
                    }
                } else if let Some(t) = item
                    .get("text")
                    .or_else(|| item.get("content"))
                    .and_then(|v| v.as_str())
                {
                    if !t.trim().is_empty() {
                        parts.push(t.to_string());
                    }
                }
            }
            if !parts.is_empty() {
                return parts.join("\n");
            }
        }
    }
    raw.to_string()
}

pub(super) fn truncate_utf8_bytes_safe(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    trim_to_token_boundary(&s[..end])
}

pub(super) fn find_matching_transcript_candidate<'a>(
    files: &'a [CandidateTranscriptFile],
    allowed_roots: &[(&'static str, PathBuf, PathBuf)],
    needle: &str,
) -> Option<&'a CandidateTranscriptFile> {
    let needle_lc = needle.to_ascii_lowercase();
    for cand in files {
        let stem = cand
            .path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if stem.eq_ignore_ascii_case(needle)
            && replay::is_confined_transcript_file(&cand.path, allowed_roots)
        {
            return Some(cand);
        }
    }
    for cand in files {
        let fname = cand
            .path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if fname.contains(&needle_lc)
            && replay::is_confined_transcript_file(&cand.path, allowed_roots)
        {
            return Some(cand);
        }
    }
    let mut first_substr_match: Option<&CandidateTranscriptFile> = None;
    for cand in files {
        if let Some(head_id) = context::extract_head_session_id(&cand.path, cand.agent_id) {
            if head_id.eq_ignore_ascii_case(needle) {
                if replay::is_confined_transcript_file(&cand.path, allowed_roots) {
                    return Some(cand);
                }
            } else if first_substr_match.is_none()
                && head_id.to_ascii_lowercase().contains(&needle_lc)
                && replay::is_confined_transcript_file(&cand.path, allowed_roots)
            {
                first_substr_match = Some(cand);
            }
        }
    }
    first_substr_match
}

pub(super) fn sanitize_turn_text(raw: &str, redact: bool, anonymize: bool, max_chars: usize) -> String {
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


pub(super) fn collect_transcript_files(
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
                    let Some(mt) = meta.modified().ok().map(DateTime::<Utc>::from) else {
                        continue;
                    };
                    if let Some(c) = cutoff {
                        if mt < c {
                            continue;
                        }
                    }
                    if !p.starts_with(&canon_root) {
                        continue;
                    }
                    files.push(CandidateTranscriptFile {
                        agent_id,
                        agent_name,
                        path: p,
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

pub(super) fn extract_claude_content_text_and_tools(content: &Value, redact: bool) -> (String, Vec<String>) {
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
                "image" => {}
                _ => {}
            }
        }
    }
    (parts.join("\n"), tools)
}



mod context;
mod export;
mod replay;
mod search;

#[cfg(test)]
mod tests;

pub(crate) use context::resolve_session_context_in;
pub use export::export_session_transcript;
pub(crate) use export::{dynamic_md_fence, sanitize_inline_md, sanitize_md_prose};
#[cfg(test)]
pub(crate) use export::export_session_transcript_in;
pub use replay::replay_session_transcript;
#[cfg(test)]
pub(crate) use replay::replay_session_transcript_in;
pub use search::{find_latest_session_id_for_project, search_session_transcripts};
#[cfg(test)]
pub(crate) use search::{
    find_latest_session_id_for_project_in, search_session_transcripts_in,
};
