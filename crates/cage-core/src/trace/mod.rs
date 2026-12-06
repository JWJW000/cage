use crate::{CageError, Result};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub(super) const KEEP_TRACE_LINES: usize = 1000;
pub(super) const TAIL_READ_THRESHOLD_BYTES: u64 = 1024 * 1024;
pub(super) const ROTATE_TRIGGER_BYTES: u64 = 2 * 1024 * 1024;
pub(super) const KEEP_BYTE_BUDGET: usize = 512 * 1024;
pub(super) const MAX_SUMMARY_READ_BYTES: u64 = 8 * 1024 * 1024;
pub(super) const MAX_TRACE_HOURS: u32 = 24 * 365 * 10;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolTraceEvent {
    pub timestamp: DateTime<Utc>,
    pub source: String, // "gateway" | "hook"
    pub agent: String,
    pub server: String,
    pub tool: String,
    pub status: String, // "ok" | "error" | "blocked"
    pub latency_ms: u64,
    pub response_tokens_est: usize,
    pub args_fingerprint: String,
    pub excerpt: String,
    #[serde(default)]
    pub cwd: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoopAlert {
    pub kind: String, // "repeated_failure" | "ping_pong_cycle"
    pub severity: String, // "critical" | "high" | "medium"
    pub server: String,
    pub tool: String,
    pub repeat_count: usize,
    pub window_secs: i64,
    pub detail: String,
    pub recommendation: String,
    #[serde(default)]
    pub args_fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secondary_server: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceServerStat {
    pub server: String,
    pub calls: usize,
    pub errors: usize,
    pub blocked: usize,
    pub avg_latency_ms: u64,
    pub total_response_tokens_est: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceBloatedTool {
    pub server: String,
    pub tool: String,
    pub calls: usize,
    pub max_tokens_est: usize,
    pub total_tokens_est: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolTraceReport {
    pub hours_window: u32,
    pub total_calls: usize,
    pub error_calls: usize,
    pub blocked_calls: usize,
    pub error_rate_pct: u8,
    pub avg_latency_ms: u64,
    pub total_response_tokens_est: usize,
    pub loop_alerts: Vec<LoopAlert>,
    pub top_servers: Vec<TraceServerStat>,
    pub top_bloated_tools: Vec<TraceBloatedTool>,
    pub recent_events: Vec<ToolTraceEvent>,
}

pub fn default_trace_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".config").join("cage").join("tool-trace.jsonl"))
}

pub fn fingerprint_text(raw: &str) -> String {
    // Fast deterministic 64-bit FNV-1a hex digest (never stores raw secret values)
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in raw.as_bytes() {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{hash:016x}")
}

pub(super) fn coalesce_split_quotes_for_dlp(raw: &str) -> String {
    raw.replace("\\r\\n", "\n")
        .replace("\\n", "\n")
        .replace("\\r", "\r")
        .replace("\\\"", "\"")
        .replace("''", "")
        .replace("\"\"", "")
        .replace("'\"", "")
        .replace("\"'", "")
        .replace("\\\n", "")
}

pub(super) fn sanitize_excerpt(raw: &str, max_chars: usize) -> String {
    let scan_cap = max_chars.saturating_mul(24).clamp(4096, 8192);
    let bounded = if raw.len() > scan_cap {
        let mut end = scan_cap;
        while end > 0 && !raw.is_char_boundary(end) {
            end -= 1;
        }
        &raw[..end]
    } else {
        raw
    };
    let coalesced = coalesce_split_quotes_for_dlp(bounded);
    let red_coalesced = crate::guard::redact_secrets_in_text(&coalesced);
    let red = crate::guard::redact_secrets_in_text(&coalesce_split_quotes_for_dlp(&red_coalesced));
    let collapsed = red.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out: String = collapsed.chars().take(max_chars).collect();
    if collapsed.chars().count() > max_chars || bounded.len() < raw.len() {
        out.push('…');
    }
    out
}

pub(super) fn sanitize_trace_event(ev: &ToolTraceEvent) -> ToolTraceEvent {
    let mut clean = ev.clone();
    clean.source = sanitize_excerpt(&clean.source, 32);
    clean.status = match clean.status.trim().to_ascii_lowercase().as_str() {
        "ok" => "ok".into(),
        "error" => "error".into(),
        "blocked" => "blocked".into(),
        "loop_blocked" => "loop_blocked".into(),
        "reset" => "reset".into(),
        _ => "error".into(),
    };
    clean.agent = sanitize_excerpt(&clean.agent, 48);
    clean.server = sanitize_excerpt(&clean.server, 64);
    clean.tool = sanitize_excerpt(&clean.tool, 80);
    clean.args_fingerprint = sanitize_excerpt(&clean.args_fingerprint, 64);
    clean.excerpt = sanitize_excerpt(&clean.excerpt, 120);
    clean.cwd = clean.cwd.map(|c| sanitize_excerpt(&c, 160));
    clean
}

mod detect;
mod hook;
mod store;

#[cfg(test)]
mod tests;

pub use detect::{
    active_loop_alert_for_pretool, active_loop_alert_for_pretool_at, detect_loop_alerts,
    summarize_tool_traces, summarize_tool_traces_at,
};
pub(crate) use detect::ping_pong_matches;
pub use hook::ingest_post_tool_hook;
pub(crate) use hook::{extract_hook_cwd, extract_hook_server_and_tool};
pub use store::{
    append_tool_trace, append_tool_trace_at, append_tool_trace_direct, read_tool_traces_at,
    record_loop_reset_marker, record_loop_reset_marker_at,
};
