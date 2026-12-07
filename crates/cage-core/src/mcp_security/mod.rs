use crate::audit::Severity;
use crate::mcp::{list_mcp_server_specs_in, McpServerSpec};
use crate::{CageError, Result};
use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{mpsc, OnceLock};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolRiskFinding {
    pub rule_id: String,
    pub severity: Severity,
    pub category: String, // "poisoning_tag" | "prompt_injection" | "exfiltration" | "unicode_stealth" | "base64_payload"
    pub detail: String,
    pub matched_snippet: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpToolInfo {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub description: String,
    pub input_schema_json: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations_json: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_schema_json: Option<String>,
    pub schema_sha256: String,
    pub risk_findings: Vec<ToolRiskFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum McpPinStatus {
    Unpinned,
    Pinned,
    Tampered {
        pinned_sha256: String,
        current_sha256: String,
    },
    PinStoreCorrupted {
        error: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpProbeResult {
    pub server_name: String,
    pub source: String,
    #[serde(default)]
    pub source_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_path: Option<String>,
    pub reachable: bool,
    pub transport: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instructions: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub instructions_risk_findings: Vec<ToolRiskFinding>,
    pub tools: Vec<McpToolInfo>,
    pub schema_bundle_sha256: String,
    pub pin_status: McpPinStatus,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolShadowingConflict {
    pub tool_name: String,
    pub servers: Vec<String>,
    pub severity: Severity,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpPoisoningFinding {
    pub server_name: String,
    pub source: String,
    pub tool_name: String,
    pub finding: ToolRiskFinding,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpSecurityReport {
    pub probes: Vec<McpProbeResult>,
    pub poisoning_findings: Vec<McpPoisoningFinding>,
    pub shadowing_conflicts: Vec<ToolShadowingConflict>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin_store_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PinnedToolSnapshot {
    pub description: String,
    pub input_schema_json: String,
    pub schema_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpPinRecord {
    pub source_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_path: Option<String>,
    pub server_name: String,
    pub schema_bundle_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instructions: Option<String>,
    pub tool_hashes: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tool_snapshots: BTreeMap<String, PinnedToolSnapshot>,
    pub pinned_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpPinToolDiff {
    pub tool_name: String,
    pub pinned_sha256: String,
    pub current_sha256: String,
    pub pinned_description: Option<String>,
    pub current_description: String,
    pub schema_changed: bool,
    pub new_risk_findings: Vec<ToolRiskFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpPinDiffReport {
    pub server_name: String,
    pub source_id: String,
    pub pin_status: McpPinStatus,
    pub pinned_at: Option<DateTime<Utc>>,
    pub pinned_sha256: Option<String>,
    pub current_sha256: String,
    pub reachable: bool,
    pub error: Option<String>,
    pub instructions_changed: bool,
    pub pinned_instructions: Option<String>,
    pub current_instructions: Option<String>,
    pub new_instructions_risk_findings: Vec<ToolRiskFinding>,
    pub added_tools: Vec<String>,
    pub removed_tools: Vec<String>,
    pub changed_tools: Vec<McpPinToolDiff>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct McpPinStore {
    pub version: u32,
    pub pins: BTreeMap<String, McpPinRecord>, // key: "{source_id}::{server_name}" or "{source_id}@{scope_path}::{server_name}"
}

pub fn default_pin_store_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".config").join("cage").join("mcp-pins.json"))
}

pub fn default_overhead_cache_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".config").join("cage").join("mcp-overhead-cache.json"))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeasuredMcpOverhead {
    pub tool_count: u32,
    pub measured_tokens: u32,
    pub measured_at: DateTime<Utc>,
}

/// CJK-aware token estimator accurate for both English/JSON tool schemas and Chinese instructions.
pub fn estimate_text_tokens(text: &str) -> u32 {
    if text.is_empty() {
        return 0;
    }
    let mut ascii_chars = 0usize;
    let mut non_ascii_chars = 0usize;
    for ch in text.chars() {
        if ch.is_ascii() {
            ascii_chars += 1;
        } else {
            non_ascii_chars += 1;
        }
    }
    let est = (ascii_chars as f64 / 3.8) + (non_ascii_chars as f64 * 1.5);
    (est.ceil() as u32).max(1)
}

/// Estimate exact prompt-schema token weight for a single probed MCP tool definition.
pub fn estimate_tool_tokens(tool: &McpToolInfo) -> u32 {
    let mut tok = 12u32; // JSON wrapper overhead per tool entry
    tok = tok.saturating_add(estimate_text_tokens(&tool.name));
    if let Some(title) = tool.title.as_deref() {
        tok = tok.saturating_add(estimate_text_tokens(title));
    }
    tok = tok.saturating_add(estimate_text_tokens(&tool.description));
    tok = tok.saturating_add(estimate_text_tokens(&tool.input_schema_json));
    if let Some(out_s) = tool.output_schema_json.as_deref() {
        tok = tok.saturating_add(estimate_text_tokens(out_s));
    }
    if let Some(ann) = tool.annotations_json.as_deref() {
        tok = tok.saturating_add(estimate_text_tokens(ann));
    }
    tok
}

/// Estimate total upfront prompt-schema tokens injected by a probed MCP server.
pub fn measure_probe_tokens(probe: &McpProbeResult) -> u32 {
    let instr = probe
        .instructions
        .as_deref()
        .map(estimate_text_tokens)
        .unwrap_or(0);
    let tools: u32 = probe.tools.iter().map(estimate_tool_tokens).sum();
    instr.saturating_add(tools)
}

static OVERHEAD_CACHE_LOCK: OnceLock<std::sync::Mutex<()>> = OnceLock::new();

pub fn load_measured_mcp_overhead_cache() -> HashMap<String, MeasuredMcpOverhead> {
    let Some(path) = default_overhead_cache_path() else {
        return HashMap::new();
    };
    load_measured_mcp_overhead_cache_at(&path)
}

pub(crate) fn load_measured_mcp_overhead_cache_at(
    path: &Path,
) -> HashMap<String, MeasuredMcpOverhead> {
    let Some(raw) = crate::system::read_file_capped_nofollow(path, 8 * 1024 * 1024) else {
        return HashMap::new();
    };
    serde_json::from_str::<HashMap<String, MeasuredMcpOverhead>>(&raw).unwrap_or_default()
}

pub(crate) fn save_measured_mcp_overhead_batch_at(
    path: &Path,
    entries: &[(String, String, u32, u32)],
) {
    if entries.is_empty() {
        return;
    }
    let _guard = OVERHEAD_CACHE_LOCK
        .get_or_init(|| std::sync::Mutex::new(()))
        .lock()
        .ok();
    let mut map = load_measured_mcp_overhead_cache_at(path);
    let now = Utc::now();
    for (source_id, server_name, tool_count, measured_tokens) in entries {
        let rec = MeasuredMcpOverhead {
            tool_count: *tool_count,
            measured_tokens: *measured_tokens,
            measured_at: now,
        };
        let scoped_key = format!(
            "{}::{}",
            source_id.to_ascii_lowercase(),
            server_name.to_ascii_lowercase()
        );
        map.insert(scoped_key, rec.clone());
        map.insert(server_name.to_ascii_lowercase(), rec);
    }
    if let Ok(body) = serde_json::to_string_pretty(&map) {
        let _ = crate::config::write_private_atomic_file(path, format!("{body}\n").as_bytes());
    }
}


pub(super) fn truncate_snippet(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}



mod hash;
mod pin;
mod poison;
mod probe;
mod probe_http;
mod probe_stdio;

#[cfg(test)]
mod tests;

pub(crate) use hash::compute_tool_schema_sha256_with_extra;
pub use hash::{
    canonical_json, canonical_json_string, compute_bundle_sha256,
    compute_bundle_sha256_with_instructions, compute_tool_schema_sha256,
    compute_tool_schema_sha256_full, sha256_hex,
};
pub use pin::{
    count_pinned_mcp_servers, diff_mcp_pin, diff_mcp_pin_in, diff_mcp_pin_with_options,
    load_pin_store_at, pin_mcp_server, pin_mcp_server_in, pin_mcp_server_with_options,
    pin_probe_result_at, try_load_pin_store_at, unpin_mcp_server, unpin_mcp_server_at,
    unpin_mcp_server_in, unpin_mcp_server_with_options, verify_mcp_pins, verify_mcp_pins_at,
};
pub(crate) use poison::{for_each_poison_window, scan_tool_poisoning_with_extra};
pub use poison::{
    detect_tool_shadowing, scan_markdown_poisoning, scan_text_poisoning, scan_tool_poisoning,
    scan_tool_poisoning_full,
};
pub use probe::{
    analyze_probe_results, probe_all_mcp_servers, probe_all_mcp_servers_in,
    probe_all_mcp_servers_with_options, probe_mcp_server, probe_mcp_server_with_timeout,
};
pub(crate) use probe_http::{curl_post_direct, extract_jsonrpc_response};
pub(crate) use probe_stdio::{
    expand_env_value, is_jsonrpc_response, is_jsonrpc_response_for_id, parse_tools_from_result,
};
