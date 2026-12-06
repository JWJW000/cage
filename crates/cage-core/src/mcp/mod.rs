mod discover;
mod manage;
mod register;
mod skills;

#[cfg(test)]
mod tests;

pub use discover::{
    claude_tool_search_enabled, enable_claude_tool_search, get_mcp_overview,
    get_mcp_overview_with_turns, list_mcp_server_specs, list_mcp_server_specs_in, list_mcp_servers,
};
pub(crate) use discover::recompute_mcp_overview_monthly_cost;
use discover::list_mcp_servers_in_opts;
pub use manage::{sync_mcp_servers, toggle_mcp_server, uninstall_mcp_server};
#[cfg(test)]
pub(crate) use manage::{toggle_mcp_at_path, uninstall_mcp_at_path};
pub(crate) use manage::{toggle_mcp_at_path_for_source_in, McpTarget};
pub use register::{
    get_cage_mcp_status, register_cage_mcp_multi, register_cage_mcp_server, CageMcpStatusOverview,
    CageMcpTargetStatus,
};
pub(crate) use register::{
    get_named_mcp_status_in, register_named_mcp_multi_in, register_named_mcp_server_in,
};
pub use skills::{discover_skills_and_rules, uninstall_skill_or_rule};
#[cfg(test)]
pub(crate) use skills::uninstall_skill_at_path;

use crate::{CageError, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagedMcpServer {
    pub source: String,
    pub source_id: String,
    pub config_path: String,
    pub name: String,
    pub transport: String,
    pub command_or_url: String,
    pub enabled: bool,
    pub risk_flags: Vec<String>,
    pub estimated_tokens: u32,
    pub tool_count_est: u32,
    pub health: String, // "online" | "offline" | "disabled" | "unknown"
    #[serde(default)]
    pub tokens_measured: bool,
    #[serde(default)]
    pub monthly_usd_est: f64,
    #[serde(default)]
    pub recent_calls_14d: Option<u32>,
    #[serde(default)]
    pub idle_bloat: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpServerSpec {
    pub source: String,
    pub source_id: String,
    pub config_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_path: Option<String>,
    pub name: String,
    pub transport: String, // "stdio" | "http" | "sse" | "http/sse"
    pub enabled: bool,
    pub command: Option<String>,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub url: Option<String>,
    pub headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillRuleItem {
    pub name: String,
    pub source: String,
    pub kind: String, // "skill" | "rule"
    pub path: String,
    pub size_bytes: u64,
    pub estimated_tokens: u32,
    pub summary: String,
    #[serde(default)]
    pub is_symlink: bool,
    #[serde(default)]
    pub symlink_target: Option<String>,
    #[serde(default)]
    pub uninstall_target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpUninstallResult {
    pub source: String,
    pub source_id: String,
    pub name: String,
    pub dry_run: bool,
    pub config_path: String,
    pub backup_path: Option<String>,
    pub removed_from: Vec<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillUninstallResult {
    pub name: String,
    pub kind: String,
    pub dry_run: bool,
    pub target_path: String,
    pub is_symlink: bool,
    pub symlink_target: Option<String>,
    pub size_bytes: u64,
    pub trash_path: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpOverview {
    pub servers: Vec<ManagedMcpServer>,
    pub enabled_count: usize,
    pub total_raw_tokens: u32,
    pub effective_tokens: u32,
    pub tool_search_enabled: bool,
    pub duplicate_browser_warning: bool,
    pub skills: Vec<SkillRuleItem>,
    #[serde(default)]
    pub measured_server_count: usize,
    #[serde(default)]
    pub monthly_overhead_usd: f64,
    #[serde(default)]
    pub idle_bloat_count: usize,
    #[serde(default)]
    pub pinned_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpActionResult {
    pub source: String,
    pub name: String,
    pub enabled: bool,
    pub dry_run: bool,
    pub config_path: String,
    pub backup_path: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpSyncResult {
    pub from: String,
    pub to: String,
    pub dry_run: bool,
    pub added: Vec<String>,
    pub skipped_existing: Vec<String>,
    pub target_path: String,
    pub backup_path: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone)]
pub(super) struct SourceSpec {
    pub(super) id: &'static str,
    pub(super) label: &'static str,
    pub(super) path: PathBuf,
    pub(super) is_toml: bool,
}

pub(super) fn default_sources() -> Vec<SourceSpec> {
    let home = match dirs::home_dir() {
        Some(h) => h,
        None => return vec![],
    };
    default_sources_in(&home)
}

pub(super) fn default_sources_in(home: &Path) -> Vec<SourceSpec> {
    let agy_config = home.join(".gemini").join("config").join("mcp_config.json");
    let agy_legacy = home.join(".gemini").join("antigravity").join("mcp_config.json");
    let agy_path = if agy_config.exists()
        || (!agy_legacy.exists() && home.join(".gemini").join("config").is_dir())
    {
        agy_config
    } else {
        agy_legacy
    };

    vec![
        SourceSpec {
            id: "claude",
            label: "Claude Code",
            path: home.join(".claude.json"),
            is_toml: false,
        },
        SourceSpec {
            id: "claude-desktop",
            label: "Claude Desktop",
            path: home
                .join("Library")
                .join("Application Support")
                .join("Claude")
                .join("claude_desktop_config.json"),
            is_toml: false,
        },
        SourceSpec {
            id: "codex",
            label: "Codex CLI",
            path: home.join(".codex").join("config.toml"),
            is_toml: true,
        },
        SourceSpec {
            id: "antigravity",
            label: "Antigravity",
            path: agy_path,
            is_toml: false,
        },
        SourceSpec {
            id: "opencode",
            label: "OpenCode",
            path: home.join(".config").join("opencode").join("opencode.json"),
            is_toml: false,
        },
        SourceSpec {
            id: "zcode",
            label: "ZCode",
            path: home.join(".zcode").join("cli").join("config.json"),
            is_toml: false,
        },
        SourceSpec {
            id: "pi",
            label: "Pi / Oh-My-Pi",
            path: home.join(".pi").join("agent").join("mcp.json"),
            is_toml: false,
        },
        SourceSpec {
            id: "copilot",
            label: "GitHub Copilot",
            path: home.join(".copilot").join("mcp-config.json"),
            is_toml: false,
        },
        SourceSpec {
            id: "cursor",
            label: "Cursor",
            path: home.join(".cursor").join("mcp.json"),
            is_toml: false,
        },
        SourceSpec {
            id: "gemini",
            label: "Gemini CLI",
            path: home.join(".gemini").join("settings.json"),
            is_toml: false,
        },
        SourceSpec {
            id: "windsurf",
            label: "Windsurf",
            path: home.join(".codeium").join("windsurf").join("mcp_config.json"),
            is_toml: false,
        },
        SourceSpec {
            id: "trae",
            label: "Trae",
            path: home.join(".trae").join("mcp.json"),
            is_toml: false,
        },
    ]
}

pub(crate) fn resolve_source_in(home: &Path, id: &str) -> Option<(String, String, PathBuf, bool)> {
    let lower = id.trim().to_ascii_lowercase();
    default_sources_in(home)
        .into_iter()
        .find(|s| s.id == lower || s.label.to_ascii_lowercase() == lower)
        .map(|s| (s.id.to_string(), s.label.to_string(), s.path, s.is_toml))
}

pub(super) fn resolve_source(id: &str) -> Result<SourceSpec> {
    let lower = id.trim().to_ascii_lowercase();
    default_sources()
        .into_iter()
        .find(|s| s.id == lower || s.label.to_ascii_lowercase() == lower)
        .ok_or_else(|| {
            CageError::NotFound(format!(
                "Unknown MCP source '{id}'. Expected one of: claude, codex, cursor, antigravity"
            ))
        })
}


pub(super) fn normalized_to_opencode_entry(val: &Value) -> Value {
    let Some(obj) = val.as_object() else {
        return val.clone();
    };
    if let Some(url) = obj
        .get("url")
        .or_else(|| obj.get("serverUrl"))
        .or_else(|| obj.get("httpUrl"))
        .or_else(|| obj.get("http_url"))
        .and_then(|v| v.as_str())
    {
        let mut out = serde_json::Map::new();
        out.insert("type".into(), Value::String("remote".into()));
        out.insert("url".into(), Value::String(url.to_string()));
        out.insert("enabled".into(), Value::Bool(true));
        if let Some(hdrs) = obj
            .get("headers")
            .or_else(|| obj.get("http_headers"))
            .and_then(|v| v.as_object())
        {
            if !hdrs.is_empty() {
                out.insert("headers".into(), Value::Object(hdrs.clone()));
            }
        }
        return Value::Object(out);
    }
    let mut cmd_arr: Vec<Value> = Vec::new();
    if let Some(cmd) = obj.get("command").and_then(|v| v.as_str()) {
        cmd_arr.push(Value::String(cmd.to_string()));
    } else if let Some(arr) = obj.get("command").and_then(|v| v.as_array()) {
        cmd_arr.extend(arr.iter().cloned());
    }
    if let Some(args) = obj.get("args").and_then(|v| v.as_array()) {
        cmd_arr.extend(args.iter().cloned());
    }
    let mut out = serde_json::Map::new();
    out.insert("type".into(), Value::String("local".into()));
    out.insert("command".into(), Value::Array(cmd_arr));
    out.insert("enabled".into(), Value::Bool(true));
    if let Some(env) = obj.get("env").and_then(|v| v.as_object()) {
        if !env.is_empty() {
            out.insert("environment".into(), Value::Object(env.clone()));
        }
    }
    Value::Object(out)
}

pub(super) fn opencode_entry_to_normalized(cfg: &Value) -> Value {
    let Some(obj) = cfg.as_object() else {
        return cfg.clone();
    };
    if let Some(url) = obj.get("url").and_then(|v| v.as_str()) {
        let mut out = serde_json::Map::new();
        out.insert("url".into(), Value::String(url.to_string()));
        if let Some(hdrs) = obj.get("headers").and_then(|v| v.as_object()) {
            if !hdrs.is_empty() {
                out.insert("headers".into(), Value::Object(hdrs.clone()));
            }
        }
        return Value::Object(out);
    }
    if let Some(arr) = obj.get("command").and_then(|v| v.as_array()) {
        let strs: Vec<String> = arr
            .iter()
            .filter_map(|x| x.as_str().map(|s| s.to_string()))
            .collect();
        if let Some((cmd, rest)) = strs.split_first() {
            let mut out = serde_json::Map::new();
            out.insert("command".into(), Value::String(cmd.clone()));
            out.insert(
                "args".into(),
                Value::Array(rest.iter().map(|s| Value::String(s.clone())).collect()),
            );
            if let Some(env) = obj
                .get("environment")
                .or_else(|| obj.get("env"))
                .and_then(|v| v.as_object())
            {
                if !env.is_empty() {
                    out.insert("env".into(), Value::Object(env.clone()));
                }
            }
            return Value::Object(out);
        }
    }
    cfg.clone()
}

pub(super) fn is_json_mcp_entry_enabled(cfg: &Value) -> bool {
    cfg.get("enabled").and_then(|v| v.as_bool()) != Some(false)
        && cfg.get("disabled").and_then(|v| v.as_bool()) != Some(true)
}

pub(super) fn is_toml_mcp_entry_enabled(cfg: &toml::Value) -> bool {
    cfg.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true)
        && cfg.get("disabled").and_then(|v| v.as_bool()) != Some(true)
}

pub(super) fn read_regular_config_nofollow(path: &Path) -> Result<String> {
    crate::system::verify_no_symlink_ancestors(path)?;
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(CageError::SafetyBlocked(format!(
            "拒绝读取符号链接或非普通配置文件：{}",
            path.display()
        )));
    }
    crate::system::read_file_capped_nofollow(path, 8 * 1024 * 1024).ok_or_else(|| {
        CageError::SafetyBlocked(format!(
            "配置文件不可读、为符号链接或超出 8 MiB 安全上限：{}",
            path.display()
        ))
    })
}

pub(super) fn validate_writable_config_path(path: &Path, create_parents: bool) -> Result<()> {
    if create_parents {
        crate::system::ensure_non_symlink_parent_dirs(path)?;
    } else {
        crate::system::verify_no_symlink_ancestors(path)?;
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(CageError::SafetyBlocked(format!(
                "拒绝覆盖符号链接或非普通配置文件：{}",
                path.display()
            )));
        }
    }
    Ok(())
}

fn codex_entry_to_normalized_json(cfg: &toml::Value) -> Option<Value> {
    let jv = serde_json::to_value(cfg).ok()?;
    let obj = jv.as_object()?;
    let mut out = serde_json::Map::new();
    for (k, v) in obj {
        match k.as_str() {
            "enabled" | "disabled" => continue,
            "http_url" => {
                if !obj.contains_key("url") {
                    out.insert("url".into(), v.clone());
                }
            }
            "http_headers" => {
                if !obj.contains_key("headers") {
                    out.insert("headers".into(), v.clone());
                }
            }
            _ => {
                out.insert(k.clone(), v.clone());
            }
        }
    }
    Some(Value::Object(out))
}

pub(super) fn extract_normalized_entries(spec: &SourceSpec) -> Result<Vec<(String, Value)>> {
    let mut list = Vec::new();
    let text = read_regular_config_nofollow(&spec.path)?;
    if spec.is_toml {
        let doc: toml::Value = text
            .parse()
            .map_err(|e| CageError::Command(format!("Invalid source TOML: {e}")))?;
        if let Some(tbl) = doc.get("mcp_servers").and_then(|v| v.as_table()) {
            for (name, cfg) in tbl {
                if !is_toml_mcp_entry_enabled(cfg) {
                    continue;
                }
                if let Some(jv) = codex_entry_to_normalized_json(cfg) {
                    list.push((name.clone(), jv));
                }
            }
        }
    } else {
        let doc: Value = serde_json::from_str(&text)?;
        if spec.id == "opencode" {
            if let Some(map) = doc.get("mcp").and_then(|v| v.as_object()) {
                for (name, cfg) in map {
                    if !is_json_mcp_entry_enabled(cfg) {
                        continue;
                    }
                    list.push((name.clone(), opencode_entry_to_normalized(cfg)));
                }
            }
        } else if spec.id == "zcode" {
            if let Some(map) = doc
                .get("mcp")
                .and_then(|m| m.get("servers"))
                .and_then(|v| v.as_object())
            {
                for (name, cfg) in map {
                    if !is_json_mcp_entry_enabled(cfg) {
                        continue;
                    }
                    list.push((name.clone(), cfg.clone()));
                }
            }
        } else if let Some(map) = doc.get("mcpServers").and_then(|v| v.as_object()) {
            for (name, cfg) in map {
                if !is_json_mcp_entry_enabled(cfg) {
                    continue;
                }
                list.push((name.clone(), cfg.clone()));
            }
        }
    }
    Ok(list)
}

pub(super) fn atomic_write_text(path: &Path, content: &str) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(CageError::SafetyBlocked(format!(
                "拒绝覆盖符号链接形态的配置文件：{}",
                path.display()
            )));
        }
    }
    crate::config::write_private_atomic_file(path, content.as_bytes())
}

fn strip_toml_inline_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            match ch {
                '\\' => escaped = true,
                '"' => in_double = false,
                _ => {}
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '#' => return line[..idx].trim_end(),
            _ => {}
        }
    }
    line.trim_end()
}

fn format_toml_key(key: &str) -> String {
    if !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        key.to_string()
    } else {
        toml::Value::String(key.to_string()).to_string()
    }
}

fn toml_key_segment_matches(seg: &str, server_name: &str) -> bool {
    let trimmed = seg.trim();
    if trimmed == server_name {
        return true;
    }
    if let Ok(toml::Value::Table(tbl)) = format!("k = {trimmed}").parse::<toml::Value>() {
        if let Some(toml::Value::String(decoded)) = tbl.get("k") {
            return decoded == server_name;
        }
    }
    false
}

fn parse_toml_header_inner(line: &str) -> Option<&str> {
    let code = strip_toml_inline_comment(line).trim();
    if code.starts_with("[[") && code.ends_with("]]") && code.len() > 4 {
        Some(code[2..code.len() - 2].trim())
    } else if code.starts_with('[') && code.ends_with(']') && code.len() > 2 {
        Some(code[1..code.len() - 1].trim())
    } else {
        None
    }
}

fn consume_toml_line_and_was_top_level(line: &str, in_ml_delim: &mut Option<&'static str>, bracket_depth: &mut usize) -> bool {
    let started_top_level = in_ml_delim.is_none() && *bracket_depth == 0;
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut in_double = false;
    let mut in_single = false;
    while i < bytes.len() {
        if let Some(delim) = *in_ml_delim {
            let db = delim.as_bytes();
            if delim == "\"\"\"" && bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if i + 3 <= bytes.len() && &bytes[i..i + 3] == db {
                *in_ml_delim = None;
                i += 3;
                continue;
            }
            i += 1;
            continue;
        }
        if in_double {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_single {
            if bytes[i] == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'#' {
            break;
        }
        if i + 3 <= bytes.len() && &bytes[i..i + 3] == b"\"\"\"" {
            *in_ml_delim = Some("\"\"\"");
            i += 3;
            continue;
        }
        if i + 3 <= bytes.len() && &bytes[i..i + 3] == b"'''" {
            *in_ml_delim = Some("'''");
            i += 3;
            continue;
        }
        match bytes[i] {
            b'"' => in_double = true,
            b'\'' => in_single = true,
            b'[' => *bracket_depth += 1,
            b']' => *bracket_depth = bracket_depth.saturating_sub(1),
            _ => {}
        }
        i += 1;
    }
    started_top_level
}

fn strip_toml_mcp_servers_prefix(inner: &str) -> Option<&str> {
    let trimmed = inner.trim();
    if let Some(rest) = trimmed.strip_prefix("mcp_servers") {
        let rest = rest.trim_start();
        return rest.strip_prefix('.').map(str::trim_start);
    }
    if let Some(quoted_end) = if let Some(inner_d) = trimmed.strip_prefix('"') {
        let mut esc = false;
        inner_d.char_indices().find_map(|(i, c)| {
            if esc {
                esc = false;
                None
            } else if c == '\\' {
                esc = true;
                None
            } else if c == '"' {
                Some(i + 2)
            } else {
                None
            }
        })
    } else if let Some(inner_s) = trimmed.strip_prefix('\'') {
        inner_s.find('\'').map(|i| i + 2)
    } else {
        None
    } {
        let head = &trimmed[..quoted_end];
        let tail = trimmed[quoted_end..].trim_start();
        if toml_key_segment_matches(head, "mcp_servers") {
            return tail.strip_prefix('.').map(str::trim_start);
        }
    }
    None
}

pub(super) fn toml_section_matches_mcp(header_line: &str, server_name: &str) -> bool {
    let Some(inner) = parse_toml_header_inner(header_line) else {
        return false;
    };
    let Some(rest) = strip_toml_mcp_servers_prefix(inner) else {
        return false;
    };
    let rest = rest.trim();
    if toml_key_segment_matches(rest, server_name) {
        return true;
    }
    if let Some(quoted_end) = if let Some(inner_d) = rest.strip_prefix('"') {
        let mut esc = false;
        inner_d.char_indices().find_map(|(i, c)| {
            if esc {
                esc = false;
                None
            } else if c == '\\' {
                esc = true;
                None
            } else if c == '"' {
                Some(i + 2)
            } else {
                None
            }
        })
    } else if let Some(inner_s) = rest.strip_prefix('\'') {
        inner_s.find('\'').map(|i| i + 2)
    } else {
        None
    } {
        let head = &rest[..quoted_end];
        let tail = rest[quoted_end..].trim_start();
        return tail.starts_with('.') && toml_key_segment_matches(head, server_name);
    }
    if let Some((head, _)) = rest.split_once('.') {
        return toml_key_segment_matches(head, server_name);
    }
    false
}

fn toml_header_is_exact_mcp_server(header_line: &str, server_name: &str) -> bool {
    let Some(inner) = parse_toml_header_inner(header_line) else {
        return false;
    };
    strip_toml_mcp_servers_prefix(inner)
        .is_some_and(|rest| toml_key_segment_matches(rest, server_name))
}

pub(super) fn set_toml_mcp_enabled_preserving_comments(text: &str, name: &str, enable: bool) -> String {
    let mut lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();
    let mut in_ml_delim: Option<&'static str> = None;
    let mut bracket_depth = 0usize;
    let mut hdr_idx_opt: Option<usize> = None;
    for (idx, line) in lines.iter().enumerate() {
        let top = consume_toml_line_and_was_top_level(line, &mut in_ml_delim, &mut bracket_depth);
        if top && toml_header_is_exact_mcp_server(line, name) {
            hdr_idx_opt = Some(idx);
            break;
        }
    }
    if let Some(hdr_idx) = hdr_idx_opt {
        let mut insert_at = hdr_idx + 1;
        let mut replaced = false;
        let mut drop_disabled_indices: Vec<usize> = Vec::new();
        let mut ml: Option<&'static str> = None;
        let mut bd = 0usize;
        for (i, line) in lines.iter_mut().enumerate().skip(hdr_idx + 1) {
            let top = consume_toml_line_and_was_top_level(line, &mut ml, &mut bd);
            if !top {
                insert_at = i + 1;
                continue;
            }
            let code = strip_toml_inline_comment(line).trim();
            if code.starts_with('[') && parse_toml_header_inner(line).is_some() {
                insert_at = i;
                break;
            }
            if let Some((k, _)) = code.split_once('=') {
                let key = k.trim();
                if key == "enabled" || key == "\"enabled\"" || key == "'enabled'" {
                    *line = format!("enabled = {enable}");
                    replaced = true;
                } else if enable
                    && (key == "disabled" || key == "\"disabled\"" || key == "'disabled'")
                {
                    drop_disabled_indices.push(i);
                }
            }
            insert_at = i + 1;
        }
        if !replaced {
            lines.insert(insert_at, format!("enabled = {enable}"));
        }
        for idx in drop_disabled_indices.into_iter().rev() {
            lines.remove(idx);
        }
        let candidate = format!("{}\n", lines.join("\n"));
        if let Ok(parsed) = candidate.parse::<toml::Value>() {
            let semantic_ok = parsed
                .get("mcp_servers")
                .and_then(|v| v.as_table())
                .and_then(|t| t.get(name))
                .is_some_and(|srv| is_toml_mcp_entry_enabled(srv) == enable);
            if semantic_ok {
                return candidate;
            }
        }
    }
    if let Ok(mut doc) = text.parse::<toml::Value>() {
        if let Some(srv) = doc
            .get_mut("mcp_servers")
            .and_then(|v| v.as_table_mut())
            .and_then(|t| t.get_mut(name))
            .and_then(|v| v.as_table_mut())
        {
            srv.insert("enabled".into(), toml::Value::Boolean(enable));
            if enable {
                srv.remove("disabled");
            }
            if let Ok(rendered) = toml::to_string_pretty(&doc) {
                return rendered;
            }
        }
    }
    text.to_string()
}

pub(super) fn remove_toml_mcp_section_preserving_comments(text: &str, name: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    let mut skipping = false;
    let mut removed_any = false;
    let mut in_ml_delim: Option<&'static str> = None;
    let mut bracket_depth = 0usize;
    for line in text.lines() {
        let top = consume_toml_line_and_was_top_level(line, &mut in_ml_delim, &mut bracket_depth);
        if top && parse_toml_header_inner(line).is_some() {
            if toml_section_matches_mcp(line, name) {
                skipping = true;
                removed_any = true;
                continue;
            } else {
                skipping = false;
            }
        }
        if !skipping {
            out.push(line);
        }
    }
    if removed_any {
        let candidate = if out.is_empty() {
            String::new()
        } else {
            format!("{}\n", out.join("\n").trim_end())
        };
        if let Ok(parsed) = candidate.parse::<toml::Value>() {
            let still_present = parsed
                .get("mcp_servers")
                .and_then(|v| v.as_table())
                .is_some_and(|t| t.contains_key(name));
            if !still_present {
                return candidate;
            }
        }
    }
    if let Ok(mut doc) = text.parse::<toml::Value>() {
        if let Some(tbl) = doc.get_mut("mcp_servers").and_then(|v| v.as_table_mut()) {
            if tbl.remove(name).is_some() {
                if let Ok(rendered) = toml::to_string_pretty(&doc) {
                    return rendered;
                }
            }
        }
    }
    text.to_string()
}

pub(super) fn append_toml_mcp_section_preserving_comments(
    text: &str,
    name: &str,
    command: &str,
    args: &[&str],
) -> String {
    let mut out = text.trim_end().to_string();
    if !out.is_empty() {
        out.push_str("\n\n");
    }
    let key = format_toml_key(name);
    let cmd_toml = toml::Value::String(command.to_string()).to_string();
    let args_toml: Vec<String> = args
        .iter()
        .map(|a| toml::Value::String((*a).to_string()).to_string())
        .collect();
    out.push_str(&format!(
        "[mcp_servers.{key}]\ncommand = {cmd_toml}\nargs = [{}]\nenabled = true\n",
        args_toml.join(", ")
    ));
    out
}


pub(super) fn json_server_to_toml(val: &Value) -> Option<toml::Value> {
    let obj = val.as_object()?;
    let mut tbl = toml::map::Map::new();
    if let Some(cmd) = obj.get("command").and_then(|v| v.as_str()) {
        tbl.insert("command".into(), toml::Value::String(cmd.to_string()));
    }
    if let Some(args) = obj.get("args").and_then(|v| v.as_array()) {
        let arr: Vec<toml::Value> = args
            .iter()
            .filter_map(|x| x.as_str().map(|s| toml::Value::String(s.to_string())))
            .collect();
        tbl.insert("args".into(), toml::Value::Array(arr));
    }
    if let Some(url) = obj
        .get("url")
        .or_else(|| obj.get("serverUrl"))
        .or_else(|| obj.get("httpUrl"))
        .or_else(|| obj.get("http_url"))
        .and_then(|v| v.as_str())
    {
        tbl.insert("url".into(), toml::Value::String(url.to_string()));
    }
    if let Some(env_obj) = obj.get("env").and_then(|v| v.as_object()) {
        let mut env_tbl = toml::map::Map::new();
        for (k, v) in env_obj {
            let str_val = match v {
                Value::String(s) => Some(s.clone()),
                Value::Number(n) => Some(n.to_string()),
                Value::Bool(b) => Some(b.to_string()),
                _ => None,
            };
            if let Some(s) = str_val {
                env_tbl.insert(k.clone(), toml::Value::String(s));
            }
        }
        if !env_tbl.is_empty() {
            tbl.insert("env".into(), toml::Value::Table(env_tbl));
        }
    }
    if let Some(hdr_obj) = obj
        .get("headers")
        .or_else(|| obj.get("http_headers"))
        .and_then(|v| v.as_object())
    {
        let mut hdr_tbl = toml::map::Map::new();
        for (k, v) in hdr_obj {
            let str_val = match v {
                Value::String(s) => Some(s.clone()),
                Value::Number(n) => Some(n.to_string()),
                Value::Bool(b) => Some(b.to_string()),
                _ => None,
            };
            if let Some(s) = str_val {
                hdr_tbl.insert(k.clone(), toml::Value::String(s));
            }
        }
        if !hdr_tbl.is_empty() {
            tbl.insert("http_headers".into(), toml::Value::Table(hdr_tbl));
        }
    }
    if tbl.is_empty() {
        None
    } else {
        Some(toml::Value::Table(tbl))
    }
}

pub(super) fn append_toml_mcp_table_preserving_comments(
    text: &str,
    name: &str,
    tval: &toml::Value,
) -> Option<String> {
    let mut wrapper_mcp = toml::map::Map::new();
    wrapper_mcp.insert(name.to_string(), tval.clone());
    let mut wrapper_root = toml::map::Map::new();
    wrapper_root.insert("mcp_servers".to_string(), toml::Value::Table(wrapper_mcp));
    let section = toml::to_string_pretty(&toml::Value::Table(wrapper_root)).ok()?;
    let mut out = text.trim_end().to_string();
    if !out.is_empty() {
        out.push_str("\n\n");
    }
    out.push_str(section.trim_end());
    out.push('\n');
    if out.parse::<toml::Value>().is_ok() {
        Some(out)
    } else {
        None
    }
}

pub(super) fn create_backup_in(path: &Path, home_opt: Option<&Path>) -> Result<String> {
    let raw = read_regular_config_nofollow(path)?.into_bytes();
    static BACKUP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let seq = BACKUP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let stamp = Utc::now().format("%Y%m%d%H%M%S%3f");
    let fname = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "config".into());
    let parent_tag: String = path
        .parent()
        .and_then(|p| p.file_name())
        .map(|s| {
            s.to_string_lossy()
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
                .take(24)
                .collect()
        })
        .unwrap_or_default();
    let base_name = if parent_tag.is_empty() {
        fname.clone()
    } else {
        format!("{parent_tag}_{fname}")
    };
    if let Some(home) = home_opt {
        let cfg_dir = home.join(".config");
        let cage_dir = cfg_dir.join("cage");
        let bak_dir = cage_dir.join("backups");
        let dir_safe = [&cfg_dir, &cage_dir, &bak_dir].iter().all(|d| {
            fs::symlink_metadata(d)
                .map(|m| !m.file_type().is_symlink() && m.is_dir())
                .unwrap_or(true)
        });
        if dir_safe && fs::create_dir_all(&bak_dir).is_ok() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&cage_dir, fs::Permissions::from_mode(0o700));
                let _ = fs::set_permissions(&bak_dir, fs::Permissions::from_mode(0o700));
            }
            let bak = bak_dir.join(format!("{base_name}.{stamp}.{seq}.bak"));
            crate::config::write_private_atomic_file(&bak, &raw)?;
            return Ok(bak.display().to_string());
        }
    }
    let bak = path.with_file_name(format!("{fname}.cage-bak-{stamp}-{seq}"));
    crate::config::write_private_atomic_file(&bak, &raw)?;
    Ok(bak.display().to_string())
}

pub(super) fn read_text_bounded_regular(path: &Path, max_bytes: u64) -> String {
    use std::io::Read;
    let Ok(meta) = fs::metadata(path) else {
        return String::new();
    };
    if !meta.is_file() || meta.len() > max_bytes {
        return String::new();
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NONBLOCK);
    }
    let Ok(f) = opts.open(path) else {
        return String::new();
    };
    let Ok(fmeta) = f.metadata() else {
        return String::new();
    };
    if !fmeta.is_file() || fmeta.len() > max_bytes {
        return String::new();
    }
    let mut out = String::new();
    if f.take(max_bytes + 1).read_to_string(&mut out).is_ok() && out.len() as u64 <= max_bytes {
        out
    } else {
        String::new()
    }
}

/// Strip trailing `/` and `.` segments so `symlink_metadata(lstat)` inspects the link itself
/// instead of following a symlinked directory.
pub(super) fn normalize_no_trailing_slash(path: &Path) -> PathBuf {
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) if !parent.as_os_str().is_empty() => parent.join(name),
        (_, Some(name)) => PathBuf::from(name),
        _ => path.to_path_buf(),
    }
}

pub(crate) fn path_size_bytes(path: &Path) -> u64 {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return 0,
    };
    if meta.file_type().is_symlink() || meta.is_file() {
        return meta.len();
    }
    let mut total = 0u64;
    for entry in walkdir::WalkDir::new(path).follow_links(false).into_iter().flatten() {
        if let Ok(m) = entry.metadata() {
            if m.is_file() {
                total = total.saturating_add(m.len());
            }
        }
    }
    total
}

pub(crate) fn move_to_cage_trash(path: &Path, home: &Path, category: &str) -> Result<PathBuf> {
    let clean_path = normalize_no_trailing_slash(path);
    let path = clean_path.as_path();
    let meta = fs::symlink_metadata(path).map_err(|e| {
        CageError::NotFound(format!("无法访问待移入回收站的目标 {}: {e}", path.display()))
    })?;
    if meta.file_type().is_symlink() {
        return Err(CageError::SafetyBlocked(
            "内部安全检查：软链接应直接解除链接，不应移动目标本体".into(),
        ));
    }

    let cfg_dir = home.join(".config");
    let cage_dir = cfg_dir.join("cage");
    let trash_root = cage_dir.join("trash");
    let trash_dir = trash_root.join(category);
    for dir in [&cfg_dir, &cage_dir, &trash_root, &trash_dir] {
        if let Ok(m) = fs::symlink_metadata(dir) {
            if m.file_type().is_symlink() {
                return Err(CageError::SafetyBlocked(format!(
                    "安全拦截：回收站目录为符号链接 {}",
                    dir.display()
                )));
            }
        }
    }
    fs::create_dir_all(&trash_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for dir in [&cage_dir, &trash_root, &trash_dir] {
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        }
    }

    let raw_name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "item".into());
    let safe_name: String = raw_name
        .chars()
        .map(|c| if c == '/' || c == '\0' { '_' } else { c })
        .collect();
    let stamp = Utc::now().format("%Y%m%d%H%M%S");
    let mut dest = trash_dir.join(format!("{stamp}-{safe_name}"));
    let mut seq = 1u32;
    while fs::symlink_metadata(&dest).is_ok() {
        dest = trash_dir.join(format!("{stamp}-{seq}-{safe_name}"));
        seq += 1;
    }

    match fs::rename(path, &dest) {
        Ok(()) => return Ok(dest),
        Err(err) => {
            #[cfg(unix)]
            let is_exdev = err.raw_os_error() == Some(libc::EXDEV);
            #[cfg(not(unix))]
            let is_exdev = false;
            if !is_exdev {
                return Err(CageError::Command(format!(
                    "无法将 {} 移入回收站：{err}",
                    path.display()
                )));
            }
        }
    }

    if meta.is_dir() {
        #[cfg(target_os = "macos")]
        let status = Command::new("/usr/bin/ditto")
            .arg("--")
            .arg(path)
            .arg(&dest)
            .status()
            .map_err(|e| CageError::Command(format!("调用 ditto 迁移失败: {e}")))?;
        #[cfg(not(target_os = "macos"))]
        let status = Command::new("cp")
            .args(["-a", "--"])
            .arg(path)
            .arg(&dest)
            .status()
            .map_err(|e| CageError::Command(format!("调用 cp 迁移失败: {e}")))?;
        if !status.success() || fs::symlink_metadata(&dest).is_err() {
            return Err(CageError::Command(format!(
                "无法将 {} 备份迁移到回收站 · 权限不足或文件被占用",
                path.display()
            )));
        }
        fs::remove_dir_all(path)?;
    } else {
        let mut src = crate::system::open_regular_nofollow(path).ok_or_else(|| {
            CageError::SafetyBlocked(format!(
                "安全拦截：待移入回收站的源文件不是普通文件或为符号链接 {}",
                path.display()
            ))
        })?;
        let mut dst_opts = fs::OpenOptions::new();
        dst_opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            dst_opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut dst = dst_opts.open(&dest)?;
        std::io::copy(&mut src, &mut dst)?;
        dst.sync_all()?;
        fs::remove_file(path)?;
    }
    Ok(dest)
}

