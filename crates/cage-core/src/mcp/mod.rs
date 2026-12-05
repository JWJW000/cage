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
pub(crate) use discover::list_mcp_servers_in;
pub use manage::{sync_mcp_servers, toggle_mcp_server, uninstall_mcp_server};
#[cfg(test)]
pub(crate) use manage::{toggle_mcp_at_path, uninstall_mcp_at_path};
pub(crate) use manage::toggle_mcp_at_path_for_source;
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
use serde_json::{json, Value};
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
    let agy_path = if agy_config.exists() { agy_config } else { agy_legacy };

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
        .and_then(|v| v.as_str())
    {
        return json!({
            "type": "remote",
            "url": url,
            "enabled": true
        });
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
        return json!({ "url": url });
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

pub(super) fn extract_normalized_entries(spec: &SourceSpec) -> Result<Vec<(String, Value)>> {
    let mut list = Vec::new();
    let text = fs::read_to_string(&spec.path)?;
    if spec.is_toml {
        let doc: toml::Value = text
            .parse()
            .map_err(|e| CageError::Command(format!("Invalid source TOML: {e}")))?;
        if let Some(tbl) = doc.get("mcp_servers").and_then(|v| v.as_table()) {
            for (name, cfg) in tbl {
                let enabled = cfg.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
                if !enabled {
                    continue;
                }
                if let Ok(jv) = serde_json::to_value(cfg) {
                    list.push((name.clone(), jv));
                }
            }
        }
    } else {
        let doc: Value = serde_json::from_str(&text)?;
        if spec.id == "opencode" {
            if let Some(map) = doc.get("mcp").and_then(|v| v.as_object()) {
                for (name, cfg) in map {
                    if cfg.get("enabled").and_then(|v| v.as_bool()) == Some(false) {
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
                    if cfg.get("enabled").and_then(|v| v.as_bool()) == Some(false) {
                        continue;
                    }
                    list.push((name.clone(), cfg.clone()));
                }
            }
        } else if let Some(map) = doc.get("mcpServers").and_then(|v| v.as_object()) {
            for (name, cfg) in map {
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

pub(super) fn toml_section_matches_mcp(header_line: &str, server_name: &str) -> bool {
    let t = header_line.trim();
    if !t.starts_with('[') || !t.ends_with(']') {
        return false;
    }
    let inner = t[1..t.len() - 1].trim();
    let Some(rest) = inner.strip_prefix("mcp_servers.") else {
        return false;
    };
    let rest = rest.trim();
    rest == server_name
        || rest == format!("\"{server_name}\"")
        || rest.starts_with(&format!("{server_name}."))
        || rest.starts_with(&format!("\"{server_name}\"."))
}

pub(super) fn set_toml_mcp_enabled_preserving_comments(text: &str, name: &str, enable: bool) -> String {
    let mut lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();
    let target_header = |l: &str| {
        let t = l.trim();
        t == format!("[mcp_servers.{name}]") || t == format!("[mcp_servers.\"{name}\"]")
    };
    if let Some(hdr_idx) = lines.iter().position(|l| target_header(l)) {
        let mut insert_at = hdr_idx + 1;
        let mut replaced = false;
        for (i, line) in lines.iter_mut().enumerate().skip(hdr_idx + 1) {
            let t = line.trim();
            if t.starts_with('[') {
                insert_at = i;
                break;
            }
            if t.starts_with("enabled") && t.contains('=') {
                *line = format!("enabled = {enable}");
                replaced = true;
                break;
            }
            insert_at = i + 1;
        }
        if !replaced {
            lines.insert(insert_at, format!("enabled = {enable}"));
        }
        return format!("{}\n", lines.join("\n"));
    }
    // Fallback if server was defined inline under [mcp_servers]
    if let Ok(mut doc) = text.parse::<toml::Value>() {
        if let Some(srv) = doc
            .get_mut("mcp_servers")
            .and_then(|v| v.as_table_mut())
            .and_then(|t| t.get_mut(name))
            .and_then(|v| v.as_table_mut())
        {
            srv.insert("enabled".into(), toml::Value::Boolean(enable));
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
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with('[') && t.ends_with(']') {
            if toml_section_matches_mcp(t, name) {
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
        return format!("{}\n", out.join("\n").trim_end());
    }
    if let Ok(mut doc) = text.parse::<toml::Value>() {
        if let Some(tbl) = doc.get_mut("mcp_servers").and_then(|v| v.as_table_mut()) {
            tbl.remove(name);
            if let Ok(rendered) = toml::to_string_pretty(&doc) {
                return rendered;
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
    let args_toml: Vec<String> = args
        .iter()
        .map(|a| format!("\"{}\"", a.replace('\\', "\\\\").replace('"', "\\\"")))
        .collect();
    let cmd_esc = command.replace('\\', "\\\\").replace('"', "\\\"");
    out.push_str(&format!(
        "[mcp_servers.{name}]\ncommand = \"{cmd_esc}\"\nargs = [{}]\nenabled = true\n",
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
        .and_then(|v| v.as_str())
    {
        tbl.insert("url".into(), toml::Value::String(url.to_string()));
    }
    if let Some(env_obj) = obj.get("env").and_then(|v| v.as_object()) {
        let mut env_tbl = toml::map::Map::new();
        for (k, v) in env_obj {
            if let Some(s) = v.as_str() {
                env_tbl.insert(k.clone(), toml::Value::String(s.to_string()));
            }
        }
        if !env_tbl.is_empty() {
            tbl.insert("env".into(), toml::Value::Table(env_tbl));
        }
    }
    if tbl.is_empty() {
        None
    } else {
        Some(toml::Value::Table(tbl))
    }
}

pub(super) fn create_backup(path: &Path) -> Result<String> {
    let stamp = Utc::now().format("%Y%m%d%H%M%S");
    let fname = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "config".into());
    let raw = fs::read(path)?;
    if let Some(home) = dirs::home_dir() {
        let cage_dir = home.join(".config").join("cage");
        let bak_dir = cage_dir.join("backups");
        let dir_safe = fs::symlink_metadata(&cage_dir)
            .map(|m| !m.file_type().is_symlink() && m.is_dir())
            .unwrap_or(true)
            && fs::symlink_metadata(&bak_dir)
                .map(|m| !m.file_type().is_symlink() && m.is_dir())
                .unwrap_or(true);
        if dir_safe && fs::create_dir_all(&bak_dir).is_ok() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&cage_dir, fs::Permissions::from_mode(0o700));
                let _ = fs::set_permissions(&bak_dir, fs::Permissions::from_mode(0o700));
            }
            let bak = bak_dir.join(format!("{fname}.{stamp}.bak"));
            crate::config::write_private_atomic_file(&bak, &raw)?;
            return Ok(bak.display().to_string());
        }
    }
    let bak = path.with_file_name(format!("{fname}.cage-bak-{stamp}"));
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
    let Ok(f) = fs::File::open(path) else {
        return String::new();
    };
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

/// Compute recursive size of a file or directory without following symlinks.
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

/// Safely quarantine a file or directory into `~/.config/cage/trash/<category>/` instead of permanent deletion.
/// Uses atomic `fs::rename` on the same volume, with macOS `ditto` / copy fallback across volumes.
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

    let cage_dir = home.join(".config").join("cage");
    let trash_root = cage_dir.join("trash");
    let trash_dir = trash_root.join(category);
    for dir in [&cage_dir, &trash_root, &trash_dir] {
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
    while dest.exists() {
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

    // Cross-volume fallback (preserve macOS .app bundles & symlinks cleanly via /usr/bin/ditto, or cp -a -- on Linux)
    if meta.is_dir() {
        #[cfg(target_os = "macos")]
        let status = Command::new("/usr/bin/ditto")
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
        if !status.success() || !dest.exists() {
            return Err(CageError::Command(format!(
                "无法将 {} 备份迁移到回收站 · 权限不足或文件被占用",
                path.display()
            )));
        }
        fs::remove_dir_all(path)?;
    } else {
        fs::copy(path, &dest)?;
        if !dest.exists() {
            return Err(CageError::Command("文件备份到回收站失败".into()));
        }
        fs::remove_file(path)?;
    }
    Ok(dest)
}

