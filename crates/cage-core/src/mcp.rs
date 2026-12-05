use crate::{CageError, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::fs;
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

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
struct SourceSpec {
    id: &'static str,
    label: &'static str,
    path: PathBuf,
    is_toml: bool,
}

fn default_sources() -> Vec<SourceSpec> {
    let home = match dirs::home_dir() {
        Some(h) => h,
        None => return vec![],
    };
    default_sources_in(&home)
}

fn default_sources_in(home: &Path) -> Vec<SourceSpec> {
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

fn resolve_source(id: &str) -> Result<SourceSpec> {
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

/// List all enabled and cage-disabled MCP servers across installed AI coding tools.
pub fn list_mcp_servers() -> Vec<ManagedMcpServer> {
    let Some(home) = dirs::home_dir() else {
        return Vec::new();
    };
    list_mcp_servers_in(&home)
}

pub(crate) fn list_mcp_servers_in(home: &Path) -> Vec<ManagedMcpServer> {
    let mut out = Vec::new();
    for spec in default_sources_in(home) {
        if !spec.path.exists() {
            continue;
        }
        if spec.is_toml {
            collect_toml_mcp(&spec, &mut out);
        } else {
            collect_json_mcp(&spec, &mut out);
        }
    }
    out.sort_by(|a, b| a.source.cmp(&b.source).then(a.name.cmp(&b.name)));
    out
}

/// Extract structured `McpServerSpec` records (preserving args, env, and HTTP headers)
/// across all 12 global sources, `~/.claude/settings.json`, `~/.claude.json` projects, and `<cwd>/.mcp.json`.
pub fn list_mcp_server_specs(cwd: Option<&Path>) -> Vec<McpServerSpec> {
    let home = dirs::home_dir();
    list_mcp_server_specs_in(home.as_deref(), cwd)
}

/// Testable variant of `list_mcp_server_specs` using explicit `home` and optional `cwd`.
pub fn list_mcp_server_specs_in(home: Option<&Path>, cwd: Option<&Path>) -> Vec<McpServerSpec> {
    let mut out = Vec::new();

    if let Some(h) = home {
        for src in default_sources_in(h) {
            if !src.path.exists() {
                continue;
            }
            if src.is_toml {
                collect_toml_mcp_specs(&src, &mut out);
            } else {
                collect_json_mcp_specs(&src, cwd, &mut out);
            }
        }

        let claude_settings = h.join(".claude").join("settings.json");
        if claude_settings.is_file() {
            let src = SourceSpec {
                id: "claude-settings",
                label: "Claude Settings",
                path: claude_settings,
                is_toml: false,
            };
            collect_json_mcp_specs(&src, cwd, &mut out);
        }
    }

    if let Some(c) = cwd {
        let project_mcp = c.join(".mcp.json");
        if project_mcp.is_file() {
            let src = SourceSpec {
                id: "project-mcp",
                label: "Project .mcp.json",
                path: project_mcp,
                is_toml: false,
            };
            collect_json_mcp_specs(&src, None, &mut out);
        }
    }

    out.sort_by(|a, b| {
        a.source_id
            .cmp(&b.source_id)
            .then(a.name.cmp(&b.name))
            .then(a.config_path.cmp(&b.config_path))
    });
    out
}

fn canonical_dir_str(path: &Path) -> String {
    fs::canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .display()
        .to_string()
}

fn collect_json_mcp_specs(src: &SourceSpec, cwd: Option<&Path>, out: &mut Vec<McpServerSpec>) {
    let text = match fs::read_to_string(&src.path) {
        Ok(t) => t,
        Err(_) => return,
    };
    let val: Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(_) => return,
    };
    let project_scope = if src.id == "project-mcp" {
        src.path.parent().map(canonical_dir_str)
    } else {
        None
    };

    if src.id == "zcode" {
        if let Some(map) = val
            .get("mcp")
            .and_then(|m| m.get("servers"))
            .and_then(|v| v.as_object())
        {
            for (name, cfg) in map {
                let entry_enabled = cfg.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
                out.push(json_entry_to_spec(
                    src.label,
                    src.id,
                    &src.path,
                    project_scope.clone(),
                    name,
                    cfg,
                    entry_enabled,
                ));
            }
        }
        return;
    }

    let active_key = if src.id == "opencode" { "mcp" } else { "mcpServers" };
    for (key, enabled) in [(active_key, true), ("_cage_disabled_mcpServers", false)] {
        if let Some(map) = val.get(key).and_then(|v| v.as_object()) {
            for (name, cfg) in map {
                let entry_enabled = if enabled {
                    cfg.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true)
                } else {
                    false
                };
                out.push(json_entry_to_spec(
                    src.label,
                    src.id,
                    &src.path,
                    project_scope.clone(),
                    name,
                    cfg,
                    entry_enabled,
                ));
            }
        }
    }

    // Claude Code per-project entries in `~/.claude.json`: `projects.<path>.mcpServers`
    if src.id == "claude" {
        if let Some(projects) = val.get("projects").and_then(|v| v.as_object()) {
            let cwd_canon = cwd.and_then(|c| fs::canonicalize(c).ok().or_else(|| Some(c.to_path_buf())));
            for (proj_path, proj_val) in projects {
                let p_path = Path::new(proj_path);
                let p_canon = fs::canonicalize(p_path).unwrap_or_else(|_| p_path.to_path_buf());
                if let Some(ref want) = cwd_canon {
                    if &p_canon != want && !want.starts_with(&p_canon) {
                        continue;
                    }
                }
                let proj_name = Path::new(proj_path)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(proj_path);
                let label = format!("Claude Code · {proj_name}");
                let proj_scope = Some(p_canon.display().to_string());
                for (key, enabled) in [("mcpServers", true), ("_cage_disabled_mcpServers", false)] {
                    if let Some(map) = proj_val.get(key).and_then(|v| v.as_object()) {
                        for (name, cfg) in map {
                            let entry_enabled = if enabled {
                                cfg.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true)
                            } else {
                                false
                            };
                            out.push(json_entry_to_spec(
                                &label,
                                "claude-project",
                                &src.path,
                                proj_scope.clone(),
                                name,
                                cfg,
                                entry_enabled,
                            ));
                        }
                    }
                }
            }
        }
    }
}

fn json_entry_to_spec(
    source_label: &str,
    source_id: &str,
    path: &Path,
    project_path: Option<String>,
    name: &str,
    cfg: &Value,
    enabled: bool,
) -> McpServerSpec {
    let url = cfg
        .get("url")
        .or_else(|| cfg.get("serverUrl"))
        .or_else(|| cfg.get("httpUrl"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let (cmd, args): (Option<String>, Vec<String>) =
        if let Some(arr) = cfg.get("command").and_then(|v| v.as_array()) {
            let parts: Vec<String> = arr
                .iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect();
            let first = parts.first().cloned().filter(|s| !s.is_empty());
            let rest = if parts.len() > 1 {
                parts[1..].to_vec()
            } else {
                vec![]
            };
            (first, rest)
        } else {
            let c = cfg
                .get("command")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .filter(|s| !s.is_empty());
            let a: Vec<String> = cfg
                .get("args")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            (c, a)
        };

    let mut env = BTreeMap::new();
    if let Some(env_obj) = cfg
        .get("env")
        .or_else(|| cfg.get("environment"))
        .and_then(|v| v.as_object())
    {
        for (k, v) in env_obj {
            if let Some(s) = v.as_str() {
                env.insert(k.clone(), s.to_string());
            } else if v.is_number() || v.is_boolean() {
                env.insert(k.clone(), v.to_string());
            }
        }
    }

    let mut headers = BTreeMap::new();
    if let Some(hdr_obj) = cfg.get("headers").and_then(|v| v.as_object()) {
        for (k, v) in hdr_obj {
            if let Some(s) = v.as_str() {
                headers.insert(k.clone(), s.to_string());
            }
        }
    }

    let explicit_type = cfg
        .get("type")
        .or_else(|| cfg.get("transport"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_ascii_lowercase());

    let transport = if let Some(ref u) = url {
        if explicit_type.as_deref() == Some("sse") || u.contains("/sse") {
            "sse".to_string()
        } else if matches!(explicit_type.as_deref(), Some("http" | "streamable-http" | "streamable_http")) {
            "http".to_string()
        } else {
            "http/sse".to_string()
        }
    } else {
        "stdio".to_string()
    };

    McpServerSpec {
        source: source_label.to_string(),
        source_id: source_id.to_string(),
        config_path: path.display().to_string(),
        project_path,
        name: name.to_string(),
        transport,
        enabled,
        command: cmd,
        args,
        env,
        url,
        headers,
    }
}

fn collect_toml_mcp_specs(src: &SourceSpec, out: &mut Vec<McpServerSpec>) {
    let text = match fs::read_to_string(&src.path) {
        Ok(t) => t,
        Err(_) => return,
    };
    let val: toml::Value = match text.parse() {
        Ok(v) => v,
        Err(_) => return,
    };
    if let Some(table) = val.get("mcp_servers").and_then(|v| v.as_table()) {
        for (name, cfg) in table {
            let enabled = cfg
                .get("enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let url = cfg
                .get("url")
                .or_else(|| cfg.get("http_url"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let cmd = cfg
                .get("command")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .filter(|s| !s.is_empty());
            let args: Vec<String> = cfg
                .get("args")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();

            let mut env = BTreeMap::new();
            if let Some(env_tbl) = cfg.get("env").and_then(|v| v.as_table()) {
                for (k, v) in env_tbl {
                    if let Some(s) = v.as_str() {
                        env.insert(k.clone(), s.to_string());
                    }
                }
            }

            let mut headers = BTreeMap::new();
            for key in ["headers", "http_headers"] {
                if let Some(hdr_tbl) = cfg.get(key).and_then(|v| v.as_table()) {
                    for (k, v) in hdr_tbl {
                        if let Some(s) = v.as_str() {
                            headers.insert(k.clone(), s.to_string());
                        }
                    }
                }
            }

            let transport = if let Some(ref u) = url {
                if u.contains("/sse") {
                    "sse".to_string()
                } else {
                    "http/sse".to_string()
                }
            } else {
                "stdio".to_string()
            };

            out.push(McpServerSpec {
                source: src.label.to_string(),
                source_id: src.id.to_string(),
                config_path: src.path.display().to_string(),
                project_path: None,
                name: name.clone(),
                transport,
                enabled,
                command: cmd,
                args,
                env,
                url,
                headers,
            });
        }
    }
}

fn collect_json_mcp(spec: &SourceSpec, out: &mut Vec<ManagedMcpServer>) {
    let text = match fs::read_to_string(&spec.path) {
        Ok(t) => t,
        Err(_) => return,
    };
    let val: Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(_) => return,
    };

    if spec.id == "zcode" {
        if let Some(map) = val
            .get("mcp")
            .and_then(|m| m.get("servers"))
            .and_then(|v| v.as_object())
        {
            for (name, cfg) in map {
                let entry_enabled = cfg.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
                out.push(json_entry_to_managed(spec, name, cfg, entry_enabled));
            }
        }
        return;
    }

    let active_key = if spec.id == "opencode" { "mcp" } else { "mcpServers" };
    for (key, enabled) in [(active_key, true), ("_cage_disabled_mcpServers", false)] {
        if let Some(map) = val.get(key).and_then(|v| v.as_object()) {
            for (name, cfg) in map {
                let entry_enabled = if enabled {
                    cfg.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true)
                } else {
                    false
                };
                out.push(json_entry_to_managed(spec, name, cfg, entry_enabled));
            }
        }
    }
}

fn json_entry_to_managed(
    spec: &SourceSpec,
    name: &str,
    cfg: &Value,
    enabled: bool,
) -> ManagedMcpServer {
    let url = cfg
        .get("url")
        .or_else(|| cfg.get("serverUrl"))
        .or_else(|| cfg.get("httpUrl"))
        .and_then(|v| v.as_str());
    let (cmd_owned, args): (String, Vec<String>) =
        if let Some(arr) = cfg.get("command").and_then(|v| v.as_array()) {
            let parts: Vec<String> = arr
                .iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect();
            let first = parts.first().cloned().unwrap_or_default();
            let rest = if parts.len() > 1 {
                parts[1..].to_vec()
            } else {
                vec![]
            };
            (first, rest)
        } else {
            let c = cfg
                .get("command")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let a: Vec<String> = cfg
                .get("args")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            (c, a)
        };
    let cmd = cmd_owned.as_str();

    let (transport, command_or_url) = if let Some(u) = url {
        ("http/sse".to_string(), u.to_string())
    } else if args.is_empty() {
        ("stdio".to_string(), cmd.to_string())
    } else {
        ("stdio".to_string(), format!("{cmd} {}", args.join(" ")))
    };

    let risk_flags = quick_risk_flags(
        name,
        &command_or_url,
        &args,
        cfg.get("env")
            .or_else(|| cfg.get("environment"))
            .and_then(|v| v.as_object()),
    );
    let (tool_count_est, estimated_tokens) = estimate_mcp_token_tax(name, &command_or_url, &args);
    let health = if !enabled {
        "disabled".to_string()
    } else {
        probe_mcp_health(&transport, &command_or_url, cmd)
    };
    let safe_command_or_url = crate::guard::redact_secrets_in_text(&command_or_url);

    ManagedMcpServer {
        source: spec.label.to_string(),
        source_id: spec.id.to_string(),
        config_path: spec.path.display().to_string(),
        name: name.to_string(),
        transport,
        command_or_url: safe_command_or_url,
        enabled,
        risk_flags,
        estimated_tokens,
        tool_count_est,
        health,
        tokens_measured: false,
        monthly_usd_est: 0.0,
        recent_calls_14d: None,
        idle_bloat: false,
    }
}

fn collect_toml_mcp(spec: &SourceSpec, out: &mut Vec<ManagedMcpServer>) {
    let text = match fs::read_to_string(&spec.path) {
        Ok(t) => t,
        Err(_) => return,
    };
    let val: toml::Value = match text.parse() {
        Ok(v) => v,
        Err(_) => return,
    };
    if let Some(table) = val.get("mcp_servers").and_then(|v| v.as_table()) {
        for (name, cfg) in table {
            let enabled = cfg
                .get("enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let url = cfg.get("url").and_then(|v| v.as_str());
            let cmd = cfg.get("command").and_then(|v| v.as_str()).unwrap_or("");
            let args: Vec<String> = cfg
                .get("args")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            let (transport, command_or_url) = if let Some(u) = url {
                ("http/sse".to_string(), u.to_string())
            } else if args.is_empty() {
                ("stdio".to_string(), cmd.to_string())
            } else {
                ("stdio".to_string(), format!("{cmd} {}", args.join(" ")))
            };
            let env_json: Option<serde_json::Map<String, Value>> = cfg
                .get("env")
                .and_then(|e| e.as_table())
                .map(|tbl| {
                    tbl.iter()
                        .filter_map(|(k, v)| {
                            v.as_str().map(|s| (k.clone(), Value::String(s.to_string())))
                        })
                        .collect()
                });
            let risk_flags = quick_risk_flags(name, &command_or_url, &args, env_json.as_ref());
            let (tool_count_est, estimated_tokens) = estimate_mcp_token_tax(name, &command_or_url, &args);
            let health = if !enabled {
                "disabled".to_string()
            } else {
                probe_mcp_health(&transport, &command_or_url, cmd)
            };
            let safe_command_or_url = crate::guard::redact_secrets_in_text(&command_or_url);
            out.push(ManagedMcpServer {
                source: spec.label.to_string(),
                source_id: spec.id.to_string(),
                config_path: spec.path.display().to_string(),
                name: name.clone(),
                transport,
                command_or_url: safe_command_or_url,
                enabled,
                risk_flags,
                estimated_tokens,
                tool_count_est,
                health,
                tokens_measured: false,
                monthly_usd_est: 0.0,
                recent_calls_14d: None,
                idle_bloat: false,
            });
        }
    }
}

fn quick_risk_flags(
    name: &str,
    cmd_or_url: &str,
    args: &[String],
    env: Option<&Map<String, Value>>,
) -> Vec<String> {
    let mut flags = Vec::new();
    let ln = name.to_ascii_lowercase();
    let lc = cmd_or_url.to_ascii_lowercase();

    if let Some(env_map) = env {
        let mut secrets = Vec::new();
        for (k, v) in env_map {
            let ku = k.to_ascii_uppercase();
            if (ku.contains("KEY") || ku.contains("TOKEN") || ku.contains("SECRET") || ku.contains("PASSWORD"))
                && v.as_str().map(|s| !s.is_empty() && !s.starts_with('$')).unwrap_or(false)
            {
                secrets.push(k.clone());
            }
        }
        if !secrets.is_empty() {
            flags.push(format!("明文密钥 · {}", secrets.join(",")));
        }
    }
    if args.iter().any(|a| matches!(a.trim(), "/" | "~" | "$HOME")) {
        flags.push("全盘读写".into());
    }
    if lc.starts_with("http://") && !lc.starts_with("http://127.0.0.1") && !lc.starts_with("http://localhost") {
        flags.push("明文 HTTP".into());
    }
    if ln.contains("computer-use") {
        flags.push("桌面操控".into());
    } else if ln.contains("shell") || ln.contains("terminal") || ln.contains("bash") || ln.contains("repl") {
        flags.push("脚本执行".into());
    }
    flags
}

/// Enable or disable an MCP server losslessly (JSON moves between `mcpServers` and `_cage_disabled_mcpServers`;
/// OpenCode/ZCode toggles `enabled`; Codex TOML sets `enabled = true/false`). Always backs up target config before modifying unless `dry_run`.
pub fn toggle_mcp_server(
    source_id: &str,
    name: &str,
    enable: bool,
    dry_run: bool,
) -> Result<McpActionResult> {
    let spec = resolve_source(source_id)?;
    toggle_mcp_at_path_for_source(&spec.path, spec.id, spec.label, spec.is_toml, name, enable, dry_run)
}

#[cfg(test)]
pub(crate) fn toggle_mcp_at_path(
    path: &Path,
    source_label: &str,
    is_toml: bool,
    name: &str,
    enable: bool,
    dry_run: bool,
) -> Result<McpActionResult> {
    toggle_mcp_at_path_for_source(path, "cursor", source_label, is_toml, name, enable, dry_run)
}

pub(crate) fn toggle_mcp_at_path_for_source(
    path: &Path,
    source_id: &str,
    source_label: &str,
    is_toml: bool,
    name: &str,
    enable: bool,
    dry_run: bool,
) -> Result<McpActionResult> {
    if !path.exists() {
        return Err(CageError::NotFound(format!(
            "Config file not found for {source_label}: {}",
            path.display()
        )));
    }

    if is_toml {
        let text = fs::read_to_string(path)?;
        let doc: toml::Value = text
            .parse()
            .map_err(|e| CageError::Command(format!("Invalid TOML in {}: {e}", path.display())))?;
        let table = doc
            .get("mcp_servers")
            .and_then(|v| v.as_table())
            .ok_or_else(|| CageError::NotFound("No [mcp_servers] section found".into()))?;
        if !table.contains_key(name) {
            return Err(CageError::NotFound(format!(
                "MCP server '{name}' not found in {source_label}"
            )));
        }

        let action_word = if enable { "enable" } else { "disable" };
        if dry_run {
            return Ok(McpActionResult {
                source: source_label.into(),
                name: name.into(),
                enabled: enable,
                dry_run: true,
                config_path: path.display().to_string(),
                backup_path: None,
                message: format!(
                    "Dry-run: would back up {} and set `mcp_servers.{name}.enabled = {enable}` ({action_word}).",
                    path.display()
                ),
            });
        }

        let backup = create_backup(path)?;
        let updated = set_toml_mcp_enabled_preserving_comments(&text, name, enable);
        atomic_write_text(path, &updated)?;
        return Ok(McpActionResult {
            source: source_label.into(),
            name: name.into(),
            enabled: enable,
            dry_run: false,
            config_path: path.display().to_string(),
            backup_path: Some(backup),
            message: format!("Updated '{name}' in {source_label} -> enabled={enable}."),
        });
    }

    // JSON config path
    let text = fs::read_to_string(path)?;
    let mut root: Value = serde_json::from_str(&text)?;
    let obj = root
        .as_object_mut()
        .ok_or_else(|| CageError::Command("MCP config root is not a JSON object".into()))?;

    // ZCode (`mcp.servers.<name>.enabled`) and OpenCode (`mcp.<name>.enabled`) support inline boolean flag
    if source_id == "zcode" || source_id == "opencode" {
        let entry_opt = if source_id == "zcode" {
            obj.get_mut("mcp")
                .and_then(|m| m.get_mut("servers"))
                .and_then(|s| s.get_mut(name))
                .and_then(|v| v.as_object_mut())
        } else {
            obj.get_mut("mcp")
                .and_then(|m| m.get_mut(name))
                .and_then(|v| v.as_object_mut())
        };
        let entry = entry_opt.ok_or_else(|| {
            CageError::NotFound(format!("MCP server '{name}' not found in {source_label}"))
        })?;
        if dry_run {
            return Ok(McpActionResult {
                source: source_label.into(),
                name: name.into(),
                enabled: enable,
                dry_run: true,
                config_path: path.display().to_string(),
                backup_path: None,
                message: format!(
                    "演练预览：将备份 {} 并设置 `{name}.enabled = {enable}`。",
                    path.display()
                ),
            });
        }
        entry.insert("enabled".into(), json!(enable));
        let backup = create_backup(path)?;
        let pretty = serde_json::to_string_pretty(&root)?;
        atomic_write_text(path, &format!("{pretty}\n"))?;
        return Ok(McpActionResult {
            source: source_label.into(),
            name: name.into(),
            enabled: enable,
            dry_run: false,
            config_path: path.display().to_string(),
            backup_path: Some(backup),
            message: format!(
                "{} {source_label} 中的 MCP 服务「{name}」· 已备份原配置",
                if enable { "已启用" } else { "已停用" }
            ),
        });
    }

    let (from_key, to_key) = if enable {
        ("_cage_disabled_mcpServers", "mcpServers")
    } else {
        ("mcpServers", "_cage_disabled_mcpServers")
    };

    let already_in_target = obj
        .get(to_key)
        .and_then(|v| v.as_object())
        .map(|m| m.contains_key(name))
        .unwrap_or(false);
    let exists_in_source = obj
        .get(from_key)
        .and_then(|v| v.as_object())
        .map(|m| m.contains_key(name))
        .unwrap_or(false);

    if already_in_target && !exists_in_source {
        return Ok(McpActionResult {
            source: source_label.into(),
            name: name.into(),
            enabled: enable,
            dry_run,
            config_path: path.display().to_string(),
            backup_path: None,
            message: format!(
                "MCP server '{name}' in {source_label} is already {}.",
                if enable { "enabled" } else { "disabled" }
            ),
        });
    }

    if !exists_in_source {
        return Err(CageError::NotFound(format!(
            "MCP server '{name}' not found in {source_label} ({})",
            path.display()
        )));
    }

    if dry_run {
        return Ok(McpActionResult {
            source: source_label.into(),
            name: name.into(),
            enabled: enable,
            dry_run: true,
            config_path: path.display().to_string(),
            backup_path: None,
            message: format!(
                "Dry-run: would back up {} and move '{name}' from `{from_key}` to `{to_key}`.",
                path.display()
            ),
        });
    }

    let removed = obj
        .get_mut(from_key)
        .and_then(|v| v.as_object_mut())
        .and_then(|m| m.remove(name))
        .ok_or_else(|| CageError::NotFound(format!("MCP server '{name}' disappeared")))?;

    obj.entry(to_key)
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| CageError::Command(format!("`{to_key}` is not a JSON object")))?
        .insert(name.to_string(), removed);

    let backup = create_backup(path)?;
    let pretty = serde_json::to_string_pretty(&root)?;
    atomic_write_text(path, &format!("{pretty}\n"))?;

    Ok(McpActionResult {
        source: source_label.into(),
        name: name.into(),
        enabled: enable,
        dry_run: false,
        config_path: path.display().to_string(),
        backup_path: Some(backup),
        message: format!(
            "{} MCP server '{name}' in {source_label}.",
            if enable { "Enabled" } else { "Disabled" }
        ),
    })
}

/// Permanently remove an MCP server definition from its tool config file (supporting JSON `mcpServers`,
/// OpenCode `mcp`, ZCode `mcp.servers`, `_cage_disabled_mcpServers`, and Codex TOML `[mcp_servers]`).
/// Always creates a timestamped backup in `~/.config/cage/backups/` before writing.
pub fn uninstall_mcp_server(
    source_id: &str,
    name: &str,
    dry_run: bool,
) -> Result<McpUninstallResult> {
    let spec = resolve_source(source_id)?;
    uninstall_mcp_at_path(&spec.path, spec.id, spec.label, spec.is_toml, name, dry_run)
}

pub(crate) fn uninstall_mcp_at_path(
    path: &Path,
    source_id: &str,
    source_label: &str,
    is_toml: bool,
    name: &str,
    dry_run: bool,
) -> Result<McpUninstallResult> {
    if name.trim().is_empty() {
        return Err(CageError::SafetyBlocked("MCP 服务名称不能为空".into()));
    }
    if !path.exists() {
        return Err(CageError::NotFound(format!(
            "未找到 {source_label} 的 MCP 配置文件：{}",
            path.display()
        )));
    }

    if is_toml {
        let text = fs::read_to_string(path)?;
        let doc: toml::Value = text
            .parse()
            .map_err(|e| CageError::Command(format!("TOML 解析失败 ({}): {e}", path.display())))?;
        let has_entry = doc
            .get("mcp_servers")
            .and_then(|v| v.as_table())
            .map(|t| t.contains_key(name))
            .unwrap_or(false);
        if !has_entry {
            return Err(CageError::NotFound(format!(
                "在 {source_label} 中未找到 MCP 服务「{name}」"
            )));
        }
        if dry_run {
            return Ok(McpUninstallResult {
                source: source_label.into(),
                source_id: source_id.into(),
                name: name.into(),
                dry_run: true,
                config_path: path.display().to_string(),
                backup_path: None,
                removed_from: vec!["mcp_servers".into()],
                message: format!(
                    "演练预览：将备份 {} 并移除 [mcp_servers.{name}] 配置段。",
                    path.display()
                ),
            });
        }
        let backup = create_backup(path)?;
        let updated = remove_toml_mcp_section_preserving_comments(&text, name);
        atomic_write_text(path, &updated)?;
        return Ok(McpUninstallResult {
            source: source_label.into(),
            source_id: source_id.into(),
            name: name.into(),
            dry_run: false,
            config_path: path.display().to_string(),
            backup_path: Some(backup),
            removed_from: vec!["mcp_servers".into()],
            message: format!("已从 {source_label} 卸载 MCP 服务「{name}」· 已备份原配置"),
        });
    }

    // JSON config path (Standard mcpServers / OpenCode mcp / ZCode mcp.servers / _cage_disabled_mcpServers)
    let text = fs::read_to_string(path)?;
    let mut root: Value = serde_json::from_str(&text)?;
    let obj = root
        .as_object_mut()
        .ok_or_else(|| CageError::Command("MCP 配置文件根节点不是合法 JSON 对象".into()))?;

    let mut found_in: Vec<String> = Vec::new();
    if source_id == "zcode" {
        if obj
            .get("mcp")
            .and_then(|m| m.get("servers"))
            .and_then(|s| s.as_object())
            .map(|m| m.contains_key(name))
            .unwrap_or(false)
        {
            found_in.push("mcp.servers".into());
        }
    } else {
        let active_key = if source_id == "opencode" {
            "mcp"
        } else {
            "mcpServers"
        };
        if obj
            .get(active_key)
            .and_then(|v| v.as_object())
            .map(|m| m.contains_key(name))
            .unwrap_or(false)
        {
            found_in.push(active_key.into());
        }
    }
    if obj
        .get("_cage_disabled_mcpServers")
        .and_then(|v| v.as_object())
        .map(|m| m.contains_key(name))
        .unwrap_or(false)
    {
        found_in.push("_cage_disabled_mcpServers".into());
    }

    if found_in.is_empty() {
        return Err(CageError::NotFound(format!(
            "在 {source_label} ({}) 中未找到 MCP 服务「{name}」",
            path.display()
        )));
    }

    if dry_run {
        return Ok(McpUninstallResult {
            source: source_label.into(),
            source_id: source_id.into(),
            name: name.into(),
            dry_run: true,
            config_path: path.display().to_string(),
            backup_path: None,
            removed_from: found_in.clone(),
            message: format!(
                "演练预览：将备份 {} 并从 {} 中移除 MCP 服务「{name}」。",
                path.display(),
                found_in.join(" / ")
            ),
        });
    }

    let backup = create_backup(path)?;
    if source_id == "zcode" {
        if let Some(servers) = obj
            .get_mut("mcp")
            .and_then(|m| m.get_mut("servers"))
            .and_then(|s| s.as_object_mut())
        {
            servers.remove(name);
        }
    } else {
        let active_key = if source_id == "opencode" {
            "mcp"
        } else {
            "mcpServers"
        };
        if let Some(m) = obj.get_mut(active_key).and_then(|v| v.as_object_mut()) {
            m.remove(name);
        }
    }
    if let Some(m) = obj
        .get_mut("_cage_disabled_mcpServers")
        .and_then(|v| v.as_object_mut())
    {
        m.remove(name);
    }

    let pretty = serde_json::to_string_pretty(&root)?;
    atomic_write_text(path, &format!("{pretty}\n"))?;

    Ok(McpUninstallResult {
        source: source_label.into(),
        source_id: source_id.into(),
        name: name.into(),
        dry_run: false,
        config_path: path.display().to_string(),
        backup_path: Some(backup),
        removed_from: found_in,
        message: format!("已从 {source_label} 卸载 MCP 服务「{name}」· 已备份原配置"),
    })
}

/// Sync missing enabled MCP server definitions from one AI tool config to another (additive only, never overwrites existing names).
pub fn sync_mcp_servers(from_id: &str, to_id: &str, dry_run: bool) -> Result<McpSyncResult> {
    let from_spec = resolve_source(from_id)?;
    let to_spec = resolve_source(to_id)?;
    if from_spec.id == to_spec.id {
        return Err(CageError::Command("Source and target cannot be the same".into()));
    }
    sync_mcp_between_paths(&from_spec, &to_spec, dry_run)
}

fn sync_mcp_between_paths(
    from_spec: &SourceSpec,
    to_spec: &SourceSpec,
    dry_run: bool,
) -> Result<McpSyncResult> {
    if !from_spec.path.exists() {
        return Err(CageError::NotFound(format!(
            "Source config not found: {}",
            from_spec.path.display()
        )));
    }

    // Extract normalized server specs from source as JSON objects {command, args, url, env}
    let source_entries = extract_normalized_entries(from_spec)?;

    let mut added = Vec::new();
    let mut skipped_existing = Vec::new();

    if to_spec.is_toml {
        let mut doc: toml::Value = if to_spec.path.exists() {
            fs::read_to_string(&to_spec.path)?
                .parse()
                .map_err(|e| CageError::Command(format!("Invalid target TOML: {e}")))?
        } else {
            toml::Value::Table(toml::map::Map::new())
        };

        let existing_names: Vec<String> = doc
            .get("mcp_servers")
            .and_then(|v| v.as_table())
            .map(|t| t.keys().cloned().collect())
            .unwrap_or_default();

        for (name, _) in &source_entries {
            if existing_names.contains(name) {
                skipped_existing.push(name.clone());
            } else {
                added.push(name.clone());
            }
        }

        if dry_run || added.is_empty() {
            return Ok(McpSyncResult {
                from: from_spec.label.into(),
                to: to_spec.label.into(),
                dry_run,
                added: added.clone(),
                skipped_existing,
                target_path: to_spec.path.display().to_string(),
                backup_path: None,
                message: if added.is_empty() {
                    format!("All MCP servers from {} already exist in {}.", from_spec.label, to_spec.label)
                } else {
                    format!(
                        "Dry-run: would add {} MCP server(s) from {} to {}: {}",
                        added.len(),
                        from_spec.label,
                        to_spec.label,
                        added.join(", ")
                    )
                },
            });
        }

        if let Some(parent) = to_spec.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let backup = if to_spec.path.exists() {
            Some(create_backup(&to_spec.path)?)
        } else {
            None
        };

        let root_tbl = doc
            .as_table_mut()
            .ok_or_else(|| CageError::Command("Target TOML root is not a table".into()))?;
        let mcp_tbl = root_tbl
            .entry("mcp_servers")
            .or_insert_with(|| toml::Value::Table(toml::map::Map::new()))
            .as_table_mut()
            .ok_or_else(|| CageError::Command("Target `mcp_servers` is not a table".into()))?;

        for (name, val) in source_entries {
            if added.contains(&name) {
                if let Some(tval) = json_server_to_toml(&val) {
                    mcp_tbl.insert(name, tval);
                }
            }
        }

        let rendered = toml::to_string_pretty(&doc)
            .map_err(|e| CageError::Command(format!("Failed to serialize TOML: {e}")))?;
        atomic_write_text(&to_spec.path, &rendered)?;

        return Ok(McpSyncResult {
            from: from_spec.label.into(),
            to: to_spec.label.into(),
            dry_run: false,
            added: added.clone(),
            skipped_existing,
            target_path: to_spec.path.display().to_string(),
            backup_path: backup,
            message: format!("Synced {} MCP server(s) into {}.", added.len(), to_spec.label),
        });
    }

    // Target is JSON
    let mut root: Value = if to_spec.path.exists() {
        let t = fs::read_to_string(&to_spec.path)?;
        if t.trim().is_empty() {
            json!({})
        } else {
            serde_json::from_str(&t)?
        }
    } else {
        json!({})
    };

    let existing_names: Vec<String> = if to_spec.id == "opencode" {
        root.get("mcp")
            .and_then(|v| v.as_object())
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default()
    } else if to_spec.id == "zcode" {
        root.get("mcp")
            .and_then(|m| m.get("servers"))
            .and_then(|v| v.as_object())
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default()
    } else {
        root.get("mcpServers")
            .and_then(|v| v.as_object())
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default()
    };

    for (name, _) in &source_entries {
        if existing_names.contains(name) {
            skipped_existing.push(name.clone());
        } else {
            added.push(name.clone());
        }
    }

    if dry_run || added.is_empty() {
        return Ok(McpSyncResult {
            from: from_spec.label.into(),
            to: to_spec.label.into(),
            dry_run,
            added: added.clone(),
            skipped_existing,
            target_path: to_spec.path.display().to_string(),
            backup_path: None,
            message: if added.is_empty() {
                format!("All MCP servers from {} already exist in {}.", from_spec.label, to_spec.label)
            } else {
                format!(
                    "Dry-run: would add {} MCP server(s) from {} to {}: {}",
                    added.len(),
                    from_spec.label,
                    to_spec.label,
                    added.join(", ")
                )
            },
        });
    }

    if let Some(parent) = to_spec.path.parent() {
        fs::create_dir_all(parent)?;
    }
    let backup = if to_spec.path.exists() {
        Some(create_backup(&to_spec.path)?)
    } else {
        None
    };

    let root_obj = root
        .as_object_mut()
        .ok_or_else(|| CageError::Command("Target JSON root is not an object".into()))?;
    let target_map = if to_spec.id == "opencode" {
        root_obj
            .entry("mcp")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or_else(|| CageError::Command("Target `mcp` is not an object".into()))?
    } else if to_spec.id == "zcode" {
        let mcp_obj = root_obj
            .entry("mcp")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or_else(|| CageError::Command("Target `mcp` is not an object".into()))?;
        mcp_obj
            .entry("servers")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or_else(|| CageError::Command("Target `mcp.servers` is not an object".into()))?
    } else {
        root_obj
            .entry("mcpServers")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or_else(|| CageError::Command("Target `mcpServers` is not an object".into()))?
    };

    for (name, val) in source_entries {
        if added.contains(&name) {
            let formatted = if to_spec.id == "opencode" {
                normalized_to_opencode_entry(&val)
            } else {
                val
            };
            target_map.insert(name, formatted);
        }
    }

    let pretty = serde_json::to_string_pretty(&root)?;
    atomic_write_text(&to_spec.path, &format!("{pretty}\n"))?;

    Ok(McpSyncResult {
        from: from_spec.label.into(),
        to: to_spec.label.into(),
        dry_run: false,
        added: added.clone(),
        skipped_existing,
        target_path: to_spec.path.display().to_string(),
        backup_path: backup,
        message: format!("Synced {} MCP server(s) into {}.", added.len(), to_spec.label),
    })
}

fn normalized_to_opencode_entry(val: &Value) -> Value {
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

fn opencode_entry_to_normalized(cfg: &Value) -> Value {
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

fn extract_normalized_entries(spec: &SourceSpec) -> Result<Vec<(String, Value)>> {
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

fn atomic_write_text(path: &Path, content: &str) -> Result<()> {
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

fn toml_section_matches_mcp(header_line: &str, server_name: &str) -> bool {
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

fn set_toml_mcp_enabled_preserving_comments(text: &str, name: &str, enable: bool) -> String {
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

fn remove_toml_mcp_section_preserving_comments(text: &str, name: &str) -> String {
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

fn append_toml_mcp_section_preserving_comments(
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

/// Register Cage's built-in local Code-Graph & Verified-Memory MCP Server (`cage mcp serve`)
/// into a target coding agent (`claude` | `codex` | `cursor` | `opencode` | `gemini`).
pub fn register_cage_mcp_server(agent_id: &str, dry_run: bool) -> Result<McpActionResult> {
    let home = dirs::home_dir().ok_or_else(|| CageError::NotFound("无法定位用户主目录".into()))?;
    register_named_mcp_server_in(
        &home,
        agent_id,
        "cage",
        &["mcp", "serve"],
        "Cage 本地代码图谱与记忆 MCP 服务",
        dry_run,
    )
}

pub(crate) fn register_named_mcp_server_in(
    home: &Path,
    agent_id: &str,
    server_name: &str,
    args: &[&str],
    desc_label: &str,
    dry_run: bool,
) -> Result<McpActionResult> {
    let spec = default_sources_in(home)
        .into_iter()
        .find(|s| s.id == agent_id)
        .ok_or_else(|| CageError::NotFound(format!("不支持的 MCP 目标：{agent_id}")))?;
    let cage_bin = crate::guard::resolve_cage_cli_bin()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "cage".to_string());

    if dry_run {
        return Ok(McpActionResult {
            source: spec.label.into(),
            name: server_name.into(),
            enabled: true,
            dry_run: true,
            config_path: spec.path.display().to_string(),
            backup_path: None,
            message: format!(
                "演练预览：将 {desc_label} 写入 {} · `{cage_bin} {}`",
                spec.path.display(),
                args.join(" ")
            ),
        });
    }

    if let Some(parent) = spec.path.parent() {
        fs::create_dir_all(parent)?;
    }
    let backup = if spec.path.exists() {
        Some(create_backup(&spec.path)?)
    } else {
        None
    };

    if spec.is_toml {
        let existing = if spec.path.is_file() {
            fs::read_to_string(&spec.path)?
        } else {
            String::new()
        };
        let cleaned = remove_toml_mcp_section_preserving_comments(&existing, server_name);
        let updated = append_toml_mcp_section_preserving_comments(
            &cleaned,
            server_name,
            &cage_bin,
            args,
        );
        atomic_write_text(&spec.path, &updated)?;
    } else {
        let mut root: Value = if spec.path.is_file() {
            let raw = fs::read_to_string(&spec.path)?;
            if raw.trim().is_empty() {
                json!({})
            } else {
                serde_json::from_str(&raw)?
            }
        } else {
            json!({})
        };
        let root_obj = root
            .as_object_mut()
            .ok_or_else(|| CageError::Command("目标 MCP 配置不是合法 JSON 对象".into()))?;
        if spec.id == "opencode" {
            let mut cmd_vec = Vec::with_capacity(1 + args.len());
            cmd_vec.push(cage_bin.clone());
            for a in args {
                cmd_vec.push((*a).to_string());
            }
            let map = root_obj
                .entry("mcp")
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .ok_or_else(|| CageError::Command("`mcp` 字段不是对象".into()))?;
            map.insert(
                server_name.into(),
                json!({
                    "type": "local",
                    "command": cmd_vec,
                    "enabled": true
                }),
            );
        } else if spec.id == "zcode" {
            let mcp_obj = root_obj
                .entry("mcp")
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .ok_or_else(|| CageError::Command("`mcp` 字段不是对象".into()))?;
            let map = mcp_obj
                .entry("servers")
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .ok_or_else(|| CageError::Command("`mcp.servers` 字段不是对象".into()))?;
            map.insert(
                server_name.into(),
                json!({
                    "command": cage_bin,
                    "args": args,
                    "enabled": true
                }),
            );
        } else {
            let map = root_obj
                .entry("mcpServers")
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .ok_or_else(|| CageError::Command("`mcpServers` 字段不是对象".into()))?;
            map.insert(
                server_name.into(),
                json!({
                    "command": cage_bin,
                    "args": args
                }),
            );
        }
        let pretty = serde_json::to_string_pretty(&root)?;
        atomic_write_text(&spec.path, &format!("{pretty}\n"))?;
    }

    Ok(McpActionResult {
        source: spec.label.into(),
        name: server_name.into(),
        enabled: true,
        dry_run: false,
        config_path: spec.path.display().to_string(),
        backup_path: backup,
        message: format!("已向 {} 注册 {desc_label}。", spec.label),
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CageMcpTargetStatus {
    pub agent_id: String,
    pub label: String,
    pub config_path: String,
    pub config_exists: bool,
    pub registered: bool,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CageMcpStatusOverview {
    pub cli_bin: String,
    pub cli_found: bool,
    pub targets: Vec<CageMcpTargetStatus>,
}

/// Inspect which local coding agents already have Cage's built-in stdio MCP server (`cage mcp serve`) registered.
pub fn get_cage_mcp_status() -> CageMcpStatusOverview {
    let home = dirs::home_dir();
    get_named_mcp_status_in(home.as_deref(), "cage")
}

pub(crate) fn get_named_mcp_status_in(
    home: Option<&Path>,
    server_name: &str,
) -> CageMcpStatusOverview {
    let resolved = crate::guard::resolve_cage_cli_bin();
    let cli_found = resolved.is_some();
    let cli_bin = resolved
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "cage".to_string());
    let Some(home_dir) = home else {
        return CageMcpStatusOverview {
            cli_bin,
            cli_found,
            targets: Vec::new(),
        };
    };
    let servers = list_mcp_servers_in(home_dir);
    let priority_ids = ["claude", "codex", "cursor", "opencode", "gemini", "antigravity"];
    let mut targets = Vec::new();
    for spec in default_sources_in(home_dir) {
        if !priority_ids.contains(&spec.id) {
            continue;
        }
        let existing = servers
            .iter()
            .find(|s| s.source == spec.label && s.name == server_name);
        let config_exists = if spec.id == "claude" {
            // ~/.claude.json sits directly inside $HOME; require either the file or ~/.claude/ dir
            spec.path.is_file()
                || spec
                    .path
                    .parent()
                    .map(|h| h.join(".claude").is_dir())
                    .unwrap_or(false)
        } else {
            spec.path.is_file()
                || spec
                    .path
                    .parent()
                    .map(|p| p.is_dir())
                    .unwrap_or(false)
        };
        targets.push(CageMcpTargetStatus {
            agent_id: spec.id.into(),
            label: spec.label.into(),
            config_path: spec.path.display().to_string(),
            config_exists,
            registered: existing.is_some(),
            enabled: existing.map(|e| e.enabled).unwrap_or(false),
        });
    }
    CageMcpStatusOverview {
        cli_bin,
        cli_found,
        targets,
    }
}

/// Register Cage's built-in stdio MCP server (`cage mcp serve`) into one agent or `"all"` detected agents.
pub fn register_cage_mcp_multi(agent_id: &str, dry_run: bool) -> Result<Vec<McpActionResult>> {
    let home = dirs::home_dir().ok_or_else(|| CageError::NotFound("无法定位用户主目录".into()))?;
    register_named_mcp_multi_in(
        &home,
        agent_id,
        "cage",
        &["mcp", "serve"],
        "Cage 本地代码图谱与记忆 MCP 服务",
        dry_run,
    )
}

pub(crate) fn register_named_mcp_multi_in(
    home: &Path,
    agent_id: &str,
    server_name: &str,
    args: &[&str],
    desc_label: &str,
    dry_run: bool,
) -> Result<Vec<McpActionResult>> {
    if agent_id == "all" {
        let overview = get_named_mcp_status_in(Some(home), server_name);
        let mut results = Vec::new();
        for t in overview.targets {
            if t.config_exists {
                results.push(register_named_mcp_server_in(
                    home,
                    &t.agent_id,
                    server_name,
                    args,
                    desc_label,
                    dry_run,
                )?);
            }
        }
        if results.is_empty() {
            return Err(CageError::NotFound(
                "未检测到已安装的 Coding Agent 配置目录".into(),
            ));
        }
        return Ok(results);
    }
    Ok(vec![register_named_mcp_server_in(
        home,
        agent_id,
        server_name,
        args,
        desc_label,
        dry_run,
    )?])
}

fn json_server_to_toml(val: &Value) -> Option<toml::Value> {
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

fn create_backup(path: &Path) -> Result<String> {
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

fn read_text_bounded_regular(path: &Path, max_bytes: u64) -> String {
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

/// Estimate upfront Context Token Tax based on empirical MCP tool schema profiles.
pub(crate) fn estimate_mcp_token_tax(name: &str, cmd_or_url: &str, args: &[String]) -> (u32, u32) {
    let sig = format!("{name} {cmd_or_url} {}", args.join(" ")).to_ascii_lowercase();
    if sig.contains("github") {
        return (32, 11_100);
    }
    if sig.contains("chrome-devtools") || sig.contains("chrome_devtools") {
        return (28, 6_700);
    }
    if sig.contains("playwright") {
        if sig.contains("--caps") {
            return (48, 14_800);
        }
        return (25, 3_700);
    }
    if sig.contains("supabase")
        || sig.contains("linear")
        || sig.contains("notion")
        || sig.contains("sentry")
        || sig.contains("slack")
        || sig.contains("figma")
    {
        return (22, 6_500);
    }
    if sig.contains("postgres") || sig.contains("sqlite") || sig.contains("mysql") {
        return (7, 1_800);
    }
    if sig.contains("filesystem") {
        return (9, 1_000);
    }
    if sig.contains("context7") || sig.contains("upstash") {
        return (2, 500);
    }
    if sig.contains("fetch") || sig.contains("memory") || sig.contains("sequential-thinking") || sig.contains("calc") {
        return (4, 800);
    }
    if sig.contains("computer-use") {
        return (14, 4_200);
    }
    if sig.contains("codegraph") {
        return (12, 3_100);
    }
    (10, 2_200)
}

fn find_executable_in_path(target: &str) -> bool {
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if dir.join(target).is_file() {
                return true;
            }
        }
    }
    let mut extras: Vec<PathBuf> = vec![
        PathBuf::from("/opt/homebrew/bin"),
        PathBuf::from("/usr/local/bin"),
        PathBuf::from("/usr/bin"),
    ];
    if let Some(home) = dirs::home_dir() {
        extras.push(home.join(".local/bin"));
        extras.push(home.join(".bun/bin"));
        extras.push(home.join(".cargo/bin"));
    }
    extras.into_iter().any(|d| d.join(target).is_file())
}

fn probe_mcp_health(transport: &str, cmd_or_url: &str, bin: &str) -> String {
    if transport == "http/sse" {
        if let Some(host_port) = extract_host_port(cmd_or_url) {
            let ok = host_port
                .to_socket_addrs()
                .ok()
                .and_then(|mut it| it.next())
                .map(|addr| TcpStream::connect_timeout(&addr, Duration::from_millis(80)).is_ok())
                .unwrap_or(false);
            return if ok { "online" } else { "offline" }.to_string();
        }
        return "unknown".to_string();
    }
    // stdio: fast in-process PATH lookup (zero `/usr/bin/which` subprocess forks)
    let target = bin.trim();
    if target.is_empty() {
        return "unknown".to_string();
    }
    let p = Path::new(target);
    if p.is_absolute() || target.starts_with("./") {
        return if p.exists() { "online" } else { "offline" }.to_string();
    }
    if find_executable_in_path(target) {
        "online".to_string()
    } else {
        "offline".to_string()
    }
}

fn extract_host_port(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))?;
    let is_https = url.starts_with("https://");
    let authority = rest.split('/').next()?;
    if authority.contains(':') {
        Some(authority.to_string())
    } else {
        Some(format!("{authority}:{}", if is_https { 443 } else { 80 }))
    }
}

pub fn claude_tool_search_enabled() -> bool {
    let path = match dirs::home_dir() {
        Some(h) => h.join(".claude").join("settings.json"),
        None => return false,
    };
    let text = match fs::read_to_string(&path) {
        Ok(t) => t,
        Err(_) => return false,
    };
    let val: Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(_) => return false,
    };
    val.get("env")
        .and_then(|e| e.get("ENABLE_TOOL_SEARCH"))
        .and_then(|v| v.as_str())
        .map(|s| matches!(s.to_ascii_lowercase().as_str(), "true" | "auto" | "1"))
        .unwrap_or(false)
}

/// One-click optimizer: enable `env.ENABLE_TOOL_SEARCH = "true"` in `~/.claude/settings.json`
/// to defer MCP schema loading and cut upfront context token tax by 55%-85%.
pub fn enable_claude_tool_search(dry_run: bool) -> Result<String> {
    let home = dirs::home_dir().ok_or_else(|| CageError::NotFound("Home directory unavailable".into()))?;
    let path = home.join(".claude").join("settings.json");
    if dry_run {
        return Ok("安全演练：将在 ~/.claude/settings.json 开启按需加载工具".into());
    }

    let mut root: Value = if path.exists() {
        let t = fs::read_to_string(&path)?;
        if t.trim().is_empty() { json!({}) } else { serde_json::from_str(&t)? }
    } else {
        json!({})
    };

    if path.exists() {
        let _ = create_backup(&path);
    } else if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    let obj = root
        .as_object_mut()
        .ok_or_else(|| CageError::Command("~/.claude/settings.json is not a JSON object".into()))?;
    let env_obj = obj
        .entry("env")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| CageError::Command("`env` in settings.json is not an object".into()))?;
    env_obj.insert("ENABLE_TOOL_SEARCH".into(), json!("true"));

    atomic_write_text(&path, &format!("{}\n", serde_json::to_string_pretty(&root)?))?;
    Ok("已开启 Claude Code 按需加载工具 · 已备份原配置".into())
}

/// Strip trailing `/` and `.` segments so `symlink_metadata(lstat)` inspects the link itself
/// instead of following a symlinked directory.
fn normalize_no_trailing_slash(path: &Path) -> PathBuf {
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

    let trash_dir = home.join(".config").join("cage").join("trash").join(category);
    fs::create_dir_all(&trash_dir)?;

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

    if fs::rename(path, &dest).is_ok() {
        return Ok(dest);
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

fn known_global_rule_files(home: &Path) -> Vec<(&'static str, &'static str, PathBuf)> {
    vec![
        ("CLAUDE.md", "Claude Code", home.join(".claude").join("CLAUDE.md")),
        ("AGENTS.md", "Codex CLI", home.join(".codex").join("AGENTS.md")),
        ("AGENTS.md", "ZCode", home.join(".zcode").join("AGENTS.md")),
        ("prompt-inject.md", "DeepSeek Harness", home.join(".dsh").join("prompt-inject.md")),
        ("GEMINI.md", "Gemini CLI", home.join(".gemini").join("GEMINI.md")),
    ]
}

fn known_rule_dirs(home: &Path) -> Vec<(&'static str, PathBuf)> {
    vec![
        ("Antigravity", home.join(".gemini").join("config").join("rules")),
        ("Cursor", home.join(".cursor").join("rules")),
        ("Trae", home.join(".trae").join("rules")),
    ]
}

fn known_skill_dirs(home: &Path) -> Vec<(&'static str, PathBuf)> {
    vec![
        ("Claude Code", home.join(".claude").join("skills")),
        ("Antigravity", home.join(".gemini").join("config").join("skills")),
        ("Codex CLI", home.join(".codex").join("skills")),
        ("通用技能池 (~/.agents)", home.join(".agents").join("skills")),
        ("Pi / Oh-My-Pi", home.join(".pi").join("agent").join("skills")),
        ("DeepSeek Harness", home.join(".dsh").join("skills")),
        ("WorkBuddy AI", home.join(".workbuddy-ai").join("connectors").join("skills")),
        ("Cursor", home.join(".cursor").join("skills")),
    ]
}

/// Discover local Agent Rules (`CLAUDE.md`, `AGENTS.md`, `rules/*.md`) and Skills folders.
pub fn discover_skills_and_rules() -> Vec<SkillRuleItem> {
    let home = match dirs::home_dir() {
        Some(h) => h,
        None => return vec![],
    };
    let mut items = Vec::new();

    // Global rule files across all detected agents
    for (name, source, path) in known_global_rule_files(&home) {
        if let Ok(sym_meta) = fs::symlink_metadata(&path) {
            let is_symlink = sym_meta.file_type().is_symlink();
            let symlink_target = if is_symlink {
                fs::read_link(&path).ok().map(|p| p.display().to_string())
            } else {
                None
            };
            if let Ok(meta) = fs::metadata(&path) {
                if meta.is_file() {
                    let text = read_text_bounded_regular(&path, 2 * 1024 * 1024);
                    let summary = first_meaningful_line(&text);
                    let sz = meta.len();
                    let path_str = path.display().to_string();
                    items.push(SkillRuleItem {
                        name: name.into(),
                        source: source.into(),
                        kind: "rule".into(),
                        path: path_str.clone(),
                        size_bytes: sz,
                        estimated_tokens: crate::mcp_security::estimate_text_tokens(&text).max(1),
                        summary,
                        is_symlink,
                        symlink_target,
                        uninstall_target: path_str,
                    });
                }
            }
        }
    }

    // Rule directories
    for (source, dir) in known_rule_dirs(&home) {
        if let Ok(entries) = fs::read_dir(&dir) {
            for e in entries.flatten() {
                let p = e.path();
                let name = p
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if name.starts_with('.') {
                    continue;
                }
                let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
                if matches!(ext, "md" | "mdc") {
                    let sym_meta = fs::symlink_metadata(&p).ok();
                    let is_symlink = sym_meta
                        .as_ref()
                        .map(|m| m.file_type().is_symlink())
                        .unwrap_or(false);
                    let symlink_target = if is_symlink {
                        fs::read_link(&p).ok().map(|t| t.display().to_string())
                    } else {
                        None
                    };
                    let sz = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                    let text = read_text_bounded_regular(&p, 2 * 1024 * 1024);
                    let path_str = p.display().to_string();
                    items.push(SkillRuleItem {
                        name,
                        source: source.into(),
                        kind: "rule".into(),
                        path: path_str.clone(),
                        size_bytes: sz,
                        estimated_tokens: crate::mcp_security::estimate_text_tokens(&text).max(1),
                        summary: first_meaningful_line(&text),
                        is_symlink,
                        symlink_target,
                        uninstall_target: path_str,
                    });
                }
            }
        }
    }

    // Skill directories across all detected local agents
    for (source, dir) in known_skill_dirs(&home) {
        if let Ok(entries) = fs::read_dir(&dir) {
            for e in entries.flatten() {
                let p = e.path();
                let name = p
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if name.starts_with('.') {
                    continue;
                }
                if !p.is_dir() {
                    continue;
                }
                let skill_md = p.join("SKILL.md");
                if !skill_md.exists() {
                    continue;
                }
                let sym_meta = fs::symlink_metadata(&p).ok();
                let is_symlink = sym_meta
                    .as_ref()
                    .map(|m| m.file_type().is_symlink())
                    .unwrap_or(false);
                let symlink_target = if is_symlink {
                    fs::read_link(&p).ok().map(|t| t.display().to_string())
                } else {
                    None
                };
                let sz = fs::metadata(&skill_md).map(|m| m.len()).unwrap_or(0);
                let text = read_text_bounded_regular(&skill_md, 2 * 1024 * 1024);
                items.push(SkillRuleItem {
                    name,
                    source: source.into(),
                    kind: "skill".into(),
                    path: skill_md.display().to_string(),
                    size_bytes: sz,
                    estimated_tokens: crate::mcp_security::estimate_text_tokens(&text).max(1),
                    summary: extract_skill_description(&text),
                    is_symlink,
                    symlink_target,
                    uninstall_target: p.display().to_string(),
                });
            }
        }
    }

    items.sort_by(|a, b| a.kind.cmp(&b.kind).then(a.name.cmp(&b.name)));
    items
}

/// Safely uninstall a discovered Skill directory (or symlink) or Rule file.
/// Strict allowlist ensures only direct user skills/rules can be uninstalled; builtin/system paths are rejected.
/// Symlinks are unlinked cleanly without deleting the referenced source directory; real directories/files are moved to `~/.config/cage/trash/skills/`.
pub fn uninstall_skill_or_rule(path: &str, dry_run: bool) -> Result<SkillUninstallResult> {
    let home = dirs::home_dir()
        .ok_or_else(|| CageError::NotFound("无法获取用户主目录".into()))?;
    let expanded = if let Some(rest) = path.strip_prefix("~/") {
        home.join(rest)
    } else {
        PathBuf::from(path)
    };
    uninstall_skill_at_path(&expanded, &home, dry_run)
}

pub(crate) fn uninstall_skill_at_path(
    raw_path: &Path,
    home: &Path,
    dry_run: bool,
) -> Result<SkillUninstallResult> {
    // Reject path traversal components
    if raw_path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(CageError::SafetyBlocked(
            "安全拦截：路径包含非法上级目录引用 (..)".into(),
        ));
    }

    // Protect builtin Antigravity / system application skills
    let raw_str = raw_path.to_string_lossy();
    if raw_str.contains("/builtin/skills") || raw_str.starts_with("/Applications/") {
        return Err(CageError::SafetyBlocked(
            "系统内置技能受保护，不可卸载".into(),
        ));
    }

    // Normalize away trailing `/` or `/.` BEFORE allowlist & symlink_metadata checks so
    // `lstat(2)` on a symlinked skill dir never silently follows the symlink!
    let clean_raw = normalize_no_trailing_slash(raw_path);
    let (raw_target, kind) = if clean_raw
        .file_name()
        .map(|n| n.eq_ignore_ascii_case("SKILL.md"))
        .unwrap_or(false)
    {
        let parent = clean_raw
            .parent()
            .ok_or_else(|| CageError::SafetyBlocked("无法解析技能目录".into()))?;
        (normalize_no_trailing_slash(parent), "skill")
    } else {
        // Check if target is a direct child of a known skill directory or rule file/directory
        let in_skill_dir = known_skill_dirs(home)
            .into_iter()
            .any(|(_, dir)| clean_raw.parent() == Some(dir.as_path()));
        (clean_raw, if in_skill_dir { "skill" } else { "rule" })
    };

    // Strict allowlist check: target MUST be either
    // 1) a direct non-hidden child of one of known_skill_dirs,
    // 2) a direct .md/.mdc child of one of known_rule_dirs, OR
    // 3) one of the exact known_global_rule_files.
    let target_name = raw_target
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    if target_name.is_empty() || target_name.starts_with('.') {
        return Err(CageError::SafetyBlocked(
            "安全拦截：不允许卸载隐藏目录或根目录".into(),
        ));
    }
    let target_parent = raw_target
        .parent()
        .ok_or_else(|| CageError::SafetyBlocked("无法解析目标父目录".into()))?;
    // Reconstruct target without any trailing slash or dot component.
    let target = target_parent.join(&target_name);
    if fs::symlink_metadata(target_parent)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err(CageError::SafetyBlocked(format!(
            "安全拦截：白名单父目录 {} 为符号链接，已拒绝卸载",
            target_parent.display()
        )));
    }

    let allowed = if kind == "skill" {
        known_skill_dirs(home)
            .into_iter()
            .any(|(_, dir)| target.parent() == Some(dir.as_path()))
    } else {
        let is_global_rule = known_global_rule_files(home)
            .into_iter()
            .any(|(_, _, p)| p == target);
        let is_in_rule_dir = known_rule_dirs(home)
            .into_iter()
            .any(|(_, dir)| target.parent() == Some(dir.as_path()))
            && matches!(
                target.extension().and_then(|s| s.to_str()).unwrap_or(""),
                "md" | "mdc"
            );
        is_global_rule || is_in_rule_dir
    };

    if !allowed {
        return Err(CageError::SafetyBlocked(format!(
            "安全拦截：{} 不在受控的本地 Agent 技能或规则白名单目录中，已拒绝卸载",
            target.display()
        )));
    }

    let sym_meta = fs::symlink_metadata(&target).map_err(|_| {
        CageError::NotFound(format!("目标不存在或已被移除：{}", target.display()))
    })?;
    let is_symlink = sym_meta.file_type().is_symlink();
    let symlink_target = if is_symlink {
        fs::read_link(&target).ok().map(|t| t.display().to_string())
    } else {
        None
    };
    let size_bytes = if is_symlink {
        sym_meta.len()
    } else {
        path_size_bytes(&target)
    };

    // Detect if other agents symlink to this real skill directory so users know before removing
    let mut referencing_agents: Vec<String> = Vec::new();
    if !is_symlink && kind == "skill" {
        if let Ok(target_canon) = fs::canonicalize(&target) {
            for (src_label, dir) in known_skill_dirs(home) {
                if let Ok(rd) = fs::read_dir(&dir) {
                    for entry in rd.flatten() {
                        let p = entry.path();
                        if p == target {
                            continue;
                        }
                        if fs::symlink_metadata(&p)
                            .map(|m| m.file_type().is_symlink())
                            .unwrap_or(false)
                        {
                            if let Ok(resolved) = fs::canonicalize(&p) {
                                if resolved == target_canon {
                                    referencing_agents.push(src_label.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if dry_run {
        let ref_note = if referencing_agents.is_empty() {
            String::new()
        } else {
            format!(" · {} 中有软链指向此目录", referencing_agents.join("、"))
        };
        let msg = if is_symlink {
            format!(
                "演练预览：将解除软链接 {} · 源目录 {} 保持不动",
                target.display(),
                symlink_target.as_deref().unwrap_or("未知")
            )
        } else {
            format!(
                "演练预览：将{}「{}」移入 Cage 回收站 · ~/.config/cage/trash/skills/{}",
                if kind == "skill" { "技能目录" } else { "规则文件" },
                target_name,
                ref_note
            )
        };
        return Ok(SkillUninstallResult {
            name: target_name,
            kind: kind.into(),
            dry_run: true,
            target_path: target.display().to_string(),
            is_symlink,
            symlink_target,
            size_bytes,
            trash_path: None,
            message: msg,
        });
    }

    if is_symlink {
        fs::remove_file(&target)?;
        return Ok(SkillUninstallResult {
            name: target_name.clone(),
            kind: kind.into(),
            dry_run: false,
            target_path: target.display().to_string(),
            is_symlink: true,
            symlink_target: symlink_target.clone(),
            size_bytes,
            trash_path: None,
            message: format!(
                "已卸载软链{}「{}」· 源文件 {} 未受影响",
                if kind == "skill" { "技能" } else { "规则" },
                target_name,
                symlink_target.as_deref().unwrap_or("保留")
            ),
        });
    }

    let trash_dest = move_to_cage_trash(&target, home, "skills")?;
    Ok(SkillUninstallResult {
        name: target_name.clone(),
        kind: kind.into(),
        dry_run: false,
        target_path: target.display().to_string(),
        is_symlink: false,
        symlink_target: None,
        size_bytes,
        trash_path: Some(trash_dest.display().to_string()),
        message: format!(
            "已卸载{}「{}」· 已移入 Cage 回收站",
            if kind == "skill" { "技能" } else { "规则" },
            target_name
        ),
    })
}

fn first_meaningful_line(text: &str) -> String {
    text.lines()
        .map(|l| l.trim().trim_start_matches('#').trim())
        .find(|l| !l.is_empty() && !l.starts_with("---"))
        .unwrap_or("全局指令规则文件")
        .chars()
        .take(72)
        .collect()
}

fn extract_skill_description(text: &str) -> String {
    for line in text.lines().take(20) {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("description:") {
            let cleaned = rest.trim().trim_matches('"').trim_matches('\'');
            if !cleaned.is_empty() {
                return cleaned.chars().take(72).collect();
            }
        }
    }
    first_meaningful_line(text)
}

type McpUsage14dCacheEntry = (
    std::time::Instant,
    Option<std::collections::HashMap<String, u32>>,
);

static MCP_USAGE_14D_CACHE: std::sync::OnceLock<std::sync::Mutex<Option<McpUsage14dCacheEntry>>> =
    std::sync::OnceLock::new();

fn scan_recent_mcp_tool_usage_14d_cached() -> Option<std::collections::HashMap<String, u32>> {
    let lock = MCP_USAGE_14D_CACHE.get_or_init(|| std::sync::Mutex::new(None));
    if let Ok(g) = lock.lock() {
        if let Some((ts, ref cached)) = *g {
            if ts.elapsed() < Duration::from_secs(60) {
                return cached.clone();
            }
        }
    }
    let fresh = scan_recent_mcp_tool_usage_14d();
    if let Ok(mut g) = lock.lock() {
        *g = Some((std::time::Instant::now(), fresh.clone()));
    }
    fresh
}

fn scan_recent_mcp_tool_usage_14d() -> Option<std::collections::HashMap<String, u32>> {
    use std::io::{Read, Seek, SeekFrom};
    let home = dirs::home_dir()?;
    let cutoff = std::time::SystemTime::now()
        .checked_sub(Duration::from_secs(14 * 86_400))
        .unwrap_or(std::time::UNIX_EPOCH);
    let mut files: Vec<(PathBuf, std::time::SystemTime)> = Vec::new();
    for root in [home.join(".claude/projects"), home.join(".codex/sessions")] {
        if !root.is_dir() {
            continue;
        }
        let mut stack = vec![(root, 0usize)];
        while let Some((dir, depth)) = stack.pop() {
            let Ok(rd) = fs::read_dir(&dir) else {
                continue;
            };
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_dir() && depth < 4 {
                    stack.push((p, depth + 1));
                } else if p.extension().and_then(|e| e.to_str()) == Some("jsonl") {
                    if let Ok(mt) = ent.metadata().and_then(|m| m.modified()) {
                        if mt >= cutoff {
                            files.push((p, mt));
                        }
                    }
                }
            }
        }
    }
    if files.is_empty() {
        return None;
    }
    files.sort_by_key(|a| std::cmp::Reverse(a.1));
    let mut counts: std::collections::HashMap<String, u32> = std::collections::HashMap::new();
    for (fp, _) in files.into_iter().take(30) {
        let Ok(mut f) = fs::File::open(&fp) else {
            continue;
        };
        let len = f.metadata().map(|m| m.len()).unwrap_or(0);
        if len > 180_000 {
            let _ = f.seek(SeekFrom::End(-180_000));
        }
        let mut buf = Vec::new();
        if f.read_to_end(&mut buf).is_err() {
            continue;
        }
        let text = String::from_utf8_lossy(&buf);
        // Count actual JSON tool_use/function_call invocations (`"name":"mcp__<srv>__..."`)
        for needle in ["\"name\":\"mcp__", "\"name\": \"mcp__", "\"tool_name\":\"mcp__"] {
            for chunk in text.split(needle).skip(1) {
                if let Some(srv) = chunk.split("__").next() {
                    if !srv.is_empty() && srv.len() <= 64 {
                        let norm = srv.to_ascii_lowercase().replace('-', "_");
                        *counts.entry(norm).or_insert(0) += 1;
                    }
                }
            }
        }
    }
    Some(counts)
}

/// Complete MCP overview with measured schema token tax, monthly USD cost, idle-MCP detection,
/// ENABLE_TOOL_SEARCH detection, duplicate browser check, persisted pin count, and Skills.
pub fn get_mcp_overview() -> McpOverview {
    get_mcp_overview_with_turns(None, None)
}

pub fn get_mcp_overview_with_turns(
    monthly_turns_opt: Option<u64>,
    cfg_opt: Option<&crate::config::CageConfig>,
) -> McpOverview {
    let mut servers = list_mcp_servers();
    let measured_cache = crate::mcp_security::load_measured_mcp_overhead_cache();
    let usage_14d = scan_recent_mcp_tool_usage_14d_cached();
    let owned_cfg;
    let cfg = match cfg_opt {
        Some(c) => c,
        None => {
            owned_cfg = crate::config::load_config();
            &owned_cfg
        }
    };
    let monthly_turns = match monthly_turns_opt {
        Some(t) if t >= 20 => t as f64,
        Some(_) => 400.0,
        None => {
            let rpt = crate::cost::analyze_costs(Some(30));
            if rpt.total.turns >= 20 {
                rpt.total.turns as f64
            } else {
                400.0
            }
        }
    };
    let tool_search_enabled = claude_tool_search_enabled();
    let eff_factor = if tool_search_enabled { 0.30 } else { 1.0 };
    // Weighted blended rate: ~85% cache-read ($0.30/M) + ~15% cache-write/uncached ($3.75/M) ≈ $0.82/M;
    // when cache discount is disabled, full input rate ($3.00/M).
    let per_million_usd = if cfg.disable_cache_discount { 3.0 } else { 0.82 };

    let mut measured_server_count = 0usize;
    let mut idle_bloat_count = 0usize;

    for s in &mut servers {
        let key = s.name.to_ascii_lowercase();
        let scoped_key = format!("{}::{key}", s.source_id.to_ascii_lowercase());
        let norm_key = key.replace('-', "_");
        if let Some(m) = measured_cache
            .get(&scoped_key)
            .or_else(|| measured_cache.get(&key))
        {
            s.tool_count_est = m.tool_count;
            s.estimated_tokens = m.measured_tokens;
            s.tokens_measured = true;
            measured_server_count += 1;
        }
        // Only attribute 14d call counts / idle_bloat for sources whose JSONL transcripts we actually scan.
        let usage_supported = s.source_id.starts_with("claude") || s.source_id == "codex";
        if usage_supported {
            if let Some(ref map) = usage_14d {
                let c = map.get(&norm_key).copied().unwrap_or(0);
                s.recent_calls_14d = Some(c);
                s.idle_bloat = s.enabled && c == 0 && s.estimated_tokens >= 1_500;
                if s.idle_bloat {
                    idle_bloat_count += 1;
                }
            }
        }
        if s.enabled {
            s.monthly_usd_est =
                ((s.estimated_tokens as f64 * eff_factor) * monthly_turns / 1_000_000.0)
                    * per_million_usd;
        }
    }

    let enabled_servers: Vec<&ManagedMcpServer> = servers.iter().filter(|s| s.enabled).collect();
    let enabled_count = enabled_servers.len();

    // Deduplicate by server name for realistic single-session context tax
    let mut seen = std::collections::HashSet::new();
    let mut total_raw_tokens = 0u32;
    let mut has_playwright = false;
    let mut has_chrome_dt = false;

    for s in &enabled_servers {
        let ln = s.name.to_ascii_lowercase();
        let lc = s.command_or_url.to_ascii_lowercase();
        if ln.contains("playwright") || lc.contains("playwright") {
            has_playwright = true;
        }
        if ln.contains("chrome-devtools") || lc.contains("chrome-devtools") {
            has_chrome_dt = true;
        }
        if seen.insert(ln) {
            total_raw_tokens = total_raw_tokens.saturating_add(s.estimated_tokens);
        }
    }

    let effective_tokens = if tool_search_enabled {
        ((total_raw_tokens as f64) * 0.30).round() as u32
    } else {
        total_raw_tokens
    };
    let monthly_overhead_usd =
        ((effective_tokens as f64) * monthly_turns / 1_000_000.0) * per_million_usd;
    let pinned_count = crate::mcp_security::count_pinned_mcp_servers();

    let skills = discover_skills_and_rules();

    McpOverview {
        servers,
        enabled_count,
        total_raw_tokens,
        effective_tokens,
        tool_search_enabled,
        duplicate_browser_warning: has_playwright && has_chrome_dt,
        skills,
        measured_server_count,
        monthly_overhead_usd,
        idle_bloat_count,
        pinned_count,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toggles_json_mcp_server_losslessly_with_backup() {
        let dir = std::env::temp_dir().join(format!("cage_mcp_json_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cfg = dir.join("mcp.json");
        fs::write(
            &cfg,
            r#"{"mcpServers":{"demo":{"command":"node","args":["server.js"]}}}"#,
        )
        .unwrap();

        let dis = toggle_mcp_at_path(&cfg, "Cursor", false, "demo", false, false).unwrap();
        assert!(!dis.enabled);
        assert!(dis.backup_path.is_some());

        let text = fs::read_to_string(&cfg).unwrap();
        assert!(text.contains("_cage_disabled_mcpServers"));

        let ena = toggle_mcp_at_path(&cfg, "Cursor", false, "demo", true, false).unwrap();
        assert!(ena.enabled);
        let text2 = fs::read_to_string(&cfg).unwrap();
        let v: Value = serde_json::from_str(&text2).unwrap();
        assert!(v["mcpServers"]["demo"].is_object());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn syncs_missing_mcp_servers_without_overwriting() {
        let dir = std::env::temp_dir().join(format!("cage_mcp_sync_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let src_path = dir.join("claude.json");
        let dst_path = dir.join("codex.toml");
        fs::write(
            &src_path,
            r#"{"mcpServers":{"alpha":{"command":"npx","args":["-y","alpha"]},"beta":{"url":"http://127.0.0.1:4000/mcp"}}}"#,
        )
        .unwrap();
        fs::write(&dst_path, "[mcp_servers.alpha]\ncommand = \"custom\"\n").unwrap();

        let from = SourceSpec {
            id: "claude",
            label: "Claude Code",
            path: src_path,
            is_toml: false,
        };
        let to = SourceSpec {
            id: "codex",
            label: "Codex CLI",
            path: dst_path.clone(),
            is_toml: true,
        };

        let res = sync_mcp_between_paths(&from, &to, false).unwrap();
        assert_eq!(res.added, vec!["beta".to_string()]);
        assert_eq!(res.skipped_existing, vec!["alpha".to_string()]);
        let out = fs::read_to_string(&dst_path).unwrap();
        assert!(out.contains("command = \"custom\""));
        assert!(out.contains("http://127.0.0.1:4000/mcp"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn uninstalls_mcp_across_json_opencode_zcode_and_toml_with_backup() {
        let dir = std::env::temp_dir().join(format!("cage_mcp_uninstall_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // 1. Standard JSON (both active and disabled)
        let std_cfg = dir.join("claude.json");
        fs::write(
            &std_cfg,
            r#"{"mcpServers":{"keep":{"command":"node"},"rm_active":{"command":"npx"}},"_cage_disabled_mcpServers":{"rm_disabled":{"command":"py"}}}"#,
        )
        .unwrap();
        let dry = uninstall_mcp_at_path(&std_cfg, "claude", "Claude Code", false, "rm_active", true).unwrap();
        assert!(dry.dry_run);
        assert!(fs::read_to_string(&std_cfg).unwrap().contains("rm_active"));

        let res1 = uninstall_mcp_at_path(&std_cfg, "claude", "Claude Code", false, "rm_active", false).unwrap();
        assert!(res1.backup_path.is_some());
        let res2 = uninstall_mcp_at_path(&std_cfg, "claude", "Claude Code", false, "rm_disabled", false).unwrap();
        assert_eq!(res2.removed_from, vec!["_cage_disabled_mcpServers".to_string()]);
        let v: Value = serde_json::from_str(&fs::read_to_string(&std_cfg).unwrap()).unwrap();
        assert!(v["mcpServers"]["keep"].is_object());
        assert!(v["mcpServers"].get("rm_active").is_none());
        assert!(v["_cage_disabled_mcpServers"].get("rm_disabled").is_none());

        // 2. OpenCode (`mcp`)
        let oc_cfg = dir.join("opencode.json");
        fs::write(&oc_cfg, r#"{"mcp":{"a":{"command":["npx","a"]},"b":{"command":["npx","b"]}}}"#).unwrap();
        uninstall_mcp_at_path(&oc_cfg, "opencode", "OpenCode", false, "a", false).unwrap();
        let ov: Value = serde_json::from_str(&fs::read_to_string(&oc_cfg).unwrap()).unwrap();
        assert!(ov["mcp"].get("a").is_none());
        assert!(ov["mcp"].get("b").is_some());

        // 3. ZCode (`mcp.servers`)
        let zc_cfg = dir.join("zcode.json");
        fs::write(&zc_cfg, r#"{"mcp":{"servers":{"x":{"command":"x"},"y":{"command":"y"}}}}"#).unwrap();
        uninstall_mcp_at_path(&zc_cfg, "zcode", "ZCode", false, "x", false).unwrap();
        let zv: Value = serde_json::from_str(&fs::read_to_string(&zc_cfg).unwrap()).unwrap();
        assert!(zv["mcp"]["servers"].get("x").is_none());
        assert!(zv["mcp"]["servers"].get("y").is_some());

        // 4. Codex TOML (`[mcp_servers.<name>]` + nested `.env`)
        let toml_cfg = dir.join("config.toml");
        fs::write(
            &toml_cfg,
            "[mcp_servers.keep]\ncommand = \"node\"\n\n[mcp_servers.remove_me]\ncommand = \"npx\"\n\n[mcp_servers.remove_me.env]\nFOO = \"bar\"\n",
        )
        .unwrap();
        uninstall_mcp_at_path(&toml_cfg, "codex", "Codex CLI", true, "remove_me", false).unwrap();
        let parsed: toml::Value = fs::read_to_string(&toml_cfg).unwrap().parse().unwrap();
        let tbl = parsed["mcp_servers"].as_table().unwrap();
        assert!(tbl.contains_key("keep"));
        assert!(!tbl.contains_key("remove_me"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn uninstalls_real_skill_symlink_skill_and_blocks_unsafe_paths() {
        let fake_home = std::env::temp_dir().join(format!("cage_skill_home_{}", std::process::id()));
        let _ = fs::remove_dir_all(&fake_home);

        // Setup real skill, shared skill target, symlinked skill, and rule file
        let real_skill = fake_home.join(".claude").join("skills").join("my-skill");
        let shared_skill = fake_home.join(".agents").join("skills").join("shared-skill");
        let sym_skill = fake_home.join(".claude").join("skills").join("shared-skill");
        let rule_file = fake_home.join(".gemini").join("config").join("rules").join("custom.md");
        let secret_file = fake_home.join(".ssh").join("id_ed25519");

        fs::create_dir_all(&real_skill).unwrap();
        fs::create_dir_all(&shared_skill).unwrap();
        fs::create_dir_all(rule_file.parent().unwrap()).unwrap();
        fs::create_dir_all(secret_file.parent().unwrap()).unwrap();
        fs::write(real_skill.join("SKILL.md"), "# My Skill\ndescription: test\n").unwrap();
        fs::write(shared_skill.join("SKILL.md"), "# Shared Skill\n").unwrap();
        fs::write(&rule_file, "# Rule\n").unwrap();
        fs::write(&secret_file, "PRIVATE").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&shared_skill, &sym_skill).unwrap();

        // Dry run keeps real skill intact
        let dry = uninstall_skill_at_path(&real_skill.join("SKILL.md"), &fake_home, true).unwrap();
        assert!(dry.dry_run);
        assert!(real_skill.exists());

        // Real uninstall moves skill dir to trash
        let res = uninstall_skill_at_path(&real_skill.join("SKILL.md"), &fake_home, false).unwrap();
        assert!(!real_skill.exists());
        assert!(PathBuf::from(res.trash_path.unwrap()).join("SKILL.md").exists());

        // Symlink uninstall ONLY removes symlink, NEVER deletes shared target!
        #[cfg(unix)]
        {
            let sres = uninstall_skill_at_path(&sym_skill.join("SKILL.md"), &fake_home, false).unwrap();
            assert!(sres.is_symlink);
            assert!(fs::symlink_metadata(&sym_skill).is_err());
            assert!(shared_skill.join("SKILL.md").exists());
        }

        // Rule uninstall moves single rule file to trash, keeping rules/ dir intact
        let rres = uninstall_skill_at_path(&rule_file, &fake_home, false).unwrap();
        assert!(!rule_file.exists());
        assert!(rule_file.parent().unwrap().exists());
        assert!(PathBuf::from(rres.trash_path.unwrap()).exists());

        // Safety blocks: secret file, root skills dir, traversal, builtin skills
        assert!(uninstall_skill_at_path(&secret_file, &fake_home, false).is_err());
        assert!(uninstall_skill_at_path(&fake_home.join(".claude").join("skills"), &fake_home, false).is_err());
        assert!(uninstall_skill_at_path(&fake_home.join(".claude/skills/../CLAUDE.md"), &fake_home, false).is_err());
        assert!(uninstall_skill_at_path(
            &fake_home.join(".gemini/antigravity/builtin/skills/plugin/SKILL.md"),
            &fake_home,
            false
        )
        .is_err());

        let _ = fs::remove_dir_all(&fake_home);
    }

    #[test]
    fn phase6_trailing_slash_symlink_skill_unlinks_safely_and_inventory_redacts_secrets() {
        let fake_home = std::env::temp_dir().join(format!("cage_mcp_p6_{}", std::process::id()));
        let _ = fs::remove_dir_all(&fake_home);
        let shared = fake_home.join(".agents/skills/shared");
        let link = fake_home.join(".claude/skills/shared");
        fs::create_dir_all(&shared).unwrap();
        fs::create_dir_all(link.parent().unwrap()).unwrap();
        fs::write(shared.join("SKILL.md"), "# Keep me\n").unwrap();

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&shared, &link).unwrap();
            // Trailing `/` on symlink path must still be detected as symlink and NEVER trash target!
            let with_slash = PathBuf::from(format!("{}/", link.display()));
            let res = uninstall_skill_at_path(&with_slash, &fake_home, false).unwrap();
            assert!(res.is_symlink, "trailing slash must not hide symlink: {res:?}");
            assert!(fs::symlink_metadata(&link).is_err());
            assert!(shared.join("SKILL.md").exists(), "symlink target must remain intact");
        }

        // Inventory must redact inline secrets in command_or_url
        let secret = format!("{}{}", "sk-ant-api03-", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789");
        let spec = SourceSpec {
            id: "claude",
            label: "Claude Code",
            path: fake_home.join(".claude.json"),
            is_toml: false,
        };
        let entry = json_entry_to_managed(
            &spec,
            "secret_srv",
            &json!({ "command": "npx", "args": ["some-mcp", format!("--api-key={secret}")] }),
            true,
        );
        assert!(
            !entry.command_or_url.contains(&secret),
            "ManagedMcpServer.command_or_url must redact inline secrets: {}",
            entry.command_or_url
        );

        let _ = fs::remove_dir_all(&fake_home);
    }
}
