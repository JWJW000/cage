use super::{
    atomic_write_text, create_backup_in, default_sources_in, is_json_mcp_entry_enabled,
    is_toml_mcp_entry_enabled, read_regular_config_nofollow, skills::discover_skills_and_rules,
    validate_writable_config_path, ManagedMcpServer, McpOverview, McpServerSpec, SourceSpec,
};
use crate::{CageError, Result};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::fs;
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// List all enabled and cage-disabled MCP servers across installed AI coding tools.
pub fn list_mcp_servers() -> Vec<ManagedMcpServer> {
    let Some(home) = dirs::home_dir() else {
        return Vec::new();
    };
    list_mcp_servers_in(&home)
}

pub(crate) fn list_mcp_servers_in(home: &Path) -> Vec<ManagedMcpServer> {
    list_mcp_servers_in_opts(home, true)
}

pub(super) fn list_mcp_servers_in_opts(home: &Path, probe_health: bool) -> Vec<ManagedMcpServer> {
    let mut out = Vec::new();
    for spec in default_sources_in(home) {
        if !spec.path.exists() {
            continue;
        }
        if spec.is_toml {
            collect_toml_mcp(&spec, probe_health, &mut out);
        } else {
            collect_json_mcp(&spec, probe_health, &mut out);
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
        if fs::symlink_metadata(&project_mcp)
            .map(|m| !m.file_type().is_symlink() && m.is_file())
            .unwrap_or(false)
        {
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
    let text = match read_regular_config_nofollow(&src.path) {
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
                let entry_enabled = is_json_mcp_entry_enabled(cfg);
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
                    is_json_mcp_entry_enabled(cfg)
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
                                is_json_mcp_entry_enabled(cfg)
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
    let text = match read_regular_config_nofollow(&src.path) {
        Ok(t) => t,
        Err(_) => return,
    };
    let val: toml::Value = match text.parse() {
        Ok(v) => v,
        Err(_) => return,
    };
    if let Some(table) = val.get("mcp_servers").and_then(|v| v.as_table()) {
        for (name, cfg) in table {
            let enabled = is_toml_mcp_entry_enabled(cfg);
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

fn collect_json_mcp(spec: &SourceSpec, probe_health: bool, out: &mut Vec<ManagedMcpServer>) {
    let text = match read_regular_config_nofollow(&spec.path) {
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
                let entry_enabled = is_json_mcp_entry_enabled(cfg);
                out.push(json_entry_to_managed_opts(
                    spec,
                    name,
                    cfg,
                    entry_enabled,
                    probe_health,
                ));
            }
        }
        return;
    }

    let active_key = if spec.id == "opencode" { "mcp" } else { "mcpServers" };
    for (key, enabled) in [(active_key, true), ("_cage_disabled_mcpServers", false)] {
        if let Some(map) = val.get(key).and_then(|v| v.as_object()) {
            for (name, cfg) in map {
                let entry_enabled = if enabled {
                    is_json_mcp_entry_enabled(cfg)
                } else {
                    false
                };
                out.push(json_entry_to_managed_opts(
                    spec,
                    name,
                    cfg,
                    entry_enabled,
                    probe_health,
                ));
            }
        }
    }
}

#[cfg(test)]
pub(super) fn json_entry_to_managed(
    spec: &SourceSpec,
    name: &str,
    cfg: &Value,
    enabled: bool,
) -> ManagedMcpServer {
    json_entry_to_managed_opts(spec, name, cfg, enabled, true)
}

fn json_entry_to_managed_opts(
    spec: &SourceSpec,
    name: &str,
    cfg: &Value,
    enabled: bool,
    probe_health: bool,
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
    } else if !probe_health {
        "unknown".to_string()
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

fn collect_toml_mcp(spec: &SourceSpec, probe_health: bool, out: &mut Vec<ManagedMcpServer>) {
    let text = match read_regular_config_nofollow(&spec.path) {
        Ok(t) => t,
        Err(_) => return,
    };
    let val: toml::Value = match text.parse() {
        Ok(v) => v,
        Err(_) => return,
    };
    if let Some(table) = val.get("mcp_servers").and_then(|v| v.as_table()) {
        for (name, cfg) in table {
            let enabled = is_toml_mcp_entry_enabled(cfg);
            let url = cfg
                .get("url")
                .or_else(|| cfg.get("http_url"))
                .and_then(|v| v.as_str());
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
            } else if !probe_health {
                "unknown".to_string()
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
    if lc.starts_with("http://") && !is_local_http_endpoint(&lc) {
        flags.push("明文 HTTP".into());
    }
    if ln.contains("computer-use") {
        flags.push("桌面操控".into());
    } else if ln.contains("shell") || ln.contains("terminal") || ln.contains("bash") || ln.contains("repl") {
        flags.push("脚本执行".into());
    }
    flags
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
        if !is_local_http_endpoint(&cmd_or_url.to_ascii_lowercase()) {
            return "unknown".to_string();
        }
        if let Some(host_port) = extract_host_port(cmd_or_url) {
            let ok = host_port
                .to_socket_addrs()
                .ok()
                .map(|it| {
                    it.take(2)
                        .any(|addr| TcpStream::connect_timeout(&addr, Duration::from_millis(80)).is_ok())
                })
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

fn is_local_http_endpoint(lower_url: &str) -> bool {
    let Some(rest) = lower_url
        .strip_prefix("http://")
        .or_else(|| lower_url.strip_prefix("https://"))
    else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit_once('@').map(|(_, hp)| hp).unwrap_or(authority);
    let host = if let Some(bracketed) = host_port.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    matches!(host, "localhost" | "127.0.0.1" | "::1" | "0.0.0.0")
}

fn extract_host_port(url: &str) -> Option<String> {
    let lower = url.trim();
    let (is_https, rest) = if lower
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        (true, &lower[8..])
    } else if lower
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
    {
        (false, &lower[7..])
    } else {
        return None;
    };
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit_once('@').map(|(_, hp)| hp).unwrap_or(authority);
    if host_port.is_empty() {
        return None;
    }
    let default_port = if is_https { 443 } else { 80 };
    if let Some(bracketed) = host_port.strip_prefix('[') {
        let (host, after) = bracketed.split_once(']')?;
        if host.is_empty() {
            return None;
        }
        if let Some(p_str) = after.strip_prefix(':') {
            let port: u16 = p_str.parse().ok()?;
            Some(format!("[{host}]:{port}"))
        } else if after.is_empty() {
            Some(format!("[{host}]:{default_port}"))
        } else {
            None
        }
    } else if let Some((host, p_str)) = host_port.rsplit_once(':') {
        let port: u16 = p_str.parse().ok()?;
        if host.is_empty() {
            return None;
        }
        Some(format!("{host}:{port}"))
    } else {
        Some(format!("{host_port}:{default_port}"))
    }
}

pub fn claude_tool_search_enabled() -> bool {
    let path = match dirs::home_dir() {
        Some(h) => h.join(".claude").join("settings.json"),
        None => return false,
    };
    let text = match read_regular_config_nofollow(&path) {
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
        validate_writable_config_path(&path, false)?;
        return Ok("安全演练：将在 ~/.claude/settings.json 开启按需加载工具".into());
    }

    validate_writable_config_path(&path, true)?;
    let mut root: Value = if path.exists() {
        let t = read_regular_config_nofollow(&path)?;
        if t.trim().is_empty() { json!({}) } else { serde_json::from_str(&t)? }
    } else {
        json!({})
    };

    if path.exists() {
        let _ = create_backup_in(&path, Some(&home));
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
    for rel in [".claude/projects", ".codex/sessions"] {
        let Some(root) = crate::system::confined_non_symlink_under(&home, &home.join(rel), true)
        else {
            continue;
        };
        let mut stack = vec![(root, 0usize)];
        while let Some((dir, depth)) = stack.pop() {
            let Ok(rd) = fs::read_dir(&dir) else {
                continue;
            };
            for ent in rd.flatten() {
                let Ok(ft) = ent.file_type() else {
                    continue;
                };
                if ft.is_symlink() {
                    continue;
                }
                let p = ent.path();
                if ft.is_dir() && depth < 4 {
                    stack.push((p, depth + 1));
                } else if ft.is_file() && p.extension().and_then(|e| e.to_str()) == Some("jsonl") {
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
        let Some(mut f) = crate::system::open_regular_nofollow(&fp) else {
            continue;
        };
        let len = f.metadata().map(|m| m.len()).unwrap_or(0);
        if len > 180_000 {
            let _ = f.seek(SeekFrom::End(-180_000));
        }
        let mut buf = Vec::new();
        if f.take(256 * 1024).read_to_end(&mut buf).is_err() {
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
    get_mcp_overview_in(None, None, monthly_turns_opt, cfg_opt)
}

pub(crate) fn get_mcp_overview_in(
    home_opt: Option<&Path>,
    cwd_opt: Option<&Path>,
    monthly_turns_opt: Option<u64>,
    cfg_opt: Option<&crate::config::CageConfig>,
) -> McpOverview {
    let mut servers = match home_opt {
        Some(h) => list_mcp_servers_in(h),
        None => list_mcp_servers(),
    };
    if let Some(project_dir) = cwd_opt {
        let mut existing_keys: std::collections::HashSet<(String, String)> = servers
            .iter()
            .map(|s| (s.source_id.to_ascii_lowercase(), s.name.to_ascii_lowercase()))
            .collect();
        for spec in list_mcp_server_specs_in(home_opt, Some(project_dir)) {
            if !matches!(
                spec.source_id.as_str(),
                "project-mcp" | "cursor-project" | "vscode-project" | "codex-project"
            ) {
                continue;
            }
            if !existing_keys.insert((
                spec.source_id.to_ascii_lowercase(),
                spec.name.to_ascii_lowercase(),
            )) {
                continue;
            }
            let raw_command_or_url = if let Some(u) = spec.url.clone() {
                u
            } else if let Some(cmd) = spec.command.clone() {
                if spec.args.is_empty() {
                    cmd
                } else {
                    format!("{cmd} {}", spec.args.join(" "))
                }
            } else {
                String::new()
            };
            let env_json: Map<String, Value> = spec
                .env
                .iter()
                .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                .collect();
            let risk_flags = quick_risk_flags(
                &spec.name,
                &raw_command_or_url,
                &spec.args,
                if env_json.is_empty() { None } else { Some(&env_json) },
            );
            let (tool_count_est, estimated_tokens) =
                estimate_mcp_token_tax(&spec.name, &raw_command_or_url, &spec.args);
            let command_or_url = crate::guard::redact_secrets_in_text(&raw_command_or_url);
            servers.push(ManagedMcpServer {
                source: spec.source,
                source_id: spec.source_id,
                config_path: spec.config_path,
                name: spec.name,
                transport: spec.transport,
                command_or_url,
                enabled: spec.enabled,
                risk_flags,
                estimated_tokens,
                tool_count_est,
                health: if spec.enabled { "configured".into() } else { "disabled".into() },
                tokens_measured: false,
                monthly_usd_est: 0.0,
                recent_calls_14d: None,
                idle_bloat: false,
            });
        }
    }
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
    let monthly_turns_raw = match monthly_turns_opt {
        Some(t) => t,
        None => crate::cost::analyze_costs(Some(30)).total.turns,
    };
    let tool_search_enabled = claude_tool_search_enabled();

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
    }

    let enabled_servers: Vec<&ManagedMcpServer> = servers.iter().filter(|s| s.enabled).collect();
    let enabled_count = enabled_servers.len();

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
    let pinned_count = crate::mcp_security::count_pinned_mcp_servers();

    let skills = discover_skills_and_rules();

    let mut overview = McpOverview {
        servers,
        enabled_count,
        total_raw_tokens,
        effective_tokens,
        tool_search_enabled,
        duplicate_browser_warning: has_playwright && has_chrome_dt,
        skills,
        measured_server_count,
        monthly_overhead_usd: 0.0,
        idle_bloat_count,
        pinned_count,
    };
    recompute_mcp_overview_monthly_cost(&mut overview, monthly_turns_raw, cfg);
    overview
}

pub(crate) fn recompute_mcp_overview_monthly_cost(
    overview: &mut McpOverview,
    monthly_turns_raw: u64,
    cfg: &crate::config::CageConfig,
) {
    let monthly_turns = if monthly_turns_raw >= 20 {
        monthly_turns_raw as f64
    } else {
        400.0
    };
    let eff_factor = if overview.tool_search_enabled { 0.30 } else { 1.0 };
    let per_million_usd = if cfg.disable_cache_discount { 3.0 } else { 0.82 };
    for s in &mut overview.servers {
        if s.enabled {
            s.monthly_usd_est =
                ((s.estimated_tokens as f64 * eff_factor) * monthly_turns / 1_000_000.0)
                    * per_million_usd;
        }
    }
    overview.monthly_overhead_usd =
        ((overview.effective_tokens as f64) * monthly_turns / 1_000_000.0) * per_million_usd;
}

