use super::{read_regular_file_capped, AuditFinding, McpServerInfo, Severity};
use crate::guard::{redact_secrets_in_text, scan_secret_dlp_hits};
use serde_json::Value;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

pub fn discover_and_audit_mcp_in(
    home: &Path,
    cwds: &[PathBuf],
    findings: &mut Vec<AuditFinding>,
) -> Vec<McpServerInfo> {
    let mut servers = Vec::new();

    let agy_primary = home.join(".gemini").join("config").join("mcp_config.json");
    let agy_legacy = home.join(".gemini").join("antigravity").join("mcp_config.json");
    let agy_path = if agy_primary.exists() {
        agy_primary
    } else {
        agy_legacy
    };

    let json_sources: Vec<(&str, &str, PathBuf)> = vec![
        ("claude", "Claude Code", home.join(".claude.json")),
        ("claude-settings", "Claude Settings", home.join(".claude").join("settings.json")),
        (
            "claude-desktop",
            "Claude Desktop",
            home.join("Library")
                .join("Application Support")
                .join("Claude")
                .join("claude_desktop_config.json"),
        ),
        ("antigravity", "Antigravity", agy_path),
        ("opencode", "OpenCode", home.join(".config").join("opencode").join("opencode.json")),
        ("zcode", "ZCode", home.join(".zcode").join("cli").join("config.json")),
        ("pi", "Pi / Oh-My-Pi", home.join(".pi").join("agent").join("mcp.json")),
        ("copilot", "GitHub Copilot", home.join(".copilot").join("mcp-config.json")),
        ("cursor", "Cursor", home.join(".cursor").join("mcp.json")),
        ("gemini", "Gemini CLI", home.join(".gemini").join("settings.json")),
        ("windsurf", "Windsurf", home.join(".codeium").join("windsurf").join("mcp_config.json")),
        ("trae", "Trae", home.join(".trae").join("mcp.json")),
    ];

    for (source_id, source, path) in json_sources {
        collect_audit_json_mcp(source_id, source, &path, findings, &mut servers);
    }

    for cwd in cwds {
        let proj_mcp = cwd.join(".mcp.json");
        if proj_mcp.is_file() {
            collect_audit_json_mcp(
                "project-mcp",
                "Project .mcp.json",
                &proj_mcp,
                findings,
                &mut servers,
            );
        }
    }

    let codex_cfg = home.join(".codex").join("config.toml");
    if let Some(text) = read_regular_file_capped(&codex_cfg, 512 * 1024) {
        if let Ok(val) = text.parse::<toml::Value>() {
            if let Some(map) = val.get("mcp_servers").and_then(|v| v.as_table()) {
                for (name, cfg) in map {
                    if cfg.get("enabled").and_then(|v| v.as_bool()) == Some(false)
                        || cfg.get("disabled").and_then(|v| v.as_bool()) == Some(true)
                    {
                        continue;
                    }
                    let cmd_opt = cfg
                        .get("command")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let url_opt = cfg
                        .get("url")
                        .or_else(|| cfg.get("http_url"))
                        .and_then(|v| v.as_str())
                        .map(str::trim)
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
                    let transport = if url_opt.is_some() {
                        "http/sse"
                    } else {
                        "stdio"
                    };
                    let mut risk_flags = Vec::new();
                    let primary = cmd_opt.or(url_opt).unwrap_or("unknown");
                    let full_cmd = if cmd_opt.is_some() && !args.is_empty() {
                        format!("{primary} {}", args.join(" "))
                    } else {
                        primary.to_string()
                    };
                    let mut merged_env = serde_json::Map::new();
                    for tbl_key in ["env", "http_headers", "headers"] {
                        if let Some(tbl) = cfg.get(tbl_key).and_then(|e| e.as_table()) {
                            for (k, v) in tbl {
                                if let Some(s) = v.as_str() {
                                    merged_env.insert(k.clone(), Value::String(s.to_string()));
                                }
                            }
                        }
                    }
                    let env_json = (!merged_env.is_empty()).then_some(merged_env);
                    evaluate_mcp_risks(
                        &McpRiskInput {
                            source: "Codex CLI",
                            name,
                            cmd_or_url: &full_cmd,
                            explicit_url: url_opt,
                            args: &args,
                            env_map: env_json.as_ref(),
                        },
                        &mut risk_flags,
                        findings,
                    );
                    servers.push(McpServerInfo {
                        source: "Codex CLI".into(),
                        name: name.clone(),
                        transport: transport.into(),
                        command_or_url: redact_secrets_in_text(url_opt.unwrap_or(&full_cmd)),
                        risk_flags,
                    });
                }
            }
        }
    }

    servers
}

fn collect_audit_json_mcp(
    source_id: &str,
    source: &str,
    path: &Path,
    findings: &mut Vec<AuditFinding>,
    servers: &mut Vec<McpServerInfo>,
) {
    let Some(text) = read_regular_file_capped(path, 512 * 1024) else {
        return;
    };
    let Ok(val) = serde_json::from_str::<Value>(&text) else {
        return;
    };

    if source_id == "zcode" {
        if let Some(map) = val
            .get("mcp")
            .and_then(|m| m.get("servers"))
            .and_then(|v| v.as_object())
        {
            for (name, cfg) in map {
                servers.push(analyze_json_mcp_entry(source, name, cfg, findings));
            }
        }
        return;
    }

    let active_key = if source_id == "opencode" {
        "mcp"
    } else {
        "mcpServers"
    };
    if let Some(map) = val.get(active_key).and_then(|v| v.as_object()) {
        for (name, cfg) in map {
            if cfg.get("enabled").and_then(|v| v.as_bool()) == Some(false)
                || cfg.get("disabled").and_then(|v| v.as_bool()) == Some(true)
            {
                continue;
            }
            servers.push(analyze_json_mcp_entry(source, name, cfg, findings));
        }
    }

    if source_id == "claude" {
        if let Some(projects) = val.get("projects").and_then(|v| v.as_object()) {
            for (proj_path, proj_val) in projects {
                if let Some(map) = proj_val.get("mcpServers").and_then(|v| v.as_object()) {
                    let proj_name = Path::new(proj_path)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .filter(|s| !s.is_empty())
                        .unwrap_or(proj_path);
                    let label = format!("{source} · {proj_name}");
                    for (name, cfg) in map {
                        servers.push(analyze_json_mcp_entry(&label, name, cfg, findings));
                    }
                }
            }
        }
    }
}

fn analyze_json_mcp_entry(
    source: &str,
    name: &str,
    cfg: &Value,
    findings: &mut Vec<AuditFinding>,
) -> McpServerInfo {
    let url = ["url", "serverUrl", "httpUrl"]
        .iter()
        .find_map(|k| {
            cfg.get(*k)
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        });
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

    let cmd_with_args = if cmd.is_empty() {
        String::new()
    } else if args.is_empty() {
        cmd.to_string()
    } else {
        format!("{cmd} {}", args.join(" "))
    };
    let (transport, display_cmd) = if let Some(u) = url {
        if cmd_with_args.is_empty() {
            ("http/sse".to_string(), u.to_string())
        } else {
            ("http/sse".to_string(), format!("{u} | {cmd_with_args}"))
        }
    } else {
        ("stdio".to_string(), cmd_with_args.clone())
    };

    let mut merged_env = serde_json::Map::new();
    if let Some(env) = cfg
        .get("env")
        .or_else(|| cfg.get("environment"))
        .and_then(|v| v.as_object())
    {
        for (k, v) in env {
            merged_env.insert(k.clone(), v.clone());
        }
    }
    if let Some(headers) = cfg.get("headers").and_then(|v| v.as_object()) {
        for (k, v) in headers {
            merged_env.insert(format!("header:{k}"), v.clone());
        }
    }
    let env_map = if merged_env.is_empty() {
        None
    } else {
        Some(&merged_env)
    };
    let mut risk_flags = Vec::new();
    evaluate_mcp_risks(
        &McpRiskInput {
            source,
            name,
            cmd_or_url: if cmd_with_args.is_empty() {
                url.unwrap_or("")
            } else {
                &cmd_with_args
            },
            explicit_url: url,
            args: &args,
            env_map,
        },
        &mut risk_flags,
        findings,
    );

    McpServerInfo {
        source: source.to_string(),
        name: name.to_string(),
        transport,
        command_or_url: redact_secrets_in_text(&display_cmd),
        risk_flags,
    }
}

struct McpRiskInput<'a> {
    source: &'a str,
    name: &'a str,
    cmd_or_url: &'a str,
    explicit_url: Option<&'a str>,
    args: &'a [String],
    env_map: Option<&'a serde_json::Map<String, Value>>,
}

fn evaluate_mcp_risks(
    input: &McpRiskInput<'_>,
    risk_flags: &mut Vec<String>,
    findings: &mut Vec<AuditFinding>,
) {
    let McpRiskInput {
        source,
        name,
        cmd_or_url,
        explicit_url,
        args,
        env_map,
    } = *input;
    let lower_name = name.to_ascii_lowercase();
    let lower_cmd = cmd_or_url.to_ascii_lowercase();

    let mut exposed_keys = Vec::new();
    let mut masked_hits = Vec::new();
    if let Some(env) = env_map {
        for (k, v) in env {
            let ku = k.to_ascii_uppercase();
            let looks_secret = ku.contains("KEY")
                || ku.contains("TOKEN")
                || ku.contains("SECRET")
                || ku.contains("PASSWORD")
                || ku.contains("AUTH");
            if let Some(s) = v.as_str() {
                let st = s.trim();
                if !st.is_empty() {
                    let dlp_hits = scan_secret_dlp_hits(st);
                    if !dlp_hits.is_empty() {
                        exposed_keys.push(k.clone());
                        masked_hits.push(format!("{k} · {}", dlp_hits[0].masked_preview));
                    } else if looks_secret && !crate::guard::is_pure_env_var_ref(st) {
                        exposed_keys.push(k.clone());
                    }
                }
            }
        }
    }
    let mut seen_masked: HashSet<String> = masked_hits.iter().cloned().collect();
    for hit in scan_secret_dlp_hits(cmd_or_url) {
        if seen_masked.insert(hit.masked_preview.clone()) {
            masked_hits.push(hit.masked_preview);
        }
    }
    for arg in args {
        for hit in scan_secret_dlp_hits(arg) {
            if seen_masked.insert(hit.masked_preview.clone()) {
                masked_hits.push(hit.masked_preview);
            }
        }
    }

    if !exposed_keys.is_empty() || !masked_hits.is_empty() {
        let label = if !exposed_keys.is_empty() {
            format!("明文密钥 · {}", exposed_keys.join(","))
        } else {
            "明文密钥".to_string()
        };
        risk_flags.push(label);
        let detail = if !masked_hits.is_empty() {
            format!(
                "检测到配置中包含明文凭据字面量 · 预览 {}，配置文件被读取或同步时存在泄露风险。",
                masked_hits.join(", ")
            )
        } else {
            format!(
                "检测到环境变量 {} 写入了明文字面量，配置文件被读取或同步时存在泄露风险。",
                exposed_keys.join(", ")
            )
        };
        findings.push(AuditFinding {
            id: "AUD-MCP-01".into(),
            category: "MCP 配置".into(),
            severity: Severity::Medium,
            title: format!("MCP「{name}」配置中存在明文密钥"),
            target: format!("{source} · {name}"),
            detail,
            remediation: "改用环境变量引用或系统钥匙串管理密钥。".into(),
        });
    }

    let is_broad_path = |raw_arg: &str| -> bool {
        let s = raw_arg.trim().replace('\\', "/");
        if s.is_empty() {
            return false;
        }
        let is_abs = s.starts_with('/');
        let is_tilde = s == "~" || s.starts_with("~/");
        let is_home_var = s == "$HOME"
            || s.starts_with("$HOME/")
            || s == "${HOME}"
            || s.starts_with("${HOME}/");
        let mut stack: Vec<&str> = Vec::new();
        for seg in s.split('/') {
            match seg {
                "" | "." => continue,
                ".." => {
                    if is_abs || stack.last().is_some_and(|p| *p != "..") {
                        stack.pop();
                    } else {
                        stack.push("..");
                    }
                }
                other => stack.push(other),
            }
        }
        if is_abs {
            let norm = if stack.is_empty() {
                "/".to_string()
            } else {
                format!("/{}", stack.join("/"))
            };
            let lower = norm.to_ascii_lowercase();
            return matches!(lower.as_str(), "/" | "/users" | "/home")
                || ((lower.starts_with("/users/") || lower.starts_with("/home/"))
                    && stack.len() <= 2);
        }
        if is_tilde || is_home_var {
            return stack.len() <= 1;
        }
        false
    };
    let broad_root = args.iter().any(|a| {
        if is_broad_path(a) {
            return true;
        }
        a.starts_with('-')
            && a.split_once('=')
                .map(|(_, val)| is_broad_path(val))
                .unwrap_or(false)
    });
    if broad_root {
        risk_flags.push("全盘读写".into());
        findings.push(AuditFinding {
            id: "AUD-MCP-02".into(),
            category: "MCP 配置".into(),
            severity: Severity::High,
            title: format!("MCP「{name}」拥有根目录或主目录读写权限"),
            target: format!("{source} · {name}"),
            detail: "过宽的文件系统权限可能让遭提示词注入的 Agent 跨目录读取 ~/.ssh 与 ~/.aws。".into(),
            remediation: "将文件系统 MCP 的访问范围收紧至当前项目工作目录。".into(),
        });
    }

    let url_candidate = explicit_url.unwrap_or(cmd_or_url).trim().to_ascii_lowercase();
    if url_candidate.starts_with("http://")
        && !crate::skills_guard::is_strict_local_mcp_url(&url_candidate)
    {
        risk_flags.push("明文 HTTP".into());
        findings.push(AuditFinding {
            id: "AUD-MCP-03".into(),
            category: "MCP 配置".into(),
            severity: Severity::High,
            title: format!("MCP「{name}」使用了未加密的远程 HTTP 端点"),
            target: format!("{source} · {name}"),
            detail: "工具调用与代码上下文将以明文在网络中传输。".into(),
            remediation: "将远程 MCP 服务地址切换为 HTTPS。".into(),
        });
    }

    if lower_name.contains("shell")
        || lower_name.contains("terminal")
        || lower_name.contains("bash")
        || lower_name.contains("repl")
        || lower_name.contains("computer-use")
        || lower_cmd.contains("mcp-server-shell")
    {
        let flag = if lower_name.contains("computer-use") {
            "桌面操控权限"
        } else {
            "脚本执行权限"
        };
        risk_flags.push(flag.into());
        findings.push(AuditFinding {
            id: "AUD-MCP-04".into(),
            category: "MCP 配置".into(),
            severity: Severity::Low,
            title: format!("MCP「{name}」具备高权限能力 · {flag}"),
            target: format!("{source} · {name}"),
            detail: "建议开启 Cage 主动护栏，仅在受信任会话中按需启用高权限 MCP。".into(),
            remediation: "前往「护栏与清理」开启主动护栏，或在闲置时关闭该 MCP 开关。".into(),
        });
    }
}

