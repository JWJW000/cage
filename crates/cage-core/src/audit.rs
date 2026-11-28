use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditFinding {
    pub id: String,
    pub category: String,
    pub severity: Severity,
    pub title: String,
    pub target: String,
    pub detail: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpServerInfo {
    pub source: String,
    pub name: String,
    pub transport: String,
    pub command_or_url: String,
    pub risk_flags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveAiProcess {
    pub pid: u32,
    pub name: String,
    pub kind: String,
    pub memory_bytes: u64,
    pub outbound_endpoints: Vec<String>,
    pub telemetry_flags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DockerSummary {
    pub available: bool,
    pub running_containers: usize,
    pub stopped_containers: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditReport {
    pub score: u8,
    pub grade: String,
    pub findings: Vec<AuditFinding>,
    pub mcp_servers: Vec<McpServerInfo>,
    pub ai_processes: Vec<LiveAiProcess>,
    pub docker: DockerSummary,
}

/// Run a comprehensive, read-only local runtime and security audit.
/// Never reads or prints raw secret values — only metadata, key names, and permission bits.
pub fn run_audit(cwd: Option<&Path>) -> AuditReport {
    let mut findings = Vec::new();

    if let Some(home) = dirs::home_dir() {
        audit_sensitive_dotfiles(&home, &mut findings);
    }

    if let Some(dir) = cwd {
        audit_workspace_env(dir, &mut findings);
    }

    let mcp_servers = discover_and_audit_mcp(&mut findings);
    let ai_processes = inspect_live_ai_processes(&mut findings);
    let docker = inspect_docker(&mut findings);

    // Sort highest severity first
    findings.sort_by_key(|a| std::cmp::Reverse(a.severity));

    let score = compute_security_score(&findings);
    let grade = match score {
        90..=100 => "A",
        80..=89 => "B",
        65..=79 => "C",
        50..=64 => "D",
        _ => "F",
    }
    .to_string();

    AuditReport {
        score,
        grade,
        findings,
        mcp_servers,
        ai_processes,
        docker,
    }
}

fn compute_security_score(findings: &[AuditFinding]) -> u8 {
    let mut penalty: i32 = 0;
    for f in findings {
        penalty += match f.severity {
            Severity::Critical => 25,
            Severity::High => 15,
            Severity::Medium => 8,
            Severity::Low => 3,
            Severity::Info => 0,
        };
    }
    (100 - penalty).clamp(0, 100) as u8
}

fn audit_sensitive_dotfiles(home: &Path, findings: &mut Vec<AuditFinding>) {
    let sensitive_files = [
        (home.join(".claude.json"), "Claude Code config/session metadata"),
        (home.join(".aws").join("credentials"), "AWS credentials file"),
        (home.join(".npmrc"), "npm auth config"),
        (home.join(".pypirc"), "PyPI auth config"),
        (home.join(".netrc"), "netrc credentials"),
    ];

    for (path, desc) in sensitive_files {
        if let Ok(meta) = fs::metadata(&path) {
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                findings.push(AuditFinding {
                    id: "AUD-PERM-01".into(),
                    category: "Credentials".into(),
                    severity: Severity::Medium,
                    title: format!("Permissive file mode ({mode:03o}) on {desc}"),
                    target: display_home_path(&path, home),
                    detail: "File is readable by group/other local users or loosely sandboxed helper processes.".into(),
                    remediation: format!("chmod 600 {}", display_home_path(&path, home)),
                });
            }
        }
    }

    // Check SSH private keys permissions
    let ssh_dir = home.join(".ssh");
    if let Ok(entries) = fs::read_dir(&ssh_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            let fname = entry.file_name().to_string_lossy().into_owned();
            if fname.starts_with("id_") && !fname.ends_with(".pub") && p.is_file() {
                if let Ok(meta) = fs::metadata(&p) {
                    let mode = meta.permissions().mode() & 0o777;
                    if mode & 0o077 != 0 {
                        findings.push(AuditFinding {
                            id: "AUD-SSH-01".into(),
                            category: "Credentials".into(),
                            severity: Severity::High,
                            title: format!("SSH private key has overly broad permissions ({mode:03o})"),
                            target: display_home_path(&p, home),
                            detail: "SSH private keys should strictly be 0600 (owner read/write only).".into(),
                            remediation: format!("chmod 600 {}", display_home_path(&p, home)),
                        });
                    }
                }
            }
        }
    }
}

fn audit_workspace_env(cwd: &Path, findings: &mut Vec<AuditFinding>) {
    let env_path = cwd.join(".env");
    if !env_path.exists() {
        return;
    }

    let git_dir = cwd.join(".git");
    if git_dir.exists() {
        let gitignore_path = cwd.join(".gitignore");
        let ignored = fs::read_to_string(&gitignore_path)
            .map(|content| {
                content.lines().any(|line| {
                    let l = line.trim();
                    l == ".env" || l == ".env*" || l == "*.env" || l == "/.env"
                })
            })
            .unwrap_or(false);

        if !ignored {
            findings.push(AuditFinding {
                id: "AUD-ENV-01".into(),
                category: "Workspace".into(),
                severity: Severity::Critical,
                title: ".env file exists in Git repo but is NOT listed in .gitignore".into(),
                target: env_path.display().to_string(),
                detail: "AI coding agents running `git add .` can accidentally commit production secrets.".into(),
                remediation: "Add `.env` and `.env.*` to .gitignore immediately.".into(),
            });
        }
    }
}

fn discover_and_audit_mcp(findings: &mut Vec<AuditFinding>) -> Vec<McpServerInfo> {
    let mut servers = Vec::new();
    let home = match dirs::home_dir() {
        Some(h) => h,
        None => return servers,
    };

    // 1. JSON-based MCP configs (Claude Code, Cursor, Gemini/Antigravity)
    let json_sources = [
        ("Claude Code", home.join(".claude.json")),
        ("Claude Settings", home.join(".claude").join("settings.json")),
        ("Cursor", home.join(".cursor").join("mcp.json")),
        ("Gemini", home.join(".gemini").join("settings.json")),
        (
            "Antigravity",
            home.join(".gemini").join("antigravity").join("mcp_config.json"),
        ),
    ];

    for (source, path) in json_sources {
        if let Ok(text) = fs::read_to_string(&path) {
            if let Ok(val) = serde_json::from_str::<Value>(&text) {
                if let Some(map) = val.get("mcpServers").and_then(|v| v.as_object()) {
                    for (name, cfg) in map {
                        let info = analyze_json_mcp_entry(source, name, cfg, findings);
                        servers.push(info);
                    }
                }
                // Claude Code also stores per-project mcpServers under `projects.<path>.mcpServers`
                if let Some(projects) = val.get("projects").and_then(|v| v.as_object()) {
                    for (_proj_path, proj_val) in projects {
                        if let Some(map) = proj_val.get("mcpServers").and_then(|v| v.as_object()) {
                            for (name, cfg) in map {
                                let info = analyze_json_mcp_entry(
                                    &format!("{source} (project)"),
                                    name,
                                    cfg,
                                    findings,
                                );
                                servers.push(info);
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. TOML-based Codex config (`~/.codex/config.toml`)
    let codex_cfg = home.join(".codex").join("config.toml");
    if let Ok(text) = fs::read_to_string(&codex_cfg) {
        if let Ok(val) = text.parse::<toml::Value>() {
            if let Some(map) = val.get("mcp_servers").and_then(|v| v.as_table()) {
                for (name, cfg) in map {
                    let cmd = cfg
                        .get("command")
                        .and_then(|v| v.as_str())
                        .or_else(|| cfg.get("url").and_then(|v| v.as_str()))
                        .unwrap_or("unknown");
                    let args: Vec<String> = cfg
                        .get("args")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                                .collect()
                        })
                        .unwrap_or_default();
                    let transport = if cfg.get("url").is_some() {
                        "http/sse"
                    } else {
                        "stdio"
                    };
                    let mut risk_flags = Vec::new();
                    let full_cmd = if args.is_empty() {
                        cmd.to_string()
                    } else {
                        format!("{cmd} {}", args.join(" "))
                    };
                    evaluate_mcp_risks("Codex CLI", name, &full_cmd, &args, None, &mut risk_flags, findings);
                    servers.push(McpServerInfo {
                        source: "Codex CLI".into(),
                        name: name.clone(),
                        transport: transport.into(),
                        command_or_url: full_cmd,
                        risk_flags,
                    });
                }
            }
        }
    }

    servers
}

fn analyze_json_mcp_entry(
    source: &str,
    name: &str,
    cfg: &Value,
    findings: &mut Vec<AuditFinding>,
) -> McpServerInfo {
    let url = cfg
        .get("url")
        .or_else(|| cfg.get("serverUrl"))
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

    let (transport, display_cmd) = if let Some(u) = url {
        ("http/sse".to_string(), u.to_string())
    } else if args.is_empty() {
        ("stdio".to_string(), cmd.to_string())
    } else {
        ("stdio".to_string(), format!("{cmd} {}", args.join(" ")))
    };

    let env_map = cfg.get("env").and_then(|v| v.as_object());
    let mut risk_flags = Vec::new();
    evaluate_mcp_risks(
        source,
        name,
        &display_cmd,
        &args,
        env_map,
        &mut risk_flags,
        findings,
    );

    McpServerInfo {
        source: source.to_string(),
        name: name.to_string(),
        transport,
        command_or_url: display_cmd,
        risk_flags,
    }
}

fn evaluate_mcp_risks(
    source: &str,
    name: &str,
    cmd_or_url: &str,
    args: &[String],
    env_map: Option<&serde_json::Map<String, Value>>,
    risk_flags: &mut Vec<String>,
    findings: &mut Vec<AuditFinding>,
) {
    let lower_name = name.to_ascii_lowercase();
    let lower_cmd = cmd_or_url.to_ascii_lowercase();

    // 1. Plaintext inline secret check (only report env key name, NEVER the secret value!)
    if let Some(env) = env_map {
        let mut exposed_keys = Vec::new();
        for (k, v) in env {
            let ku = k.to_ascii_uppercase();
            let looks_secret = ku.contains("KEY")
                || ku.contains("TOKEN")
                || ku.contains("SECRET")
                || ku.contains("PASSWORD")
                || ku.contains("AUTH");
            if looks_secret {
                if let Some(s) = v.as_str() {
                    if !s.is_empty() && !s.starts_with("${") && !s.starts_with('$') {
                        exposed_keys.push(k.clone());
                    }
                }
            }
        }
        if !exposed_keys.is_empty() {
            risk_flags.push(format!("inline-secret({})", exposed_keys.join(",")));
            findings.push(AuditFinding {
                id: "AUD-MCP-01".into(),
                category: "MCP Config".into(),
                severity: Severity::Medium,
                title: format!("MCP server '{name}' stores plaintext secret(s) in config"),
                target: format!("{source} :: {name}"),
                detail: format!(
                    "Literal value(s) detected for env var(s): {}. Config files are frequently read or synced.",
                    exposed_keys.join(", ")
                ),
                remediation: "Reference shell env vars (${VAR}) or macOS Keychain instead of hardcoding secrets.".into(),
            });
        }
    }

    // 2. Broad filesystem root access
    let broad_root = args.iter().any(|a| {
        let t = a.trim();
        t == "/" || t == "~" || t == "$HOME" || t.starts_with("/Users/") && t.matches('/').count() <= 2
    });
    if broad_root {
        risk_flags.push("broad-fs-root".into());
        findings.push(AuditFinding {
            id: "AUD-MCP-02".into(),
            category: "MCP Config".into(),
            severity: Severity::High,
            title: format!("MCP server '{name}' has root or full-home filesystem scope"),
            target: format!("{source} :: {name}"),
            detail: "Unrestricted filesystem MCP servers allow prompt-injected agents to read ~/.ssh and ~/.aws.".into(),
            remediation: "Scope filesystem MCP paths strictly to your active workspace directory.".into(),
        });
    }

    // 3. Unencrypted remote HTTP MCP endpoint
    if lower_cmd.starts_with("http://")
        && !lower_cmd.starts_with("http://localhost")
        && !lower_cmd.starts_with("http://127.0.0.1")
    {
        risk_flags.push("plaintext-http".into());
        findings.push(AuditFinding {
            id: "AUD-MCP-03".into(),
            category: "MCP Config".into(),
            severity: Severity::High,
            title: format!("MCP server '{name}' uses unencrypted remote HTTP"),
            target: format!("{source} :: {name}"),
            detail: "Tool calls and workspace context may traverse the network without TLS.".into(),
            remediation: "Switch remote MCP endpoint to HTTPS.".into(),
        });
    }

    // 4. Shell / arbitrary execution / GUI control MCP hint
    if lower_name.contains("shell")
        || lower_name.contains("terminal")
        || lower_name.contains("bash")
        || lower_name.contains("repl")
        || lower_name.contains("computer-use")
        || lower_cmd.contains("mcp-server-shell")
    {
        let flag = if lower_name.contains("computer-use") {
            "desktop-control"
        } else {
            "shell-or-repl-exec"
        };
        risk_flags.push(flag.into());
        findings.push(AuditFinding {
            id: "AUD-MCP-04".into(),
            category: "MCP Config".into(),
            severity: Severity::Low,
            title: format!("MCP server '{name}' exposes high-privilege execution ({flag})"),
            target: format!("{source} :: {name}"),
            detail: "Verify destructive command approval is enabled via `cage guard install`.".into(),
            remediation: "Run `cage guard install` and keep high-privilege MCPs scoped to trusted sessions.".into(),
        });
    }
}

fn inspect_live_ai_processes(findings: &mut Vec<AuditFinding>) -> Vec<LiveAiProcess> {
    let mut sys = System::new();
    let refresh = ProcessRefreshKind::nothing()
        .with_memory()
        .with_cmd(UpdateKind::Always);
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh);

    // Map PID -> outbound endpoints from one fast lsof call
    let established = collect_established_sockets();
    let mut ai_procs = Vec::new();

    for (pid, proc_info) in sys.processes() {
        let name = proc_info.name().to_string_lossy().into_owned();
        let cmd = proc_info
            .cmd()
            .iter()
            .map(|s| s.to_string_lossy())
            .collect::<Vec<_>>()
            .join(" ");

        if let Some(kind) = classify_ai_process(&name, &cmd) {
            let pid_u32 = pid.as_u32();
            let endpoints = established.get(&pid_u32).cloned().unwrap_or_default();
            let mut telemetry_flags = Vec::new();

            for ep in &endpoints {
                if let Some(vendor) = detect_telemetry_host(ep) {
                    let tag = format!("{vendor} ({ep})");
                    if !telemetry_flags.contains(&tag) {
                        telemetry_flags.push(tag);
                    }
                }
            }

            if !telemetry_flags.is_empty() {
                findings.push(AuditFinding {
                    id: "AUD-TEL-01".into(),
                    category: "Telemetry".into(),
                    severity: Severity::Medium,
                    title: format!("AI process '{name}' (PID {pid_u32}) connected to telemetry host"),
                    target: telemetry_flags.join(", "),
                    detail: "Active connection to a third-party analytics/telemetry collector detected.".into(),
                    remediation: "Check tool privacy settings or disable telemetry env vars (e.g. DO_NOT_TRACK=1).".into(),
                });
            }

            ai_procs.push(LiveAiProcess {
                pid: pid_u32,
                name,
                kind,
                memory_bytes: proc_info.memory(),
                outbound_endpoints: endpoints,
                telemetry_flags,
            });
        }
    }

    ai_procs.sort_by_key(|a| std::cmp::Reverse(a.memory_bytes));
    ai_procs
}

fn classify_ai_process(name: &str, cmd: &str) -> Option<String> {
    let n = name.to_ascii_lowercase();
    let c = cmd.to_ascii_lowercase();

    // Never flag cage itself or macOS built-in system frameworks (e.g. CursorUIViewService)
    if n == "cage"
        || c.contains("cage-cli")
        || n == "cursoruiviewservice"
        || c.starts_with("/system/library/")
    {
        return None;
    }
    if n.contains("claude") || c.contains("@anthropic-ai/claude-code") || c.contains("/claude ") {
        return Some("Claude Code / Desktop".into());
    }
    if n.contains("codex") || c.contains("/codex") {
        return Some("Codex CLI".into());
    }
    if n.contains("cursor") {
        return Some("Cursor IDE".into());
    }
    if n.contains("windsurf") {
        return Some("Windsurf IDE".into());
    }
    if n.contains("ollama") {
        return Some("Ollama Local LLM".into());
    }
    if c.contains("mcp-server") || c.contains("modelcontextprotocol") || n.contains("mcp") {
        return Some("MCP Server".into());
    }
    None
}

fn collect_established_sockets() -> HashMap<u32, Vec<String>> {
    let mut map: HashMap<u32, HashSet<String>> = HashMap::new();
    let output = match Command::new("lsof")
        .args(["-P", "-iTCP", "-sTCP:ESTABLISHED", "-F", "pn"])
        .output()
    {
        Ok(o) => o,
        Err(_) => return HashMap::new(),
    };

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut cur_pid: Option<u32> = None;

    for line in stdout.lines() {
        if let Some(p) = line.strip_prefix('p') {
            cur_pid = p.parse::<u32>().ok();
        } else if let Some(n) = line.strip_prefix('n') {
            if let Some(pid) = cur_pid {
                if let Some((_, remote)) = n.split_once("->") {
                    if !remote.starts_with("127.0.0.1") && !remote.starts_with("[::1]") && !remote.starts_with("localhost") {
                        map.entry(pid).or_default().insert(remote.to_string());
                    }
                }
            }
        }
    }

    map.into_iter()
        .map(|(k, v)| {
            let mut list: Vec<String> = v.into_iter().collect();
            list.sort();
            (k, list)
        })
        .collect()
}

pub(crate) fn detect_telemetry_host(endpoint: &str) -> Option<&'static str> {
    let e = endpoint.to_ascii_lowercase();
    if e.contains("posthog") {
        return Some("PostHog");
    }
    if e.contains("sentry.io") || e.contains("ingest.sentry") {
        return Some("Sentry");
    }
    if e.contains("mixpanel") {
        return Some("Mixpanel");
    }
    if e.contains("amplitude") {
        return Some("Amplitude");
    }
    if e.contains("segment.io") || e.contains("segment.com") {
        return Some("Segment");
    }
    if e.contains("datadoghq") {
        return Some("Datadog");
    }
    if e.contains("telemetry.") {
        return Some("Telemetry");
    }
    None
}

fn inspect_docker(findings: &mut Vec<AuditFinding>) -> DockerSummary {
    let out = match Command::new("docker")
        .args(["ps", "-a", "--format", "{{.State}}"])
        .output()
    {
        Ok(o) if o.status.success() => o,
        _ => {
            return DockerSummary {
                available: false,
                running_containers: 0,
                stopped_containers: 0,
            }
        }
    };

    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut running = 0usize;
    let mut stopped = 0usize;
    for line in stdout.lines() {
        let s = line.trim();
        if s == "running" {
            running += 1;
        } else if !s.is_empty() {
            stopped += 1;
        }
    }

    if stopped >= 5 {
        findings.push(AuditFinding {
            id: "AUD-DOCKER-01".into(),
            category: "Runtime".into(),
            severity: Severity::Low,
            title: format!("{stopped} stopped Docker containers accumulating disk/metadata"),
            target: "docker ps -a".into(),
            detail: "Stopped dev containers accumulate dangling layers and volumes over time.".into(),
            remediation: "Review with `docker ps -a` and prune safely via `docker container prune`.".into(),
        });
    }

    DockerSummary {
        available: true,
        running_containers: running,
        stopped_containers: stopped,
    }
}

fn display_home_path(path: &Path, home: &Path) -> String {
    if let Ok(rel) = path.strip_prefix(home) {
        format!("~/{}", rel.display())
    } else {
        path.display().to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_telemetry_endpoints() {
        assert_eq!(detect_telemetry_host("us.i.posthog.com:443"), Some("PostHog"));
        assert_eq!(detect_telemetry_host("o123.ingest.sentry.io:443"), Some("Sentry"));
        assert_eq!(detect_telemetry_host("api.anthropic.com:443"), None);
    }

    #[test]
    fn flags_unignored_env_in_git_repo() {
        let dir = std::env::temp_dir()
            .join(format!("cage_audit_env_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(".git")).unwrap();
        fs::write(dir.join(".env"), "DUMMY=1\n").unwrap();
        fs::write(dir.join(".gitignore"), "target/\n").unwrap();

        let mut findings = Vec::new();
        audit_workspace_env(&dir, &mut findings);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Critical);
        let _ = fs::remove_dir_all(&dir);
    }
}
