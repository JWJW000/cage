use crate::{CageError, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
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
    pub is_orphan: bool,
    pub outbound_endpoints: Vec<String>,
    pub telemetry_flags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DockerContainer {
    pub id: String,
    pub name: String,
    pub image: String,
    pub state: String,
    pub status: String,
    pub ports: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DockerSummary {
    pub available: bool,
    pub running_containers: usize,
    pub stopped_containers: usize,
    pub containers: Vec<DockerContainer>,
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
    let cwds: Vec<PathBuf> = cwd.map(|p| vec![p.to_path_buf()]).unwrap_or_default();
    run_audit_multi(&cwds)
}

/// Audit sensitive dotfiles, multiple workspace directories (e.g. active dev port repos),
/// MCP configs, live AI processes/telemetry, and local Docker containers.
pub fn run_audit_multi(cwds: &[PathBuf]) -> AuditReport {
    let mut findings = Vec::new();

    if let Some(home) = dirs::home_dir() {
        audit_sensitive_dotfiles(&home, &mut findings);
    }

    let mut checked_roots: HashSet<PathBuf> = HashSet::new();
    for dir in cwds {
        if dir != Path::new("/") && checked_roots.insert(dir.clone()) {
            audit_workspace_env(dir, &mut findings);
        }
    }

    let mcp_servers = discover_and_audit_mcp(&mut findings);
    let (ai_res, docker_res) = std::thread::scope(|s| {
        let h_ai = s.spawn(|| {
            let mut ai_findings = Vec::new();
            let procs = inspect_live_ai_processes(&mut ai_findings);
            (procs, ai_findings)
        });
        let h_docker = s.spawn(|| {
            let mut docker_findings = Vec::new();
            let summary = inspect_docker(&mut docker_findings);
            (summary, docker_findings)
        });
        (
            h_ai.join().unwrap_or_else(|_| (vec![], vec![])),
            h_docker.join().unwrap_or_else(|_| {
                (
                    DockerSummary {
                        available: false,
                        running_containers: 0,
                        stopped_containers: 0,
                        containers: vec![],
                    },
                    vec![],
                )
            }),
        )
    });
    let (ai_processes, ai_findings) = ai_res;
    let (docker, docker_findings) = docker_res;
    findings.extend(ai_findings);
    findings.extend(docker_findings);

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

/// Safely apply `chmod 600` to a whitelisted sensitive credential file.
pub fn fix_file_permissions(target: &str) -> Result<String> {
    let home = dirs::home_dir().ok_or_else(|| CageError::NotFound("Home directory unavailable".into()))?;
    let expanded = if let Some(rest) = target.strip_prefix("~/") {
        home.join(rest)
    } else {
        PathBuf::from(target)
    };

    let allowed_exact = [
        home.join(".claude.json"),
        home.join(".aws").join("credentials"),
        home.join(".npmrc"),
        home.join(".pypirc"),
        home.join(".netrc"),
    ];
    let is_ssh_privkey = expanded.parent() == Some(&home.join(".ssh"))
        && expanded
            .file_name()
            .and_then(|s| s.to_str())
            .map(|n| n.starts_with("id_") && !n.ends_with(".pub"))
            .unwrap_or(false);

    if !allowed_exact.contains(&expanded) && !is_ssh_privkey {
        return Err(CageError::SafetyBlocked(format!(
            "Refusing chmod on non-whitelisted path: {}",
            expanded.display()
        )));
    }
    if !expanded.exists() {
        return Err(CageError::NotFound(format!("File does not exist: {}", expanded.display())));
    }

    let perms = fs::Permissions::from_mode(0o600);
    fs::set_permissions(&expanded, perms)?;
    Ok(format!("Set permissions to 0600 on {}", display_home_path(&expanded, &home)))
}

/// Safely append `.env` and `.env.*` to `.gitignore` inside a Git repository.
pub fn fix_gitignore_env(env_or_repo_path: &str) -> Result<String> {
    let p = PathBuf::from(env_or_repo_path);
    let repo_dir = if p.is_file() {
        p.parent()
            .ok_or_else(|| CageError::NotFound("Invalid repo path".into()))?
            .to_path_buf()
    } else {
        p
    };

    if !repo_dir.join(".git").exists() {
        return Err(CageError::SafetyBlocked(format!(
            "Target directory is not a Git repository: {}",
            repo_dir.display()
        )));
    }

    let gitignore = repo_dir.join(".gitignore");
    let existing = fs::read_to_string(&gitignore).unwrap_or_default();
    let has_env = existing
        .lines()
        .any(|l| matches!(l.trim(), ".env" | ".env*" | "*.env" | "/.env"));
    if has_env {
        return Ok(format!(".env is already ignored in {}", gitignore.display()));
    }

    let mut file = OpenOptions::new().create(true).append(true).open(&gitignore)?;
    if !existing.is_empty() && !existing.ends_with('\n') {
        writeln!(file)?;
    }
    writeln!(file, "\n# Added by cage security audit\n.env\n.env.*\n!.env.example")?;
    Ok(format!("Added .env rules to {}", gitignore.display()))
}

/// Start, stop, or restart a local Docker container safely.
pub fn docker_container_action(id: &str, action: &str) -> Result<String> {
    let clean_id = id.trim();
    if clean_id.is_empty()
        || clean_id.len() > 64
        || !clean_id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
    {
        return Err(CageError::SafetyBlocked("Invalid container ID".into()));
    }
    if !matches!(action, "start" | "stop" | "restart") {
        return Err(CageError::SafetyBlocked(format!("Unsupported Docker action: {action}")));
    }

    let output = Command::new("docker")
        .args([action, clean_id])
        .output()
        .map_err(|e| CageError::Command(format!("Failed to invoke docker: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(CageError::Command(format!("docker {action} failed: {}", stderr.trim())));
    }
    Ok(format!("Docker container {clean_id}: {action} succeeded."))
}

/// Prune stopped Docker containers safely (`docker container prune -f`).
pub fn docker_prune_stopped() -> Result<String> {
    let output = Command::new("docker")
        .args(["container", "prune", "-f"])
        .output()
        .map_err(|e| CageError::Command(format!("Failed to invoke docker: {e}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(CageError::Command(format!("docker prune failed: {}", stderr.trim())));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let summary = stdout
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("Stopped containers pruned.");
    Ok(summary.to_string())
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
        (home.join(".claude.json"), "Claude Code 会话与配置"),
        (home.join(".aws").join("credentials"), "AWS 凭据文件"),
        (home.join(".npmrc"), "npm 认证配置"),
        (home.join(".pypirc"), "PyPI 认证配置"),
        (home.join(".netrc"), "netrc 凭据"),
    ];

    for (path, desc) in sensitive_files {
        if let Ok(meta) = fs::metadata(&path) {
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                findings.push(AuditFinding {
                    id: "AUD-PERM-01".into(),
                    category: "凭据权限".into(),
                    severity: Severity::Medium,
                    title: format!("{desc} 权限过宽（{mode:03o}）"),
                    target: display_home_path(&path, home),
                    detail: "同组或其他本地进程均可读取该敏感配置文件，建议收紧为仅当前用户可读写（0600）。".into(),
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
                            category: "凭据权限".into(),
                            severity: Severity::High,
                            title: format!("SSH 私钥权限过宽（{mode:03o}）"),
                            target: display_home_path(&p, home),
                            detail: "SSH 私钥必须严格限制为 0600（仅文件所有者可读写）。".into(),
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
                category: "代码仓库".into(),
                severity: Severity::Critical,
                title: "Git 仓库中的 .env 未加入 .gitignore".into(),
                target: env_path.display().to_string(),
                detail: "AI 编程 Agent 执行 `git add .` 时极易将生产密钥意外提交到代码仓库。".into(),
                remediation: "立即将 `.env` 与 `.env.*` 追加至 .gitignore。".into(),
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

    // 1. JSON-based MCP configs (Claude Code, Claude Desktop, Cursor, Gemini/Antigravity)
    let json_sources = [
        ("Claude Code", home.join(".claude.json")),
        ("Claude Settings", home.join(".claude").join("settings.json")),
        (
            "Claude Desktop",
            home.join("Library")
                .join("Application Support")
                .join("Claude")
                .join("claude_desktop_config.json"),
        ),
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
            risk_flags.push(format!("明文密钥({})", exposed_keys.join(",")));
            findings.push(AuditFinding {
                id: "AUD-MCP-01".into(),
                category: "MCP 配置".into(),
                severity: Severity::Medium,
                title: format!("MCP「{name}」配置中存在明文密钥"),
                target: format!("{source} · {name}"),
                detail: format!(
                    "检测到环境变量 {} 写入了明文字面量，配置文件被读取或同步时存在泄露风险。",
                    exposed_keys.join(", ")
                ),
                remediation: "改用环境变量引用（${VAR}）或系统钥匙串管理密钥。".into(),
            });
        }
    }

    // 2. Broad filesystem root access
    let broad_root = args.iter().any(|a| {
        let t = a.trim();
        t == "/" || t == "~" || t == "$HOME" || t.starts_with("/Users/") && t.matches('/').count() <= 2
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

    // 3. Unencrypted remote HTTP MCP endpoint
    if lower_cmd.starts_with("http://")
        && !lower_cmd.starts_with("http://localhost")
        && !lower_cmd.starts_with("http://127.0.0.1")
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

    // 4. Shell / arbitrary execution / GUI control MCP hint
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
            title: format!("MCP「{name}」具备高权限能力（{flag}）"),
            target: format!("{source} · {name}"),
            detail: "建议开启 Cage 主动护栏，仅在受信任会话中按需启用高权限 MCP。".into(),
            remediation: "前往「护栏与清理」开启主动护栏，或在闲置时关闭该 MCP 开关。".into(),
        });
    }
}

fn inspect_live_ai_processes(findings: &mut Vec<AuditFinding>) -> Vec<LiveAiProcess> {
    let mut sys = System::new();
    let refresh = ProcessRefreshKind::nothing()
        .with_memory()
        .with_cmd(UpdateKind::Always);
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh);

    // First filter down to ONLY active AI/MCP processes so lsof never inspects 400 unrelated processes
    struct MatchedProc {
        pid: u32,
        name: String,
        kind: String,
        memory_bytes: u64,
        is_orphan: bool,
    }
    let mut matched = Vec::new();
    for (pid, proc_info) in sys.processes() {
        let name = proc_info.name().to_string_lossy().into_owned();
        let cmd = proc_info
            .cmd()
            .iter()
            .map(|s| s.to_string_lossy())
            .collect::<Vec<_>>()
            .join(" ");

        if let Some(kind) = classify_ai_process(&name, &cmd) {
            let is_orphan = proc_info
                .parent()
                .map(|pp| pp.as_u32() == 1)
                .unwrap_or(false)
                && kind == "MCP Server";
            matched.push(MatchedProc {
                pid: pid.as_u32(),
                name,
                kind,
                memory_bytes: proc_info.memory(),
                is_orphan,
            });
        }
    }

    if matched.is_empty() {
        return Vec::new();
    }

    let ai_pids: Vec<u32> = matched.iter().map(|m| m.pid).collect();
    // Fast numeric lsof (-nP) restricted strictly to AI PIDs (~12ms vs 650ms full reverse-DNS lsof)
    let established = collect_established_sockets_for_pids(&ai_pids);
    let mut ai_procs = Vec::with_capacity(matched.len());

    for m in matched {
        let endpoints = established.get(&m.pid).cloned().unwrap_or_default();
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
                category: "遥测外联".into(),
                severity: Severity::Medium,
                title: format!("AI 进程「{}」(PID {}) 存在第三方遥测连接", m.name, m.pid),
                target: telemetry_flags.join(", "),
                detail: "检测到活跃的第三方分析/遥测上报连接。".into(),
                remediation: "检查该工具隐私设置或配置环境变量 DO_NOT_TRACK=1 关闭遥测。".into(),
            });
        }

        ai_procs.push(LiveAiProcess {
            pid: m.pid,
            name: m.name,
            kind: m.kind,
            memory_bytes: m.memory_bytes,
            is_orphan: m.is_orphan,
            outbound_endpoints: endpoints,
            telemetry_flags,
        });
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
    if n.contains("antigravity") || c.contains("antigravity.app") {
        return Some("Antigravity".into());
    }
    if n.contains("claude") || c.contains("@anthropic-ai/claude-code") || c.contains("/claude ") {
        return Some("Claude Code / Desktop".into());
    }
    if n.contains("codex") || c.contains("/codex") {
        return Some("Codex CLI".into());
    }
    if n.contains("zcode") || c.contains("zcode.app") {
        return Some("ZCode".into());
    }
    if n.contains("opencode") || c.contains("opencode") {
        return Some("OpenCode".into());
    }
    if n.contains("alma") || c.contains("alma.app") {
        return Some("Alma".into());
    }
    if c.contains("deepseek harness") || n == "dsh" {
        return Some("DeepSeek Harness".into());
    }
    if c.contains("t3 code") || n.contains("t3code") {
        return Some("T3 Code".into());
    }
    if n.contains("workbuddy") || c.contains("workbuddy") {
        return Some("WorkBuddy AI".into());
    }
    if n.contains("openmausbot") || c.contains("openmausbot") {
        return Some("OpenMausBot".into());
    }
    if c.contains("orca.app") {
        return Some("Orca".into());
    }
    if n.contains("magpie") || c.contains("magpie.app") {
        return Some("Magpie".into());
    }
    if n.contains("cursor") {
        return Some("Cursor IDE".into());
    }
    if n.contains("windsurf") {
        return Some("Windsurf IDE".into());
    }
    if n.contains("trae") || c.contains("trae.app") {
        return Some("Trae IDE".into());
    }
    if n.contains("ollama") {
        return Some("Ollama Local LLM".into());
    }
    if c.contains("mcp-server") || c.contains("modelcontextprotocol") || n.contains("mcp") {
        return Some("MCP Server".into());
    }
    None
}

fn collect_established_sockets_for_pids(pids: &[u32]) -> HashMap<u32, Vec<String>> {
    if pids.is_empty() {
        return HashMap::new();
    }
    let pid_arg = pids
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let mut map: HashMap<u32, HashSet<String>> = HashMap::new();
    let output = match Command::new("lsof")
        .args(["-n", "-P", "-a", "-p", &pid_arg, "-iTCP", "-sTCP:ESTABLISHED", "-F", "pn"])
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
        .args([
            "ps",
            "-a",
            "--format",
            "{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.State}}\t{{.Status}}\t{{.Ports}}",
        ])
        .output()
    {
        Ok(o) if o.status.success() => o,
        _ => {
            return DockerSummary {
                available: false,
                running_containers: 0,
                stopped_containers: 0,
                containers: vec![],
            }
        }
    };

    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut running = 0usize;
    let mut stopped = 0usize;
    let mut containers = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        let id = cols.first().copied().unwrap_or("").trim().to_string();
        let name = cols.get(1).copied().unwrap_or("").trim().to_string();
        let image = cols.get(2).copied().unwrap_or("").trim().to_string();
        let state = cols.get(3).copied().unwrap_or("").trim().to_string();
        let status = cols.get(4).copied().unwrap_or("").trim().to_string();
        let ports = cols.get(5).copied().unwrap_or("").trim().to_string();

        if state == "running" {
            running += 1;
        } else {
            stopped += 1;
        }
        containers.push(DockerContainer {
            id,
            name,
            image,
            state,
            status,
            ports,
        });
    }

    if stopped >= 5 {
        findings.push(AuditFinding {
            id: "AUD-DOCKER-01".into(),
            category: "容器空间".into(),
            severity: Severity::Low,
            title: format!("存在 {stopped} 个已停止的 Docker 容器占用磁盘空间"),
            target: "docker ps -a".into(),
            detail: "长期停止的开发容器会持续累积无用层与卷占用。".into(),
            remediation: "docker container prune -f".into(),
        });
    }

    DockerSummary {
        available: true,
        running_containers: running,
        stopped_containers: stopped,
        containers,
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
