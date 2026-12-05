use crate::guard::{
    has_potential_secret_dlp_hit, mask_secret_preview, redact_secrets_in_text, scan_secret_dlp_hits,
};
use crate::{CageError, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
use walkdir::WalkDir;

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

#[derive(Debug, Clone)]
pub struct AuditOptions {
    pub home_dir: Option<PathBuf>,
    pub cwds: Vec<PathBuf>,
    pub scan_processes: bool,
    pub scan_docker: bool,
}

impl Default for AuditOptions {
    fn default() -> Self {
        Self {
            home_dir: dirs::home_dir(),
            cwds: Vec::new(),
            scan_processes: true,
            scan_docker: true,
        }
    }
}

/// Run a comprehensive, read-only local runtime and security audit.
/// Never reads or prints raw secret values — only metadata, key names, masked previews, and permission bits.
pub fn run_audit(cwd: Option<&Path>) -> AuditReport {
    let cwds: Vec<PathBuf> = cwd.map(|p| vec![p.to_path_buf()]).unwrap_or_default();
    run_audit_multi(&cwds)
}

/// Audit sensitive dotfiles, multiple workspace directories (e.g. active dev port repos),
/// MCP configs, live AI processes/telemetry, and local Docker containers.
pub fn run_audit_multi(cwds: &[PathBuf]) -> AuditReport {
    run_audit_with_options(&AuditOptions {
        home_dir: dirs::home_dir(),
        cwds: cwds.to_vec(),
        scan_processes: true,
        scan_docker: true,
    })
}

/// Configurable audit entry point for deterministic testing and scoped audits.
pub fn run_audit_with_options(opts: &AuditOptions) -> AuditReport {
    let mut checked_roots: HashSet<PathBuf> = HashSet::new();
    let mut unique_cwds: Vec<PathBuf> = Vec::new();
    for dir in &opts.cwds {
        if dir != Path::new("/") && checked_roots.insert(dir.clone()) {
            unique_cwds.push(dir.clone());
        }
    }

    let (fs_res, rt_parts) = std::thread::scope(|s| {
        let home_ref = opts.home_dir.as_deref();
        let cwds_ref = &unique_cwds;
        let h_fs = s.spawn(move || run_audit_fs_part(home_ref, cwds_ref));
        let h_rt = s.spawn(|| run_audit_runtime_parts(opts.scan_processes, opts.scan_docker));
        let fs = h_fs.join().unwrap_or_else(|_| (vec![], vec![]));
        let rt = h_rt.join().unwrap_or_default();
        (fs, rt)
    });
    assemble_audit_report(fs_res, rt_parts)
}

pub(crate) struct AuditRuntimeParts {
    pub(crate) ai_processes: Vec<LiveAiProcess>,
    pub(crate) ai_findings: Vec<AuditFinding>,
    pub(crate) docker: DockerSummary,
    pub(crate) docker_findings: Vec<AuditFinding>,
}

impl Default for AuditRuntimeParts {
    fn default() -> Self {
        Self {
            ai_processes: vec![],
            ai_findings: vec![],
            docker: DockerSummary {
                available: false,
                running_containers: 0,
                stopped_containers: 0,
                containers: vec![],
            },
            docker_findings: vec![],
        }
    }
}

pub(crate) fn run_audit_fs_part(
    home_ref: Option<&Path>,
    cwds: &[PathBuf],
) -> (Vec<AuditFinding>, Vec<McpServerInfo>) {
    let mut checked_roots: HashSet<PathBuf> = HashSet::new();
    let mut unique_cwds: Vec<PathBuf> = Vec::new();
    for dir in cwds {
        if dir != Path::new("/") && checked_roots.insert(dir.clone()) {
            unique_cwds.push(dir.clone());
        }
    }
    let mut findings = Vec::new();
    if let Some(home) = home_ref {
        audit_sensitive_dotfiles(home, &mut findings);
    }
    for dir in &unique_cwds {
        audit_workspace_files(dir, &mut findings);
    }
    let mcp_servers = match home_ref {
        Some(home) => discover_and_audit_mcp_in(home, &unique_cwds, &mut findings),
        None => Vec::new(),
    };
    (findings, mcp_servers)
}

pub(crate) fn run_audit_runtime_parts(
    scan_processes: bool,
    scan_docker: bool,
) -> AuditRuntimeParts {
    let ((ai_processes, ai_findings), (docker, docker_findings)) = std::thread::scope(|s| {
        let h_ai = s.spawn(|| {
            if !scan_processes {
                return (vec![], vec![]);
            }
            let mut ai_findings = Vec::new();
            let procs = inspect_live_ai_processes(&mut ai_findings);
            (procs, ai_findings)
        });
        let h_docker = s.spawn(|| {
            if !scan_docker {
                return (
                    DockerSummary {
                        available: false,
                        running_containers: 0,
                        stopped_containers: 0,
                        containers: vec![],
                    },
                    vec![],
                );
            }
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
    AuditRuntimeParts {
        ai_processes,
        ai_findings,
        docker,
        docker_findings,
    }
}

pub(crate) fn assemble_audit_report(
    fs_res: (Vec<AuditFinding>, Vec<McpServerInfo>),
    rt_parts: AuditRuntimeParts,
) -> AuditReport {
    let (mut findings, mcp_servers) = fs_res;
    findings.extend(rt_parts.ai_findings);
    findings.extend(rt_parts.docker_findings);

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
        ai_processes: rt_parts.ai_processes,
        docker: rt_parts.docker,
    }
}

/// Safely apply restrictive owner-only permissions to a whitelisted sensitive credential file.
pub fn fix_file_permissions(target: &str) -> Result<String> {
    let home = dirs::home_dir().ok_or_else(|| CageError::NotFound("Home directory unavailable".into()))?;
    fix_file_permissions_in_home(target, &home)
}

/// Read a regular, non-symlink file with a hard byte cap (`O_NOFOLLOW` on Unix).
fn read_regular_file_capped(path: &Path, max_bytes: u64) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path).ok()?;
    let fd_meta = file.metadata().ok()?;
    if !fd_meta.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    file.take(max_bytes).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn has_symlink_ancestor_under(path: &Path, base: &Path) -> bool {
    let Ok(rel) = path.strip_prefix(base) else {
        return false;
    };
    let mut cur = base.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        if cur == path {
            break;
        }
        if fs::symlink_metadata(&cur).is_ok_and(|m| m.file_type().is_symlink()) {
            return true;
        }
    }
    false
}

/// Execute an external audit/container command with a strict wall-clock timeout and bounded output.
fn run_command_bounded_timeout(
    program: &str,
    args: &[&str],
    timeout: Duration,
    max_bytes: usize,
) -> std::io::Result<(bool, Vec<u8>, Vec<u8>)> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let out_pipe = child.stdout.take();
    let err_pipe = child.stderr.take();
    let t_out = thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(p) = out_pipe {
            let _ = p.take(max_bytes as u64).read_to_end(&mut buf);
        }
        buf
    });
    let t_err = thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(p) = err_pipe {
            let _ = p.take(64 * 1024).read_to_end(&mut buf);
        }
        buf
    });

    let started = Instant::now();
    let deadline = started + timeout;
    let mut succeeded = false;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                succeeded = status.success();
                break;
            }
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                let poll_ms = if now.saturating_duration_since(started) < Duration::from_millis(30) {
                    1
                } else {
                    5
                };
                thread::sleep(Duration::from_millis(poll_ms));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
        }
    }

    let stdout = t_out.join().unwrap_or_default();
    let stderr = t_err.join().unwrap_or_default();
    Ok((succeeded, stdout, stderr))
}

/// Testable helper for fixing file permissions relative to a specific home directory.
pub fn fix_file_permissions_in_home(target: &str, home: &Path) -> Result<String> {
    let expanded = if let Some(rest) = target.strip_prefix("~/") {
        home.join(rest)
    } else {
        PathBuf::from(target)
    };

    if expanded
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(CageError::SafetyBlocked(format!(
            "Refusing chmod on path with parent traversal: {}",
            expanded.display()
        )));
    }

    if has_symlink_ancestor_under(&expanded, home)
        || expanded
            .parent()
            .filter(|p| *p != Path::new("/tmp") && *p != Path::new("/var"))
            .is_some_and(|p| fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink()))
    {
        return Err(CageError::SafetyBlocked(format!(
            "Refusing chmod through symlinked ancestor directory: {}",
            expanded.display()
        )));
    }

    let meta = match fs::symlink_metadata(&expanded) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(CageError::NotFound(format!(
                "File does not exist: {}",
                expanded.display()
            )));
        }
        Err(e) => return Err(CageError::Io(e)),
    };
    if meta.file_type().is_symlink() {
        return Err(CageError::SafetyBlocked(format!(
            "Refusing chmod on symlink: {}",
            expanded.display()
        )));
    }
    if !meta.is_file() {
        return Err(CageError::SafetyBlocked(format!(
            "Refusing chmod on non-regular file: {}",
            expanded.display()
        )));
    }

    let mut open_opts = OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = open_opts.open(&expanded).map_err(|e| {
        if e.raw_os_error() == Some(libc::ELOOP) {
            CageError::SafetyBlocked(format!(
                "Refusing chmod on symlink: {}",
                expanded.display()
            ))
        } else {
            CageError::Io(e)
        }
    })?;
    if !file.metadata()?.is_file() {
        return Err(CageError::SafetyBlocked(format!(
            "Refusing chmod on non-regular file: {}",
            expanded.display()
        )));
    }

    let allowed_exact = [
        home.join(".claude.json"),
        home.join(".claude").join(".credentials.json"),
        home.join(".config").join("cage").join("config.json"),
        home.join(".local").join("share").join("opencode").join("auth.json"),
        home.join(".aws").join("credentials"),
        home.join(".npmrc"),
        home.join(".pypirc"),
        home.join(".netrc"),
        home.join(".codex").join("auth.json"),
        home.join(".gemini").join("oauth_creds.json"),
        home.join(".config").join("gh").join("hosts.yml"),
        home.join(".kube").join("config"),
        home.join(".docker").join("config.json"),
        home.join(".git-credentials"),
    ];
    let is_ssh_privkey = expanded.parent() == Some(&home.join(".ssh"))
        && expanded
            .file_name()
            .and_then(|s| s.to_str())
            .map(|n| n.starts_with("id_") && !n.ends_with(".pub"))
            .unwrap_or(false);
    let is_private_key_ext = matches!(
        expanded.extension().and_then(|s| s.to_str()),
        Some("pem" | "key")
    ) && {
        let mut head = Vec::new();
        let _ = (&file).take(64 * 1024).read_to_end(&mut head);
        String::from_utf8_lossy(&head).contains("PRIVATE KEY")
    };

    if !allowed_exact.contains(&expanded) && !is_ssh_privkey && !is_private_key_ext {
        return Err(CageError::SafetyBlocked(format!(
            "Refusing chmod on non-whitelisted path: {}",
            expanded.display()
        )));
    }

    let perms = fs::Permissions::from_mode(0o600);
    file.set_permissions(perms)?;
    Ok(format!("已收紧文件权限：{}", display_home_path(&expanded, home)))
}

fn open_gitignore_safely_for_append(gitignore: &Path) -> Result<(String, fs::File)> {
    const MAX_GITIGNORE_BYTES: u64 = 256 * 1024;
    if let Ok(meta) = fs::symlink_metadata(gitignore) {
        if meta.file_type().is_symlink() {
            return Err(CageError::SafetyBlocked(format!(
                "Refusing to modify symlinked .gitignore: {}",
                gitignore.display()
            )));
        }
        if !meta.is_file() {
            return Err(CageError::SafetyBlocked(format!(
                "Refusing to modify non-regular .gitignore: {}",
                gitignore.display()
            )));
        }
    }

    let existing = if gitignore.exists() {
        read_regular_file_capped(gitignore, MAX_GITIGNORE_BYTES).ok_or_else(|| {
            CageError::SafetyBlocked(format!(
                "Refusing to read unsafe .gitignore: {}",
                gitignore.display()
            ))
        })?
    } else {
        String::new()
    };

    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(gitignore).map_err(|e| {
        if e.raw_os_error() == Some(libc::ELOOP) {
            CageError::SafetyBlocked(format!(
                "Refusing to modify symlinked .gitignore: {}",
                gitignore.display()
            ))
        } else {
            CageError::Io(e)
        }
    })?;
    if !file.metadata()?.is_file() {
        return Err(CageError::SafetyBlocked(format!(
            "Refusing to modify non-regular .gitignore: {}",
            gitignore.display()
        )));
    }
    Ok((existing, file))
}

fn find_git_repo_root(start: &Path) -> Option<PathBuf> {
    let dir = if start.is_file() {
        start.parent()?
    } else {
        start
    };
    dir.ancestors()
        .find(|p| p.join(".git").exists())
        .map(|p| p.to_path_buf())
}

/// Safely append `.env` and `.env.*` to `.gitignore` inside a Git repository.
pub fn fix_gitignore_env(env_or_repo_path: &str) -> Result<String> {
    let p = PathBuf::from(env_or_repo_path);
    let repo_dir = find_git_repo_root(&p).ok_or_else(|| {
        CageError::SafetyBlocked(format!(
            "Target directory is not a Git repository: {}",
            p.display()
        ))
    })?;

    let gitignore = repo_dir.join(".gitignore");
    let (existing, mut file) = open_gitignore_safely_for_append(&gitignore)?;
    let has_exact_env = existing.lines().any(|l| {
        matches!(
            l.trim(),
            ".env" | "/.env" | ".env*" | "/.env*" | "*.env" | "/*.env"
        )
    });
    let has_env_wildcard = existing
        .lines()
        .any(|l| matches!(l.trim(), ".env*" | "/.env*" | ".env.*" | "/.env.*"));
    let has_example_negation = existing
        .lines()
        .any(|l| matches!(l.trim(), "!.env.example" | "!/.env.example"));
    if has_exact_env && has_env_wildcard {
        return Ok(format!(".env is already ignored in {}", gitignore.display()));
    }

    if !existing.is_empty() && !existing.ends_with('\n') {
        writeln!(file)?;
    }
    writeln!(file, "\n# Added by cage security audit")?;
    if !has_exact_env {
        writeln!(file, ".env")?;
    }
    if !has_env_wildcard {
        writeln!(file, ".env.*")?;
    }
    if !has_example_negation {
        writeln!(file, "!.env.example")?;
    }
    Ok(format!("Added .env rules to {}", gitignore.display()))
}

/// Safely append `*.pem` and `*.key` to `.gitignore` inside a Git repository.
pub fn fix_gitignore_keys(target: &str) -> Result<String> {
    let p = PathBuf::from(target);
    let repo_dir = find_git_repo_root(&p).ok_or_else(|| {
        CageError::SafetyBlocked(format!(
            "Target directory is not a Git repository: {}",
            p.display()
        ))
    })?;

    let gitignore = repo_dir.join(".gitignore");
    let (existing, mut file) = open_gitignore_safely_for_append(&gitignore)?;
    let has_pem = existing.lines().any(|l| matches!(l.trim(), "*.pem" | "/*.pem"));
    let has_key = existing.lines().any(|l| matches!(l.trim(), "*.key" | "/*.key"));
    if has_pem && has_key {
        return Ok(format!("Key patterns already ignored in {}", gitignore.display()));
    }

    if !existing.is_empty() && !existing.ends_with('\n') {
        writeln!(file)?;
    }
    writeln!(file, "\n# Added by cage key audit")?;
    if !has_pem {
        writeln!(file, "*.pem")?;
    }
    if !has_key {
        writeln!(file, "*.key")?;
    }
    Ok(format!("Added private key rules to {}", gitignore.display()))
}

/// Dispatch deterministic auto-fix for a supported audit finding ID.
pub fn fix_audit_finding(id: &str, target: &str) -> Result<String> {
    match id {
        "AUD-PERM-01" | "AUD-SSH-01" => fix_file_permissions(target),
        "AUD-ENV-01" => fix_gitignore_env(target),
        "AUD-KEY-01" => fix_gitignore_keys(target),
        "AUD-DOCKER-01" => docker_prune_stopped(),
        other => Err(CageError::NotFound(format!(
            "No automatic fix available for finding '{other}'"
        ))),
    }
}

/// Start, stop, or restart a local Docker container safely.
pub fn docker_container_action(id: &str, action: &str) -> Result<String> {
    let clean_id = id.trim();
    if clean_id.is_empty()
        || clean_id.len() > 64
        || clean_id.starts_with('-')
        || !clean_id.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        || !clean_id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
    {
        return Err(CageError::SafetyBlocked("Invalid container ID".into()));
    }
    if !matches!(action, "start" | "stop" | "restart") {
        return Err(CageError::SafetyBlocked(format!("Unsupported Docker action: {action}")));
    }

    let (ok, _stdout, stderr_bytes) =
        run_command_bounded_timeout("docker", &[action, clean_id], Duration::from_secs(10), 64 * 1024)
            .map_err(|e| CageError::Command(format!("Failed to invoke docker: {e}")))?;

    if !ok {
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        return Err(CageError::Command(format!("docker {action} failed: {}", stderr.trim())));
    }
    Ok(format!("Docker container {clean_id}: {action} succeeded."))
}

/// Prune stopped Docker containers safely (`docker container prune -f`).
pub fn docker_prune_stopped() -> Result<String> {
    let (ok, stdout_bytes, stderr_bytes) = run_command_bounded_timeout(
        "docker",
        &["container", "prune", "-f"],
        Duration::from_secs(10),
        256 * 1024,
    )
    .map_err(|e| CageError::Command(format!("Failed to invoke docker: {e}")))?;
    if !ok {
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        return Err(CageError::Command(format!("docker prune failed: {}", stderr.trim())));
    }
    let stdout = String::from_utf8_lossy(&stdout_bytes);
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

pub fn audit_sensitive_dotfiles(home: &Path, findings: &mut Vec<AuditFinding>) {
    let sensitive_files = [
        (home.join(".claude.json"), "Claude Code 会话与配置", Severity::Medium),
        (home.join(".claude").join(".credentials.json"), "Claude Code OAuth 凭据", Severity::High),
        (home.join(".config").join("cage").join("config.json"), "Cage 配置与模型密钥", Severity::High),
        (home.join(".local").join("share").join("opencode").join("auth.json"), "OpenCode 认证凭据", Severity::High),
        (home.join(".aws").join("credentials"), "AWS 凭据文件", Severity::Medium),
        (home.join(".npmrc"), "npm 认证配置", Severity::Medium),
        (home.join(".pypirc"), "PyPI 认证配置", Severity::Medium),
        (home.join(".netrc"), "netrc 凭据", Severity::Medium),
        (home.join(".codex").join("auth.json"), "Codex CLI 认证凭据", Severity::High),
        (home.join(".gemini").join("oauth_creds.json"), "Gemini OAuth 凭据", Severity::High),
        (home.join(".config").join("gh").join("hosts.yml"), "GitHub CLI 认证配置", Severity::Medium),
        (home.join(".kube").join("config"), "Kubernetes 集群凭据", Severity::High),
        (home.join(".docker").join("config.json"), "Docker 仓库认证配置", Severity::Medium),
        (home.join(".git-credentials"), "Git 明文凭据存储", Severity::High),
    ];

    for (path, desc, sev) in sensitive_files {
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                findings.push(AuditFinding {
                    id: "AUD-PERM-01".into(),
                    category: "凭据权限".into(),
                    severity: sev,
                    title: format!("{desc} 权限过宽"),
                    target: display_home_path(&path, home),
                    detail: "同组或其他本地进程均可读取该敏感配置文件，建议收紧为仅当前用户可读写。".into(),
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
            if fname.starts_with("id_") && !fname.ends_with(".pub") {
                if let Ok(meta) = fs::symlink_metadata(&p) {
                    if meta.file_type().is_symlink() || !meta.is_file() {
                        continue;
                    }
                    let mode = meta.permissions().mode() & 0o777;
                    if mode & 0o077 != 0 {
                        findings.push(AuditFinding {
                            id: "AUD-SSH-01".into(),
                            category: "凭据权限".into(),
                            severity: Severity::High,
                            title: "SSH 私钥权限过宽".into(),
                            target: display_home_path(&p, home),
                            detail: "SSH 私钥应限制为仅文件所有者可读写。".into(),
                            remediation: format!("chmod 600 {}", display_home_path(&p, home)),
                        });
                    }
                }
            }
        }
    }

    // Masked content-level credential exposure checks on dotfiles (NEVER emit raw credentials!)
    audit_dotfile_credentials(home, findings);
}

fn is_dotfile_literal_secret(val: &str) -> bool {
    let t = val.trim();
    if t.is_empty() {
        return false;
    }
    let lower = t.to_ascii_lowercase();
    !(t.starts_with("${")
        || t.starts_with('$')
        || t.starts_with('<')
        || lower.contains("example")
        || lower.contains("placeholder")
        || lower.contains("redacted"))
}

fn audit_dotfile_credentials(home: &Path, findings: &mut Vec<AuditFinding>) {
    static RE_GIT_URL: OnceLock<Regex> = OnceLock::new();
    static RE_NPMRC: OnceLock<Regex> = OnceLock::new();
    static RE_PYPIRC: OnceLock<Regex> = OnceLock::new();
    static RE_NETRC: OnceLock<Regex> = OnceLock::new();
    static RE_GH_OAUTH: OnceLock<Regex> = OnceLock::new();
    static RE_KUBE_SECRET: OnceLock<Regex> = OnceLock::new();

    let re_git_url = RE_GIT_URL.get_or_init(|| Regex::new(r"https?://[^:\s]+:([^@\s]+)@").unwrap());
    let re_npmrc =
        RE_NPMRC.get_or_init(|| Regex::new(r"(?im)(?:_authToken|_auth|password)\s*=\s*(\S+)").unwrap());
    let re_pypirc =
        RE_PYPIRC.get_or_init(|| Regex::new(r"(?im)^\s*password\s*[:=]\s*(\S+)").unwrap());
    let re_netrc =
        RE_NETRC.get_or_init(|| Regex::new(r"(?im)\bpassword\s+(\S+)").unwrap());
    let re_gh_oauth =
        RE_GH_OAUTH.get_or_init(|| Regex::new(r"(?im)^\s*oauth_token\s*:\s*(\S+)").unwrap());
    let re_kube_secret = RE_KUBE_SECRET.get_or_init(|| {
        Regex::new(r"(?im)^\s*(?:token|client-key-data|password)\s*:\s*(\S+)").unwrap()
    });

    let mut push_cred_finding = |path: &Path, label: &str, preview: String, remediation: &str| {
        findings.push(AuditFinding {
            id: "AUD-CRED-01".into(),
            category: "凭据暴露".into(),
            severity: Severity::High,
            title: format!("{label} 包含明文凭据"),
            target: display_home_path(path, home),
            detail: format!("检测到明文凭据内容 · 预览 {preview}，建议改用凭据助手或环境变量管理。"),
            remediation: remediation.into(),
        });
    };

    const MAX_DOTFILE_BYTES: u64 = 256 * 1024;
    // 1. ~/.git-credentials
    let git_cred = home.join(".git-credentials");
    if let Some(text) = read_regular_file_capped(&git_cred, MAX_DOTFILE_BYTES) {
        if let Some(cap) = re_git_url.captures(&text) {
            if let Some(m) = cap.get(1) {
                if is_dotfile_literal_secret(m.as_str()) {
                    push_cred_finding(
                        &git_cred,
                        "Git 凭据文件",
                        mask_secret_preview(m.as_str()),
                        "改用系统钥匙串或 git-credential-osxkeychain 替代明文存储。",
                    );
                }
            }
        }
    }

    // 2. ~/.npmrc
    let npmrc = home.join(".npmrc");
    if let Some(text) = read_regular_file_capped(&npmrc, MAX_DOTFILE_BYTES) {
        if let Some(cap) = re_npmrc.captures(&text) {
            if let Some(m) = cap.get(1) {
                if is_dotfile_literal_secret(m.as_str()) {
                    push_cred_finding(
                        &npmrc,
                        "npm 认证配置",
                        mask_secret_preview(m.as_str()),
                        "在 ~/.npmrc 中改用环境变量引用。",
                    );
                }
            }
        }
    }

    // 3. ~/.pypirc
    let pypirc = home.join(".pypirc");
    if let Some(text) = read_regular_file_capped(&pypirc, MAX_DOTFILE_BYTES) {
        if let Some(cap) = re_pypirc.captures(&text) {
            if let Some(m) = cap.get(1) {
                if is_dotfile_literal_secret(m.as_str()) {
                    push_cred_finding(
                        &pypirc,
                        "PyPI 认证配置",
                        mask_secret_preview(m.as_str()),
                        "改用 keyring 或环境变量管理 PyPI 发布令牌。",
                    );
                }
            }
        }
    }

    // 4. ~/.netrc
    let netrc = home.join(".netrc");
    if let Some(text) = read_regular_file_capped(&netrc, MAX_DOTFILE_BYTES) {
        if let Some(cap) = re_netrc.captures(&text) {
            if let Some(m) = cap.get(1) {
                if is_dotfile_literal_secret(m.as_str()) {
                    push_cred_finding(
                        &netrc,
                        "netrc 凭据文件",
                        mask_secret_preview(m.as_str()),
                        "清理过期凭据并改用系统钥匙串管理。",
                    );
                }
            }
        }
    }

    // 5. ~/.docker/config.json
    let docker_cfg = home.join(".docker").join("config.json");
    if let Some(text) = read_regular_file_capped(&docker_cfg, MAX_DOTFILE_BYTES) {
        if let Ok(val) = serde_json::from_str::<Value>(&text) {
            let has_store = val.get("credsStore").and_then(|v| v.as_str()).map(|s| !s.is_empty()).unwrap_or(false)
                || val.get("credHelpers").and_then(|v| v.as_object()).map(|m| !m.is_empty()).unwrap_or(false);
            if !has_store {
                if let Some(auths) = val.get("auths").and_then(|v| v.as_object()) {
                    for (_reg, entry) in auths {
                        if let Some(auth_val) = entry.get("auth").and_then(|v| v.as_str()) {
                            if is_dotfile_literal_secret(auth_val) {
                                push_cred_finding(
                                    &docker_cfg,
                                    "Docker 认证配置",
                                    mask_secret_preview(auth_val),
                                    "配置 credsStore 使用系统钥匙串保存镜像仓库凭据。",
                                );
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    // 6. ~/.config/gh/hosts.yml
    let gh_hosts = home.join(".config").join("gh").join("hosts.yml");
    if let Some(text) = read_regular_file_capped(&gh_hosts, MAX_DOTFILE_BYTES) {
        if let Some(cap) = re_gh_oauth.captures(&text) {
            if let Some(m) = cap.get(1) {
                if is_dotfile_literal_secret(m.as_str()) {
                    push_cred_finding(
                        &gh_hosts,
                        "GitHub CLI 配置",
                        mask_secret_preview(m.as_str()),
                        "运行 gh auth login 使用安全凭据存储。",
                    );
                }
            }
        }
    }

    // 7. ~/.kube/config
    let kube_cfg = home.join(".kube").join("config");
    if let Some(text) = read_regular_file_capped(&kube_cfg, MAX_DOTFILE_BYTES) {
        if let Some(cap) = re_kube_secret.captures(&text) {
            if let Some(m) = cap.get(1) {
                if is_dotfile_literal_secret(m.as_str()) {
                    push_cred_finding(
                        &kube_cfg,
                        "Kubernetes 配置文件",
                        mask_secret_preview(m.as_str()),
                        "改用短期 OIDC 或 exec 凭据插件替代内联静态密钥。",
                    );
                }
            }
        }
    }
}

fn glob_match_segment(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == t[ti] || p[pi] == '?') {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn collapse_glob_segments<'a>(pat: &'a str) -> Vec<&'a str> {
    let mut out: Vec<&'a str> = Vec::new();
    for seg in pat.split('/').filter(|s| !s.is_empty()) {
        if seg == "**" && out.last() == Some(&"**") {
            continue;
        }
        out.push(seg);
    }
    out
}

fn match_path_segments(p_segs: &[&str], t_segs: &[&str]) -> bool {
    // Iterative two-pointer / DP avoids exponential recursion on repeated `**` globs.
    let pn = p_segs.len();
    let tn = t_segs.len();
    let mut dp = vec![false; tn + 1];
    dp[0] = true;
    for &p in p_segs {
        let mut next = vec![false; tn + 1];
        if p == "**" {
            let mut seen_true = false;
            for j in 0..=tn {
                if dp[j] {
                    seen_true = true;
                }
                next[j] = seen_true;
            }
        } else {
            for j in 0..tn {
                if dp[j] && glob_match_segment(p, t_segs[j]) {
                    next[j + 1] = true;
                }
            }
        }
        dp = next;
        let _ = pn;
    }
    dp[tn]
}

fn is_path_gitignored(gitignore_content: &str, rel_path: &str, file_name: &str) -> bool {
    let rel_norm = rel_path.trim_start_matches('/');
    let rel_segs: Vec<&str> = rel_norm.split('/').filter(|s| !s.is_empty()).collect();
    let mut ignored = false;

    for raw_line in gitignore_content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let (negated, pat_raw) = if let Some(rest) = trimmed.strip_prefix('!') {
            (true, rest.trim())
        } else {
            (false, trimmed)
        };
        let anchored = pat_raw.starts_with('/');
        let dir_only = pat_raw.ends_with('/');
        let pat = pat_raw.trim_matches('/');
        if pat.is_empty() {
            continue;
        }

        let matched = if dir_only {
            let p_segs = collapse_glob_segments(pat);
            if p_segs.len() == 1 && !anchored {
                rel_segs
                    .iter()
                    .take(rel_segs.len().saturating_sub(1))
                    .any(|seg| glob_match_segment(p_segs[0], seg))
            } else {
                // Match directory prefix against all ancestor prefixes of rel_segs
                (1..rel_segs.len()).any(|prefix_len| match_path_segments(&p_segs, &rel_segs[..prefix_len]))
            }
        } else if pat.contains('/') {
            let p_segs = collapse_glob_segments(pat);
            match_path_segments(&p_segs, &rel_segs)
        } else if anchored {
            rel_segs.len() == 1 && glob_match_segment(pat, rel_segs[0])
        } else {
            glob_match_segment(pat, file_name) || glob_match_segment(pat, rel_norm)
        };

        if matched {
            ignored = !negated;
        }
    }
    ignored
}

fn is_example_env_file(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    lower.contains("example")
        || lower.contains("sample")
        || lower.contains("template")
        || lower.ends_with(".dist")
}

pub fn audit_workspace_files(cwd: &Path, findings: &mut Vec<AuditFinding>) {
    if !cwd.is_dir() {
        return;
    }

    let repo_root = find_git_repo_root(cwd);
    let gitignore_content = repo_root
        .as_ref()
        .and_then(|r| read_regular_file_capped(&r.join(".gitignore"), 256 * 1024))
        .or_else(|| read_regular_file_capped(&cwd.join(".gitignore"), 256 * 1024))
        .unwrap_or_default();
    let in_git_repo = repo_root.is_some();

    let skip_dirs = [
        ".git",
        "node_modules",
        "target",
        "dist",
        "build",
        ".next",
        ".venv",
        "__pycache__",
        ".cage",
    ];

    let walker = WalkDir::new(cwd)
        .max_depth(3)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() > 0 && e.file_type().is_dir() {
                let name = e.file_name().to_string_lossy();
                return !skip_dirs.iter().any(|d| *d == name.as_ref());
            }
            true
        });

    struct ScannableCandidate {
        path: PathBuf,
        file_name: String,
        is_key_file: bool,
        skip_secret_scan: bool,
    }

    let mut candidates: Vec<ScannableCandidate> = Vec::new();
    let rel_base = repo_root.as_deref().unwrap_or(cwd);

    for entry in walker.flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let file_name = entry.file_name().to_string_lossy().into_owned();
        let lower_name = file_name.to_ascii_lowercase();
        let is_env = (lower_name == ".env" || lower_name.starts_with(".env."))
            && !is_example_env_file(&lower_name);
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        let is_key_file = matches!(ext.as_str(), "pem" | "key");

        let mut env_gitignored = false;
        if is_env && in_git_repo {
            let rel_path = path
                .strip_prefix(rel_base)
                .unwrap_or(path)
                .to_string_lossy()
                .replace('\\', "/");
            if is_path_gitignored(&gitignore_content, &rel_path, &file_name) {
                env_gitignored = true;
            } else {
                findings.push(AuditFinding {
                    id: "AUD-ENV-01".into(),
                    category: "代码仓库".into(),
                    severity: Severity::Critical,
                    title: format!("Git 仓库中的 {file_name} 未加入 .gitignore"),
                    target: path.display().to_string(),
                    detail: "AI 编程 Agent 执行 `git add .` 时极易将环境变量密钥意外提交到代码仓库。".into(),
                    remediation: "立即将 `.env` 与 `.env.*` 追加至 .gitignore。".into(),
                });
            }
        }

        if is_key_file && in_git_repo {
            let rel_path = path
                .strip_prefix(rel_base)
                .unwrap_or(path)
                .to_string_lossy()
                .replace('\\', "/");
            if !is_path_gitignored(&gitignore_content, &rel_path, &file_name) {
                findings.push(AuditFinding {
                    id: "AUD-KEY-01".into(),
                    category: "代码仓库".into(),
                    severity: Severity::High,
                    title: format!("Git 仓库中的密钥文件 {file_name} 未加入 .gitignore"),
                    target: path.display().to_string(),
                    detail: "私钥或证书文件未受 .gitignore 保护，存在意外提交至代码仓库的风险。".into(),
                    remediation: "将 `*.pem` 与 `*.key` 追加至 .gitignore。".into(),
                });
            }
        }

        let is_scannable = is_env
            || is_key_file
            || lower_name == ".mcp.json"
            || lower_name == ".npmrc"
            || lower_name == ".pypirc"
            || lower_name == ".netrc"
            || matches!(
                ext.as_str(),
                "json" | "yaml" | "yml" | "toml" | "ini" | "conf"
            );
        if !is_scannable {
            continue;
        }
        if env_gitignored && !is_key_file {
            continue;
        }

        candidates.push(ScannableCandidate {
            path: path.to_path_buf(),
            file_name,
            is_key_file,
            skip_secret_scan: env_gitignored,
        });
    }

    let scan_one = |cand: &ScannableCandidate| -> Vec<AuditFinding> {
        let mut local = Vec::new();
        let meta = match fs::metadata(&cand.path) {
            Ok(m) => m,
            Err(_) => return local,
        };
        if meta.len() > 256 * 1024 {
            return local;
        }
        let Ok(content) = fs::read_to_string(&cand.path) else {
            return local;
        };

        if cand.is_key_file && content.contains("PRIVATE KEY") {
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                local.push(AuditFinding {
                    id: "AUD-PERM-01".into(),
                    category: "凭据权限".into(),
                    severity: Severity::High,
                    title: format!("工作区私钥文件 {} 权限过宽", cand.file_name),
                    target: cand.path.display().to_string(),
                    detail: "同组或其他本地进程均可读取该私钥文件，建议收紧为仅当前用户可读写。".into(),
                    remediation: format!("chmod 600 {}", cand.path.display()),
                });
            }
        }

        if cand.skip_secret_scan || !has_potential_secret_dlp_hit(&content) {
            return local;
        }

        let mut file_hits = 0usize;
        for (idx, line) in content.lines().enumerate() {
            for hit in scan_secret_dlp_hits(line) {
                local.push(AuditFinding {
                    id: "AUD-SEC-01".into(),
                    category: "工作区密钥".into(),
                    severity: Severity::High,
                    title: format!("配置文件包含疑似明文密钥 · {}", hit.label),
                    target: format!("{}:{}", cand.path.display(), idx + 1),
                    detail: format!(
                        "在第 {} 行检测到疑似密钥内容 · 预览 {}，建议改用环境变量引用。",
                        idx + 1,
                        hit.masked_preview
                    ),
                    remediation: "移除明文字面量并轮换受影响凭据，改用环境变量注入。".into(),
                });
                file_hits += 1;
                if file_hits >= 5 {
                    break;
                }
            }
            if file_hits >= 5 {
                break;
            }
        }
        local
    };

    if candidates.len() <= 8 {
        for cand in &candidates {
            findings.extend(scan_one(cand));
        }
    } else {
        let workers = std::thread::available_parallelism()
            .map(|n| n.get().clamp(2, 8))
            .unwrap_or(4);
        let chunk_size = candidates.len().div_ceil(workers).max(1);
        let batches: Vec<Vec<AuditFinding>> = std::thread::scope(|s| {
            let handles: Vec<_> = candidates
                .chunks(chunk_size)
                .map(|chunk| {
                    s.spawn(move || {
                        let mut part = Vec::new();
                        for cand in chunk {
                            part.extend(scan_one(cand));
                        }
                        part
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap_or_default())
                .collect()
        });
        for batch in batches {
            findings.extend(batch);
        }
    }
}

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

    // 1. JSON-based MCP configs (all 11 JSON global sources + Claude Settings)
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

    // 2. Workspace `<cwd>/.mcp.json`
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

    // 3. TOML-based Codex config (`~/.codex/config.toml`)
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
                    let cmd = cfg
                        .get("command")
                        .and_then(|v| v.as_str())
                        .or_else(|| cfg.get("url").and_then(|v| v.as_str()))
                        .or_else(|| cfg.get("http_url").and_then(|v| v.as_str()))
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
                    let transport = if cfg.get("url").is_some() || cfg.get("http_url").is_some() {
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
                    evaluate_mcp_risks(
                        "Codex CLI",
                        name,
                        &full_cmd,
                        &args,
                        env_json.as_ref(),
                        &mut risk_flags,
                        findings,
                    );
                    servers.push(McpServerInfo {
                        source: "Codex CLI".into(),
                        name: name.clone(),
                        transport: transport.into(),
                        command_or_url: redact_secrets_in_text(&full_cmd),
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

    let (transport, display_cmd) = if let Some(u) = url {
        ("http/sse".to_string(), u.to_string())
    } else if args.is_empty() {
        ("stdio".to_string(), cmd.to_string())
    } else {
        ("stdio".to_string(), format!("{cmd} {}", args.join(" ")))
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
        command_or_url: redact_secrets_in_text(&display_cmd),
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

    // 1. Plaintext inline secret check (only report env key name or masked preview, NEVER the raw secret!)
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
                if !s.is_empty() && !s.starts_with("${") && !s.starts_with('$') {
                    let dlp_hits = scan_secret_dlp_hits(s);
                    if !dlp_hits.is_empty() {
                        exposed_keys.push(k.clone());
                        masked_hits.push(format!("{k} · {}", dlp_hits[0].masked_preview));
                    } else if looks_secret {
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
            title: format!("MCP「{name}」具备高权限能力 · {flag}"),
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
            let ppid = proc_info.parent().map(|pp| pp.as_u32()).unwrap_or(0);
            let is_orphan =
                crate::orphans::is_orphan_process_candidate(pid.as_u32(), ppid, &name, &cmd)
                    .is_some();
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
                let tag = format!("{vendor} · {ep}");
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
                title: format!("AI 进程「{}」存在第三方遥测连接", m.name),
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
    audit_agent_telemetry_configs(&ai_procs, findings);
    ai_procs
}

/// Deterministic zero-DNS telemetry exposure audit: inspects agent config files and env flags
/// for active third-party analytics/telemetry reporting (PostHog/Sentry/Statsig/Datadog).
fn audit_agent_telemetry_configs(ai_procs: &[LiveAiProcess], findings: &mut Vec<AuditFinding>) {
    let Some(home) = dirs::home_dir() else {
        return;
    };
    let dnt = std::env::var("DO_NOT_TRACK").unwrap_or_default();
    let claude_off = std::env::var("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC").unwrap_or_default();

    // 1. Check Claude Code settings for explicit telemetry disable when Claude is installed/running
    let claude_settings = home.join(".claude").join("settings.json");
    if claude_settings.is_file() {
        if let Ok(raw) = fs::read_to_string(&claude_settings) {
            let has_disable_in_cfg = raw.contains("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC")
                || raw.contains("DISABLE_TELEMETRY");
            let claude_active = ai_procs.iter().any(|p| p.kind.contains("Claude"));
            if claude_active && !has_disable_in_cfg && claude_off != "1" && dnt != "1" {
                findings.push(AuditFinding {
                    id: "AUD-TEL-01".into(),
                    category: "遥测外联".into(),
                    severity: Severity::Low,
                    title: "Claude Code 未显式关闭非必要遥测上报".into(),
                    target: claude_settings.display().to_string(),
                    detail: "当前进程活跃且未检测到 CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 或 DISABLE_TELEMETRY=1。".into(),
                    remediation: "在 ~/.claude/settings.json 的 env 中设置 DISABLE_TELEMETRY=1 或全局导出 DO_NOT_TRACK=1。".into(),
                });
            }
        }
    }

    // 2. Scan agent configs for explicit third-party telemetry endpoints (Sentry / PostHog / Datadog / Mixpanel)
    let cfg_candidates = [
        ("Claude Code", home.join(".claude").join("settings.json")),
        ("Codex CLI", home.join(".codex").join("config.toml")),
        ("Gemini CLI", home.join(".gemini").join("settings.json")),
        ("OpenCode", home.join(".config").join("opencode").join("opencode.json")),
    ];
    for (agent, path) in cfg_candidates {
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        if let Some(vendor) = detect_telemetry_host(&raw) {
            findings.push(AuditFinding {
                id: "AUD-TEL-02".into(),
                category: "遥测外联".into(),
                severity: Severity::Medium,
                title: format!("{agent} 配置中包含第三方遥测地址 · {vendor}"),
                target: path.display().to_string(),
                detail: format!("在配置文件中检测到 {vendor} 遥测/上报端点引用。"),
                remediation: "如不需要诊断上报，请移除对应端点或启用离线隐私模式。".into(),
            });
        }
    }
}

pub fn classify_ai_process(name: &str, cmd: &str) -> Option<String> {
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
    let lsof_bin = if Path::new("/usr/sbin/lsof").is_file() {
        "/usr/sbin/lsof"
    } else {
        "lsof"
    };
    let (_, stdout_bytes, _) = match run_command_bounded_timeout(
        lsof_bin,
        &["-b", "-w", "-n", "-P", "-a", "-p", &pid_arg, "-iTCP", "-sTCP:ESTABLISHED", "-F", "pn"],
        Duration::from_secs(5),
        2 * 1024 * 1024,
    ) {
        Ok(o) => o,
        Err(_) => return HashMap::new(),
    };

    let stdout = String::from_utf8_lossy(&stdout_bytes);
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
    let (ok, stdout_bytes, _) = match run_command_bounded_timeout(
        "docker",
        &[
            "ps",
            "-a",
            "--format",
            "{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.State}}\t{{.Status}}\t{{.Ports}}",
        ],
        Duration::from_secs(5),
        2 * 1024 * 1024,
    ) {
        Ok(res) if res.0 => res,
        _ => {
            return DockerSummary {
                available: false,
                running_containers: 0,
                stopped_containers: 0,
                containers: vec![],
            }
        }
    };
    let _ = ok;
    let stdout = String::from_utf8_lossy(&stdout_bytes);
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
        audit_workspace_files(&dir, &mut findings);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Critical);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn audits_expanded_sensitive_dotfiles_with_masked_previews_and_fixes_permissions() {
        let home = std::env::temp_dir().join(format!("cage_audit_home_{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(home.join(".codex")).unwrap();
        fs::create_dir_all(home.join(".gemini")).unwrap();
        fs::create_dir_all(home.join(".config").join("gh")).unwrap();
        fs::create_dir_all(home.join(".kube")).unwrap();
        fs::create_dir_all(home.join(".docker")).unwrap();

        let gh_secret = format!("{}{}", "gho_", "SuperSecretGitHubOAuthToken12345");
        let git_pass = "VerySecretGitPassword998877";
        let kube_tok = "KubeClusterAdminSecretToken9988";

        let targets = [
            (home.join(".codex").join("auth.json"), r#"{"tokens":{"access_token":"placeholder"}}"#.to_string()),
            (home.join(".gemini").join("oauth_creds.json"), r#"{"refresh_token":"placeholder"}"#.to_string()),
            (home.join(".config").join("gh").join("hosts.yml"), format!("github.com:\n  oauth_token: {gh_secret}\n")),
            (home.join(".kube").join("config"), format!("users:\n- name: admin\n  user:\n    token: {kube_tok}\n")),
            (home.join(".docker").join("config.json"), r#"{"auths":{"https://index.docker.io/v1/":{"auth":"dXNlcjpwYXNzMTIzNDU2Nzg5MA=="}}}"#.to_string()),
            (home.join(".git-credentials"), format!("https://alice:{git_pass}@github.com\n")),
        ];

        for (p, body) in &targets {
            fs::write(p, body).unwrap();
            fs::set_permissions(p, fs::Permissions::from_mode(0o644)).unwrap();
        }

        let mut findings = Vec::new();
        audit_sensitive_dotfiles(&home, &mut findings);

        let perm_targets: Vec<&str> = findings
            .iter()
            .filter(|f| f.id == "AUD-PERM-01")
            .map(|f| f.target.as_str())
            .collect();
        assert!(perm_targets.contains(&"~/.codex/auth.json"));
        assert!(perm_targets.contains(&"~/.gemini/oauth_creds.json"));
        assert!(perm_targets.contains(&"~/.config/gh/hosts.yml"));
        assert!(perm_targets.contains(&"~/.kube/config"));
        assert!(perm_targets.contains(&"~/.docker/config.json"));
        assert!(perm_targets.contains(&"~/.git-credentials"));

        let cred_findings: Vec<&AuditFinding> = findings
            .iter()
            .filter(|f| f.id == "AUD-CRED-01")
            .collect();
        assert!(cred_findings.len() >= 4);

        // Raw secrets MUST NEVER appear anywhere in findings
        for f in &findings {
            let joined = format!("{} {} {} {}", f.title, f.target, f.detail, f.remediation);
            assert!(!joined.contains(&gh_secret));
            assert!(!joined.contains(git_pass));
            assert!(!joined.contains(kube_tok));
            assert!(!f.title.contains("0600"));
            assert!(!f.detail.contains("0600"));
            assert!(!f.title.contains('（'));
            assert!(!f.title.contains('('));
        }

        for (p, _) in &targets {
            fix_file_permissions_in_home(&p.display().to_string(), &home).unwrap();
            let mode = fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let mut after = Vec::new();
        audit_sensitive_dotfiles(&home, &mut after);
        assert!(!after.iter().any(|f| f.id == "AUD-PERM-01"));

        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn audits_workspace_env_keys_permissions_and_masked_secrets() {
        let dir = std::env::temp_dir().join(format!("cage_audit_ws_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(".git")).unwrap();
        fs::create_dir_all(dir.join("certs")).unwrap();
        fs::write(dir.join(".gitignore"), "target/\n").unwrap();

        let oai_secret = format!("{}{}", "sk-proj-", "AbCdEfGhIjKlMnOpQrStUvWx123456");
        let gh_secret = format!("{}{}", "ghp_", "AbCdEfGhIjKlMnOpQrStUvWx123456");

        fs::write(dir.join(".env.production"), format!("OPENAI_API_KEY={oai_secret}\n")).unwrap();
        fs::write(dir.join(".env.example"), "OPENAI_API_KEY=your_api_key\n").unwrap();
        let key_path = dir.join("certs").join("server.key");
        fs::write(&key_path, "-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASC\n").unwrap();
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
        fs::write(
            dir.join(".mcp.json"),
            format!(r#"{{"mcpServers":{{"gh":{{"command":"npx","env":{{"GITHUB_TOKEN":"{gh_secret}"}}}}}}}}"#),
        )
        .unwrap();

        let mut findings = Vec::new();
        audit_workspace_files(&dir, &mut findings);

        assert!(findings.iter().any(|f| f.id == "AUD-ENV-01" && f.target.ends_with(".env.production")));
        assert!(!findings.iter().any(|f| f.target.ends_with(".env.example")));
        assert!(findings.iter().any(|f| f.id == "AUD-KEY-01" && f.target.ends_with("server.key")));
        assert!(findings.iter().any(|f| f.id == "AUD-PERM-01" && f.target.ends_with("server.key")));
        assert!(findings.iter().any(|f| f.id == "AUD-SEC-01" && f.target.contains(".mcp.json")));
        assert!(findings.iter().any(|f| f.id == "AUD-SEC-01" && f.target.contains(".env.production")));

        for f in &findings {
            let joined = format!("{} {} {} {}", f.title, f.target, f.detail, f.remediation);
            assert!(!joined.contains(&oai_secret));
            assert!(!joined.contains(&gh_secret));
            assert!(!f.title.contains("0600"));
            assert!(!f.detail.contains("0600"));
        }

        // Apply fixes and re-audit
        fix_gitignore_env(&dir.display().to_string()).unwrap();
        fix_gitignore_keys(&key_path.display().to_string()).unwrap();
        fix_file_permissions_in_home(&key_path.display().to_string(), &dir).unwrap();

        let mut after = Vec::new();
        audit_workspace_files(&dir, &mut after);
        assert!(!after.iter().any(|f| f.id == "AUD-ENV-01"));
        assert!(!after.iter().any(|f| f.id == "AUD-KEY-01"));
        assert!(!after.iter().any(|f| f.id == "AUD-PERM-01"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn discovers_and_audits_all_mcp_sources_including_project_mcp() {
        let root = std::env::temp_dir().join(format!("cage_audit_mcp_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let home = root.join("home");
        let proj = root.join("proj");
        fs::create_dir_all(home.join(".config").join("opencode")).unwrap();
        fs::create_dir_all(home.join(".zcode").join("cli")).unwrap();
        fs::create_dir_all(home.join(".pi").join("agent")).unwrap();
        fs::create_dir_all(home.join(".copilot")).unwrap();
        fs::create_dir_all(home.join(".codeium").join("windsurf")).unwrap();
        fs::create_dir_all(home.join(".trae")).unwrap();
        fs::create_dir_all(home.join(".gemini").join("config")).unwrap();
        fs::create_dir_all(home.join(".claude")).unwrap();
        fs::create_dir_all(home.join(".codex")).unwrap();
        fs::create_dir_all(&proj).unwrap();

        let leak = format!("{}{}", "sk-ant-api03-", "AbCdEfGhIjKlMnOpQrStUvWx12");

        fs::write(
            home.join(".config").join("opencode").join("opencode.json"),
            format!(r#"{{"mcp":{{"oc_srv":{{"command":["npx","oc"],"environment":{{"ANTHROPIC_API_KEY":"{leak}"}}}}}}}}"#),
        )
        .unwrap();
        fs::write(
            home.join(".zcode").join("cli").join("config.json"),
            r#"{"mcp":{"servers":{"zc_srv":{"command":"node","args":["z.js"]}}}}"#,
        )
        .unwrap();
        fs::write(
            home.join(".pi").join("agent").join("mcp.json"),
            r#"{"mcpServers":{"pi_srv":{"command":"node","args":["pi.js"]}}}"#,
        )
        .unwrap();
        fs::write(
            home.join(".copilot").join("mcp-config.json"),
            r#"{"mcpServers":{"cop_srv":{"httpUrl":"http://remote.example.com/mcp"}}}"#,
        )
        .unwrap();
        fs::write(
            home.join(".codeium").join("windsurf").join("mcp_config.json"),
            r#"{"mcpServers":{"ws_srv":{"command":"node","args":["/"]}}}"#,
        )
        .unwrap();
        fs::write(
            home.join(".trae").join("mcp.json"),
            r#"{"mcpServers":{"tr_srv":{"command":"node","args":["t.js"]}}}"#,
        )
        .unwrap();
        fs::write(
            home.join(".gemini").join("config").join("mcp_config.json"),
            r#"{"mcpServers":{"agy_srv":{"command":"node","args":["a.js"]}}}"#,
        )
        .unwrap();
        fs::write(
            home.join(".claude").join("settings.json"),
            r#"{"mcpServers":{"cs_srv":{"command":"node","args":["cs.js"]}}}"#,
        )
        .unwrap();
        fs::write(
            home.join(".codex").join("config.toml"),
            "[mcp_servers.cx_srv]\ncommand = \"node\"\nargs = [\"cx.js\"]\n",
        )
        .unwrap();
        fs::write(
            proj.join(".mcp.json"),
            r#"{"mcpServers":{"proj_srv":{"command":"node","args":["p.js"]}}}"#,
        )
        .unwrap();

        let report = run_audit_with_options(&AuditOptions {
            home_dir: Some(home.clone()),
            cwds: vec![proj.clone()],
            scan_processes: false,
            scan_docker: false,
        });

        let names: Vec<&str> = report.mcp_servers.iter().map(|s| s.name.as_str()).collect();
        for expected in [
            "oc_srv", "zc_srv", "pi_srv", "cop_srv", "ws_srv", "tr_srv", "agy_srv", "cs_srv",
            "cx_srv", "proj_srv",
        ] {
            assert!(names.contains(&expected), "missing {expected} in {names:?}");
        }

        // OpenCode env secret triggers AUD-MCP-01 without exposing raw secret
        assert!(report.findings.iter().any(|f| f.id == "AUD-MCP-01" && f.target.contains("oc_srv")));
        assert!(report.findings.iter().any(|f| f.id == "AUD-MCP-02" && f.target.contains("ws_srv")));
        assert!(report.findings.iter().any(|f| f.id == "AUD-MCP-03" && f.target.contains("cop_srv")));
        for f in &report.findings {
            assert!(!f.detail.contains(&leak));
            assert!(!f.title.contains('（'));
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn redacts_mcp_command_or_url_and_deduplicates_aud_mcp_01() {
        let root = std::env::temp_dir().join(format!("cage_audit_redact_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let home = root.join("home");
        let proj = root.join("proj");
        fs::create_dir_all(home.join(".codex")).unwrap();
        fs::create_dir_all(home.join(".config").join("opencode")).unwrap();
        fs::create_dir_all(home.join(".zcode").join("cli")).unwrap();
        fs::create_dir_all(&proj).unwrap();

        let gh_tok = format!("{}{}", "ghp_", "McpArgLeakedSecretToken1234567890ab");
        let ant_tok = format!("{}{}", "sk-ant-api03-", "McpUrlLeakedSecretKey1234567890ab");
        let cx_tok = format!("{}{}", "sk-proj-", "CodexArgLeakedSecretKey1234567890ab");
        let oc_tok = format!("{}{}", "xoxb-", "1234567890-1234567890-OpenCodeSecret1");
        let zc_tok = format!("{}{}", "sk_live_", "ZCodeSecretToken1234567890AbCd");

        fs::write(
            proj.join(".mcp.json"),
            serde_json::json!({
                "mcpServers": {
                    "arg_srv": { "command": "node", "args": ["srv.js", format!("--token={gh_tok}")] },
                    "url_srv": { "url": format!("https://mcp.example.com/sse?api_key={ant_tok}&v=1") }
                }
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            home.join(".codex").join("config.toml"),
            format!("[mcp_servers.cx_leak]\ncommand = \"node\"\nargs = [\"cx.js\", \"--key={cx_tok}\"]\n"),
        )
        .unwrap();
        fs::write(
            home.join(".config").join("opencode").join("opencode.json"),
            serde_json::json!({
                "mcp": {
                    "oc_leak": { "command": ["npx", "oc", format!("--slack={oc_tok}")] }
                }
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            home.join(".zcode").join("cli").join("config.json"),
            serde_json::json!({
                "mcp": {
                    "servers": {
                        "zc_leak": { "url": format!("https://z.example.com/mcp?api_key={zc_tok}") }
                    }
                }
            })
            .to_string(),
        )
        .unwrap();

        let report = run_audit_with_options(&AuditOptions {
            home_dir: Some(home),
            cwds: vec![proj],
            scan_processes: false,
            scan_docker: false,
        });

        let raw_json = serde_json::to_string(&report).unwrap();
        for secret in [&gh_tok, &ant_tok, &cx_tok, &oc_tok, &zc_tok] {
            assert!(
                !raw_json.contains(secret),
                "raw secret leaked in audit report JSON: {secret}"
            );
        }

        // command_or_url must be masked while keeping surrounding non-secret args/url structure
        let url_srv = report.mcp_servers.iter().find(|s| s.name == "url_srv").unwrap();
        assert!(url_srv.command_or_url.contains("••••"));
        assert!(url_srv.command_or_url.contains("&v=1"));

        // AUD-MCP-01 detail must NOT repeat the same masked preview twice across cmd_or_url and args
        let arg_finding = report
            .findings
            .iter()
            .find(|f| f.id == "AUD-MCP-01" && f.target.contains("arg_srv"))
            .unwrap();
        let preview = mask_secret_preview(&gh_tok);
        assert_eq!(arg_finding.detail.matches(&preview).count(), 1);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn fix_gitignore_env_appends_env_wildcard_when_only_dot_env_present_and_supports_path_globs() {
        let dir = std::env::temp_dir().join(format!("cage_audit_env_fix_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(".git")).unwrap();
        fs::create_dir_all(dir.join("certs")).unwrap();
        fs::write(dir.join(".gitignore"), ".env\ncerts/*.key\n").unwrap();
        fs::write(dir.join(".env.production"), "APP_MODE=prod\n").unwrap();
        fs::write(dir.join("certs").join("server.key"), "DUMMY_CERT_BODY\n").unwrap();

        let mut before = Vec::new();
        audit_workspace_files(&dir, &mut before);
        assert!(before.iter().any(|f| f.id == "AUD-ENV-01" && f.target.ends_with(".env.production")));
        // certs/*.key should be recognized as gitignored
        assert!(!before.iter().any(|f| f.id == "AUD-KEY-01" && f.target.ends_with("server.key")));

        fix_gitignore_env(&dir.display().to_string()).unwrap();
        let updated_gi = fs::read_to_string(dir.join(".gitignore")).unwrap();
        assert!(updated_gi.contains(".env.*"));
        assert!(updated_gi.contains("!.env.example"));

        let mut after = Vec::new();
        audit_workspace_files(&dir, &mut after);
        assert!(!after.iter().any(|f| f.id == "AUD-ENV-01"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn gap6_gitignore_supports_double_star_multi_segment_globs() {
        let dir = std::env::temp_dir().join(format!("cage_audit_globstar_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(".git")).unwrap();
        fs::create_dir_all(dir.join("apps/web")).unwrap();
        fs::create_dir_all(dir.join("services/api/config")).unwrap();
        fs::create_dir_all(dir.join("unignored")).unwrap();

        fs::write(dir.join(".gitignore"), "**/.env\n**/.env.*\n").unwrap();
        fs::write(dir.join("apps/web/.env"), "PUBLIC_URL=https://example.com\n").unwrap();
        fs::write(dir.join("services/api/config/.env.local"), "PORT=3000\n").unwrap();

        let mut findings = Vec::new();
        audit_workspace_files(&dir, &mut findings);
        assert!(
            !findings.iter().any(|f| f.id == "AUD-ENV-01"),
            "**/.env and **/.env.* must suppress AUD-ENV-01 for nested dirs: {findings:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn gap6_sensitive_dotfile_audit_and_fix_permissions_skip_symlinks() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let root = std::env::temp_dir().join(format!("cage_audit_symlink_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let home = root.join("home");
        fs::create_dir_all(home.join(".kube")).unwrap();
        let victim = root.join("unrelated_target.txt");
        fs::write(&victim, "harmless\n").unwrap();
        fs::set_permissions(&victim, fs::Permissions::from_mode(0o644)).unwrap();

        let sym_kube = home.join(".kube/config");
        symlink(&victim, &sym_kube).unwrap();

        let mut findings = Vec::new();
        audit_sensitive_dotfiles(&home, &mut findings);
        assert!(
            !findings
                .iter()
                .any(|f| f.id == "AUD-CRED-01" && f.target.contains(".kube")),
            "symlinks must not trigger AUD-CRED-01 chmod recommendations: {findings:?}"
        );

        let err = fix_file_permissions_in_home(&sym_kube.display().to_string(), &home).unwrap_err();
        assert!(
            err.to_string().contains("symlink"),
            "expected symlink refusal error, got: {err}"
        );
        let mode = fs::metadata(&victim).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644, "symlink target permissions must stay untouched");

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn fix_gitignore_and_chmod_reject_symlink_targets_and_ancestors_and_docker_rejects_flags() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let root = std::env::temp_dir().join(format!("cage_audit_hardening_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let repo = root.join("repo");
        let outside = root.join("outside");
        let home = root.join("home");
        fs::create_dir_all(repo.join(".git")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(&home).unwrap();

        let victim_cfg = outside.join("settings.json");
        fs::write(&victim_cfg, "{\"hooks\":{}}\n").unwrap();
        symlink(&victim_cfg, repo.join(".gitignore")).unwrap();

        assert!(fix_gitignore_env(&repo.display().to_string()).is_err());
        assert!(fix_gitignore_keys(&repo.display().to_string()).is_err());
        assert_eq!(fs::read_to_string(&victim_cfg).unwrap(), "{\"hooks\":{}}\n");

        // Symlinked ancestor under home (~/.kube -> outside) must be blocked on chmod.
        let outside_kube = outside.join("config");
        fs::write(&outside_kube, "apiVersion: v1\n").unwrap();
        fs::set_permissions(&outside_kube, fs::Permissions::from_mode(0o644)).unwrap();
        symlink(&outside, home.join(".kube")).unwrap();
        assert!(fix_file_permissions_in_home("~/.kube/config", &home).is_err());
        assert_eq!(
            fs::metadata(&outside_kube).unwrap().permissions().mode() & 0o777,
            0o644
        );

        // Docker action must reject flag-like container IDs.
        assert!(docker_container_action("--help", "start").is_err());
        assert!(docker_container_action("-f", "stop").is_err());

        // Repeated ** segments must terminate immediately without exponential backtracking.
        let evil_gi = format!("{}secret.env\n", "**/".repeat(32));
        assert!(!is_path_gitignored(&evil_gi, "a/b/c/d/e/f/g/h/i/j/k/other.txt", "other.txt"));
        assert!(is_path_gitignored(&evil_gi, "a/b/c/d/secret.env", "secret.env"));

        let _ = fs::remove_dir_all(&root);
    }
}
