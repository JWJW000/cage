mod dotfiles;
mod mcp;
mod remediate;
mod runtime;

#[cfg(test)]
mod tests;

pub use dotfiles::{audit_sensitive_dotfiles, audit_workspace_files};
pub use mcp::discover_and_audit_mcp_in;
pub use remediate::{
    docker_container_action, docker_prune_stopped, fix_audit_finding, fix_file_permissions,
    fix_file_permissions_in_home, fix_gitignore_env, fix_gitignore_keys,
};
pub use runtime::classify_ai_process;
#[cfg(test)]
pub(crate) use runtime::detect_telemetry_host;

use runtime::{audit_static_telemetry_configs, inspect_docker, inspect_live_ai_processes};

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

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
        let h_rt = s.spawn(move || {
            run_audit_runtime_parts_in(home_ref, opts.scan_processes, opts.scan_docker)
        });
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
        audit_static_telemetry_configs(home, &mut findings);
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
    let home = dirs::home_dir();
    run_audit_runtime_parts_in(home.as_deref(), scan_processes, scan_docker)
}

pub(crate) fn run_audit_runtime_parts_in(
    home_ref: Option<&Path>,
    scan_processes: bool,
    scan_docker: bool,
) -> AuditRuntimeParts {
    let ((ai_processes, ai_findings), (docker, docker_findings)) = std::thread::scope(|s| {
        let h_ai = s.spawn(move || {
            if !scan_processes {
                return (vec![], vec![]);
            }
            let mut ai_findings = Vec::new();
            let procs = inspect_live_ai_processes(home_ref, &mut ai_findings);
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
            let summary = inspect_docker(home_ref, &mut docker_findings);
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


pub(super) use crate::system::read_file_prefix_lossy_nofollow as read_regular_file_capped;

/// Execute an external audit/container command with a strict wall-clock timeout and bounded output.
pub(super) fn run_command_bounded_timeout(
    program: &str,
    args: &[&str],
    timeout: Duration,
    max_bytes: usize,
) -> std::io::Result<(bool, Vec<u8>, Vec<u8>)> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    crate::system::set_new_process_group(&mut cmd);
    let mut child = cmd.spawn()?;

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
                    crate::system::terminate_child_process_group(&mut child);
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
                crate::system::terminate_child_process_group(&mut child);
                break;
            }
        }
    }

    let stdout = t_out.join().unwrap_or_default();
    let stderr = t_err.join().unwrap_or_default();
    Ok((succeeded, stdout, stderr))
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


pub(super) const SENSITIVE_DOTFILES: &[(&str, &str, Severity)] = &[
    (".claude.json", "Claude Code 会话与配置", Severity::Medium),
    (".claude/.credentials.json", "Claude Code OAuth 凭据", Severity::High),
    (".config/cage/config.json", "Cage 配置与模型密钥", Severity::High),
    (".local/share/opencode/auth.json", "OpenCode 认证凭据", Severity::High),
    (".aws/credentials", "AWS 凭据文件", Severity::Medium),
    (".npmrc", "npm 认证配置", Severity::Medium),
    (".pypirc", "PyPI 认证配置", Severity::Medium),
    (".netrc", "netrc 凭据", Severity::Medium),
    (".codex/auth.json", "Codex CLI 认证凭据", Severity::High),
    (".gemini/oauth_creds.json", "Gemini OAuth 凭据", Severity::High),
    (".config/gh/hosts.yml", "GitHub CLI 认证配置", Severity::Medium),
    (".kube/config", "Kubernetes 集群凭据", Severity::High),
    (".docker/config.json", "Docker 仓库认证配置", Severity::Medium),
    (".git-credentials", "Git 明文凭据存储", Severity::High),
];

pub(super) fn resolve_abs_path_with_base(path: &Path, base_cwd: Option<&Path>) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else if let Some(cwd) = base_cwd {
        cwd.join(path)
    } else {
        path.to_path_buf()
    }
}

pub(super) fn normalize_rel_posix_path(abs_path: &Path, base: &Path) -> Option<String> {
    abs_path
        .strip_prefix(base)
        .ok()
        .map(|r| r.to_string_lossy().replace('\\', "/"))
}

pub(super) fn display_home_path(path: &Path, home: &Path) -> String {
    if let Ok(rel) = path.strip_prefix(home) {
        format!("~/{}", rel.display())
    } else {
        path.display().to_string()
    }
}

