use crate::{CageError, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::Duration;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortEntry {
    pub port: u16,
    pub address: String,
    pub pid: u32,
    pub process_name: String,
    pub framework: String,
    pub is_dev: bool,
    pub memory_bytes: u64,
    pub cpu_percent: f32,
    pub cwd: Option<String>,
    pub git_repo: Option<String>,
    pub command: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KillResult {
    pub port: u16,
    pub dry_run: bool,
    pub targets: Vec<PortEntry>,
    pub terminated_pids: Vec<u32>,
    pub signal_used: String,
    pub message: String,
}

static PORTS_CACHE: crate::cache::SingleFlightTtlCache<Vec<PortEntry>> =
    crate::cache::SingleFlightTtlCache::new();

pub fn invalidate_ports_cache() {
    PORTS_CACHE.invalidate();
}

/// Cached, single-flight port scan that always caches the full port list and filters `dev_only` in memory.
pub fn scan_ports_cached(dev_only: bool, ttl: Duration) -> Result<Vec<PortEntry>> {
    let all = PORTS_CACHE.get_or_try_load(ttl, false, || scan_ports(false))?;
    if dev_only {
        Ok(all.iter().filter(|p| p.is_dev).cloned().collect())
    } else {
        Ok((*all).clone())
    }
}

/// Scan listening TCP ports on the host, enriched with process memory, CWD, Git repo, and framework hints.
pub fn scan_ports(dev_only: bool) -> Result<Vec<PortEntry>> {
    let raw = run_lsof_listen()?;
    let listeners = parse_lsof_fields(&raw);

    // Deduplicate by (port, pid) so dual-stack IPv4+IPv6 listeners appear once cleanly.
    let mut dedup: BTreeMap<(u16, u32), (String, String)> = BTreeMap::new();
    for (pid, proc_name, addr, port) in listeners {
        dedup.entry((port, pid)).or_insert((proc_name, addr));
    }

    let target_pids: Vec<Pid> = dedup.keys().map(|(_, pid)| Pid::from_u32(*pid)).collect();
    let mut sys = System::new();
    if !target_pids.is_empty() {
        let refresh = ProcessRefreshKind::nothing()
            .with_memory()
            .with_cpu()
            .with_cmd(UpdateKind::Always)
            .with_cwd(UpdateKind::Always);
        sys.refresh_processes_specifics(ProcessesToUpdate::Some(&target_pids), true, refresh);
    }

    let mut results = Vec::with_capacity(dedup.len());
    let mut cwd_cache: HashMap<u32, Option<String>> = HashMap::new();

    for ((port, pid), (lsof_name, address)) in dedup {
        let spid = Pid::from_u32(pid);
        let (process_name, memory_bytes, cpu_percent, command, mut cwd) =
            if let Some(proc_info) = sys.process(spid) {
                let name = proc_info.name().to_string_lossy().into_owned();
                let mem = proc_info.memory();
                let cpu = proc_info.cpu_usage();
                let cmd = proc_info
                    .cmd()
                    .iter()
                    .map(|s| s.to_string_lossy())
                    .collect::<Vec<_>>()
                    .join(" ");
                let c = proc_info.cwd().map(|p| p.to_string_lossy().into_owned());
                (
                    if name.is_empty() { lsof_name } else { name },
                    mem,
                    cpu,
                    cmd,
                    c,
                )
            } else {
                (lsof_name, 0, 0.0, String::new(), None)
            };

        let (framework, is_dev) = classify_process(&process_name, &command, port);

        if dev_only && !is_dev {
            continue;
        }

        if cwd.is_none() {
            cwd = cwd_cache
                .entry(pid)
                .or_insert_with(|| lookup_cwd_via_lsof(pid))
                .clone();
        }

        let git_repo = cwd.as_deref().and_then(detect_git_repo_name);

        results.push(PortEntry {
            port,
            address,
            pid,
            process_name,
            framework,
            is_dev,
            memory_bytes,
            cpu_percent,
            cwd,
            git_repo,
            command: truncate_cmd(&command, 140),
        });
    }

    Ok(results)
}

/// Safely terminate process(es) listening on `port`.
/// Always blocks PID <= 1 and critical macOS system daemons unless `force` is true.
pub fn kill_port(port: u16, dry_run: bool, force: bool) -> Result<KillResult> {
    let entries: Vec<PortEntry> = scan_ports(false)?
        .into_iter()
        .filter(|e| e.port == port)
        .collect();

    if entries.is_empty() {
        return Err(CageError::NotFound(format!(
            "No process is currently listening on TCP port {port}"
        )));
    }

    for e in &entries {
        if e.pid <= 1 || (!force && is_protected_system_process(&e.process_name)) {
            return Err(CageError::SafetyBlocked(format!(
                "Refusing to kill protected process '{}' (PID {}) on port {}. Pass --force if you are certain.",
                e.process_name, e.pid, port
            )));
        }
    }

    if dry_run {
        let pids: Vec<u32> = entries.iter().map(|e| e.pid).collect();
        return Ok(KillResult {
            port,
            dry_run: true,
            targets: entries,
            terminated_pids: vec![],
            signal_used: "DRY-RUN".to_string(),
            message: format!(
                "Dry-run: would send SIGTERM to PID(s) {:?} listening on port {}",
                pids, port
            ),
        });
    }

    let mut terminated = Vec::new();
    let mut used_sigkill = false;

    for e in &entries {
        let pid_str = e.pid.to_string();
        let term = Command::new("kill")
            .args(["-TERM", &pid_str])
            .status()
            .map_err(|err| CageError::Command(format!("Failed to invoke kill: {err}")))?;

        if !term.success() {
            return Err(CageError::Command(format!(
                "SIGTERM failed for PID {} (may require elevated permissions)",
                e.pid
            )));
        }

        // Wait up to 800ms for graceful shutdown before escalating if --force.
        let mut exited = false;
        for _ in 0..8 {
            thread::sleep(Duration::from_millis(100));
            if !is_pid_alive(e.pid) {
                exited = true;
                break;
            }
        }

        if !exited && force {
            let _ = Command::new("kill").args(["-KILL", &pid_str]).status();
            used_sigkill = true;
            thread::sleep(Duration::from_millis(100));
        }

        if !is_pid_alive(e.pid) || exited {
            terminated.push(e.pid);
        }
    }
    invalidate_ports_cache();

    let signal_used = if used_sigkill {
        "SIGTERM -> SIGKILL".to_string()
    } else {
        "SIGTERM".to_string()
    };

    let msg = if terminated.is_empty() {
        format!(
            "Sent SIGTERM to port {port}, process is still shutting down (re-run with --force to SIGKILL)."
        )
    } else {
        format!(
            "Freed port {port} (terminated PID(s) {:?} via {signal_used}).",
            terminated
        )
    };

    Ok(KillResult {
        port,
        dry_run: false,
        targets: entries,
        terminated_pids: terminated,
        signal_used,
        message: msg,
    })
}

fn is_pid_alive(pid: u32) -> bool {
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

pub fn is_protected_system_process(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "launchd"
            | "kernel_task"
            | "windowserver"
            | "controlcenter"
            | "controlce"
            | "ardagent"
            | "rapportd"
            | "sharingd"
            | "airplayxpchelper"
            | "mdnsresponder"
            | "sshd"
            | "loginwindow"
    )
}

fn run_lsof_listen() -> Result<String> {
    let output = Command::new("lsof")
        .args(["-nP", "-iTCP", "-sTCP:LISTEN", "-F", "pcn"])
        .output()
        .map_err(|e| CageError::Command(format!("Failed to execute lsof: {e}")))?;

    // lsof exits 1 when no matching sockets exist; treat empty stdout cleanly.
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn lookup_cwd_via_lsof(pid: u32) -> Option<String> {
    let output = Command::new("lsof")
        .args(["-a", "-d", "cwd", "-p", &pid.to_string(), "-Fn"])
        .output()
        .ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        if let Some(path) = line.strip_prefix('n') {
            if !path.is_empty() {
                return Some(path.to_string());
            }
        }
    }
    None
}

/// Parse `lsof -F pcn` output into (pid, process_name, address, port).
pub(crate) fn parse_lsof_fields(raw: &str) -> Vec<(u32, String, String, u16)> {
    let mut rows = Vec::new();
    let mut cur_pid: Option<u32> = None;
    let mut cur_cmd = String::new();

    for line in raw.lines() {
        if let Some(pid_str) = line.strip_prefix('p') {
            cur_pid = pid_str.parse::<u32>().ok();
            cur_cmd.clear();
        } else if let Some(cmd) = line.strip_prefix('c') {
            cur_cmd = cmd.to_string();
        } else if let Some(name) = line.strip_prefix('n') {
            if let (Some(pid), Some((addr, port))) = (cur_pid, parse_host_port(name)) {
                rows.push((pid, cur_cmd.clone(), addr, port));
            }
        }
    }
    rows
}

fn parse_host_port(name: &str) -> Option<(String, u16)> {
    // Examples: "*:3000", "127.0.0.1:5173", "[::1]:8080", "localhost:5432"
    let cleaned = name.split_whitespace().next().unwrap_or(name);
    let colon = cleaned.rfind(':')?;
    let host = &cleaned[..colon];
    let port = cleaned[colon + 1..].parse::<u16>().ok()?;
    Some((host.to_string(), port))
}

fn detect_git_repo_name(cwd: &str) -> Option<String> {
    let mut cur: Option<&Path> = Some(Path::new(cwd));
    let mut depth = 0;
    while let Some(dir) = cur {
        if depth > 6 {
            break;
        }
        if dir.join(".git").exists() {
            return dir
                .file_name()
                .map(|n| n.to_string_lossy().into_owned());
        }
        cur = dir.parent();
        depth += 1;
    }
    None
}

pub(crate) fn classify_process(proc_name: &str, cmd: &str, port: u16) -> (String, bool) {
    let p = proc_name.to_ascii_lowercase();
    let c = cmd.to_ascii_lowercase();

    if is_protected_system_process(&p) {
        return ("macOS System".to_string(), false);
    }
    if c.contains("mcp") || p.contains("mcp") {
        return ("MCP Server".to_string(), true);
    }
    if c.contains("next-server") || c.contains("next dev") || c.contains(".bin/next") {
        return ("Next.js".to_string(), true);
    }
    if c.contains("vite") {
        return ("Vite".to_string(), true);
    }
    if c.contains("nuxt") {
        return ("Nuxt".to_string(), true);
    }
    if c.contains("astro") {
        return ("Astro".to_string(), true);
    }
    if c.contains("storybook") {
        return ("Storybook".to_string(), true);
    }
    if c.contains("uvicorn") || c.contains("fastapi") {
        return ("FastAPI/Uvicorn".to_string(), true);
    }
    if c.contains("manage.py") || c.contains("django") {
        return ("Django".to_string(), true);
    }
    if c.contains("flask") {
        return ("Flask".to_string(), true);
    }
    if p.contains("python") || p.contains("uv") {
        return ("Python".to_string(), true);
    }
    if p == "node" || p == "bun" || p == "deno" || c.contains("tsx") || c.contains("ts-node") {
        let label = if p == "bun" {
            "Bun"
        } else if p == "deno" {
            "Deno"
        } else {
            "Node.js"
        };
        return (label.to_string(), true);
    }
    if p.contains("postgres") || port == 5432 {
        return ("PostgreSQL".to_string(), true);
    }
    if p.contains("redis") || port == 6379 {
        return ("Redis".to_string(), true);
    }
    if p.contains("mysqld") || port == 3306 {
        return ("MySQL".to_string(), true);
    }
    if p.contains("mongod") || port == 27017 {
        return ("MongoDB".to_string(), true);
    }
    if p.contains("docker") || p.contains("orbstack") || p.contains("colima") || p.contains("limactl") {
        return ("Container Runtime".to_string(), true);
    }
    if p.contains("ollama") || port == 11434 {
        return ("Ollama LLM".to_string(), true);
    }
    if p == "go" || c.contains("go-build") || c.contains("air") {
        return ("Go".to_string(), true);
    }
    if c.contains("target/debug") || c.contains("target/release") || p == "cargo" {
        return ("Rust".to_string(), true);
    }
    if p == "ruby" || c.contains("rails") || c.contains("puma") {
        return ("Ruby/Rails".to_string(), true);
    }
    if p == "java" || c.contains("spring") || c.contains("gradle") {
        return ("Java/JVM".to_string(), true);
    }
    if p.contains("chrome") && port == 9222 {
        return ("Chrome DevTools".to_string(), true);
    }
    if p.contains("clash") || p.contains("mihomo") || p.contains("sing-box") || p.contains("v2ray") {
        return ("Local Proxy".to_string(), false);
    }
    if p.contains("antigravity")
        || p.contains("cursor")
        || p.contains("claude")
        || p.contains("code")
        || p.contains("language_server")
    {
        return ("AI/IDE Helper".to_string(), false);
    }

    // Heuristic: common dev port ranges are likely developer workloads unless clearly system.
    let dev_port_hint = matches!(port, 3000..=3999 | 4000..=4999 | 5000..=5999 | 8000..=8999 | 9000..=9999);
    ("Other".to_string(), dev_port_hint)
}

fn truncate_cmd(cmd: &str, max_len: usize) -> String {
    if cmd.chars().count() <= max_len {
        cmd.to_string()
    } else {
        let mut s: String = cmd.chars().take(max_len.saturating_sub(1)).collect();
        s.push('…');
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_lsof_fields_correctly() {
        let sample = "p12345\ncnode\nn*:3000\nn[::1]:3000\np6789\ncpython3\nn127.0.0.1:8000\n";
        let parsed = parse_lsof_fields(sample);
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0], (12345, "node".into(), "*".into(), 3000));
        assert_eq!(parsed[1], (12345, "node".into(), "[::1]".into(), 3000));
        assert_eq!(parsed[2], (6789, "python3".into(), "127.0.0.1".into(), 8000));
    }

    #[test]
    fn classifies_common_dev_frameworks() {
        assert_eq!(
            classify_process("node", "node /app/node_modules/.bin/next dev", 3000),
            ("Next.js".into(), true)
        );
        assert_eq!(
            classify_process("node", "node server-mcp.js", 4100),
            ("MCP Server".into(), true)
        );
        assert_eq!(
            classify_process("ControlCenter", "/System/Library/CoreServices/ControlCenter.app", 7000),
            ("macOS System".into(), false)
        );
    }
}
