use crate::{CageError, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use sysinfo::{Pid, ProcessRefreshKind, ProcessStatus, ProcessesToUpdate, System, UpdateKind};

/// Collect the current process PID and all its ancestor PIDs up to PID 1 (bounded to 64 hops).
pub(crate) fn collect_ancestor_pids(sys: &System) -> HashSet<u32> {
    let mut ancestors = HashSet::new();
    let mut cur = std::process::id();
    for _ in 0..64 {
        if cur <= 1 || !ancestors.insert(cur) {
            break;
        }
        match sys.process(Pid::from_u32(cur)).and_then(|p| p.parent()) {
            Some(parent) => cur = parent.as_u32(),
            None => break,
        }
    }
    ancestors
}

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
    Ok(scan_ports_with_start_times(dev_only)?
        .into_iter()
        .map(|(entry, _)| entry)
        .collect())
}

fn scan_ports_with_start_times(dev_only: bool) -> Result<Vec<(PortEntry, Option<u64>)>> {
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
        let mut refresh = ProcessRefreshKind::nothing()
            .with_memory()
            .with_cmd(UpdateKind::Always)
            .with_cwd(UpdateKind::Always)
            .with_exe(UpdateKind::Always);
        #[cfg(unix)]
        {
            refresh = refresh.with_user(UpdateKind::Always);
        }
        sys.refresh_processes_specifics(ProcessesToUpdate::Some(&target_pids), true, refresh);
    }

    #[cfg(unix)]
    let current_uid = unsafe { libc::geteuid() };

    struct RawPortRow {
        port: u16,
        address: String,
        pid: u32,
        process_name: String,
        framework: String,
        is_dev: bool,
        memory_bytes: u64,
        cpu_percent: f32,
        cwd: Option<String>,
        command: String,
        needs_lsof_cwd: bool,
        start_time: Option<u64>,
    }

    let mut rows = Vec::with_capacity(dedup.len());
    let mut lsof_cwd_pids: Vec<u32> = Vec::new();
    let mut seen_lsof_pids = HashSet::new();

    for ((port, pid), (lsof_name, address)) in dedup {
        let spid = Pid::from_u32(pid);
        let (
            process_name,
            memory_bytes,
            cpu_percent,
            command,
            cwd,
            exe_is_system,
            same_uid,
            start_time,
        ) = if let Some(proc_info) = sys.process(spid) {
            let name = proc_info.name().to_string_lossy().into_owned();
            let mem = proc_info.memory();
            let cpu = 0.0f32;
            let cmd = proc_info
                .cmd()
                .iter()
                .map(|s| s.to_string_lossy())
                .collect::<Vec<_>>()
                .join(" ");
            let c = proc_info.cwd().map(|p| p.to_string_lossy().into_owned());
            let sys_exe = proc_info.exe().is_some_and(is_system_exe_path);
            #[cfg(unix)]
            let uid_ok = proc_info
                .user_id()
                .map(|u| **u == current_uid)
                .unwrap_or(false);
            #[cfg(not(unix))]
            let uid_ok = true;
            (
                if name.is_empty() { lsof_name } else { name },
                mem,
                cpu,
                cmd,
                c,
                sys_exe,
                uid_ok,
                Some(proc_info.start_time()),
            )
        } else {
            (lsof_name, 0, 0.0, String::new(), None, false, false, None)
        };

        let (framework, is_dev) =
            classify_process_with_sys(&process_name, &command, port, exe_is_system);

        if dev_only && !is_dev {
            continue;
        }

        let needs_lsof_cwd =
            cwd.is_none() && same_uid && !exe_is_system && !is_protected_system_process(&process_name);
        if needs_lsof_cwd && seen_lsof_pids.insert(pid) {
            lsof_cwd_pids.push(pid);
        }

        rows.push(RawPortRow {
            port,
            address,
            pid,
            process_name,
            framework,
            is_dev,
            memory_bytes,
            cpu_percent,
            cwd,
            command,
            needs_lsof_cwd,
            start_time,
        });
    }

    let lsof_cwds = if lsof_cwd_pids.is_empty() {
        HashMap::new()
    } else {
        lookup_cwds_via_lsof_batch(&lsof_cwd_pids)
    };

    let mut results = Vec::with_capacity(rows.len());
    for row in rows {
        let cwd = if row.needs_lsof_cwd {
            lsof_cwds.get(&row.pid).cloned()
        } else {
            row.cwd
        };
        let git_repo = cwd.as_deref().and_then(detect_git_repo_name);
        let safe_command = sanitize_port_command(&row.command);

        results.push((
            PortEntry {
                port: row.port,
                address: row.address,
                pid: row.pid,
                process_name: row.process_name,
                framework: row.framework,
                is_dev: row.is_dev,
                memory_bytes: row.memory_bytes,
                cpu_percent: row.cpu_percent,
                cwd,
                git_repo,
                command: safe_command,
            },
            row.start_time,
        ));
    }

    Ok(results)
}

fn sanitize_port_command(raw_cmd: &str) -> String {
    let redacted = crate::guard::redact_secrets_in_text(raw_cmd);
    truncate_cmd(&redacted, 140)
}

pub(crate) fn is_system_exe_path(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    lower.starts_with("/system/")
        || lower.starts_with("/usr/libexec/")
        || lower.starts_with("/usr/sbin/")
        || lower.starts_with("/sbin/")
}

pub(crate) fn is_self_or_cage_process(pid: u32, name: &str, cmd: &str, exe: Option<&Path>) -> bool {
    if pid == std::process::id() {
        return true;
    }
    let name_lower = name.trim().to_ascii_lowercase();
    if matches!(name_lower.as_str(), "cage" | "cage-desktop") {
        return true;
    }
    if let Some(exe_name) = exe
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
    {
        if matches!(exe_name.as_str(), "cage" | "cage-desktop") {
            return true;
        }
    }
    let cmd_lower = cmd.to_ascii_lowercase();
    cmd_lower.contains("cage.app/contents/macos/cage-desktop")
}

/// Safely terminate process(es) listening on `port`.
/// Always blocks PID <= 1, cage itself, ancestor PIDs, and critical macOS system daemons (unless `force` is true for non-cage system daemons).
pub fn kill_port(port: u16, dry_run: bool, force: bool) -> Result<KillResult> {
    let scanned: Vec<(PortEntry, Option<u64>)> = scan_ports_with_start_times(false)?
        .into_iter()
        .filter(|(e, _)| e.port == port)
        .collect();

    if scanned.is_empty() {
        return Err(CageError::NotFound(format!(
            "No process is currently listening on TCP port {port}"
        )));
    }

    let mut refresh = ProcessRefreshKind::nothing()
        .with_cmd(UpdateKind::Always)
        .with_exe(UpdateKind::Always);
    #[cfg(unix)]
    {
        refresh = refresh.with_user(UpdateKind::Always);
    }
    let mut sys = System::new();
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::nothing());
    let ancestors = collect_ancestor_pids(&sys);
    let target_sys_pids: Vec<Pid> = scanned.iter().map(|(e, _)| Pid::from_u32(e.pid)).collect();
    if !target_sys_pids.is_empty() {
        sys.refresh_processes_specifics(
            ProcessesToUpdate::Some(&target_sys_pids),
            true,
            refresh,
        );
    }

    #[cfg(unix)]
    let current_uid = unsafe { libc::geteuid() };

    let entries: Vec<PortEntry> = scanned.iter().map(|(e, _)| e.clone()).collect();
    let mut target_identities: HashMap<u32, (u64, Option<PathBuf>)> = HashMap::new();
    let mut already_gone: HashSet<u32> = HashSet::new();

    for (e, scanned_start) in &scanned {
        let Some(p) = sys.process(Pid::from_u32(e.pid)) else {
            already_gone.insert(e.pid);
            continue;
        };
        if matches!(p.status(), ProcessStatus::Zombie | ProcessStatus::Dead) {
            already_gone.insert(e.pid);
            continue;
        }
        let fresh_start = p.start_time();
        match scanned_start {
            Some(orig_start) if fresh_start != *orig_start => {
                already_gone.insert(e.pid);
                continue;
            }
            None if !pid_still_listening_on_port(e.pid, port)? => {
                already_gone.insert(e.pid);
                continue;
            }
            _ => {}
        }
        let fresh_name = p.name().to_string_lossy().into_owned();
        let exe = p.exe().map(Path::to_path_buf);
        let raw_cmd = p
            .cmd()
            .iter()
            .map(|s| s.to_string_lossy())
            .collect::<Vec<_>>()
            .join(" ");

        if e.pid <= 1
            || ancestors.contains(&e.pid)
            || is_self_or_cage_process(e.pid, &fresh_name, &raw_cmd, exe.as_deref())
            || is_self_or_cage_process(e.pid, &e.process_name, &raw_cmd, exe.as_deref())
        {
            return Err(CageError::SafetyBlocked(format!(
                "Refusing to kill protected process '{}' (PID {}) on port {}.",
                fresh_name, e.pid, port
            )));
        }

        #[cfg(unix)]
        let uid_ok = p.user_id().map(|u| **u == current_uid).unwrap_or(false);
        #[cfg(not(unix))]
        let uid_ok = true;

        if !uid_ok
            || is_protected_system_process(&fresh_name)
            || is_protected_system_process(&e.process_name)
            || exe.as_deref().is_some_and(is_system_exe_path)
        {
            return Err(CageError::SafetyBlocked(format!(
                "Refusing to kill protected process '{}' (PID {}) on port {}.",
                fresh_name, e.pid, port
            )));
        }

        target_identities.insert(e.pid, (fresh_start, exe));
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
        if already_gone.contains(&e.pid) {
            terminated.push(e.pid);
            continue;
        }
        let Some((expected_start, expected_exe)) = target_identities.get(&e.pid) else {
            continue;
        };
        let expected_start = *expected_start;
        if !pid_matches_identity(
            &mut sys,
            e.pid,
            expected_start,
            expected_exe.as_deref(),
            &ancestors,
            refresh,
        ) {
            if !is_pid_same_and_alive(
                &mut sys,
                e.pid,
                expected_start,
                ProcessRefreshKind::nothing(),
            ) {
                terminated.push(e.pid);
            }
            continue;
        }
        if !pid_still_listening_on_port(e.pid, port)? {
            terminated.push(e.pid);
            continue;
        }

        match send_signal_to_pid(e.pid, SignalKind::Term) {
            SignalOutcome::Sent => {}
            SignalOutcome::NotFound => {
                terminated.push(e.pid);
                continue;
            }
            SignalOutcome::PermissionDenied => {
                return Err(CageError::Command(format!(
                    "SIGTERM failed for PID {} (permission denied; may require elevated permissions)",
                    e.pid
                )));
            }
            SignalOutcome::Failed(code) => {
                return Err(CageError::Command(format!(
                    "SIGTERM failed for PID {} (errno {code})",
                    e.pid
                )));
            }
        }

        // Wait up to 800ms for graceful shutdown before escalating if --force.
        let mut exited = false;
        let liveness_refresh = ProcessRefreshKind::nothing();
        for _ in 0..8 {
            thread::sleep(Duration::from_millis(100));
            if !is_pid_same_and_alive(&mut sys, e.pid, expected_start, liveness_refresh) {
                exited = true;
                break;
            }
        }

        if !exited
            && force
            && pid_matches_identity(
                &mut sys,
                e.pid,
                expected_start,
                expected_exe.as_deref(),
                &ancestors,
                refresh,
            )
        {
            match send_signal_to_pid(e.pid, SignalKind::Kill) {
                SignalOutcome::Sent => {
                    used_sigkill = true;
                    thread::sleep(Duration::from_millis(100));
                }
                SignalOutcome::NotFound => {
                    exited = true;
                }
                SignalOutcome::PermissionDenied => {
                    return Err(CageError::Command(format!(
                        "SIGKILL failed for PID {} (permission denied)",
                        e.pid
                    )));
                }
                SignalOutcome::Failed(_) => {}
            }
        }

        if exited || !is_pid_same_and_alive(&mut sys, e.pid, expected_start, liveness_refresh) {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignalKind {
    Probe,
    Term,
    Kill,
}

fn pid_still_listening_on_port(pid: u32, port: u16) -> Result<bool> {
    let pid_str = pid.to_string();
    let port_arg = format!("-iTCP:{port}");
    let args = [
        "-b",
        "-w",
        "-nP",
        "-a",
        "-p",
        pid_str.as_str(),
        port_arg.as_str(),
        "-sTCP:LISTEN",
        "-F",
        "p",
    ];
    let mut child = Command::new(lsof_binary())
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| CageError::Command(format!("Failed to verify port {port} listener with lsof: {e}")))?;

    let stdout_pipe = child.stdout.take();
    let reader = thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(pipe) = stdout_pipe {
            let _ = pipe.take(64 * 1024).read_to_end(&mut buf);
        }
        buf
    });

    let started = Instant::now();
    let deadline = started + Duration::from_secs(2);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };

    let bytes = reader.join().unwrap_or_default();
    let Some(status) = status else {
        return Err(CageError::Command(format!(
            "Timed out verifying whether PID {pid} is still listening on port {port}"
        )));
    };
    if !status.success() && bytes.is_empty() {
        return Ok(false);
    }
    let want = format!("p{pid}");
    Ok(String::from_utf8_lossy(&bytes)
        .lines()
        .any(|l| l.trim() == want))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignalOutcome {
    Sent,
    NotFound,
    PermissionDenied,
    Failed(i32),
}

pub(crate) fn send_signal_to_pid(pid: u32, kind: SignalKind) -> SignalOutcome {
    if pid <= 1 || pid > i32::MAX as u32 {
        return SignalOutcome::PermissionDenied;
    }
    #[cfg(unix)]
    {
        let sig = match kind {
            SignalKind::Probe => 0,
            SignalKind::Term => libc::SIGTERM,
            SignalKind::Kill => libc::SIGKILL,
        };
        let rc = unsafe { libc::kill(pid as libc::pid_t, sig) };
        if rc == 0 {
            return SignalOutcome::Sent;
        }
        let err = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(-1);
        match err {
            libc::ESRCH => SignalOutcome::NotFound,
            libc::EPERM => SignalOutcome::PermissionDenied,
            other => SignalOutcome::Failed(other),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (pid, kind);
        SignalOutcome::Failed(-1)
    }
}

fn pid_matches_identity(
    sys: &mut System,
    pid: u32,
    expected_start: u64,
    expected_exe: Option<&Path>,
    ancestors: &HashSet<u32>,
    refresh: ProcessRefreshKind,
) -> bool {
    if pid <= 1 || ancestors.contains(&pid) {
        return false;
    }
    let spid = Pid::from_u32(pid);
    sys.refresh_processes_specifics(ProcessesToUpdate::Some(&[spid]), true, refresh);
    let Some(proc_info) = sys.process(spid) else {
        return false;
    };
    if matches!(proc_info.status(), ProcessStatus::Zombie | ProcessStatus::Dead) {
        return false;
    }
    if proc_info.start_time() != expected_start {
        return false;
    }
    if let Some(exp) = expected_exe {
        if proc_info.exe() != Some(exp) {
            return false;
        }
    }
    let name = proc_info.name().to_string_lossy();
    let cmd = proc_info
        .cmd()
        .iter()
        .map(|s| s.to_string_lossy())
        .collect::<Vec<_>>()
        .join(" ");
    if is_self_or_cage_process(pid, &name, &cmd, proc_info.exe()) {
        return false;
    }
    if is_protected_system_process(&name) || proc_info.exe().is_some_and(is_system_exe_path) {
        return false;
    }
    #[cfg(unix)]
    {
        let current_uid = unsafe { libc::geteuid() };
        if !proc_info
            .user_id()
            .map(|u| **u == current_uid)
            .unwrap_or(false)
        {
            return false;
        }
    }
    true
}

fn is_pid_same_and_alive(
    sys: &mut System,
    pid: u32,
    expected_start: u64,
    refresh: ProcessRefreshKind,
) -> bool {
    let spid = Pid::from_u32(pid);
    sys.refresh_processes_specifics(ProcessesToUpdate::Some(&[spid]), true, refresh);
    match sys.process(spid) {
        None => false,
        Some(proc_info) => {
            if matches!(proc_info.status(), ProcessStatus::Zombie | ProcessStatus::Dead) {
                return false;
            }
            if proc_info.start_time() != expected_start {
                return false;
            }
            !matches!(
                send_signal_to_pid(pid, SignalKind::Probe),
                SignalOutcome::NotFound
            )
        }
    }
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

fn lsof_binary() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        if Path::new("/usr/sbin/lsof").is_file() {
            return "/usr/sbin/lsof";
        }
    }
    "lsof"
}

fn run_command_stdout_bounded(
    program: &str,
    args: &[&str],
    timeout: Duration,
    max_bytes: usize,
) -> Result<String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| CageError::Command(format!("Failed to execute {program}: {e}")))?;

    let stdout_pipe = child.stdout.take();
    let reader = thread::spawn(move || -> (Vec<u8>, bool) {
        let mut buf = Vec::new();
        let mut exceeded = false;
        if let Some(pipe) = stdout_pipe {
            let cap = (max_bytes as u64).saturating_add(1);
            let mut limited = pipe.take(cap);
            let _ = limited.read_to_end(&mut buf);
            if buf.len() > max_bytes {
                buf.truncate(max_bytes);
                exceeded = true;
            }
        }
        (buf, exceeded)
    });

    let started = Instant::now();
    let deadline = started + timeout;
    let mut timed_out = false;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    timed_out = true;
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
                timed_out = true;
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
        }
    }

    let (mut bytes, exceeded) = reader.join().unwrap_or_default();
    if timed_out || exceeded {
        truncate_incomplete_trailing_line(&mut bytes);
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn truncate_incomplete_trailing_line(bytes: &mut Vec<u8>) {
    if bytes.ends_with(b"\n") {
        return;
    }
    if let Some(pos) = bytes.iter().rposition(|&b| b == b'\n') {
        bytes.truncate(pos + 1);
    } else {
        bytes.clear();
    }
}

fn run_lsof_listen() -> Result<String> {
    run_command_stdout_bounded(
        lsof_binary(),
        &["-b", "-w", "-nP", "-iTCP", "-sTCP:LISTEN", "-F", "pcn"],
        Duration::from_secs(3),
        4 * 1024 * 1024,
    )
}

fn lookup_cwds_via_lsof_batch(pids: &[u32]) -> HashMap<u32, String> {
    let mut out = HashMap::new();
    if pids.is_empty() {
        return out;
    }
    let pid_list = pids
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let Ok(stdout) = run_command_stdout_bounded(
        lsof_binary(),
        &["-b", "-w", "-a", "-d", "cwd", "-p", &pid_list, "-F", "pn"],
        Duration::from_millis(1500),
        256 * 1024,
    ) else {
        return out;
    };
    let mut cur_pid: Option<u32> = None;
    for line in stdout.lines() {
        if let Some(pid_str) = line.strip_prefix('p') {
            cur_pid = pid_str.parse::<u32>().ok();
        } else if let Some(path) = line.strip_prefix('n') {
            if let Some(pid) = cur_pid {
                if !path.is_empty() {
                    out.entry(pid).or_insert_with(|| path.to_string());
                }
            }
        }
    }
    out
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
    let first = name.split_whitespace().next().unwrap_or(name);
    let cleaned = first.split("->").next().unwrap_or(first);
    if let Some(rest) = cleaned.strip_prefix('[') {
        let close = rest.find("]:")?;
        let host = &cleaned[..close + 2];
        let port = rest[close + 2..].parse::<u16>().ok()?;
        return Some((host.to_string(), port));
    }
    let colon = cleaned.rfind(':')?;
    let host = &cleaned[..colon];
    if host.is_empty() || host.contains(':') {
        return None;
    }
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

fn has_cmd_token(cmd_lower: &str, expected: &str) -> bool {
    cmd_lower.split_whitespace().any(|tok| {
        let base = tok.rsplit('/').next().unwrap_or(tok);
        base == expected
    })
}

#[cfg(test)]
pub(crate) fn classify_process(proc_name: &str, cmd: &str, port: u16) -> (String, bool) {
    classify_process_with_sys(proc_name, cmd, port, false)
}

pub(crate) fn classify_process_with_sys(
    proc_name: &str,
    cmd: &str,
    port: u16,
    exe_is_system: bool,
) -> (String, bool) {
    let p = proc_name.to_ascii_lowercase();
    let c = cmd.to_ascii_lowercase();

    if exe_is_system
        || is_protected_system_process(&p)
        || c.starts_with("/system/")
        || c.starts_with("/usr/libexec/")
        || c.starts_with("/usr/sbin/")
        || c.starts_with("/sbin/")
        || c.contains(".xpc/")
        || c.contains("/contents/xpcservices/")
        || c.contains(".appex/")
    {
        return ("macOS System".to_string(), false);
    }
    if p.contains("clash") || p.contains("mihomo") || p.contains("sing-box") || p.contains("v2ray") {
        return ("Local Proxy".to_string(), false);
    }
    if p.contains("antigravity")
        || p.contains("cursor")
        || p.contains("claude")
        || p == "code"
        || p.contains("code helper")
        || p.contains("language_server")
    {
        return ("AI/IDE Helper".to_string(), false);
    }
    let is_runtime = matches!(
        p.as_str(),
        "node" | "bun" | "deno" | "npx" | "npm" | "pnpm" | "yarn" | "uv" | "uvx"
    ) || p.starts_with("python");
    if p.starts_with("mcp-")
        || p.ends_with("-mcp")
        || p == "fastmcp"
        || c.contains("mcp-server")
        || c.contains("mcp_server")
        || c.contains("fastmcp")
        || c.contains("mcp-proxy")
        || c.contains("@modelcontextprotocol/")
        || (is_runtime && (c.contains("mcp") || p.contains("mcp")))
    {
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
    if p.starts_with("python") || p == "uv" || p == "uvx" {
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
    if p == "go" || c.contains("go-build") || p == "air" || has_cmd_token(&c, "air") {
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

    #[test]
    fn redacts_secrets_in_port_command_before_truncation() {
        let token = format!("{}{}", "sk-ant-api03-", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789");
        let raw = format!("node server.js --api-key={token} --port 3000");
        let sanitized = sanitize_port_command(&raw);
        assert!(
            !sanitized.contains(&token) && !sanitized.contains("AbCdEfGhIjKlMnOpQrStUvWxYz"),
            "port command must redact secret token before truncation: {sanitized}"
        );
        assert_ne!(sanitized, raw);
    }

    #[test]
    fn protects_self_cage_and_system_exe_paths() {
        assert!(is_self_or_cage_process(std::process::id(), "python3", "python3 app.py", None));
        assert!(is_self_or_cage_process(99999, "cage", "/usr/local/bin/cage status", None));
        assert!(is_self_or_cage_process(
            99999,
            "helper",
            "/Applications/Cage.app/Contents/MacOS/cage-desktop",
            Some(Path::new("/Applications/Cage.app/Contents/MacOS/cage-desktop")),
        ));
        assert!(is_system_exe_path(Path::new("/System/Library/CoreServices/ControlCenter.app/Contents/MacOS/ControlCenter")));
        assert!(is_system_exe_path(Path::new("/usr/libexec/rapportd")));
        assert!(!is_system_exe_path(Path::new("/opt/homebrew/bin/node")));
    }

    #[test]
    fn send_signal_rejects_pid_zero_and_one() {
        assert_eq!(send_signal_to_pid(0, SignalKind::Probe), SignalOutcome::PermissionDenied);
        assert_eq!(send_signal_to_pid(1, SignalKind::Term), SignalOutcome::PermissionDenied);
    }

    #[test]
    fn phase8_ports_classification_ipv6_and_truncated_lsof_hardening() {
        assert_eq!(
            classify_process_with_sys("remotepairingd", "/usr/libexec/remotepairingd", 5000, true),
            ("macOS System".into(), false)
        );
        assert_eq!(
            classify_process("UVCAssistant", "/System/Library/Frameworks/CoreMediaIO/UVCAssistant", 7777),
            ("macOS System".into(), false)
        );
        assert_eq!(
            classify_process("McpService", "/Applications/Lark.app/Contents/XPCServices/McpService.xpc/Contents/MacOS/McpService", 4321),
            ("macOS System".into(), false)
        );
        assert_eq!(
            classify_process("Cursor", "/Applications/Cursor.app/Contents/MacOS/Cursor /Users/claire/vite-mcp", 3000),
            ("AI/IDE Helper".into(), false)
        );
        assert_eq!(
            classify_process("mihomo", "/opt/homebrew/bin/mihomo -d /Users/claire/config", 7890),
            ("Local Proxy".into(), false)
        );
        assert_eq!(
            classify_process("AirMail", "/Applications/AirMail.app/Contents/MacOS/AirMail --pair", 7001),
            ("Other".into(), false)
        );
        assert_eq!(
            classify_process("air", "/Users/dev/go/bin/air -c .air.toml", 8080),
            ("Go".into(), true)
        );

        assert_eq!(parse_host_port("::1"), None);
        assert_eq!(parse_host_port("fe80::2000"), None);
        assert_eq!(parse_host_port("[::1]:8080"), Some(("[::1]".into(), 8080)));
        assert_eq!(
            parse_host_port("127.0.0.1:3000->127.0.0.1:54321"),
            Some(("127.0.0.1".into(), 3000))
        );

        let mut partial = b"p12345\ncnode\nn127.0.0.1:3000\np987".to_vec();
        truncate_incomplete_trailing_line(&mut partial);
        assert_eq!(String::from_utf8(partial).unwrap(), "p12345\ncnode\nn127.0.0.1:3000\n");
    }
}
