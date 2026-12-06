use super::classify::{is_protected_system_process, is_self_or_cage_process, is_system_exe_path};
use super::lsof::lsof_binary;
use super::{collect_ancestor_pids, invalidate_ports_cache, scan_ports_with_start_times, KillResult, PortEntry};
use crate::{CageError, Result};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use sysinfo::{Pid, ProcessRefreshKind, ProcessStatus, ProcessesToUpdate, System, UpdateKind};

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
    let mut reused_pids: HashSet<u32> = HashSet::new();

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
                reused_pids.insert(e.pid);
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
        let live_targets: Vec<PortEntry> = entries
            .into_iter()
            .filter(|e| !already_gone.contains(&e.pid))
            .collect();
        let pids: Vec<u32> = live_targets.iter().map(|e| e.pid).collect();
        return Ok(KillResult {
            port,
            dry_run: true,
            targets: live_targets,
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
            if !reused_pids.contains(&e.pid) {
                terminated.push(e.pid);
            }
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

    let remaining: Vec<u32> = entries
        .iter()
        .map(|e| e.pid)
        .filter(|pid| !terminated.contains(pid))
        .collect();

    let msg = if terminated.is_empty() {
        if force {
            format!(
                "Sent {signal_used} to port {port}, but PID(s) {:?} are still running.",
                remaining
            )
        } else {
            format!(
                "Sent SIGTERM to port {port}, process is still shutting down (re-run with --force to SIGKILL)."
            )
        }
    } else if !remaining.is_empty() {
        if force {
            format!(
                "Partially freed port {port}: terminated PID(s) {:?} via {signal_used}, but PID(s) {:?} are still running.",
                terminated, remaining
            )
        } else {
            format!(
                "Partially freed port {port}: terminated PID(s) {:?} via {signal_used}, but PID(s) {:?} are still running (re-run with --force to SIGKILL).",
                terminated, remaining
            )
        }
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

