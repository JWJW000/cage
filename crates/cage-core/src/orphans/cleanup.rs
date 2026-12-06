use super::classify::is_orphan_process_candidate_detailed;
use super::{
    format_cmd, invalidate_orphans_cache, is_owned_by_current_user, orphan_refresh_kind,
    sanitize_orphan_cmd, scan_orphan_processes_with_start_times, OrphanCleanupResult,
    OrphanProcess, OrphanSkippedEntry, OrphanTarget,
};
use crate::ports::{send_signal_to_pid, SignalKind, SignalOutcome};
use crate::Result;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;
use sysinfo::{Pid, ProcessRefreshKind, ProcessStatus, ProcessesToUpdate, System};

fn verify_orphan_identity(
    sys: &mut System,
    pid: u32,
    expected_start_time: u64,
    expected_exe: Option<&Path>,
    ancestors: &HashSet<u32>,
    refresh: ProcessRefreshKind,
) -> std::result::Result<(), &'static str> {
    if pid <= 1 || ancestors.contains(&pid) {
        return Err("refused: protected ancestor PID");
    }
    let sys_pid = Pid::from_u32(pid);
    sys.refresh_processes_specifics(ProcessesToUpdate::Some(&[sys_pid]), true, refresh);
    let Some(proc_info) = sys.process(sys_pid) else {
        return Err("vanished before signal");
    };
    if matches!(proc_info.status(), ProcessStatus::Zombie | ProcessStatus::Dead) {
        return Err("vanished before signal");
    }
    if proc_info.start_time() != expected_start_time {
        return Err("refused: PID recycled before signal");
    }
    if let Some(exp_exe) = expected_exe {
        if proc_info.exe() != Some(exp_exe) {
            return Err("refused: process executable changed before signal");
        }
    }
    if !is_owned_by_current_user(proc_info) {
        return Err("refused: process owned by another user");
    }
    let ppid = proc_info.parent().map(|p| p.as_u32()).unwrap_or(0);
    let name = proc_info.name().to_string_lossy().into_owned();
    let raw_cmd = format_cmd(proc_info);
    let argv0 = proc_info.cmd().first().map(|s| s.to_string_lossy());
    if is_orphan_process_candidate_detailed(
        pid,
        ppid,
        &name,
        &raw_cmd,
        proc_info.exe(),
        argv0.as_deref(),
    )
    .is_none()
    {
        return Err("refused: process changed state");
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetLiveness {
    Alive,
    Exited,
    PermissionDenied,
}

fn check_target_liveness(
    sys: &mut System,
    pid: u32,
    expected_start_time: u64,
    expected_exe: Option<&Path>,
    refresh: ProcessRefreshKind,
) -> TargetLiveness {
    let sys_pid = Pid::from_u32(pid);
    sys.refresh_processes_specifics(ProcessesToUpdate::Some(&[sys_pid]), true, refresh);
    match sys.process(sys_pid) {
        None => TargetLiveness::Exited,
        Some(proc_info) => {
            if matches!(proc_info.status(), ProcessStatus::Zombie | ProcessStatus::Dead) {
                return TargetLiveness::Exited;
            }
            if proc_info.start_time() != expected_start_time {
                // Original target exited and kernel recycled the PID.
                return TargetLiveness::Exited;
            }
            if let Some(exp_exe) = expected_exe {
                if proc_info.exe() != Some(exp_exe) {
                    return TargetLiveness::Exited;
                }
            }
            match send_signal_to_pid(pid, SignalKind::Probe) {
                SignalOutcome::NotFound => TargetLiveness::Exited,
                SignalOutcome::PermissionDenied => TargetLiveness::PermissionDenied,
                SignalOutcome::Sent | SignalOutcome::Failed(_) => TargetLiveness::Alive,
            }
        }
    }
}

pub fn cleanup_orphan_processes(
    pids: Option<Vec<u32>>,
    dry_run: bool,
) -> Result<OrphanCleanupResult> {
    let mut skipped: Vec<OrphanSkippedEntry> = Vec::new();
    let targets_with_start: Vec<OrphanTarget>;
    let inspected: usize;

    let refresh = orphan_refresh_kind();
    let mut sys = System::new();
    let ancestors: HashSet<u32>;

    if let Some(pid_list) = pids {
        let mut unique_pids = Vec::new();
        let mut seen = HashSet::new();
        for p in pid_list {
            if seen.insert(p) {
                unique_pids.push(p);
            }
        }
        inspected = unique_pids.len();

        sys.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::nothing());
        ancestors = crate::ports::collect_ancestor_pids(&sys);

        let candidate_sys_pids: Vec<Pid> = unique_pids
            .iter()
            .copied()
            .filter(|&pid| pid > 1 && !ancestors.contains(&pid))
            .map(Pid::from_u32)
            .collect();
        if !candidate_sys_pids.is_empty() {
            sys.refresh_processes_specifics(
                ProcessesToUpdate::Some(&candidate_sys_pids),
                true,
                refresh,
            );
        }

        let mut selected = Vec::new();
        for pid in unique_pids {
            if pid <= 1 || ancestors.contains(&pid) {
                skipped.push(OrphanSkippedEntry {
                    pid,
                    reason: "refused: protected PID".into(),
                });
                continue;
            }
            let Some(proc_info) = sys.process(Pid::from_u32(pid)) else {
                skipped.push(OrphanSkippedEntry {
                    pid,
                    reason: "not found: process does not exist".into(),
                });
                continue;
            };
            if !is_owned_by_current_user(proc_info) {
                skipped.push(OrphanSkippedEntry {
                    pid,
                    reason: "refused: process owned by another user".into(),
                });
                continue;
            }
            let ppid = proc_info.parent().map(|p| p.as_u32()).unwrap_or(0);
            let name = proc_info.name().to_string_lossy().into_owned();
            let raw_cmd = format_cmd(proc_info);
            let argv0 = proc_info.cmd().first().map(|s| s.to_string_lossy());
            let Some(category) = is_orphan_process_candidate_detailed(
                pid,
                ppid,
                &name,
                &raw_cmd,
                proc_info.exe(),
                argv0.as_deref(),
            ) else {
                skipped.push(OrphanSkippedEntry {
                    pid,
                    reason: "refused: not an orphan process".into(),
                });
                continue;
            };
            selected.push(OrphanTarget {
                proc_entry: OrphanProcess {
                    pid,
                    ppid,
                    name,
                    cmd: sanitize_orphan_cmd(&raw_cmd),
                    category: category.to_string(),
                    memory_kb: proc_info.memory() / 1024,
                    uptime_secs: proc_info.run_time(),
                },
                start_time: proc_info.start_time(),
                exe: proc_info.exe().map(Path::to_path_buf),
            });
        }
        targets_with_start = selected;
    } else {
        targets_with_start = scan_orphan_processes_with_start_times();
        inspected = targets_with_start.len();
        if !dry_run && !targets_with_start.is_empty() {
            sys.refresh_processes_specifics(
                ProcessesToUpdate::All,
                true,
                ProcessRefreshKind::nothing(),
            );
            ancestors = crate::ports::collect_ancestor_pids(&sys);
        } else {
            ancestors = HashSet::new();
        }
    }

    let targets: Vec<OrphanProcess> = targets_with_start
        .iter()
        .map(|t| t.proc_entry.clone())
        .collect();

    if dry_run {
        let message = if targets.is_empty() {
            "未发现可清理的孤儿进程".to_string()
        } else {
            format!("演练预览：将清理 {} 个孤儿进程", targets.len())
        };
        return Ok(OrphanCleanupResult {
            dry_run: true,
            inspected,
            targets,
            killed_pids: Vec::new(),
            skipped,
            message,
        });
    }

    let mut killed_pids = Vec::new();
    let mut pending_term: Vec<(u32, u64, Option<PathBuf>)> = Vec::new();
    for target in &targets_with_start {
        let pid = target.proc_entry.pid;
        if let Err(reason) = verify_orphan_identity(
            &mut sys,
            pid,
            target.start_time,
            target.exe.as_deref(),
            &ancestors,
            refresh,
        ) {
            skipped.push(OrphanSkippedEntry {
                pid,
                reason: reason.into(),
            });
            continue;
        }

        match send_signal_to_pid(pid, SignalKind::Term) {
            SignalOutcome::Sent => {
                pending_term.push((pid, target.start_time, target.exe.clone()))
            }
            SignalOutcome::NotFound => skipped.push(OrphanSkippedEntry {
                pid,
                reason: "vanished before signal".into(),
            }),
            SignalOutcome::PermissionDenied => skipped.push(OrphanSkippedEntry {
                pid,
                reason: "refused: permission denied".into(),
            }),
            SignalOutcome::Failed(code) => skipped.push(OrphanSkippedEntry {
                pid,
                reason: format!("SIGTERM failed (errno {code})"),
            }),
        }
    }

    let liveness_refresh = ProcessRefreshKind::nothing().with_exe(sysinfo::UpdateKind::Always);
    for _ in 0..12 {
        if pending_term.is_empty() {
            break;
        }
        let mut still_alive = Vec::new();
        for (pid, expected_start_time, expected_exe) in pending_term {
            match check_target_liveness(
                &mut sys,
                pid,
                expected_start_time,
                expected_exe.as_deref(),
                liveness_refresh,
            ) {
                TargetLiveness::Exited => killed_pids.push(pid),
                TargetLiveness::PermissionDenied => skipped.push(OrphanSkippedEntry {
                    pid,
                    reason: "refused: permission denied".into(),
                }),
                TargetLiveness::Alive => {
                    still_alive.push((pid, expected_start_time, expected_exe))
                }
            }
        }
        pending_term = still_alive;
        if !pending_term.is_empty() {
            thread::sleep(Duration::from_millis(50));
        }
    }

    let mut pending_kill: Vec<(u32, u64, Option<PathBuf>)> = Vec::new();
    for (pid, expected_start_time, expected_exe) in pending_term {
        if let Err(reason) = verify_orphan_identity(
            &mut sys,
            pid,
            expected_start_time,
            expected_exe.as_deref(),
            &ancestors,
            refresh,
        ) {
            if reason == "vanished before signal"
                || reason == "refused: PID recycled before signal"
            {
                killed_pids.push(pid);
            } else {
                skipped.push(OrphanSkippedEntry {
                    pid,
                    reason: reason.into(),
                });
            }
            continue;
        }
        match send_signal_to_pid(pid, SignalKind::Kill) {
            SignalOutcome::Sent => pending_kill.push((pid, expected_start_time, expected_exe)),
            SignalOutcome::NotFound => killed_pids.push(pid),
            SignalOutcome::PermissionDenied => skipped.push(OrphanSkippedEntry {
                pid,
                reason: "refused: permission denied".into(),
            }),
            SignalOutcome::Failed(code) => skipped.push(OrphanSkippedEntry {
                pid,
                reason: format!("SIGKILL failed (errno {code})"),
            }),
        }
    }

    if !pending_kill.is_empty() {
        thread::sleep(Duration::from_millis(100));
        for (pid, expected_start_time, expected_exe) in pending_kill {
            match check_target_liveness(
                &mut sys,
                pid,
                expected_start_time,
                expected_exe.as_deref(),
                liveness_refresh,
            ) {
                TargetLiveness::Exited => killed_pids.push(pid),
                TargetLiveness::PermissionDenied => skipped.push(OrphanSkippedEntry {
                    pid,
                    reason: "refused: permission denied".into(),
                }),
                TargetLiveness::Alive => skipped.push(OrphanSkippedEntry {
                    pid,
                    reason: "process survived SIGKILL".into(),
                }),
            }
        }
    }

    let message = if killed_pids.is_empty() && targets.is_empty() {
        "未发现可清理的孤儿进程".to_string()
    } else if skipped.is_empty() {
        format!("已清理 {} 个孤儿进程", killed_pids.len())
    } else {
        format!(
            "已清理 {} 个孤儿进程 · 跳过 {} 个",
            killed_pids.len(),
            skipped.len()
        )
    };

    invalidate_orphans_cache();

    Ok(OrphanCleanupResult {
        dry_run: false,
        inspected,
        targets,
        killed_pids,
        skipped,
        message,
    })
}

