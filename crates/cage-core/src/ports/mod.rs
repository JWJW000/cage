mod classify;
mod kill;
mod lsof;

#[cfg(test)]
mod tests;

pub use classify::is_protected_system_process;
pub(crate) use classify::{
    classify_process_with_sys, is_self_or_cage_process, is_system_exe_path,
};
pub use kill::kill_port;
pub(crate) use kill::{send_signal_to_pid, SignalKind, SignalOutcome};
pub(crate) use lsof::parse_lsof_fields;

use classify::{detect_git_repo_name, sanitize_port_command};
use lsof::{lookup_cwds_via_lsof_batch, run_lsof_listen};

use crate::Result;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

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

pub(super) fn scan_ports_with_start_times(dev_only: bool) -> Result<Vec<(PortEntry, Option<u64>)>> {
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

