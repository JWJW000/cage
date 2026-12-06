mod classify;
mod cleanup;

#[cfg(test)]
mod tests;

pub use classify::is_orphan_process_candidate;
pub(crate) use classify::is_orphan_process_candidate_detailed;
pub use cleanup::cleanup_orphan_processes;

use serde::{Deserialize, Serialize};
use std::time::Duration;
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrphanProcess {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub cmd: String,
    pub category: String,
    pub memory_kb: u64,
    pub uptime_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrphanSkippedEntry {
    pub pid: u32,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrphanCleanupResult {
    pub dry_run: bool,
    pub inspected: usize,
    pub targets: Vec<OrphanProcess>,
    pub killed_pids: Vec<u32>,
    pub skipped: Vec<OrphanSkippedEntry>,
    pub message: String,
}


pub(super) fn format_cmd(proc_info: &sysinfo::Process) -> String {
    proc_info
        .cmd()
        .iter()
        .map(|s| s.to_string_lossy())
        .collect::<Vec<_>>()
        .join(" ")
}

pub(super) fn sanitize_orphan_cmd(raw: &str) -> String {
    let redacted = crate::guard::redact_secrets_in_text(raw);
    const MAX_LEN: usize = 512;
    if redacted.chars().count() <= MAX_LEN {
        redacted
    } else {
        let mut s: String = redacted.chars().take(MAX_LEN - 1).collect();
        s.push('…');
        s
    }
}

pub(super) fn is_owned_by_current_user(proc_info: &sysinfo::Process) -> bool {
    #[cfg(unix)]
    {
        let euid = unsafe { libc::geteuid() };
        proc_info.user_id().map(|uid| **uid == euid).unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        let _ = proc_info;
        true
    }
}

pub(super) fn orphan_refresh_kind() -> ProcessRefreshKind {
    ProcessRefreshKind::nothing()
        .with_memory()
        .with_cmd(UpdateKind::Always)
        .with_exe(UpdateKind::Always)
        .with_user(UpdateKind::Always)
}

static ORPHANS_CACHE: crate::cache::SingleFlightTtlCache<Vec<OrphanProcess>> =
    crate::cache::SingleFlightTtlCache::new();

pub fn invalidate_orphans_cache() {
    ORPHANS_CACHE.invalidate();
}

/// Cached single-flight orphan scan sharing results across concurrent Overview/Popover/Watcher calls.
pub fn scan_orphan_processes_cached(ttl: Duration) -> Vec<OrphanProcess> {
    (*ORPHANS_CACHE.get_or_load(ttl, false, scan_orphan_processes)).clone()
}

pub(super) struct OrphanTarget {
    pub(super) proc_entry: OrphanProcess,
    pub(super) start_time: u64,
    pub(super) exe: Option<std::path::PathBuf>,
}

pub(super) fn scan_orphan_processes_with_start_times() -> Vec<OrphanTarget> {
    let mut sys = System::new();
    let refresh = orphan_refresh_kind();
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh);
    let ancestors = crate::ports::collect_ancestor_pids(&sys);

    let mut orphans = Vec::new();
    for (pid, proc_info) in sys.processes() {
        let pid_u32 = pid.as_u32();
        if ancestors.contains(&pid_u32) || !is_owned_by_current_user(proc_info) {
            continue;
        }
        let ppid = proc_info.parent().map(|p| p.as_u32()).unwrap_or(0);
        let name = proc_info.name().to_string_lossy().into_owned();
        let raw_cmd = format_cmd(proc_info);
        let argv0 = proc_info.cmd().first().map(|s| s.to_string_lossy());

        if let Some(category) = is_orphan_process_candidate_detailed(
            pid_u32,
            ppid,
            &name,
            &raw_cmd,
            proc_info.exe(),
            argv0.as_deref(),
        ) {
            orphans.push(OrphanTarget {
                proc_entry: OrphanProcess {
                    pid: pid_u32,
                    ppid,
                    name,
                    cmd: sanitize_orphan_cmd(&raw_cmd),
                    category: category.to_string(),
                    memory_kb: proc_info.memory() / 1024,
                    uptime_secs: proc_info.run_time(),
                },
                start_time: proc_info.start_time(),
                exe: proc_info.exe().map(std::path::Path::to_path_buf),
            });
        }
    }

    orphans.sort_by(|a, b| {
        b.proc_entry
            .memory_kb
            .cmp(&a.proc_entry.memory_kb)
            .then_with(|| a.proc_entry.pid.cmp(&b.proc_entry.pid))
    });
    orphans
}

pub fn scan_orphan_processes() -> Vec<OrphanProcess> {
    scan_orphan_processes_with_start_times()
        .into_iter()
        .map(|t| t.proc_entry)
        .collect()
}

