pub mod approval;
pub mod attention;
pub mod cache;
pub mod checkpoint;
pub mod config;
pub mod git_gate;
pub(crate) mod glob;
pub mod guard;
pub mod ports;
pub mod sandbox;
pub mod sessions;
pub(crate) mod sqlite;
pub mod system;
pub mod transcripts;
pub mod updater;
pub mod worktrees;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Error)]
pub enum CageError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON parse error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Command execution failed: {0}")]
    Command(String),
    #[error("Operation blocked by safety rule: {0}")]
    SafetyBlocked(String),
    #[error("Not found: {0}")]
    NotFound(String),
    #[error("文件已被外部修改（{path}:{line_number}）：当前内容与预期不一致，请刷新后重试")]
    Conflict {
        path: String,
        line_number: usize,
        expected: String,
        actual: String,
        current_sha256: String,
    },
}

impl CageError {
    /// Structured JSON representation for CLI `--json` and IPC callers.
    pub fn to_error_json(&self) -> serde_json::Value {
        match self {
            CageError::Conflict {
                path,
                line_number,
                expected,
                actual,
                current_sha256,
            } => serde_json::json!({
                "ok": false,
                "error_code": "CONFLICT",
                "message": self.to_string(),
                "conflict": {
                    "path": path,
                    "line_number": line_number,
                    "expected": expected,
                    "actual": actual,
                    "current_sha256": current_sha256,
                }
            }),
            CageError::SafetyBlocked(msg) => serde_json::json!({
                "ok": false,
                "error_code": "SAFETY_BLOCKED",
                "message": msg,
            }),
            CageError::NotFound(msg) => serde_json::json!({
                "ok": false,
                "error_code": "NOT_FOUND",
                "message": msg,
            }),
            CageError::Command(msg) => serde_json::json!({
                "ok": false,
                "error_code": "COMMAND_FAILED",
                "message": msg,
            }),
            CageError::Io(e) => serde_json::json!({
                "ok": false,
                "error_code": "IO_ERROR",
                "message": e.to_string(),
            }),
            CageError::Json(e) => serde_json::json!({
                "ok": false,
                "error_code": "JSON_ERROR",
                "message": e.to_string(),
            }),
        }
    }
}

pub type Result<T> = std::result::Result<T, CageError>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkbenchSnapshot {
    pub generated_at: DateTime<Utc>,
    pub worktrees: worktrees::WorktreeRadarReport,
    pub live_sessions: sessions::LiveSessionsReport,
    pub ports: Vec<ports::PortEntry>,
    pub coding_agents: Vec<sessions::CodingAgentInfo>,
    pub terminals: Vec<system::InstalledApp>,
    pub agent_hooks: Vec<guard::AgentHookInfo>,
    pub attention_events: Vec<attention::AttentionEvent>,
    pub config: config::CageConfig,
    pub autostart_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraySummary {
    pub active_sessions: usize,
    pub attention_sessions: usize,
    pub total_worktrees: usize,
    pub collision_count: usize,
    pub dev_port_count: usize,
    pub unacked_attention_count: usize,
    pub latest_attention_event: Option<attention::AttentionEvent>,
    pub config: config::CageConfig,
}

/// Fast summary for the macOS menu bar ticker.
pub fn collect_tray_summary() -> TraySummary {
    let cfg = config::load_config();
    let (sessions_rep, ports_count, attn_tuple, wt_rep) = std::thread::scope(|s| {
        let h_sess = s.spawn(|| {
            sessions::scan_live_sessions_cached(90, std::time::Duration::from_secs(5))
        });
        let h_ports = s.spawn(|| {
            ports::scan_ports_cached(true, std::time::Duration::from_secs(5))
                .map(|v| v.len())
                .unwrap_or(0)
        });
        let h_attn = s.spawn(|| {
            let unacked = attention::count_unacknowledged_attention_events();
            let latest = attention::read_attention_events(1).into_iter().next();
            (unacked, latest)
        });
        let h_wt = s.spawn(|| worktrees::scan_worktrees(&[], false));
        (
            h_sess.join().unwrap_or_else(|_| {
                sessions::scan_live_sessions_cached(90, std::time::Duration::from_secs(5))
            }),
            h_ports.join().unwrap_or(0),
            h_attn.join().unwrap_or((0, None)),
            h_wt.join().unwrap_or_else(|_| worktrees::scan_worktrees(&[], false)),
        )
    });
    let (unacked_attention_count, latest_attention_event) = attn_tuple;
    let attention_sessions = sessions_rep.waiting_count + sessions_rep.stalled_count;

    TraySummary {
        active_sessions: sessions_rep.working_count,
        attention_sessions,
        total_worktrees: wt_rep.total_worktrees,
        collision_count: wt_rep.collision_count,
        dev_port_count: ports_count,
        unacked_attention_count,
        latest_attention_event,
        config: cfg,
    }
}

/// Invalidate all shared TTL caches synchronously before explicit fresh scans.
pub fn invalidate_all_caches() {
    ports::invalidate_ports_cache();
    sessions::invalidate_sessions_cache();
    system::invalidate_apps_cache();
    system::invalidate_autostart_cache();
}

/// Collect unified Parallel Agent Workbench snapshot in parallel.
pub fn collect_workbench_snapshot(extra_dirs: &[std::path::PathBuf], force_fresh: bool) -> WorkbenchSnapshot {
    let cfg = config::load_config();
    if force_fresh {
        invalidate_all_caches();
    }

    let (
        live_sessions,
        ports_list,
        coding_agents,
        installed_apps,
        agent_hooks,
        attention_events,
        autostart_enabled,
    ) = std::thread::scope(|s| {
        let h_sess = s.spawn(|| {
            if force_fresh {
                sessions::scan_live_sessions(120)
            } else {
                sessions::scan_live_sessions_cached(120, std::time::Duration::from_secs(4))
            }
        });
        let h_ports = s.spawn(|| {
            if force_fresh {
                ports::scan_ports(true).unwrap_or_default()
            } else {
                ports::scan_ports_cached(true, std::time::Duration::from_secs(4))
                    .unwrap_or_default()
            }
        });
        let h_agents = s.spawn(sessions::detect_installed_coding_agents);
        let h_apps = s.spawn(system::detect_installed_apps_cached);
        let h_hooks = s.spawn(guard::list_agent_hooks);
        let h_attn = s.spawn(|| attention::read_attention_events(40));
        let h_auto = s.spawn(system::autostart_status_cached);
        (
            h_sess.join().unwrap_or_else(|_| sessions::scan_live_sessions(120)),
            h_ports.join().unwrap_or_default(),
            h_agents.join().unwrap_or_default(),
            h_apps.join().unwrap_or_default(),
            h_hooks.join().unwrap_or_default(),
            h_attn.join().unwrap_or_default(),
            h_auto.join().unwrap_or(false),
        )
    });

    let worktrees_rep = worktrees::scan_worktrees_with_live(extra_dirs, &live_sessions.sessions, &ports_list, false);
    let terminals = installed_apps
        .into_iter()
        .filter(|a| a.kind == "terminal")
        .collect();

    WorkbenchSnapshot {
        generated_at: Utc::now(),
        worktrees: worktrees_rep,
        live_sessions,
        ports: ports_list,
        coding_agents,
        terminals,
        agent_hooks,
        attention_events,
        config: cfg,
        autostart_enabled,
    }
}

/// Convenience helper for CLI `cage` / `cage status` given an optional cwd.
pub fn collect_workbench_for_cwd(cwd: Option<&Path>, force_fresh: bool) -> WorkbenchSnapshot {
    let extras: Vec<std::path::PathBuf> = cwd.map(|p| vec![p.to_path_buf()]).unwrap_or_default();
    collect_workbench_snapshot(&extras, force_fresh)
}
