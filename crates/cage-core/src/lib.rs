pub mod audit;
pub mod cost;
pub mod guard;
pub mod mcp;
pub mod ports;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use thiserror::Error;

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
}

pub type Result<T> = std::result::Result<T, CageError>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusSnapshot {
    pub generated_at: DateTime<Utc>,
    pub ports: Vec<ports::PortEntry>,
    pub dev_port_count: usize,
    pub total_dev_memory_bytes: u64,
    pub today_cost_usd: f64,
    pub cost_7d: cost::CostReport,
    pub cost_30d: cost::CostReport,
    pub audit: audit::AuditReport,
    pub guard_installed: bool,
    pub guard_events: Vec<guard::GuardEvent>,
}

pub fn collect_status(cwd: Option<&Path>) -> StatusSnapshot {
    let all_ports = ports::scan_ports(false).unwrap_or_default();
    let dev_ports: Vec<&ports::PortEntry> = all_ports.iter().filter(|p| p.is_dev).collect();
    let dev_port_count = dev_ports.len();

    let mut seen_pids = HashSet::new();
    let mut total_dev_memory_bytes = 0u64;
    let mut workspace_dirs: Vec<PathBuf> = Vec::new();
    let mut seen_dirs: HashSet<PathBuf> = HashSet::new();

    if let Some(c) = cwd {
        if c != Path::new("/") && seen_dirs.insert(c.to_path_buf()) {
            workspace_dirs.push(c.to_path_buf());
        }
    }

    for p in dev_ports {
        if seen_pids.insert(p.pid) {
            total_dev_memory_bytes = total_dev_memory_bytes.saturating_add(p.memory_bytes);
        }
        if let Some(ref dir) = p.cwd {
            let pb = PathBuf::from(dir);
            if pb != Path::new("/") && pb.exists() && seen_dirs.insert(pb.clone()) {
                workspace_dirs.push(pb);
            }
        }
    }

    // Single-pass offline log analysis for today, 7d, and 30d windows
    let (cost_today, cost_7d, cost_30d) = cost::analyze_cost_windows();
    let audit_report = audit::run_audit_multi(&workspace_dirs);
    let guard_status = guard::claude_hook_status();
    let guard_events = guard::read_guard_events(25);

    StatusSnapshot {
        generated_at: Utc::now(),
        ports: all_ports,
        dev_port_count,
        total_dev_memory_bytes,
        today_cost_usd: cost_today.total.cost_usd,
        cost_7d,
        cost_30d,
        audit: audit_report,
        guard_installed: guard_status.installed,
        guard_events,
    }
}
