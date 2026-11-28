pub mod audit;
pub mod cost;
pub mod guard;
pub mod mcp;
pub mod ports;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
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
    pub cost_7d: cost::CostReport,
    pub cost_30d: cost::CostReport,
    pub audit: audit::AuditReport,
    pub guard_installed: bool,
}

pub fn collect_status(cwd: Option<&std::path::Path>) -> StatusSnapshot {
    let all_ports = ports::scan_ports(false).unwrap_or_default();
    let dev_ports: Vec<&ports::PortEntry> = all_ports.iter().filter(|p| p.is_dev).collect();
    let dev_port_count = dev_ports.len();
    let mut seen_pids = std::collections::HashSet::new();
    let mut total_dev_memory_bytes = 0u64;
    for p in dev_ports {
        if seen_pids.insert(p.pid) {
            total_dev_memory_bytes = total_dev_memory_bytes.saturating_add(p.memory_bytes);
        }
    }

    let cost_7d = cost::analyze_costs(Some(7));
    let cost_30d = cost::analyze_costs(Some(30));
    let audit_report = audit::run_audit(cwd);
    let guard_status = guard::claude_hook_status();

    StatusSnapshot {
        generated_at: Utc::now(),
        ports: all_ports,
        dev_port_count,
        total_dev_memory_bytes,
        cost_7d,
        cost_30d,
        audit: audit_report,
        guard_installed: guard_status.installed,
    }
}
