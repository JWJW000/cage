pub mod agents;
pub mod approval;
pub mod attention;
pub mod audit;
pub mod cache;
pub mod checkpoint;
pub mod ci;
pub mod cleaner;
pub mod config;
pub mod cost;
pub mod diet;
pub mod doctor;
pub mod git_gate;
pub(crate) mod glob;
pub mod guard;
pub mod llm;
pub mod mcp;
pub mod mcp_gateway;
pub mod mcp_security;
pub mod mcp_server;
pub mod memory;
pub mod memory_distill;
pub mod memory_fix;
pub mod memory_graph;
pub mod memory_qa;
pub mod memory_sync;
pub mod orphans;
pub mod policy;
pub mod ports;
pub mod quota;
pub mod report;
pub mod sandbox;
pub mod sessions;
pub mod skills_guard;
pub mod system;
pub mod trace;
pub mod transcripts;
pub mod updater;
pub mod worktrees;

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
    /// Structured JSON representation for CLI `--json`, MCP error payloads, and programmatic clients.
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
pub struct StatusSnapshot {
    pub generated_at: DateTime<Utc>,
    pub system: system::SystemMetrics,
    pub ports: Vec<ports::PortEntry>,
    pub dev_port_count: usize,
    pub total_dev_memory_bytes: u64,
    pub today_cost_usd: f64,
    pub active_block_5h: cost::ActiveBlock5h,
    pub cost_7d: cost::CostReport,
    pub cost_30d: cost::CostReport,
    pub audit: audit::AuditReport,
    pub mcp_overview: mcp::McpOverview,
    pub cleaner: cleaner::CleanerReport,
    pub guard_installed: bool,
    pub agent_hooks: Vec<guard::AgentHookInfo>,
    pub guard_rules: Vec<guard::GuardRuleInfo>,
    pub guard_events: Vec<guard::GuardEvent>,
    pub detected_agents: Vec<agents::DetectedAgent>,
    pub memory_overview: memory::MemoryOverview,
    pub installed_apps: Vec<system::InstalledApp>,
    pub config: config::CageConfig,
    pub autostart_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraySummary {
    pub dev_port_count: usize,
    pub today_cost_usd: f64,
    pub active_block_status: String,
    pub guard_event_count: usize,
    pub latest_guard_event: Option<guard::GuardEvent>,
    #[serde(default)]
    pub unacked_attention_count: usize,
    #[serde(default)]
    pub latest_attention_event: Option<attention::AttentionEvent>,
    pub config: config::CageConfig,
}

/// Ultra-lightweight summary for the 30s macOS menubar ticker (~15ms vs ~2,100ms full scan).
pub fn collect_tray_summary() -> TraySummary {
    let cfg = config::load_config();
    let (dev_port_count, (cost_today, active_block_5h), events, attn_tuple) =
        std::thread::scope(|s| {
            let h_ports = s.spawn(|| ports::scan_ports(true).map(|v| v.len()).unwrap_or(0));
            let cfg_ref = &cfg;
            let h_cost = s.spawn(move || cost::analyze_today_and_5h_block(cfg_ref));
            let h_events = s.spawn(|| {
                let count = guard::count_guard_events();
                let latest = guard::read_guard_events(1).into_iter().next();
                (count, latest)
            });
            let h_attn = s.spawn(|| {
                let unacked = attention::count_unacknowledged_attention_events();
                let latest = attention::read_attention_events(1).into_iter().next();
                (unacked, latest)
            });
            (
                h_ports.join().unwrap_or(0),
                h_cost.join().unwrap_or_else(|_| (0.0, "ok".into())),
                h_events.join().unwrap_or((0, None)),
                h_attn.join().unwrap_or((0, None)),
            )
        });
    let (guard_event_count, latest_guard_event) = events;
    let (unacked_attention_count, latest_attention_event) = attn_tuple;

    TraySummary {
        dev_port_count,
        today_cost_usd: cost_today,
        active_block_status: active_block_5h,
        guard_event_count,
        latest_guard_event,
        unacked_attention_count,
        latest_attention_event,
        config: cfg,
    }
}

/// Collect full dashboard snapshot using parallel execution and smart TTL caching
/// for slow-changing disk scans (caches: 120s, memory overview: 90s, installed apps/autostart: 60s).
pub fn collect_status(cwd: Option<&Path>) -> StatusSnapshot {
    collect_status_with_options(cwd, false)
}

/// Force a fresh parallel scan of all subsystems (used on explicit user refresh).
pub fn collect_status_fresh(cwd: Option<&Path>) -> StatusSnapshot {
    collect_status_with_options(cwd, true)
}

/// Invalidate all shared TTL caches synchronously before parallel scans.
pub fn invalidate_all_caches() {
    cost::invalidate_cost_events_cache();
    ports::invalidate_ports_cache();
    orphans::invalidate_orphans_cache();
    sessions::invalidate_sessions_cache();
    quota::invalidate_quota_cache();
    cleaner::invalidate_cleaner_cache();
    memory::invalidate_memory_cache();
    system::invalidate_apps_cache();
    system::invalidate_autostart_cache();
    doctor::invalidate_doctor_cache();
}

fn collect_status_with_options(cwd: Option<&Path>, force_fresh: bool) -> StatusSnapshot {
    let cfg = config::load_config();
    if force_fresh {
        invalidate_all_caches();
    }

    // Dependency-driven single-scope DAG: overlap Stage 2 (audit, memory, MCP, agents)
    // immediately as their inputs (ports / cost+hooks) finish, instead of blocking on
    // independent slow scans like `sample_system_metrics` (~100ms CPU sample) or `cleaner`.
    let cfg_ref = &cfg;
    let home_dir = dirs::home_dir();
    let home_ref = home_dir.as_deref();
    let (
        sys_metrics,
        cleaner_report,
        guard_rules,
        guard_events,
        installed_apps,
        autostart_enabled,
        audit_runtime_parts,
        (all_ports, dev_port_count, total_dev_memory_bytes, audit_fs_part, memory_overview),
        (cost_tuple, agent_hooks, mcp_overview, detected_agents),
    ) = std::thread::scope(|s| {
        let h_sys = s.spawn(system::sample_system_metrics);
        let h_cleaner = s.spawn(|| {
            if force_fresh {
                cleaner::scan_caches()
            } else {
                cleaner::scan_caches_cached(std::time::Duration::from_secs(120))
            }
        });
        let h_rules = s.spawn(move || guard::list_guard_rules_with_cfg(cfg_ref));
        let h_events = s.spawn(|| guard::read_guard_events(30));
        let h_apps = s.spawn(system::detect_installed_apps_cached);
        let h_auto = s.spawn(system::autostart_status_cached);
        // Live AI processes and Docker ps do not depend on port-discovered workspace_dirs; overlap them at t=0.
        let h_audit_rt = s.spawn(|| audit::run_audit_runtime_parts(true, true));

        // Branch A: ports -> workspace_dirs -> audit FS + memory overview in parallel
        let h_ports_branch = s.spawn(move || {
            let all_ports =
                ports::scan_ports_cached(false, std::time::Duration::from_secs(3))
                    .unwrap_or_default();
            let dev_ports: Vec<&ports::PortEntry> =
                all_ports.iter().filter(|p| p.is_dev).collect();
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

            let ws_ref = &workspace_dirs;
            let (audit_fs_part, memory_overview) = std::thread::scope(|s2| {
                let h_audit_fs = s2.spawn(move || audit::run_audit_fs_part(home_ref, ws_ref));
                let h_memory = s2.spawn(move || {
                    if force_fresh {
                        memory::get_memory_overview(ws_ref)
                    } else {
                        memory::get_memory_overview_cached(
                            ws_ref,
                            std::time::Duration::from_secs(90),
                        )
                    }
                });
                (
                    h_audit_fs
                        .join()
                        .unwrap_or_else(|_| audit::run_audit_fs_part(home_ref, ws_ref)),
                    h_memory.join().unwrap_or_else(|_| memory::MemoryOverview {
                        projects: vec![],
                        total_projects: 0,
                        total_sources: 0,
                        total_hallucinations: 0,
                        total_conflicts: 0,
                    }),
                )
            });

            (
                all_ports,
                dev_port_count,
                total_dev_memory_bytes,
                audit_fs_part,
                memory_overview,
            )
        });

        // Branch B: overlap cost windows with hooks + MCP overview + local agent discovery,
        // then recompute MCP monthly cost estimate from the real 30d turns count in O(N) memory.
        let h_cost_branch = s.spawn(move || {
            let (cost_tuple, (agent_hooks, mut mcp_overview, detected_agents)) =
                std::thread::scope(|s2| {
                    let h_cost = s2.spawn(move || cost::analyze_cost_windows(cfg_ref));
                    let h_mcp_agents = s2.spawn(move || {
                        let (agent_hooks, mcp_overview) = std::thread::scope(|s3| {
                            let h_hooks = s3.spawn(guard::list_agent_hooks);
                            let h_mcp = s3.spawn(move || {
                                mcp::get_mcp_overview_with_turns(Some(400), Some(cfg_ref))
                            });
                            (
                                h_hooks.join().unwrap_or_default(),
                                h_mcp.join().unwrap_or_else(|_| {
                                    mcp::get_mcp_overview_with_turns(Some(400), Some(cfg_ref))
                                }),
                            )
                        });
                        let detected_agents = agents::discover_local_agents_with(
                            &mcp_overview.servers,
                            &agent_hooks,
                        );
                        (agent_hooks, mcp_overview, detected_agents)
                    });
                    (
                        h_cost
                            .join()
                            .unwrap_or_else(|_| cost::analyze_cost_windows(cfg_ref)),
                        h_mcp_agents.join().unwrap_or_else(|_| {
                            let hooks = guard::list_agent_hooks();
                            let mcp_ov =
                                mcp::get_mcp_overview_with_turns(Some(400), Some(cfg_ref));
                            let det =
                                agents::discover_local_agents_with(&mcp_ov.servers, &hooks);
                            (hooks, mcp_ov, det)
                        }),
                    )
                });
            mcp::recompute_mcp_overview_monthly_cost(
                &mut mcp_overview,
                cost_tuple.2.total.turns,
                cfg_ref,
            );
            guard::write_budget_cache_snapshot_full(
                cost_tuple.0.total.cost_usd,
                if cost_tuple.3.active {
                    cost_tuple.3.cost_usd
                } else {
                    0.0
                },
                cost_tuple.2.total.cost_usd,
            );
            (cost_tuple, agent_hooks, mcp_overview, detected_agents)
        });

        (
            h_sys.join().unwrap_or_else(|_| system::sample_system_metrics()),
            h_cleaner.join().unwrap_or_else(|_| cleaner::CleanerReport {
                total_reclaimable_bytes: 0,
                safe_reclaimable_bytes: 0,
                categories: vec![],
                items: vec![],
            }),
            h_rules.join().unwrap_or_default(),
            h_events.join().unwrap_or_default(),
            h_apps.join().unwrap_or_default(),
            h_auto.join().unwrap_or(false),
            h_audit_rt.join().unwrap_or_default(),
            h_ports_branch.join().unwrap_or_else(|_| {
                let empty_ws: Vec<PathBuf> = cwd.map(|c| vec![c.to_path_buf()]).unwrap_or_default();
                (
                    vec![],
                    0,
                    0,
                    audit::run_audit_fs_part(home_ref, &empty_ws),
                    memory::MemoryOverview {
                        projects: vec![],
                        total_projects: 0,
                        total_sources: 0,
                        total_hallucinations: 0,
                        total_conflicts: 0,
                    },
                )
            }),
            h_cost_branch.join().unwrap_or_else(|_| {
                let ct = cost::analyze_cost_windows(cfg_ref);
                let hooks = guard::list_agent_hooks();
                let mcp_ov = mcp::get_mcp_overview_with_turns(Some(ct.2.total.turns), Some(cfg_ref));
                let det = agents::discover_local_agents_with(&mcp_ov.servers, &hooks);
                (ct, hooks, mcp_ov, det)
            }),
        )
    });

    let audit_report = audit::assemble_audit_report(audit_fs_part, audit_runtime_parts);

    let (cost_today, cost_7d, cost_30d, active_block_5h) = cost_tuple;
    let guard_installed = agent_hooks.iter().any(|h| h.installed);

    StatusSnapshot {
        generated_at: Utc::now(),
        system: sys_metrics,
        ports: all_ports,
        dev_port_count,
        total_dev_memory_bytes,
        today_cost_usd: cost_today.total.cost_usd,
        active_block_5h,
        cost_7d,
        cost_30d,
        audit: audit_report,
        mcp_overview,
        cleaner: cleaner_report,
        guard_installed,
        agent_hooks,
        guard_rules,
        guard_events,
        detected_agents,
        memory_overview,
        installed_apps,
        config: cfg,
        autostart_enabled,
    }
}
