use crate::format::{format_bytes, format_countdown, format_tokens, format_usd};
use cage_core::approval::{
    list_pending_approvals, send_approval_resolution, ApprovalDecision, PendingApprovalRequest,
};
use cage_core::attention::{
    acknowledge_attention_event, read_attention_events, AttentionEvent, AttentionKind,
};
use cage_core::audit::Severity;
use cage_core::checkpoint::{
    create_checkpoint, diff_checkpoint, list_checkpoints, prune_checkpoints, restore_checkpoint,
    CheckpointDiffResult, CheckpointItem,
};
use cage_core::cost::{analyze_cache_waste, CacheWasteReport};
use cage_core::doctor::{run_doctor, run_doctor_cached, DoctorReport};
use cage_core::guard::redact_secrets_in_text;
use cage_core::orphans::{scan_orphan_processes_cached, OrphanProcess};
use cage_core::ports::PortEntry;
use cage_core::quota::{collect_subscription_quotas_cached, SubscriptionQuota};
use cage_core::sessions::{scan_live_sessions_cached, LiveAgentSession, LiveSessionsReport};
use cage_core::system::safe_kill_managed_pid;
use cage_core::trace::{summarize_tool_traces, ToolTraceReport};
use cage_core::worktrees::{
    inspect_worktree_diff, scan_worktrees, WorktreeDiffReport, WorktreeItem, WorktreeRadarReport,
};
use cage_core::{collect_status, StatusSnapshot};
use chrono::{Local, Utc};
use crossterm::event::{
    self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEventKind, KeyModifiers,
    MouseButton, MouseEvent, MouseEventKind,
};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Clear, Paragraph, Row, Table, TableState, Tabs, Wrap};
use ratatui::{Frame, Terminal};
use std::io::{self, IsTerminal};
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview = 0,
    Sessions = 1,
    Worktrees = 2,
    Ports = 3,
    Cost = 4,
    Guard = 5,
    Checkpoints = 6,
}

impl Tab {
    fn from_index(i: usize) -> Self {
        match i % 7 {
            0 => Tab::Overview,
            1 => Tab::Sessions,
            2 => Tab::Worktrees,
            3 => Tab::Ports,
            4 => Tab::Cost,
            5 => Tab::Guard,
            _ => Tab::Checkpoints,
        }
    }
}

#[derive(Debug, Clone)]
enum KillTarget {
    Port(PortEntry),
    Session {
        pid: u32,
        agent_name: String,
        project_name: String,
        memory_bytes: u64,
    },
}

#[derive(Debug, Clone)]
struct DiffModalState {
    worktree_path: String,
    report: Option<WorktreeDiffReport>,
    error: Option<String>,
    loading: bool,
    scroll: u16,
}

#[derive(Debug, Clone)]
struct CheckpointDiffModalState {
    checkpoint_id: String,
    report: Option<CheckpointDiffResult>,
    error: Option<String>,
    loading: bool,
    scroll: u16,
}

enum CheckpointActionResult {
    Created {
        toast: String,
        checkpoints: Option<Vec<CheckpointItem>>,
    },
    Diff {
        checkpoint_id: String,
        result: Result<CheckpointDiffResult, String>,
    },
    Restored {
        toast: String,
        trigger_refresh: bool,
    },
    Pruned {
        toast: String,
        checkpoints: Option<Vec<CheckpointItem>>,
    },
}

struct CollectedState {
    snapshot: StatusSnapshot,
    sessions: LiveSessionsReport,
    attention_events: Vec<AttentionEvent>,
    pending_approvals: Vec<PendingApprovalRequest>,
    worktrees: WorktreeRadarReport,
    orphans: Vec<OrphanProcess>,
    quotas: Vec<SubscriptionQuota>,
    cache_waste: CacheWasteReport,
    tool_trace: ToolTraceReport,
    doctor: DoctorReport,
    checkpoints: Vec<CheckpointItem>,
}

struct FastCollectedState {
    sessions: LiveSessionsReport,
    attention_events: Vec<AttentionEvent>,
    pending_approvals: Vec<PendingApprovalRequest>,
    orphans: Vec<OrphanProcess>,
    tool_trace: ToolTraceReport,
    checkpoints: Vec<CheckpointItem>,
    ports: Option<Vec<PortEntry>>,
}

fn collect_fast_state(cwd: Option<&Path>) -> FastCollectedState {
    let cwd_str = cwd.map(|p| p.display().to_string());
    std::thread::scope(|s| {
        let h_sess = s.spawn(|| scan_live_sessions_cached(90, Duration::from_secs(4)));
        let h_attn = s.spawn(|| read_attention_events(50));
        let h_appr = s.spawn(|| list_pending_approvals().unwrap_or_default());
        let h_orphans = s.spawn(|| scan_orphan_processes_cached(Duration::from_secs(4)));
        let h_trace = s.spawn(|| summarize_tool_traces(24, 60));
        let h_ports = s.spawn(|| cage_core::ports::scan_ports_cached(false, Duration::from_secs(3)).ok());
        let cwd_ref = cwd_str.as_deref();
        let h_ckpts = s.spawn(move || {
            cwd_ref
                .and_then(|c| list_checkpoints(c).ok())
                .unwrap_or_default()
        });
        FastCollectedState {
            sessions: h_sess
                .join()
                .unwrap_or_else(|_| scan_live_sessions_cached(90, Duration::from_secs(4))),
            attention_events: h_attn.join().unwrap_or_default(),
            pending_approvals: h_appr.join().unwrap_or_default(),
            orphans: h_orphans.join().unwrap_or_default(),
            tool_trace: h_trace
                .join()
                .unwrap_or_else(|_| summarize_tool_traces(24, 60)),
            checkpoints: h_ckpts.join().unwrap_or_default(),
            ports: h_ports.join().ok().flatten(),
        }
    })
}

fn collect_all_state(cwd: Option<&Path>, fresh: bool) -> CollectedState {
    // Invalidate all shared caches BEFORE spawning parallel threads so sibling
    // threads inside `std::thread::scope` never race against mid-flight invalidations.
    if fresh {
        cage_core::cost::invalidate_cost_events_cache();
        cage_core::ports::invalidate_ports_cache();
        cage_core::orphans::invalidate_orphans_cache();
        cage_core::sessions::invalidate_sessions_cache();
        cage_core::quota::invalidate_quota_cache();
        cage_core::cleaner::invalidate_cleaner_cache();
        cage_core::memory::invalidate_memory_cache();
        cage_core::doctor::invalidate_doctor_cache();
        cage_core::system::invalidate_apps_cache();
        cage_core::system::invalidate_autostart_cache();
    }
    let cfg = cage_core::config::load_config();
    let cwd_str = cwd.map(|p| p.display().to_string());
    let (
        snapshot,
        sessions,
        attention_events,
        pending_approvals,
        worktrees,
        orphans,
        cache_waste,
        quotas,
        tool_trace,
        doctor,
        checkpoints,
    ) = std::thread::scope(|s| {
        let h_snap = s.spawn(move || collect_status(cwd));
        let h_sess = s.spawn(|| {
            scan_live_sessions_cached(
                90,
                if fresh {
                    Duration::ZERO
                } else {
                    Duration::from_secs(5)
                },
            )
        });
        let h_attn = s.spawn(|| read_attention_events(50));
        let h_appr = s.spawn(|| list_pending_approvals().unwrap_or_default());
        let h_wt = s.spawn(move || {
            let extra: Vec<PathBuf> = cwd.map(|p| vec![p.to_path_buf()]).unwrap_or_default();
            scan_worktrees(&extra, false)
        });
        let h_orphans = s.spawn(|| {
            scan_orphan_processes_cached(if fresh {
                Duration::ZERO
            } else {
                Duration::from_secs(5)
            })
        });
        let h_waste = s.spawn(|| analyze_cache_waste(30));
        let cfg_ref = &cfg;
        let h_quotas = s.spawn(move || collect_subscription_quotas_cached(cfg_ref, fresh));
        let h_trace = s.spawn(|| summarize_tool_traces(24, 60));
        let h_doc = s.spawn(|| {
            if fresh {
                run_doctor(false)
            } else {
                run_doctor_cached(Duration::from_secs(45), None)
            }
        });
        let cwd_ref = cwd_str.as_deref();
        let h_ckpts = s.spawn(move || {
            cwd_ref
                .and_then(|c| list_checkpoints(c).ok())
                .unwrap_or_default()
        });

        let snapshot = h_snap.join().unwrap_or_else(|_| collect_status(cwd));
        let sessions = h_sess
            .join()
            .unwrap_or_else(|_| scan_live_sessions_cached(90, Duration::from_secs(5)));
        let attention_events = h_attn.join().unwrap_or_default();
        let pending_approvals = h_appr.join().unwrap_or_default();
        let worktrees = h_wt.join().unwrap_or_else(|_| WorktreeRadarReport {
            generated_at: chrono::Utc::now(),
            total_repos: 0,
            multi_worktree_repos: 0,
            total_worktrees: 0,
            collision_count: 0,
            critical_collisions: 0,
            missing_env_count: 0,
            prunable_count: 0,
            total_bloat_bytes: 0,
            repos: Vec::new(),
            collisions: Vec::new(),
        });
        let orphans = h_orphans.join().unwrap_or_default();
        let cache_waste = h_waste.join().unwrap_or_else(|_| analyze_cache_waste(30));
        let quotas = h_quotas.join().unwrap_or_default();
        let tool_trace = h_trace
            .join()
            .unwrap_or_else(|_| summarize_tool_traces(24, 60));
        let doctor = h_doc.join().unwrap_or_else(|_| run_doctor(false));
        let checkpoints = h_ckpts.join().unwrap_or_default();

        (
            snapshot,
            sessions,
            attention_events,
            pending_approvals,
            worktrees,
            orphans,
            cache_waste,
            quotas,
            tool_trace,
            doctor,
            checkpoints,
        )
    });

    CollectedState {
        snapshot,
        sessions,
        attention_events,
        pending_approvals,
        worktrees,
        orphans,
        quotas,
        cache_waste,
        tool_trace,
        doctor,
        checkpoints,
    }
}

type DiffRx = std::sync::mpsc::Receiver<(String, Result<WorktreeDiffReport, String>)>;
type RefreshRx = std::sync::mpsc::Receiver<CollectedState>;
type FastRefreshRx = std::sync::mpsc::Receiver<FastCollectedState>;
type ApprovalPollRx = std::sync::mpsc::Receiver<Vec<PendingApprovalRequest>>;
type ApprovalResolveRx = std::sync::mpsc::Receiver<String>;
type CheckpointActionRx = std::sync::mpsc::Receiver<CheckpointActionResult>;

const FAST_REFRESH_INTERVAL: Duration = Duration::from_secs(6);
const SLOW_REFRESH_INTERVAL: Duration = Duration::from_secs(30);
const APPROVAL_POLL_INTERVAL: Duration = Duration::from_secs(1);
const DEFAULT_PRUNE_KEEP: usize = 10;

struct AppState {
    tab: Tab,
    snapshot: StatusSnapshot,
    sessions: LiveSessionsReport,
    attention_events: Vec<AttentionEvent>,
    pending_approvals: Vec<PendingApprovalRequest>,
    worktrees: WorktreeRadarReport,
    orphans: Vec<OrphanProcess>,
    quotas: Vec<SubscriptionQuota>,
    cache_waste: CacheWasteReport,
    tool_trace: ToolTraceReport,
    doctor: DoctorReport,
    checkpoints: Vec<CheckpointItem>,
    cwd: Option<PathBuf>,
    show_all_ports: bool,
    guard_show_trace: bool,
    session_table: TableState,
    worktree_table: TableState,
    port_table: TableState,
    guard_table: TableState,
    checkpoint_table: TableState,
    confirm_kill: Option<KillTarget>,
    confirm_restore: Option<CheckpointItem>,
    confirm_prune: Option<usize>,
    approval_inspect_modal: Option<PendingApprovalRequest>,
    diff_modal: Option<DiffModalState>,
    checkpoint_diff_modal: Option<CheckpointDiffModalState>,
    diff_rx: Option<DiffRx>,
    refresh_rx: Option<RefreshRx>,
    fast_refresh_rx: Option<FastRefreshRx>,
    approval_poll_rx: Option<ApprovalPollRx>,
    approval_resolve_rx: Option<ApprovalResolveRx>,
    ckpt_action_rx: Option<CheckpointActionRx>,
    refreshing: bool,
    last_refresh: Instant,
    last_slow_refresh: Instant,
    last_approval_poll: Instant,
    last_countdown_tick: Instant,
    tab_bar_rect: Rect,
    tab_hitboxes: Vec<(Tab, u16, u16)>,
    approval_allow_rect: Rect,
    approval_deny_rect: Rect,
    approval_inspect_rect: Rect,
    main_table_rect: Rect,
    help_modal: bool,
    filter_mode: bool,
    filter_query: String,
    last_updated_local: String,
    toast: String,
}

impl AppState {
    fn new(cwd: Option<PathBuf>) -> Self {
        let state = collect_all_state(cwd.as_deref(), false);
        Self::from_parts(cwd, state)
    }

    fn from_parts(cwd: Option<PathBuf>, collected: CollectedState) -> Self {
        let now = Instant::now();
        let mut app = Self {
            tab: Tab::Overview,
            snapshot: collected.snapshot,
            sessions: collected.sessions,
            attention_events: collected.attention_events,
            pending_approvals: collected.pending_approvals,
            worktrees: collected.worktrees,
            orphans: collected.orphans,
            quotas: collected.quotas,
            cache_waste: collected.cache_waste,
            tool_trace: collected.tool_trace,
            doctor: collected.doctor,
            checkpoints: collected.checkpoints,
            cwd,
            show_all_ports: false,
            guard_show_trace: false,
            session_table: TableState::default(),
            worktree_table: TableState::default(),
            port_table: TableState::default(),
            guard_table: TableState::default(),
            checkpoint_table: TableState::default(),
            confirm_kill: None,
            confirm_restore: None,
            confirm_prune: None,
            approval_inspect_modal: None,
            diff_modal: None,
            checkpoint_diff_modal: None,
            diff_rx: None,
            refresh_rx: None,
            fast_refresh_rx: None,
            approval_poll_rx: None,
            approval_resolve_rx: None,
            ckpt_action_rx: None,
            refreshing: false,
            last_refresh: now,
            last_slow_refresh: now,
            last_approval_poll: now,
            last_countdown_tick: now,
            tab_bar_rect: Rect::default(),
            tab_hitboxes: Vec::new(),
            approval_allow_rect: Rect::default(),
            approval_deny_rect: Rect::default(),
            approval_inspect_rect: Rect::default(),
            main_table_rect: Rect::default(),
            help_modal: false,
            filter_mode: false,
            filter_query: String::new(),
            last_updated_local: Local::now().format("%H:%M:%S").to_string(),
            toast: "Ready".into(),
        };
        app.select_cwd_worktree();
        app.clamp_selections();
        app
    }

    fn select_cwd_worktree(&mut self) {
        let Some(ref cwd) = self.cwd else {
            return;
        };
        let cwd_canon = std::fs::canonicalize(cwd).unwrap_or_else(|_| cwd.clone());
        let idx = self.worktree_items().iter().position(|(_, wt)| {
            let wt_path = Path::new(&wt.path);
            let wt_canon = std::fs::canonicalize(wt_path).unwrap_or_else(|_| wt_path.to_path_buf());
            cwd_canon == wt_canon || cwd_canon.starts_with(&wt_canon)
        });
        if let Some(i) = idx {
            self.worktree_table.select(Some(i));
        }
    }

    fn poll_diff_rx(&mut self) -> bool {
        let Some(ref rx) = self.diff_rx else {
            return false;
        };
        if let Ok((path, res)) = rx.try_recv() {
            if let Some(ref mut modal) = self.diff_modal {
                if modal.worktree_path == path {
                    modal.loading = false;
                    match res {
                        Ok(rep) => {
                            modal.report = Some(rep);
                            modal.error = None;
                        }
                        Err(err) => {
                            modal.report = None;
                            modal.error = Some(err);
                        }
                    }
                }
            }
            self.diff_rx = None;
            return true;
        }
        false
    }

    fn trigger_async_refresh(&mut self, fresh: bool, manual: bool) {
        if self.refreshing {
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let cwd = self.cwd.clone();
        std::thread::spawn(move || {
            let collected = collect_all_state(cwd.as_deref(), fresh);
            let _ = tx.send(collected);
        });
        self.refresh_rx = Some(rx);
        self.refreshing = true;
        self.last_refresh = Instant::now();
        self.last_slow_refresh = Instant::now();
        if manual {
            self.toast = "Refreshing in background...".into();
        }
    }

    fn trigger_fast_refresh(&mut self) {
        if self.refreshing || self.fast_refresh_rx.is_some() {
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let cwd = self.cwd.clone();
        std::thread::spawn(move || {
            let fast = collect_fast_state(cwd.as_deref());
            let _ = tx.send(fast);
        });
        self.fast_refresh_rx = Some(rx);
        self.last_refresh = Instant::now();
    }

    fn poll_refresh_rx(&mut self) -> bool {
        let mut changed = false;
        if let Some(ref rx) = self.refresh_rx {
            if let Ok(collected) = rx.try_recv() {
                self.snapshot = collected.snapshot;
                self.sessions = collected.sessions;
                self.attention_events = collected.attention_events;
                self.pending_approvals = collected.pending_approvals;
                self.worktrees = collected.worktrees;
                self.orphans = collected.orphans;
                self.quotas = collected.quotas;
                self.cache_waste = collected.cache_waste;
                self.tool_trace = collected.tool_trace;
                self.doctor = collected.doctor;
                self.checkpoints = collected.checkpoints;
                self.refresh_rx = None;
                self.refreshing = false;
                let now = Instant::now();
                self.last_refresh = now;
                self.last_slow_refresh = now;
                self.last_updated_local = Local::now().format("%H:%M:%S").to_string();
                self.clamp_selections();
                self.toast = format!("Updated {}", self.last_updated_local);
                changed = true;
            }
        }
        if let Some(ref rx) = self.fast_refresh_rx {
            if let Ok(fast) = rx.try_recv() {
                self.sessions = fast.sessions;
                self.attention_events = fast.attention_events;
                self.pending_approvals = fast.pending_approvals;
                self.orphans = fast.orphans;
                self.tool_trace = fast.tool_trace;
                self.checkpoints = fast.checkpoints;
                if let Some(ports) = fast.ports {
                    self.snapshot.dev_port_count = ports.iter().filter(|p| p.is_dev).count();
                    self.snapshot.total_dev_memory_bytes = ports
                        .iter()
                        .filter(|p| p.is_dev)
                        .map(|p| p.memory_bytes)
                        .sum();
                    self.snapshot.ports = ports;
                }
                self.fast_refresh_rx = None;
                self.last_refresh = Instant::now();
                self.last_updated_local = Local::now().format("%H:%M:%S").to_string();
                self.clamp_selections();
                changed = true;
            }
        }
        changed
    }

    fn poll_approvals_async(&mut self) -> bool {
        let mut changed = false;
        if let Some(ref rx) = self.approval_poll_rx {
            if let Ok(next) = rx.try_recv() {
                let prev_ids: Vec<&str> = self
                    .pending_approvals
                    .iter()
                    .map(|r| r.request_id.as_str())
                    .collect();
                let next_ids: Vec<&str> = next.iter().map(|r| r.request_id.as_str()).collect();
                if prev_ids != next_ids {
                    self.pending_approvals = next;
                    changed = true;
                }
                self.approval_poll_rx = None;
                self.last_approval_poll = Instant::now();
            }
        } else if self.last_approval_poll.elapsed() >= APPROVAL_POLL_INTERVAL {
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let list = list_pending_approvals().unwrap_or_default();
                let _ = tx.send(list);
            });
            self.approval_poll_rx = Some(rx);
            self.last_approval_poll = Instant::now();
        }
        changed
    }

    fn poll_approval_resolve_rx(&mut self) -> bool {
        if let Some(ref rx) = self.approval_resolve_rx {
            if let Ok(msg) = rx.try_recv() {
                self.toast = msg;
                self.approval_resolve_rx = None;
                return true;
            }
        }
        false
    }

    fn poll_ckpt_action_rx(&mut self) -> bool {
        if let Some(ref rx) = self.ckpt_action_rx {
            if let Ok(res) = rx.try_recv() {
                match res {
                    CheckpointActionResult::Created { toast, checkpoints } => {
                        self.toast = toast;
                        if let Some(list) = checkpoints {
                            self.checkpoints = list;
                            self.clamp_selections();
                        }
                    }
                    CheckpointActionResult::Diff {
                        checkpoint_id,
                        result,
                    } => {
                        if let Some(ref mut modal) = self.checkpoint_diff_modal {
                            if modal.checkpoint_id == checkpoint_id {
                                modal.loading = false;
                                match result {
                                    Ok(rep) => {
                                        modal.report = Some(rep);
                                        modal.error = None;
                                    }
                                    Err(err) => {
                                        modal.report = None;
                                        modal.error = Some(err);
                                    }
                                }
                            }
                        }
                    }
                    CheckpointActionResult::Restored {
                        toast,
                        trigger_refresh,
                    } => {
                        self.toast = toast;
                        if trigger_refresh {
                            self.trigger_fast_refresh();
                        }
                    }
                    CheckpointActionResult::Pruned { toast, checkpoints } => {
                        self.toast = toast;
                        if let Some(list) = checkpoints {
                            self.checkpoints = list;
                            self.clamp_selections();
                        }
                    }
                }
                self.ckpt_action_rx = None;
                return true;
            }
        }
        false
    }

    fn resolve_top_approval(&mut self, decision: ApprovalDecision) {
        if self.pending_approvals.is_empty() {
            return;
        }
        let req = self.pending_approvals.remove(0);
        if self
            .approval_inspect_modal
            .as_ref()
            .map(|m| m.request_id.as_str())
            == Some(req.request_id.as_str())
        {
            self.approval_inspect_modal = None;
        }
        let verb = match decision {
            ApprovalDecision::Allow => "Allowing",
            ApprovalDecision::Deny | ApprovalDecision::Timeout => "Denying",
        };
        self.toast = format!("{verb} {} · {}...", req.tool_name, req.agent);
        let req_id = req.request_id.clone();
        let tool_name = req.tool_name.clone();
        let agent = req.agent.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let reason = match decision {
                ApprovalDecision::Allow => None,
                ApprovalDecision::Deny | ApprovalDecision::Timeout => Some("Denied from cage tui"),
            };
            let msg = match send_approval_resolution(&req_id, decision, reason) {
                Ok(true) => match decision {
                    ApprovalDecision::Allow => format!("Allowed {tool_name} · {agent}"),
                    ApprovalDecision::Deny | ApprovalDecision::Timeout => {
                        format!("Denied {tool_name} · {agent}")
                    }
                },
                Ok(false) => format!("Approval {req_id} already resolved or expired."),
                Err(err) => format!("Approval resolution failed: {err}"),
            };
            let _ = tx.send(msg);
        });
        self.approval_resolve_rx = Some(rx);
    }

    fn spawn_create_checkpoint(&mut self) {
        let Some(ref cwd) = self.cwd else {
            self.toast = "No Git workspace in current directory.".into();
            return;
        };
        let dir = cwd.display().to_string();
        let (tx, rx) = std::sync::mpsc::channel();
        self.toast = "Creating shadow checkpoint...".into();
        std::thread::spawn(move || {
            let res = match create_checkpoint(&dir, Some("tui-manual"), Some("tui"), true) {
                Ok(out) => {
                    let toast = if out.deduplicated {
                        format!("Reused unchanged checkpoint {}", out.checkpoint.id)
                    } else {
                        format!("Created checkpoint {}", out.checkpoint.id)
                    };
                    let list = list_checkpoints(&dir).ok();
                    CheckpointActionResult::Created {
                        toast,
                        checkpoints: list,
                    }
                }
                Err(err) => CheckpointActionResult::Created {
                    toast: format!("Create checkpoint failed: {err}"),
                    checkpoints: None,
                },
            };
            let _ = tx.send(res);
        });
        self.ckpt_action_rx = Some(rx);
    }

    fn spawn_diff_checkpoint(&mut self) {
        let (Some(ref cwd), Some(idx)) = (&self.cwd, self.checkpoint_table.selected()) else {
            return;
        };
        let Some(ckpt) = self.filtered_checkpoints().get(idx).cloned() else {
            return;
        };
        let ckpt_id = ckpt.id.clone();
        let dir = cwd.display().to_string();
        let (tx, rx) = std::sync::mpsc::channel();
        self.checkpoint_diff_modal = Some(CheckpointDiffModalState {
            checkpoint_id: ckpt_id.clone(),
            report: None,
            error: None,
            loading: true,
            scroll: 0,
        });
        let id_for_thread = ckpt_id.clone();
        std::thread::spawn(move || {
            let result = diff_checkpoint(&dir, &id_for_thread).map_err(|e| e.to_string());
            let _ = tx.send(CheckpointActionResult::Diff {
                checkpoint_id: id_for_thread,
                result,
            });
        });
        self.ckpt_action_rx = Some(rx);
    }

    fn spawn_restore_checkpoint(&mut self, ckpt: CheckpointItem) {
        let Some(ref cwd) = self.cwd else {
            self.toast = "No repository directory available.".into();
            return;
        };
        let dir = cwd.display().to_string();
        let (tx, rx) = std::sync::mpsc::channel();
        self.toast = format!("Restoring checkpoint {}...", ckpt.id);
        std::thread::spawn(move || {
            let res = match restore_checkpoint(&dir, &ckpt.id, &[], false) {
                Ok(out) => CheckpointActionResult::Restored {
                    toast: format!(
                        "Restored {} · {} files{}",
                        out.checkpoint_id,
                        out.restored_files.len(),
                        out.safety_checkpoint_id
                            .as_deref()
                            .map(|s| format!(" · backup {s}"))
                            .unwrap_or_default()
                    ),
                    trigger_refresh: true,
                },
                Err(err) => CheckpointActionResult::Restored {
                    toast: format!("Restore failed: {err}"),
                    trigger_refresh: false,
                },
            };
            let _ = tx.send(res);
        });
        self.ckpt_action_rx = Some(rx);
    }

    fn spawn_prune_checkpoints(&mut self, keep: usize) {
        let Some(ref cwd) = self.cwd else {
            self.toast = "No repository directory available.".into();
            return;
        };
        let dir = cwd.display().to_string();
        let (tx, rx) = std::sync::mpsc::channel();
        self.toast = format!("Pruning checkpoints keeping newest {keep}...");
        std::thread::spawn(move || {
            let res = match prune_checkpoints(&dir, keep, false) {
                Ok(out) => {
                    let list = list_checkpoints(&dir).ok();
                    CheckpointActionResult::Pruned {
                        toast: format!(
                            "Pruned {} old checkpoints · kept {}",
                            out.removed_ids.len(),
                            out.kept_count
                        ),
                        checkpoints: list,
                    }
                }
                Err(err) => CheckpointActionResult::Pruned {
                    toast: format!("Prune failed: {err}"),
                    checkpoints: None,
                },
            };
            let _ = tx.send(res);
        });
        self.ckpt_action_rx = Some(rx);
    }

    fn open_selected_worktree_diff(&mut self) {
        if let Some(idx) = self.worktree_table.selected() {
            let items = self.worktree_items();
            if let Some((_, wt)) = items.get(idx) {
                let wt_path = wt.path.clone();
                let (tx, rx) = std::sync::mpsc::channel();
                let spawn_path = wt_path.clone();
                std::thread::spawn(move || {
                    let res =
                        inspect_worktree_diff(&spawn_path, None, true).map_err(|e| e.to_string());
                    let _ = tx.send((spawn_path, res));
                });
                self.diff_rx = Some(rx);
                self.diff_modal = Some(DiffModalState {
                    worktree_path: wt_path,
                    report: None,
                    error: None,
                    loading: true,
                    scroll: 0,
                });
            } else {
                self.toast = "No worktree selected.".into();
            }
        } else {
            self.toast = "No worktrees discovered.".into();
        }
    }

    fn matches_filter(&self, haystack: &str) -> bool {
        let q = self.filter_query.trim();
        if q.is_empty() {
            return true;
        }
        haystack
            .to_ascii_lowercase()
            .contains(&q.to_ascii_lowercase())
    }

    fn filtered_sessions(&self) -> Vec<&LiveAgentSession> {
        self.sessions
            .sessions
            .iter()
            .filter(|s| {
                self.matches_filter(&format!(
                    "{} {} {} {} {}",
                    s.agent_name,
                    s.project_name,
                    s.state,
                    s.git_branch.as_deref().unwrap_or(""),
                    s.last_tool.as_deref().unwrap_or("")
                ))
            })
            .collect()
    }

    fn visible_ports(&self) -> Vec<&PortEntry> {
        self.snapshot
            .ports
            .iter()
            .filter(|p| self.show_all_ports || p.is_dev)
            .filter(|p| {
                self.matches_filter(&format!(
                    "{} {} {} {} {}",
                    p.port,
                    p.pid,
                    p.framework,
                    p.process_name,
                    p.git_repo.as_deref().or(p.cwd.as_deref()).unwrap_or("")
                ))
            })
            .collect()
    }

    fn worktree_items(&self) -> Vec<(&str, &WorktreeItem)> {
        let mut out = Vec::new();
        for repo in &self.worktrees.repos {
            for wt in &repo.worktrees {
                if self.matches_filter(&format!("{} {} {}", repo.repo_name, wt.branch, wt.path)) {
                    out.push((repo.repo_name.as_str(), wt));
                }
            }
        }
        out
    }

    fn filtered_guard_events(&self) -> Vec<&cage_core::guard::GuardEvent> {
        self.snapshot
            .guard_events
            .iter()
            .filter(|ev| {
                self.matches_filter(&format!(
                    "{:?} {} {} {} {}",
                    ev.decision,
                    ev.rule_id.as_deref().unwrap_or(""),
                    ev.tool_name,
                    ev.reason,
                    ev.excerpt
                ))
            })
            .collect()
    }

    fn filtered_trace_events(&self) -> Vec<&cage_core::trace::ToolTraceEvent> {
        self.tool_trace
            .recent_events
            .iter()
            .filter(|ev| {
                self.matches_filter(&format!(
                    "{} {} {} {} {}",
                    ev.status, ev.agent, ev.server, ev.tool, ev.excerpt
                ))
            })
            .collect()
    }

    fn filtered_checkpoints(&self) -> Vec<&CheckpointItem> {
        self.checkpoints
            .iter()
            .filter(|c| {
                self.matches_filter(&format!(
                    "{} {} {} {}",
                    c.id, c.label, c.branch, c.agent
                ))
            })
            .collect()
    }

    fn clamp_selections(&mut self) {
        let sess_len = self.filtered_sessions().len();
        let wt_len = self.worktree_items().len();
        let port_len = self.visible_ports().len();
        let guard_len = if self.guard_show_trace {
            self.filtered_trace_events().len()
        } else {
            self.filtered_guard_events().len()
        };
        let ckpt_len = self.filtered_checkpoints().len();
        clamp_table_state(&mut self.session_table, sess_len);
        clamp_table_state(&mut self.worktree_table, wt_len);
        clamp_table_state(&mut self.port_table, port_len);
        clamp_table_state(&mut self.guard_table, guard_len);
        clamp_table_state(&mut self.checkpoint_table, ckpt_len);
    }

    fn move_selection(&mut self, delta: isize) {
        match self.tab {
            Tab::Sessions => {
                let len = self.filtered_sessions().len();
                move_table_state(&mut self.session_table, len, delta);
            }
            Tab::Worktrees => {
                let len = self.worktree_items().len();
                move_table_state(&mut self.worktree_table, len, delta);
            }
            Tab::Ports => {
                let len = self.visible_ports().len();
                move_table_state(&mut self.port_table, len, delta);
            }
            Tab::Guard => {
                let len = if self.guard_show_trace {
                    self.filtered_trace_events().len()
                } else {
                    self.filtered_guard_events().len()
                };
                move_table_state(&mut self.guard_table, len, delta);
            }
            Tab::Checkpoints => {
                let len = self.filtered_checkpoints().len();
                move_table_state(&mut self.checkpoint_table, len, delta);
            }
            Tab::Overview | Tab::Cost => {}
        }
    }

    fn jump_selection(&mut self, to_end: bool) {
        let jump = |state: &mut TableState, len: usize| {
            if len == 0 {
                state.select(None);
            } else if to_end {
                state.select(Some(len - 1));
            } else {
                state.select(Some(0));
            }
        };
        match self.tab {
            Tab::Sessions => {
                let len = self.filtered_sessions().len();
                jump(&mut self.session_table, len);
            }
            Tab::Worktrees => {
                let len = self.worktree_items().len();
                jump(&mut self.worktree_table, len);
            }
            Tab::Ports => {
                let len = self.visible_ports().len();
                jump(&mut self.port_table, len);
            }
            Tab::Guard => {
                let len = if self.guard_show_trace {
                    self.filtered_trace_events().len()
                } else {
                    self.filtered_guard_events().len()
                };
                jump(&mut self.guard_table, len);
            }
            Tab::Checkpoints => {
                let len = self.filtered_checkpoints().len();
                jump(&mut self.checkpoint_table, len);
            }
            Tab::Overview | Tab::Cost => {}
        }
    }

    fn context_keybar(&self) -> &'static str {
        if self.filter_mode {
            return "[Type] Filter  [Enter] Apply  [Esc] Clear";
        }
        let has_appr = !self.pending_approvals.is_empty();
        if has_appr {
            return match self.tab {
                Tab::Overview => "[A] Allow  [D] Deny  [v] Inspect  [1-7/Tab] Switch  [r] Refresh  [q] Quit",
                Tab::Sessions => "[A] Allow  [D] Deny  [v] Inspect  [x] Kill  [a] Ack  [q] Quit",
                Tab::Worktrees => "[A] Allow  [D] Deny  [v] Inspect  [Enter/d] Diff  [q] Quit",
                Tab::Ports => "[A] Allow  [D] Deny  [v] Inspect  [x] Kill  [a] All  [q] Quit",
                Tab::Cost => "[A] Allow  [D] Deny  [v] Inspect  [1-7/Tab] Switch  [q] Quit",
                Tab::Guard => "[A] Allow  [D] Deny  [v] Inspect  [t] Trace  [q] Quit",
                Tab::Checkpoints => "[A] Allow  [D] Deny  [v] Inspect  [n] New  [Enter/d] Diff  [R] Restore  [p] Prune",
            };
        }
        match self.tab {
            Tab::Overview => "[1-7/Tab] Switch  [r] Refresh  [/] Filter  [?] Help  [q] Quit",
            Tab::Sessions => "[j/k/g/G] Select  [x] Kill  [a] Ack Attn  [/] Filter  [r] Refresh  [?] Help  [q] Quit",
            Tab::Worktrees => "[j/k/g/G] Select  [Enter/d] Diff  [/] Filter  [r] Refresh  [?] Help  [q] Quit",
            Tab::Ports => "[j/k/g/G] Select  [x] Kill  [a] Toggle All  [/] Filter  [r] Refresh  [?] Help  [q] Quit",
            Tab::Cost => "[1-7/Tab] Switch  [r] Refresh  [?] Help  [q] Quit",
            Tab::Guard => "[j/k/g/G] Select  [t] Guard/Trace  [/] Filter  [r] Refresh  [?] Help  [q] Quit",
            Tab::Checkpoints => "[j/k/g/G] Select  [n] New  [Enter/d] Diff  [R] Restore  [p] Prune  [q] Quit",
        }
    }
}

fn clamp_table_state(state: &mut TableState, len: usize) {
    if len == 0 {
        state.select(None);
    } else {
        let cur = state.selected().unwrap_or(0).min(len - 1);
        state.select(Some(cur));
    }
}

fn move_table_state(state: &mut TableState, len: usize, delta: isize) {
    if len == 0 {
        state.select(None);
        return;
    }
    let cur = state.selected().unwrap_or(0) as isize;
    let next = (cur + delta).rem_euclid(len as isize) as usize;
    state.select(Some(next));
}

struct TuiTerminalGuard;

impl Drop for TuiTerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let mut out = io::stdout();
        let _ = execute!(out, DisableMouseCapture, LeaveAlternateScreen);
    }
}

pub fn run_tui(cwd: Option<PathBuf>) -> io::Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cage tui requires an interactive TTY (stdin and stdout must be terminals)",
        ));
    }

    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let mut out = io::stdout();
        let _ = execute!(out, DisableMouseCapture, LeaveAlternateScreen);
        prev_hook(info);
    }));

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
    let _guard = TuiTerminalGuard;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut app = AppState::new(cwd);
    let run_result = event_loop(&mut terminal, &mut app);
    let _ = terminal.show_cursor();

    run_result
}

fn event_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut AppState,
) -> io::Result<()> {
    let mut dirty = true;
    loop {
        if app.poll_diff_rx() {
            dirty = true;
        }
        if app.poll_refresh_rx() {
            dirty = true;
        }
        if app.poll_approvals_async() {
            dirty = true;
        }
        if app.poll_approval_resolve_rx() {
            dirty = true;
        }
        if app.poll_ckpt_action_rx() {
            dirty = true;
        }
        if !app.pending_approvals.is_empty()
            && app.last_countdown_tick.elapsed() >= Duration::from_secs(1)
        {
            app.last_countdown_tick = Instant::now();
            dirty = true;
        }
        if !app.refreshing {
            if app.last_slow_refresh.elapsed() >= SLOW_REFRESH_INTERVAL {
                app.trigger_async_refresh(false, false);
                dirty = true;
            } else if app.last_refresh.elapsed() >= FAST_REFRESH_INTERVAL {
                app.trigger_fast_refresh();
            }
        }
        if dirty {
            terminal.draw(|f| draw_ui(f, app))?;
            dirty = false;
        }

        if event::poll(Duration::from_millis(120))? {
            match event::read()? {
                Event::Key(key) => {
                    if key.kind != KeyEventKind::Press {
                        continue;
                    }
                    dirty = true;
                    if handle_key_event_with_mods(app, key.code, key.modifiers).is_break() {
                        break;
                    }
                }
                Event::Mouse(mouse) => {
                    if handle_mouse_event(app, mouse) {
                        dirty = true;
                    }
                }
                Event::Resize(_, _) => {
                    dirty = true;
                }
                _ => {}
            }
        }
    }
    Ok(())
}

const TAB_TITLES_WIDE: [&str; 7] = [
    " [1]Overview ",
    " [2]Sessions ",
    " [3]Worktrees ",
    " [4]Ports ",
    " [5]Cost ",
    " [6]Guard ",
    " [7]Checkpoints ",
];

const TAB_TITLES_STD: [&str; 7] = [
    "[1]Overview",
    "[2]Sessions",
    "[3]Worktrees",
    "[4]Ports",
    "[5]Cost",
    "[6]Guard",
    "[7]Checkpoints",
];

const TAB_TITLES_COMPACT: [&str; 7] = [
    "[1]Over",
    "[2]Sess",
    "[3]WT",
    "[4]Ports",
    "[5]Cost",
    "[6]Guard",
    "[7]Ckpt",
];

fn rect_contains(r: Rect, col: u16, row: u16) -> bool {
    r.width > 0 && r.height > 0 && col >= r.x && col < r.x + r.width && row >= r.y && row < r.y + r.height
}

fn handle_mouse_event(app: &mut AppState, mouse: MouseEvent) -> bool {
    match mouse.kind {
        MouseEventKind::ScrollDown => {
            if let Some(ref mut modal) = app.diff_modal {
                modal.scroll = modal.scroll.saturating_add(3);
            } else if let Some(ref mut modal) = app.checkpoint_diff_modal {
                modal.scroll = modal.scroll.saturating_add(3);
            } else {
                app.move_selection(1);
            }
            true
        }
        MouseEventKind::ScrollUp => {
            if let Some(ref mut modal) = app.diff_modal {
                modal.scroll = modal.scroll.saturating_sub(3);
            } else if let Some(ref mut modal) = app.checkpoint_diff_modal {
                modal.scroll = modal.scroll.saturating_sub(3);
            } else {
                app.move_selection(-1);
            }
            true
        }
        MouseEventKind::Down(MouseButton::Left)
            if app.diff_modal.is_none()
                && app.checkpoint_diff_modal.is_none()
                && app.confirm_kill.is_none()
                && app.confirm_restore.is_none()
                && app.confirm_prune.is_none()
                && app.approval_inspect_modal.is_none()
                && !app.help_modal =>
        {
            // 0. Global Live Approval Strip action hitboxes
            if !app.pending_approvals.is_empty() {
                if rect_contains(app.approval_allow_rect, mouse.column, mouse.row) {
                    app.resolve_top_approval(ApprovalDecision::Allow);
                    return true;
                }
                if rect_contains(app.approval_deny_rect, mouse.column, mouse.row) {
                    app.resolve_top_approval(ApprovalDecision::Deny);
                    return true;
                }
                if rect_contains(app.approval_inspect_rect, mouse.column, mouse.row) {
                    app.approval_inspect_modal = app.pending_approvals.first().cloned();
                    return true;
                }
            }

            // 1. Dynamic tab bar hit-test using exact rendered hitboxes recorded in draw_ui
            let tb = app.tab_bar_rect;
            if mouse.row >= tb.y && mouse.row < tb.y + tb.height {
                for &(tab, start_x, end_x) in &app.tab_hitboxes {
                    if mouse.column >= start_x && mouse.column < end_x {
                        if app.tab != tab {
                            app.tab = tab;
                            return true;
                        }
                        return false;
                    }
                }
                return false;
            }

            // 2. Dynamic table row click selection inside active tab's primary table
            let tr = app.main_table_rect;
            if tr.height > 3
                && mouse.column >= tr.x
                && mouse.column < tr.x + tr.width
                && mouse.row >= tr.y + 2
                && mouse.row < tr.y + tr.height - 1
            {
                let rel_row = (mouse.row - (tr.y + 2)) as usize;
                let pick = |state: &mut TableState, len: usize| -> bool {
                    if len == 0 {
                        return false;
                    }
                    let target = state.offset().saturating_add(rel_row);
                    if target < len {
                        state.select(Some(target));
                        return true;
                    }
                    false
                };
                return match app.tab {
                    Tab::Sessions => {
                        let len = app.filtered_sessions().len();
                        pick(&mut app.session_table, len)
                    }
                    Tab::Worktrees => {
                        let len = app.worktree_items().len();
                        pick(&mut app.worktree_table, len)
                    }
                    Tab::Ports => {
                        let len = app.visible_ports().len();
                        pick(&mut app.port_table, len)
                    }
                    Tab::Guard => {
                        let len = if app.guard_show_trace {
                            app.filtered_trace_events().len()
                        } else {
                            app.filtered_guard_events().len()
                        };
                        pick(&mut app.guard_table, len)
                    }
                    Tab::Checkpoints => {
                        let len = app.filtered_checkpoints().len();
                        pick(&mut app.checkpoint_table, len)
                    }
                    Tab::Overview | Tab::Cost => false,
                };
            }
            false
        }
        _ => false,
    }
}

#[cfg(test)]
fn handle_key_event(app: &mut AppState, code: KeyCode) -> ControlFlow<()> {
    handle_key_event_with_mods(app, code, KeyModifiers::NONE)
}

fn handle_key_event_with_mods(
    app: &mut AppState,
    code: KeyCode,
    modifiers: KeyModifiers,
) -> ControlFlow<()> {
    // Ctrl+C always exits cleanly
    if modifiers.contains(KeyModifiers::CONTROL) && matches!(code, KeyCode::Char('c') | KeyCode::Char('C')) {
        return ControlFlow::Break(());
    }

    // Help overlay takes precedence
    if app.help_modal {
        match code {
            KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q') => {
                app.help_modal = false;
            }
            _ => {}
        }
        return ControlFlow::Continue(());
    }

    // Modal kill confirmation takes precedence
    if let Some(target) = app.confirm_kill.clone() {
        match code {
            KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                let pid = match target {
                    KillTarget::Port(ref p) => p.pid,
                    KillTarget::Session { pid, .. } => pid,
                };
                match safe_kill_managed_pid(pid) {
                    Ok(msg) => {
                        app.toast = msg;
                        app.confirm_kill = None;
                        app.trigger_async_refresh(true, false);
                    }
                    Err(err) => {
                        app.toast = format!("Kill aborted: {err}");
                        app.confirm_kill = None;
                    }
                }
            }
            KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc | KeyCode::Char('q') => {
                app.confirm_kill = None;
                app.toast = "Termination cancelled.".into();
            }
            _ => {}
        }
        return ControlFlow::Continue(());
    }

    // Modal checkpoint restore confirmation
    if let Some(ckpt) = app.confirm_restore.clone() {
        match code {
            KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                app.confirm_restore = None;
                app.spawn_restore_checkpoint(ckpt);
            }
            KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc | KeyCode::Char('q') => {
                app.confirm_restore = None;
                app.toast = "Restore cancelled.".into();
            }
            _ => {}
        }
        return ControlFlow::Continue(());
    }

    // Modal checkpoint prune confirmation
    if let Some(keep) = app.confirm_prune {
        match code {
            KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                app.confirm_prune = None;
                app.spawn_prune_checkpoints(keep);
            }
            KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc | KeyCode::Char('q') => {
                app.confirm_prune = None;
                app.toast = "Prune cancelled.".into();
            }
            _ => {}
        }
        return ControlFlow::Continue(());
    }

    // Modal live approval detail inspector
    if app.approval_inspect_modal.is_some() {
        match code {
            KeyCode::Char('A') | KeyCode::Char('y') | KeyCode::Char('Y') => {
                app.approval_inspect_modal = None;
                app.resolve_top_approval(ApprovalDecision::Allow);
            }
            KeyCode::Char('D') | KeyCode::Char('n') | KeyCode::Char('N') => {
                app.approval_inspect_modal = None;
                app.resolve_top_approval(ApprovalDecision::Deny);
            }
            KeyCode::Esc | KeyCode::Char('v') | KeyCode::Char('q') => {
                app.approval_inspect_modal = None;
            }
            _ => {}
        }
        return ControlFlow::Continue(());
    }

    // Checkpoint diff modal intercepts navigation and closes on Esc/q/d
    if let Some(ref mut modal) = app.checkpoint_diff_modal {
        if modifiers.contains(KeyModifiers::ALT) {
            app.checkpoint_diff_modal = None;
        } else {
            match code {
                KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('d') => {
                    app.checkpoint_diff_modal = None;
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    modal.scroll = modal.scroll.saturating_add(1);
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    modal.scroll = modal.scroll.saturating_sub(1);
                }
                KeyCode::PageDown => {
                    modal.scroll = modal.scroll.saturating_add(15);
                }
                KeyCode::PageUp => {
                    modal.scroll = modal.scroll.saturating_sub(15);
                }
                KeyCode::Char('g') | KeyCode::Home => {
                    modal.scroll = 0;
                }
                KeyCode::Char('G') | KeyCode::End => {
                    modal.scroll = u16::MAX / 2;
                }
                _ => {}
            }
            return ControlFlow::Continue(());
        }
    }

    // Diff preview modal intercepts navigation and closes on Esc/q/d
    if let Some(ref mut modal) = app.diff_modal {
        if modifiers.contains(KeyModifiers::ALT) {
            app.diff_modal = None;
            app.diff_rx = None;
            // Fall through so coalesced Esc+<key> (e.g. \x1bq or \x1b6) also dispatches <key>.
        } else {
            match code {
                KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('d') => {
                    app.diff_modal = None;
                    app.diff_rx = None;
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    modal.scroll = modal.scroll.saturating_add(1);
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    modal.scroll = modal.scroll.saturating_sub(1);
                }
                KeyCode::PageDown => {
                    modal.scroll = modal.scroll.saturating_add(15);
                }
                KeyCode::PageUp => {
                    modal.scroll = modal.scroll.saturating_sub(15);
                }
                KeyCode::Char('g') | KeyCode::Home => {
                    modal.scroll = 0;
                }
                KeyCode::Char('G') | KeyCode::End => {
                    modal.scroll = u16::MAX / 2;
                }
                _ => {}
            }
            return ControlFlow::Continue(());
        }
    }

    // Inline `/` live filter input mode
    if app.filter_mode {
        match code {
            KeyCode::Esc => {
                app.filter_mode = false;
                app.filter_query.clear();
                app.clamp_selections();
                app.toast = "Filter cleared.".into();
            }
            KeyCode::Enter => {
                app.filter_mode = false;
                app.clamp_selections();
                app.toast = if app.filter_query.is_empty() {
                    "Filter cleared.".into()
                } else {
                    format!("Filter active: {}", app.filter_query)
                };
            }
            KeyCode::Backspace => {
                app.filter_query.pop();
                app.clamp_selections();
            }
            KeyCode::Char(ch) if !modifiers.contains(KeyModifiers::CONTROL) => {
                app.filter_query.push(ch);
                app.clamp_selections();
            }
            _ => {}
        }
        return ControlFlow::Continue(());
    }

    match code {
        KeyCode::Char('q') => return ControlFlow::Break(()),
        KeyCode::Esc => {
            if !app.filter_query.is_empty() {
                app.filter_query.clear();
                app.clamp_selections();
                app.toast = "Filter cleared.".into();
            } else {
                app.toast = "Press [q] or [Ctrl+C] to quit · [?] for Help".into();
            }
        }
        KeyCode::Char('?') => app.help_modal = true,
        KeyCode::Char('/') => {
            app.filter_mode = true;
        }
        KeyCode::Tab => app.tab = Tab::from_index(app.tab as usize + 1),
        KeyCode::BackTab => app.tab = Tab::from_index(app.tab as usize + 6),
        KeyCode::Char('1') => app.tab = Tab::Overview,
        KeyCode::Char('2') => app.tab = Tab::Sessions,
        KeyCode::Char('3') => app.tab = Tab::Worktrees,
        KeyCode::Char('4') => app.tab = Tab::Ports,
        KeyCode::Char('5') => app.tab = Tab::Cost,
        KeyCode::Char('6') => app.tab = Tab::Guard,
        KeyCode::Char('7') => app.tab = Tab::Checkpoints,
        KeyCode::Char('r') => app.trigger_async_refresh(true, true),
        KeyCode::Char('A') if !app.pending_approvals.is_empty() => {
            app.resolve_top_approval(ApprovalDecision::Allow);
        }
        KeyCode::Char('D') if !app.pending_approvals.is_empty() => {
            app.resolve_top_approval(ApprovalDecision::Deny);
        }
        KeyCode::Char('v') if !app.pending_approvals.is_empty() => {
            app.approval_inspect_modal = app.pending_approvals.first().cloned();
        }
        KeyCode::Char('y')
            if matches!(app.tab, Tab::Overview | Tab::Sessions)
                && !app.pending_approvals.is_empty() =>
        {
            app.resolve_top_approval(ApprovalDecision::Allow);
        }
        KeyCode::Char('n')
            if matches!(app.tab, Tab::Overview | Tab::Sessions)
                && !app.pending_approvals.is_empty() =>
        {
            app.resolve_top_approval(ApprovalDecision::Deny);
        }
        KeyCode::Char('t') if app.tab == Tab::Guard => {
            app.guard_show_trace = !app.guard_show_trace;
            app.clamp_selections();
            app.toast = if app.guard_show_trace {
                "Guard: showing Tool Trace & Loop Alerts.".into()
            } else {
                "Guard: showing Guardrail Events.".into()
            };
        }
        KeyCode::Char('n') if app.tab == Tab::Checkpoints => {
            app.spawn_create_checkpoint();
        }
        KeyCode::Char('d') | KeyCode::Enter if app.tab == Tab::Checkpoints => {
            app.spawn_diff_checkpoint();
        }
        KeyCode::Char('R') if app.tab == Tab::Checkpoints => {
            if let Some(idx) = app.checkpoint_table.selected() {
                if let Some(ckpt) = app.filtered_checkpoints().get(idx) {
                    app.confirm_restore = Some((*ckpt).clone());
                }
            }
        }
        KeyCode::Char('p') if app.tab == Tab::Checkpoints => {
            if app.cwd.is_some() {
                app.confirm_prune = Some(DEFAULT_PRUNE_KEEP);
            } else {
                app.toast = "No Git workspace in current directory.".into();
            }
        }
        KeyCode::Down | KeyCode::Char('j') => app.move_selection(1),
        KeyCode::Up | KeyCode::Char('k') => app.move_selection(-1),
        KeyCode::PageDown => app.move_selection(10),
        KeyCode::PageUp => app.move_selection(-10),
        KeyCode::Char('g') | KeyCode::Home => app.jump_selection(false),
        KeyCode::Char('G') | KeyCode::End => app.jump_selection(true),
        KeyCode::Char('a') => match app.tab {
            Tab::Ports => {
                app.show_all_ports = !app.show_all_ports;
                let len = app.visible_ports().len();
                app.port_table.select(if len > 0 { Some(0) } else { None });
                app.toast = if app.show_all_ports {
                    "Showing ALL listening ports.".into()
                } else {
                    "Showing DEV ports only.".into()
                };
            }
            Tab::Sessions => {
                if let Some(ev) = app.attention_events.iter().find(|e| !e.acknowledged).cloned() {
                    match acknowledge_attention_event(&ev.id) {
                        Ok(true) => {
                            app.attention_events = read_attention_events(50);
                            app.toast = format!("Acknowledged attention event {}", ev.id);
                        }
                        Ok(false) => {
                            app.toast = format!("Attention event {} not found.", ev.id);
                        }
                        Err(err) => {
                            app.toast = format!("Ack failed: {err}");
                        }
                    }
                } else {
                    app.toast = "No unacknowledged attention events.".into();
                }
            }
            _ => {}
        },
        KeyCode::Char('x') => match app.tab {
            Tab::Ports => {
                if let Some(idx) = app.port_table.selected() {
                    if let Some(entry) = app.visible_ports().get(idx) {
                        app.confirm_kill = Some(KillTarget::Port((*entry).clone()));
                    }
                }
            }
            Tab::Sessions => {
                if let Some(idx) = app.session_table.selected() {
                    if let Some(sess) = app.filtered_sessions().get(idx) {
                        if let Some(pid) = sess.pid {
                            app.confirm_kill = Some(KillTarget::Session {
                                pid,
                                agent_name: sess.agent_name.clone(),
                                project_name: sess.project_name.clone(),
                                memory_bytes: sess.memory_bytes,
                            });
                        } else {
                            app.toast = "Selected session has no active PID.".into();
                        }
                    }
                }
            }
            _ => {}
        },
        KeyCode::Char('d') | KeyCode::Enter if app.tab == Tab::Worktrees => {
            app.open_selected_worktree_diff();
        }
        _ => {}
    }
    ControlFlow::Continue(())
}

fn draw_ui(f: &mut Frame, app: &mut AppState) {
    let has_appr = !app.pending_approvals.is_empty();
    let area = f.area();
    let chunks = if has_appr {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Length(2),
                Constraint::Min(8),
                Constraint::Length(3),
            ])
            .split(area)
    } else {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Min(10),
                Constraint::Length(3),
            ])
            .split(area)
    };

    app.tab_bar_rect = chunks[0];
    app.main_table_rect = Rect::default();
    app.approval_allow_rect = Rect::default();
    app.approval_deny_rect = Rect::default();
    app.approval_inspect_rect = Rect::default();

    let titles: &[&str; 7] = if area.width >= 96 {
        &TAB_TITLES_WIDE
    } else if area.width >= 79 {
        &TAB_TITLES_STD
    } else {
        &TAB_TITLES_COMPACT
    };

    // Record exact hitboxes matching `.padding("", "").divider("│")`
    app.tab_hitboxes.clear();
    let mut cursor_x = chunks[0].x.saturating_add(1);
    let max_x = chunks[0].x.saturating_add(chunks[0].width.saturating_sub(1));
    for (idx, title) in titles.iter().enumerate() {
        let w = title.chars().count() as u16;
        let end_x = cursor_x.saturating_add(w).min(max_x);
        if cursor_x < max_x {
            app.tab_hitboxes.push((Tab::from_index(idx), cursor_x, end_x));
        }
        cursor_x = cursor_x.saturating_add(w).saturating_add(1);
    }

    let header_title = if app.refreshing {
        " CAGE · Refreshing... ".to_string()
    } else if area.width < 96 {
        format!(" CAGE · {} ", app.last_updated_local)
    } else {
        format!(
            " CAGE — Runtime Guardian & Control Plane · {} ",
            app.last_updated_local
        )
    };
    let tabs = Tabs::new(titles.to_vec())
        .padding("", "")
        .divider("│")
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(header_title)
                .border_style(Style::default().fg(Color::Cyan)),
        )
        .select(app.tab as usize)
        .highlight_style(
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        );
    f.render_widget(tabs, chunks[0]);

    let (body_rect, footer_rect) = if has_appr {
        let top_req = app.pending_approvals[0].clone();
        let total = app.pending_approvals.len();
        draw_global_approval_strip(f, chunks[1], &top_req, total, app);
        (chunks[2], chunks[3])
    } else {
        (chunks[1], chunks[2])
    };

    match app.tab {
        Tab::Overview => draw_overview(f, body_rect, app),
        Tab::Sessions => draw_sessions(f, body_rect, app),
        Tab::Worktrees => draw_worktrees(f, body_rect, app),
        Tab::Ports => draw_ports(f, body_rect, app),
        Tab::Cost => draw_cost(f, body_rect, app),
        Tab::Guard => draw_guard(f, body_rect, app),
        Tab::Checkpoints => draw_checkpoints(f, body_rect, app),
    }

    let footer_text = if app.filter_mode {
        format!("Filter: {}_   │   {}", app.filter_query, app.context_keybar())
    } else if !app.filter_query.is_empty() {
        format!(
            "Filter: [{}]   │   {}   │   {}",
            app.filter_query,
            app.toast,
            app.context_keybar()
        )
    } else {
        format!("{}   │   {}", app.context_keybar(), app.toast)
    };
    let footer = Paragraph::new(footer_text)
        .style(Style::default().fg(if app.filter_mode {
            Color::Yellow
        } else {
            Color::Gray
        }))
        .block(Block::default().borders(Borders::ALL).title(if app.filter_mode {
            " Search Filter "
        } else {
            " Keys & Status "
        }));
    f.render_widget(footer, footer_rect);

    if let Some(ref mut modal) = app.diff_modal {
        draw_diff_modal(f, modal);
    }

    if let Some(ref mut modal) = app.checkpoint_diff_modal {
        draw_checkpoint_diff_modal(f, modal);
    }

    if let Some(ref target) = app.confirm_kill {
        draw_kill_modal(f, target);
    }

    if let Some(ref ckpt) = app.confirm_restore {
        draw_restore_modal(f, ckpt);
    }

    if let Some(keep) = app.confirm_prune {
        draw_prune_modal(f, keep, app.checkpoints.len());
    }

    if let Some(ref req) = app.approval_inspect_modal {
        draw_approval_inspect_modal(f, req);
    }

    if app.help_modal {
        draw_help_modal(f);
    }
}

fn draw_global_approval_strip(
    f: &mut Frame,
    area: Rect,
    req: &PendingApprovalRequest,
    total: usize,
    app: &mut AppState,
) {
    let rem_secs = (req.expires_at - Utc::now()).num_seconds().max(0);
    let summary = redact_secrets_in_text(&req.summary);
    let project = redact_secrets_in_text(&req.project);
    let badge = format!(" APPROVAL · {total} · {rem_secs}s ");
    let line1 = Line::from(vec![
        Span::styled(
            badge,
            Style::default()
                .fg(Color::Black)
                .bg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(" {} · {} · {} ", req.agent, project, req.tool_name),
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(summary),
    ]);

    let allow_lbl = " [A] Allow ";
    let deny_lbl = " [D] Deny ";
    let inspect_lbl = " [v] Inspect ";
    let line2 = Line::from(vec![
        Span::styled(
            allow_lbl,
            Style::default()
                .fg(Color::Black)
                .bg(Color::Green)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
        Span::styled(
            deny_lbl,
            Style::default()
                .fg(Color::White)
                .bg(Color::Red)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
        Span::styled(
            inspect_lbl,
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("  id: {}", req.request_id),
            Style::default().fg(Color::Gray),
        ),
    ]);

    let btn_y = area.y.saturating_add(1);
    if area.height >= 2 {
        let ax = area.x;
        let aw = allow_lbl.chars().count() as u16;
        let dx = ax.saturating_add(aw).saturating_add(1);
        let dw = deny_lbl.chars().count() as u16;
        let ix = dx.saturating_add(dw).saturating_add(1);
        let iw = inspect_lbl.chars().count() as u16;
        app.approval_allow_rect = Rect::new(ax, btn_y, aw, 1);
        app.approval_deny_rect = Rect::new(dx, btn_y, dw, 1);
        app.approval_inspect_rect = Rect::new(ix, btn_y, iw, 1);
    }

    let strip = Paragraph::new(vec![line1, line2]).style(Style::default().bg(Color::DarkGray));
    f.render_widget(strip, area);
}

fn draw_approval_inspect_modal(f: &mut Frame, req: &PendingApprovalRequest) {
    let popup = centered_rect_min(74, 54, 54, 14, f.area());
    f.render_widget(Clear, popup);
    let rem_secs = (req.expires_at - Utc::now()).num_seconds().max(0);
    let created_local = req.created_at.with_timezone(&Local).format("%H:%M:%S");
    let mut lines = vec![
        Line::from(Span::styled(
            format!("{} · {} · {}", req.agent, req.tool_name, req.request_id),
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
        )),
        Line::from(format!(
            "Project: {} · Created: {} · Expires in: {}s",
            redact_secrets_in_text(&req.project),
            created_local,
            rem_secs
        )),
    ];
    if let Some(ref cwd) = req.cwd {
        lines.push(Line::from(format!("CWD: {}", redact_secrets_in_text(cwd))));
    }
    if let Some(ref verdict) = req.rule_verdict {
        lines.push(Line::from(Span::styled(
            format!("Rule Verdict: {}", redact_secrets_in_text(verdict)),
            Style::default().fg(Color::Cyan),
        )));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Request Summary",
        Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
    )));
    lines.push(Line::from(redact_secrets_in_text(&req.summary)));
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "[A/y] Allow   [D/n] Deny   [Esc/v] Close",
        Style::default().fg(Color::White).add_modifier(Modifier::BOLD),
    )));

    let modal = Paragraph::new(lines)
        .wrap(Wrap { trim: true })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" PermissionRequest Inspector ")
                .border_style(Style::default().fg(Color::Yellow)),
        );
    f.render_widget(modal, popup);
}

fn draw_prune_modal(f: &mut Frame, keep: usize, total: usize) {
    let popup = centered_rect_min(60, 32, 46, 9, f.area());
    f.render_widget(Clear, popup);
    let to_remove = total.saturating_sub(keep);
    let text = vec![
        Line::from(Span::styled(
            format!("Prune old shadow checkpoints keeping newest {keep}?"),
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(format!(
            "Current snapshots: {total} · Will remove: {to_remove} · Keep: {keep}"
        )),
        Line::from(""),
        Line::from(Span::styled(
            "Press [y] or [Enter] to prune, [n] or [Esc] to cancel.",
            Style::default().fg(Color::White),
        )),
    ];
    let modal = Paragraph::new(text)
        .wrap(Wrap { trim: true })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Confirm Checkpoint Prune ")
                .border_style(Style::default().fg(Color::Yellow)),
        );
    f.render_widget(modal, popup);
}

fn draw_restore_modal(f: &mut Frame, ckpt: &CheckpointItem) {
    let popup = centered_rect_min(62, 34, 48, 10, f.area());
    f.render_widget(Clear, popup);
    let text = vec![
        Line::from(Span::styled(
            format!("Restore working tree to checkpoint {}?", ckpt.id),
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(format!(
            "Label: {} · Branch: {} · Files: {}",
            redact_secrets_in_text(&ckpt.label),
            redact_secrets_in_text(&ckpt.branch),
            ckpt.changed_files
        )),
        Line::from("An automatic pre-restore safety snapshot will be created first."),
        Line::from(""),
        Line::from(Span::styled(
            "Press [y] to restore, [n] or [Esc] to cancel.",
            Style::default().fg(Color::White),
        )),
    ];
    let modal = Paragraph::new(text)
        .wrap(Wrap { trim: true })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Confirm Checkpoint Restore ")
                .border_style(Style::default().fg(Color::Yellow)),
        );
    f.render_widget(modal, popup);
}

fn wrapped_line_count(lines: &[Line], inner_width: u16) -> usize {
    let w = (inner_width.max(1)) as usize;
    lines
        .iter()
        .map(|l| {
            let len: usize = l.spans.iter().map(|s| s.content.chars().count()).sum();
            len.max(1).div_ceil(w)
        })
        .sum()
}

fn draw_checkpoint_diff_modal(f: &mut Frame, modal: &mut CheckpointDiffModalState) {
    let popup = centered_rect_min(86, 82, 58, 14, f.area());
    f.render_widget(Clear, popup);
    let inner_w = popup.width.saturating_sub(2);
    let inner_h = popup.height.saturating_sub(2) as usize;
    let mut lines: Vec<Line> = Vec::new();
    let title = if let Some(ref rep) = modal.report {
        lines.push(Line::from(Span::styled(
            format!(
                "Checkpoint {} · {} · {} files · +{} -{}",
                rep.checkpoint_id,
                redact_secrets_in_text(&rep.label),
                rep.changed_files.len(),
                rep.additions,
                rep.deletions
            ),
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(""));
        if rep.patch.trim().is_empty() {
            lines.push(Line::from("Working tree matches this shadow checkpoint."));
        } else {
            for raw_line in rep.patch.lines().take(240) {
                let safe = redact_secrets_in_text(raw_line);
                let style = if safe.starts_with('+') && !safe.starts_with("+++") {
                    Style::default().fg(Color::Green)
                } else if safe.starts_with('-') && !safe.starts_with("---") {
                    Style::default().fg(Color::Red)
                } else if safe.starts_with("@@") {
                    Style::default().fg(Color::Cyan)
                } else {
                    Style::default().fg(Color::Gray)
                };
                lines.push(Line::from(Span::styled(safe, style)));
            }
        }
        let visual_lines = wrapped_line_count(&lines, inner_w);
        let max_scroll = visual_lines.saturating_sub(inner_h.max(1)) as u16;
        if modal.scroll > max_scroll {
            modal.scroll = max_scroll;
        }
        format!(
            " Checkpoint Diff — {} · L{}/{} · Esc/d Close ",
            rep.checkpoint_id,
            (modal.scroll as usize + 1).min(visual_lines.max(1)),
            visual_lines.max(1)
        )
    } else if modal.loading {
        lines.push(Line::from(Span::styled(
            "Loading checkpoint diff...",
            Style::default().fg(Color::Yellow),
        )));
        format!(" Checkpoint Diff — {} · Esc/d Close ", modal.checkpoint_id)
    } else {
        let err = modal.error.as_deref().unwrap_or("Unable to load checkpoint diff.");
        lines.push(Line::from(Span::styled(
            redact_secrets_in_text(err),
            Style::default().fg(Color::Red),
        )));
        format!(" Checkpoint Diff Error — {} · Esc/d Close ", modal.checkpoint_id)
    };

    let widget = Paragraph::new(lines)
        .scroll((modal.scroll, 0))
        .wrap(Wrap { trim: false })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(title)
                .border_style(Style::default().fg(Color::Cyan)),
        );
    f.render_widget(widget, popup);
}

fn draw_help_modal(f: &mut Frame) {
    let popup = centered_rect_min(68, 72, 54, 16, f.area());
    f.render_widget(Clear, popup);
    let lines = vec![
        Line::from(Span::styled(
            "Navigation & Views",
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        )),
        Line::from("  1-7 / Tab / Shift+Tab   Switch tabs or click tab bar"),
        Line::from("  j / k / PgUp / PgDn     Move selection · g / G jump top / bottom"),
        Line::from("  /                       Live filter current tab rows"),
        Line::from("  r                       Full background refresh"),
        Line::from(""),
        Line::from(Span::styled(
            "Global Approvals & Actions",
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        )),
        Line::from("  A / D / v               Allow / Deny / Inspect approval on any tab"),
        Line::from("  x                       Terminate selected session or port"),
        Line::from("  a                       Ack attention on Sessions · Toggle All on Ports"),
        Line::from("  t                       Toggle Guard Events vs Tool Trace"),
        Line::from("  Enter / d               Open Diff modal on Worktrees or Checkpoints"),
        Line::from("  n / R / p               Create / Restore / Prune snapshot on Checkpoints"),
        Line::from("  ? / Esc / q / Ctrl+C    Help / Close modal or filter / Quit"),
    ];
    let modal = Paragraph::new(lines)
        .wrap(Wrap { trim: true })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Cage TUI Shortcuts · Esc/? Close ")
                .border_style(Style::default().fg(Color::Cyan)),
        );
    f.render_widget(modal, popup);
}

fn draw_kill_modal(f: &mut Frame, target: &KillTarget) {
    let popup = centered_rect_min(58, 32, 46, 9, f.area());
    f.render_widget(Clear, popup);
    let (title, header_line, detail_line) = match target {
        KillTarget::Port(p) => (
            " Confirm Port Release ",
            format!("Send SIGTERM to PID {} on port :{}?", p.pid, p.port),
            format!(
                "Process: {} · {} · RAM: {}",
                p.process_name,
                p.framework,
                format_bytes(p.memory_bytes)
            ),
        ),
        KillTarget::Session {
            pid,
            agent_name,
            project_name,
            memory_bytes,
        } => (
            " Confirm Session Termination ",
            format!("Send SIGTERM to PID {} · {}?", pid, agent_name),
            format!(
                "Project: {} · RAM: {}",
                redact_secrets_in_text(project_name),
                format_bytes(*memory_bytes)
            ),
        ),
    };
    let text = vec![
        Line::from(Span::styled(
            header_line,
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(detail_line),
        Line::from(""),
        Line::from(Span::styled(
            "Press [y] to terminate, [n] or [Esc] to cancel.",
            Style::default().fg(Color::White),
        )),
    ];
    let modal = Paragraph::new(text)
        .wrap(Wrap { trim: true })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(title)
                .border_style(Style::default().fg(Color::Red)),
        );
    f.render_widget(modal, popup);
}

fn draw_diff_modal(f: &mut Frame, modal: &mut DiffModalState) {
    let popup = centered_rect_min(86, 82, 58, 14, f.area());
    f.render_widget(Clear, popup);
    let inner_w = popup.width.saturating_sub(2);
    let inner_h = popup.height.saturating_sub(2) as usize;

    let mut lines: Vec<Line> = Vec::new();
    let title = if let Some(ref rep) = modal.report {
        lines.push(Line::from(vec![
            Span::styled(
                format!(
                    "Branch: {} · Base: {} · ",
                    redact_secrets_in_text(&rep.branch),
                    redact_secrets_in_text(&rep.base_ref)
                ),
                Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!(
                "{} files · +{} -{} · Secrets: {}",
                rep.total_files,
                rep.total_additions,
                rep.total_deletions,
                rep.secret_scan.findings.len()
            )),
        ]));
        if !rep.secret_scan.findings.is_empty() {
            for sf in &rep.secret_scan.findings {
                lines.push(Line::from(Span::styled(
                    format!(
                        "[SECRET:{:?}] {}:{} [{}] {}",
                        sf.severity,
                        redact_secrets_in_text(&sf.file),
                        sf.line,
                        sf.rule_id,
                        sf.masked_preview
                    ),
                    Style::default().fg(Color::Red),
                )));
            }
        }
        lines.push(Line::from(""));
        if rep.files.is_empty() {
            lines.push(Line::from("Working tree has no uncommitted changes."));
        } else {
            for file in &rep.files {
                lines.push(Line::from(Span::styled(
                    format!(
                        "[{}] {} · +{} -{}{}{}",
                        file.status,
                        redact_secrets_in_text(&file.path),
                        file.additions,
                        file.deletions,
                        if file.is_binary { " · binary" } else { "" },
                        if file.truncated { " · truncated" } else { "" }
                    ),
                    Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
                )));
                for raw_line in file.patch.lines().take(80) {
                    let safe = redact_secrets_in_text(raw_line);
                    let style = if safe.starts_with('+') && !safe.starts_with("+++") {
                        Style::default().fg(Color::Green)
                    } else if safe.starts_with('-') && !safe.starts_with("---") {
                        Style::default().fg(Color::Red)
                    } else if safe.starts_with("@@") {
                        Style::default().fg(Color::Cyan)
                    } else {
                        Style::default().fg(Color::Gray)
                    };
                    lines.push(Line::from(Span::styled(safe, style)));
                }
                lines.push(Line::from(""));
            }
        }
        let visual_lines = wrapped_line_count(&lines, inner_w);
        let max_scroll = visual_lines.saturating_sub(inner_h.max(1)) as u16;
        if modal.scroll > max_scroll {
            modal.scroll = max_scroll;
        }
        format!(
            " Diff Preview — {} · L{}/{} · Esc Close ",
            redact_secrets_in_text(&rep.branch),
            (modal.scroll as usize + 1).min(visual_lines.max(1)),
            visual_lines.max(1)
        )
    } else if modal.loading {
        lines.push(Line::from(Span::styled(
            "Loading worktree diff...",
            Style::default().fg(Color::Yellow),
        )));
        format!(
            " Diff Preview — {} · Esc/d Close ",
            redact_secrets_in_text(&modal.worktree_path)
        )
    } else {
        let err_msg = modal
            .error
            .as_deref()
            .unwrap_or("Unable to load worktree diff.");
        lines.push(Line::from(Span::styled(
            redact_secrets_in_text(err_msg),
            Style::default().fg(Color::Red),
        )));
        format!(
            " Diff Preview Error — {} · Esc/d Close ",
            redact_secrets_in_text(&modal.worktree_path)
        )
    };

    let widget = Paragraph::new(lines)
        .scroll((modal.scroll, 0))
        .wrap(Wrap { trim: false })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(title)
                .border_style(Style::default().fg(Color::Cyan)),
        );
    f.render_widget(widget, popup);
}

fn render_empty_table_state(f: &mut Frame, area: Rect, title: String, message: &str) {
    let block = Block::default().borders(Borders::ALL).title(title);
    let inner = block.inner(area);
    f.render_widget(block, area);
    if inner.height == 0 || inner.width == 0 {
        return;
    }
    let pad_top = inner.height / 2;
    let msg_rect = Rect::new(inner.x, inner.y.saturating_add(pad_top), inner.width, 1);
    let p = Paragraph::new(Line::from(Span::styled(
        message,
        Style::default().fg(Color::DarkGray),
    )))
    .alignment(Alignment::Center);
    f.render_widget(p, msg_rect);
}

fn draw_overview(f: &mut Frame, area: Rect, app: &AppState) {
    let narrow = area.width < 96;
    let has_loops = !app.tool_trace.loop_alerts.is_empty();
    let mut constraints: Vec<Constraint> = Vec::new();
    if has_loops {
        constraints.push(Constraint::Length(3));
    }
    if narrow {
        constraints.push(Constraint::Length(12));
        constraints.push(Constraint::Min(6));
    } else {
        constraints.push(Constraint::Length(7));
        constraints.push(Constraint::Min(6));
    }

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(area);
    let mut row_i = 0usize;
    if has_loops {
        let top = &app.tool_trace.loop_alerts[0];
        let banner = Paragraph::new(Line::from(vec![
            Span::styled(
                format!(" LOOP ALERT · {} ", app.tool_trace.loop_alerts.len()),
                Style::default()
                    .fg(Color::White)
                    .bg(Color::Red)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!(
                " {}::{} ×{} — {} ",
                top.server,
                top.tool,
                top.repeat_count,
                redact_secrets_in_text(&top.detail)
            )),
        ]))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Red)),
        );
        f.render_widget(banner, rows[row_i]);
        row_i += 1;
    }

    let cards = if narrow {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(4),
                Constraint::Length(4),
                Constraint::Length(4),
            ])
            .split(rows[row_i])
    } else {
        Layout::default()
            .direction(Direction::Horizontal)
            .constraints([
                Constraint::Percentage(33),
                Constraint::Percentage(34),
                Constraint::Percentage(33),
            ])
            .split(rows[row_i])
    };
    let bottom_area = rows[row_i + 1];

    let snap = &app.snapshot;
    let unacked_attn = app.attention_events.iter().filter(|e| !e.acknowledged).count();

    let runtime_card = Paragraph::new(vec![
        Line::from(Span::styled(
            format!(
                "CPU {:.0}% · RAM {:.0}%",
                snap.system.cpu_percent, snap.system.memory_percent
            ),
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        )),
        Line::from(format!(
            "Ports · {} dev · {} total · RAM {}",
            snap.dev_port_count,
            snap.ports.len(),
            format_bytes(snap.total_dev_memory_bytes)
        )),
        Line::from(format!(
            "Orphans: {} · Worktrees: {}",
            app.orphans.len(),
            app.worktrees.total_worktrees
        )),
    ])
    .block(Block::default().borders(Borders::ALL).title(" System & Runtime "));
    f.render_widget(runtime_card, cards[0]);

    let block_label = if snap.active_block_5h.active {
        format!(
            "5h Block: {} / {}",
            format_usd(snap.active_block_5h.cost_usd),
            format_usd(snap.active_block_5h.limit_usd)
        )
    } else {
        "5h Block: idle".to_string()
    };
    let cost_card = Paragraph::new(vec![
        Line::from(Span::styled(
            format!(
                "Today: {} · 30d: {}",
                format_usd(snap.today_cost_usd),
                format_usd(snap.cost_30d.total.cost_usd)
            ),
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
        )),
        Line::from(block_label),
        Line::from(format!(
            "Cache Saved: {} · Tokens: {}",
            format_usd(snap.cost_30d.total.cache_savings_usd),
            format_tokens(snap.cost_30d.total.total_tokens())
        )),
    ])
    .block(Block::default().borders(Borders::ALL).title(" AI Spend "));
    f.render_widget(cost_card, cards[1]);

    let grade_color = match snap.audit.grade.as_str() {
        "A" => Color::Green,
        "B" => Color::Cyan,
        "C" => Color::Yellow,
        _ => Color::Red,
    };
    let sec_card = Paragraph::new(vec![
        Line::from(Span::styled(
            format!(
                "Live: {} · Wait: {} · Attn: {}",
                app.sessions.total_count, app.sessions.waiting_count, unacked_attn
            ),
            Style::default().fg(Color::Magenta).add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(
            format!(
                "Audit: Grade {} · {}/100 · Findings: {}",
                snap.audit.grade,
                snap.audit.score,
                snap.audit.findings.len()
            ),
            Style::default().fg(grade_color),
        )),
        Line::from(format!(
            "Doctor: {}/100 · MCP: {} · Hooks: {}",
            app.doctor.score,
            snap.audit.mcp_servers.len(),
            if snap.guard_installed { "ARMED" } else { "OFF" }
        )),
    ])
    .block(Block::default().borders(Borders::ALL).title(" Sessions & Security "));
    f.render_widget(sec_card, cards[2]);

    let bottom = if narrow {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
            .split(bottom_area)
    } else {
        Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
            .split(bottom_area)
    };

    let mut session_lines: Vec<Line> = Vec::new();
    if app.sessions.sessions.is_empty() {
        session_lines.push(Line::from(Span::styled(
            "No active coding-agent sessions detected.",
            Style::default().fg(Color::DarkGray),
        )));
    } else {
        for s in app.sessions.sessions.iter().take(6) {
            let tool = redact_secrets_in_text(s.last_tool.as_deref().unwrap_or("-"));
            session_lines.push(Line::from(format!(
                "[{}] {} · {} · ctx {}% · {}",
                s.state,
                s.agent_name,
                redact_secrets_in_text(&s.project_name),
                s.context_pct,
                tool
            )));
        }
    }
    if app.worktrees.collision_count > 0 {
        session_lines.push(Line::from(Span::styled(
            format!(
                "Worktree collisions · {} · {} critical",
                app.worktrees.collision_count, app.worktrees.critical_collisions
            ),
            Style::default().fg(Color::Yellow),
        )));
    }
    let sessions_box = Paragraph::new(session_lines)
        .wrap(Wrap { trim: true })
        .block(Block::default().borders(Borders::ALL).title(" Top Live Sessions & Worktrees "));
    f.render_widget(sessions_box, bottom[0]);

    let finding_lines: Vec<Line> = if snap.audit.findings.is_empty() {
        vec![Line::from(Span::styled(
            "✓ No security issues detected.",
            Style::default().fg(Color::Green),
        ))]
    } else {
        snap.audit
            .findings
            .iter()
            .take(8)
            .map(|item| {
                let col = match item.severity {
                    Severity::Critical | Severity::High => Color::Red,
                    Severity::Medium => Color::Yellow,
                    _ => Color::Cyan,
                };
                Line::from(vec![
                    Span::styled(format!("[{:?}] ", item.severity), Style::default().fg(col)),
                    Span::raw(redact_secrets_in_text(&item.title)),
                ])
            })
            .collect()
    };
    let findings_box = Paragraph::new(finding_lines)
        .wrap(Wrap { trim: true })
        .block(Block::default().borders(Borders::ALL).title(" Top Security Findings "));
    f.render_widget(findings_box, bottom[1]);
}

fn draw_sessions(f: &mut Frame, area: Rect, app: &mut AppState) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
        .split(area);
    let (sess_rect, attn_rect) = (rows[0], rows[1]);
    app.main_table_rect = sess_rect;

    let s_title = format!(
        " Live Sessions · {} total · {} wait · {} work ",
        app.sessions.total_count, app.sessions.waiting_count, app.sessions.working_count
    );
    let filtered = app.filtered_sessions();
    if filtered.is_empty() {
        render_empty_table_state(
            f,
            sess_rect,
            s_title,
            if app.filter_query.is_empty() {
                "No active coding-agent sessions"
            } else {
                "No sessions match current filter"
            },
        );
    } else {
        let s_header = Row::new(["STATE", "AGENT", "PROJECT", "BRANCH", "CTX%", "COST", "PID", "LAST TOOL"])
            .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));
        let s_rows: Vec<Row> = filtered
            .into_iter()
            .map(|s: &LiveAgentSession| {
                let tool = redact_secrets_in_text(s.last_tool.as_deref().unwrap_or("-"));
                let branch = redact_secrets_in_text(s.git_branch.as_deref().unwrap_or("-"));
                let proj = redact_secrets_in_text(&s.project_name);
                let pid_str = s.pid.map(|p| p.to_string()).unwrap_or_else(|| "-".into());
                Row::new(vec![
                    Cell::from(s.state.clone()),
                    Cell::from(s.agent_name.clone()),
                    Cell::from(proj),
                    Cell::from(branch),
                    Cell::from(format!("{}%", s.context_pct)),
                    Cell::from(format_usd(s.session_cost_usd)),
                    Cell::from(pid_str),
                    Cell::from(tool),
                ])
            })
            .collect();

        let s_table = Table::new(
            s_rows,
            [
                Constraint::Length(16),
                Constraint::Length(12),
                Constraint::Length(18),
                Constraint::Length(14),
                Constraint::Length(6),
                Constraint::Length(8),
                Constraint::Length(7),
                Constraint::Min(14),
            ],
        )
        .header(s_header)
        .block(Block::default().borders(Borders::ALL).title(s_title))
        .row_highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        );
        f.render_stateful_widget(s_table, sess_rect, &mut app.session_table);
    }

    let a_title = format!(" Attention Events · {} ", app.attention_events.len());
    if app.attention_events.is_empty() {
        render_empty_table_state(f, attn_rect, a_title, "No attention events recorded");
    } else {
        let a_header = Row::new(["STATUS", "TYPE", "AGENT", "PROJECT", "MESSAGE"])
            .style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD));
        let a_rows: Vec<Row> = app
            .attention_events
            .iter()
            .take(20)
            .map(|ev| {
                let status = if ev.acknowledged { "ack" } else { "NEW" };
                let kind = match ev.event_type {
                    AttentionKind::ApprovalWait => "ApprovalWait",
                    AttentionKind::TaskCompleted => "TaskCompleted",
                };
                Row::new(vec![
                    Cell::from(status),
                    Cell::from(kind),
                    Cell::from(ev.agent.clone()),
                    Cell::from(redact_secrets_in_text(&ev.project)),
                    Cell::from(redact_secrets_in_text(&ev.message)),
                ])
            })
            .collect();

        let a_table = Table::new(
            a_rows,
            [
                Constraint::Length(7),
                Constraint::Length(14),
                Constraint::Length(12),
                Constraint::Length(18),
                Constraint::Min(24),
            ],
        )
        .header(a_header)
        .block(Block::default().borders(Borders::ALL).title(a_title));
        f.render_widget(a_table, attn_rect);
    }
}

fn draw_worktrees(f: &mut Frame, area: Rect, app: &mut AppState) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(6), Constraint::Min(8)])
        .split(area);

    let mut summary_lines = vec![Line::from(format!(
        "Repos: {} · Worktrees: {} · Collisions: {} · Critical: {} · Missing .env: {} · Prunable: {}",
        app.worktrees.total_repos,
        app.worktrees.total_worktrees,
        app.worktrees.collision_count,
        app.worktrees.critical_collisions,
        app.worktrees.missing_env_count,
        app.worktrees.prunable_count
    ))];
    if app.worktrees.collisions.is_empty() {
        summary_lines.push(Line::from(Span::styled(
            "No cross-worktree file collisions detected.",
            Style::default().fg(Color::Green),
        )));
    } else {
        for c in app.worktrees.collisions.iter().take(3) {
            summary_lines.push(Line::from(Span::styled(
                format!(
                    "[{}] {} · {} — {}",
                    c.severity.to_ascii_uppercase(),
                    c.repo_name,
                    redact_secrets_in_text(&c.file_path),
                    redact_secrets_in_text(&c.detail)
                ),
                Style::default().fg(Color::Yellow),
            )));
        }
    }
    let radar_box = Paragraph::new(summary_lines)
        .wrap(Wrap { trim: true })
        .block(Block::default().borders(Borders::ALL).title(" Worktree Radar & Collisions "));
    f.render_widget(radar_box, rows[0]);

    app.main_table_rect = rows[1];
    let items: Vec<(String, WorktreeItem)> = app
        .worktree_items()
        .into_iter()
        .map(|(repo, wt)| (repo.to_string(), wt.clone()))
        .collect();
    let wt_title = format!(" Worktrees · {} · [Enter/d] Diff ", items.len());
    if items.is_empty() {
        render_empty_table_state(f, rows[1], wt_title, "No Git worktrees discovered");
        return;
    }

    let wt_header = Row::new(["REPO", "BRANCH", "HEAD", "DIRTY", "AGENTS", "PORTS", "FLAGS"])
        .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));

    let wt_rows: Vec<Row> = items
        .iter()
        .map(|(repo_name, wt)| {
            let mut flags = Vec::new();
            if wt.is_main {
                flags.push("main".to_string());
            }
            if wt.is_locked {
                flags.push("locked".to_string());
            }
            if wt.is_prunable {
                flags.push("prunable".to_string());
            }
            if !wt.missing_env_files.is_empty() {
                flags.push(format!("env_miss={}", wt.missing_env_files.len()));
            }
            Row::new(vec![
                Cell::from(repo_name.clone()),
                Cell::from(redact_secrets_in_text(&wt.branch)),
                Cell::from(wt.head_short.clone()),
                Cell::from(wt.dirty_count.to_string()),
                Cell::from(wt.active_sessions.len().to_string()),
                Cell::from(wt.active_ports.len().to_string()),
                Cell::from(flags.join(", ")),
            ])
        })
        .collect();

    let wt_table = Table::new(
        wt_rows,
        [
            Constraint::Length(18),
            Constraint::Length(22),
            Constraint::Length(9),
            Constraint::Length(6),
            Constraint::Length(7),
            Constraint::Length(6),
            Constraint::Min(16),
        ],
    )
    .header(wt_header)
    .block(Block::default().borders(Borders::ALL).title(wt_title))
    .row_highlight_style(
        Style::default()
            .bg(Color::DarkGray)
            .add_modifier(Modifier::BOLD),
    );
    f.render_stateful_widget(wt_table, rows[1], &mut app.worktree_table);
}

fn draw_ports(f: &mut Frame, area: Rect, app: &mut AppState) {
    let rows_split = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(65), Constraint::Percentage(35)])
        .split(area);

    let ports: Vec<PortEntry> = app.visible_ports().into_iter().cloned().collect();
    let title = if app.show_all_ports {
        format!(" Listening Ports · ALL · {} ", ports.len())
    } else {
        format!(" Listening Ports · DEV ONLY · {} ", ports.len())
    };
    app.main_table_rect = rows_split[0];

    if ports.is_empty() {
        render_empty_table_state(
            f,
            rows_split[0],
            title,
            if app.show_all_ports {
                "No listening ports found"
            } else {
                "No dev ports listening · press [a] for all"
            },
        );
    } else {
        let header = Row::new(["PORT", "PID", "FRAMEWORK", "PROCESS", "RAM", "REPO / DIR"])
            .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));
        let rows: Vec<Row> = ports
            .iter()
            .map(|p| {
                let loc = p
                    .git_repo
                    .as_deref()
                    .map(|r| format!("git:{r}"))
                    .or_else(|| p.cwd.clone())
                    .unwrap_or_else(|| "-".into());
                Row::new(vec![
                    Cell::from(format!(":{}", p.port)),
                    Cell::from(p.pid.to_string()),
                    Cell::from(p.framework.clone()),
                    Cell::from(p.process_name.clone()),
                    Cell::from(format_bytes(p.memory_bytes)),
                    Cell::from(redact_secrets_in_text(&loc)),
                ])
            })
            .collect();

        let table = Table::new(
            rows,
            [
                Constraint::Length(8),
                Constraint::Length(8),
                Constraint::Length(17),
                Constraint::Length(16),
                Constraint::Length(10),
                Constraint::Min(20),
            ],
        )
        .header(header)
        .block(Block::default().borders(Borders::ALL).title(title))
        .row_highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        );
        f.render_stateful_widget(table, rows_split[0], &mut app.port_table);
    }

    let o_title = format!(" Orphan Processes · {} ", app.orphans.len());
    if app.orphans.is_empty() {
        render_empty_table_state(f, rows_split[1], o_title, "No orphan agent processes detected");
    } else {
        let o_header = Row::new(["PID", "CATEGORY", "PROCESS", "RAM", "COMMAND"])
            .style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD));
        let o_rows: Vec<Row> = app
            .orphans
            .iter()
            .map(|o| {
                Row::new(vec![
                    Cell::from(o.pid.to_string()),
                    Cell::from(o.category.clone()),
                    Cell::from(o.name.clone()),
                    Cell::from(format_bytes(o.memory_kb * 1024)),
                    Cell::from(redact_secrets_in_text(&o.cmd)),
                ])
            })
            .collect();
        let o_table = Table::new(
            o_rows,
            [
                Constraint::Length(8),
                Constraint::Length(16),
                Constraint::Length(18),
                Constraint::Length(10),
                Constraint::Min(20),
            ],
        )
        .header(o_header)
        .block(Block::default().borders(Borders::ALL).title(o_title));
        f.render_widget(o_table, rows_split[1]);
    }
}

fn draw_cost(f: &mut Frame, area: Rect, app: &AppState) {
    let narrow = area.width < 96;
    let rows_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
        .split(area);

    let top_cols = Layout::default()
        .direction(if narrow {
            Direction::Vertical
        } else {
            Direction::Horizontal
        })
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(rows_layout[0]);

    if app.snapshot.cost_30d.by_model.is_empty() {
        render_empty_table_state(
            f,
            top_cols[0],
            " 30-Day Model Breakdown ".into(),
            "No model usage recorded in last 30 days",
        );
    } else {
        let header = Row::new(["SOURCE", "MODEL", "TURNS", "TOKENS", "USD"])
            .style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD));
        let rows: Vec<Row> = app
            .snapshot
            .cost_30d
            .by_model
            .iter()
            .map(|m| {
                Row::new(vec![
                    Cell::from(m.source.clone()),
                    Cell::from(m.model.clone()),
                    Cell::from(m.usage.turns.to_string()),
                    Cell::from(format_tokens(m.usage.total_tokens())),
                    Cell::from(format_usd(m.usage.cost_usd)),
                ])
            })
            .collect();

        let model_table = Table::new(
            rows,
            [
                Constraint::Length(12),
                Constraint::Min(18),
                Constraint::Length(7),
                Constraint::Length(9),
                Constraint::Length(9),
            ],
        )
        .header(header)
        .block(Block::default().borders(Borders::ALL).title(" 30-Day Model Breakdown "));
        f.render_widget(model_table, top_cols[0]);
    }

    if app.snapshot.cost_30d.by_project.is_empty() {
        render_empty_table_state(
            f,
            top_cols[1],
            " 30-Day Spend by Project ".into(),
            "No project spend recorded",
        );
    } else {
        let proj_header = Row::new(["PROJECT", "TURNS", "USD"])
            .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));
        let proj_rows: Vec<Row> = app
            .snapshot
            .cost_30d
            .by_project
            .iter()
            .take(15)
            .map(|p| {
                Row::new(vec![
                    Cell::from(redact_secrets_in_text(&p.project)),
                    Cell::from(p.usage.turns.to_string()),
                    Cell::from(format_usd(p.usage.cost_usd)),
                ])
            })
            .collect();

        let proj_table = Table::new(
            proj_rows,
            [
                Constraint::Min(18),
                Constraint::Length(7),
                Constraint::Length(9),
            ],
        )
        .header(proj_header)
        .block(Block::default().borders(Borders::ALL).title(" 30-Day Spend by Project "));
        f.render_widget(proj_table, top_cols[1]);
    }

    let bot_cols = Layout::default()
        .direction(if narrow {
            Direction::Vertical
        } else {
            Direction::Horizontal
        })
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(rows_layout[1]);

    if app.quotas.is_empty() {
        render_empty_table_state(
            f,
            bot_cols[0],
            " Subscription Quotas ".into(),
            "No subscription quota windows configured",
        );
    } else {
        let q_header = Row::new(["PROVIDER", "PLAN", "WIN", "USED", "RESET", "STATUS"])
            .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));
        let q_rows: Vec<Row> = app
            .quotas
            .iter()
            .map(|q| {
                Row::new(vec![
                    Cell::from(q.provider.clone()),
                    Cell::from(q.plan.clone()),
                    Cell::from(q.window_label.clone()),
                    Cell::from(format!("{:.0}%", q.used_pct)),
                    Cell::from(format_countdown(q.reset_in_secs)),
                    Cell::from(q.burn_rate_status.clone()),
                ])
            })
            .collect();
        let q_table = Table::new(
            q_rows,
            [
                Constraint::Length(12),
                Constraint::Length(10),
                Constraint::Length(5),
                Constraint::Length(6),
                Constraint::Length(8),
                Constraint::Min(10),
            ],
        )
        .header(q_header)
        .block(Block::default().borders(Borders::ALL).title(" Subscription Quotas "));
        f.render_widget(q_table, bot_cols[0]);
    }

    let w = &app.cache_waste;
    let waste_lines = vec![
        Line::from(format!(
            "Total: {} · Wasted: {} · Hit: {}%",
            format_usd(w.total_cost_usd),
            format_usd(w.total_wasted_usd),
            w.overall_cache_hit_pct
        )),
        Line::from(format!(
            "5m TTL: {} · {} events · Thrash: {} · {} events",
            format_usd(w.ttl_expiry_waste_usd),
            w.ttl_expiry_events,
            format_usd(w.cache_thrash_waste_usd),
            w.thrash_events
        )),
        Line::from(format!(
            "Uncompacted >120k: {} · {} turns",
            format_usd(w.uncompacted_tail_waste_usd),
            w.uncompacted_turns
        )),
    ];
    let waste_box = Paragraph::new(waste_lines)
        .wrap(Wrap { trim: true })
        .block(Block::default().borders(Borders::ALL).title(" Cache Waste Forensics · 30d "));
    f.render_widget(waste_box, bot_cols[1]);
}

fn draw_guard(f: &mut Frame, area: Rect, app: &mut AppState) {
    let narrow = area.width < 96;
    let has_loops = !app.tool_trace.loop_alerts.is_empty();
    let constraints = if has_loops {
        vec![
            Constraint::Length(3),
            Constraint::Percentage(46),
            Constraint::Percentage(54),
        ]
    } else {
        vec![Constraint::Percentage(45), Constraint::Percentage(55)]
    };
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(area);
    let (top_rect, bot_rect) = if has_loops {
        let top = &app.tool_trace.loop_alerts[0];
        let banner = Paragraph::new(Line::from(vec![
            Span::styled(
                format!(" LOOP ALERT · {} ", app.tool_trace.loop_alerts.len()),
                Style::default()
                    .fg(Color::White)
                    .bg(Color::Red)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!(
                " {}::{} ×{} — {} ",
                top.server,
                top.tool,
                top.repeat_count,
                redact_secrets_in_text(&top.detail)
            )),
        ]))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Red)),
        );
        f.render_widget(banner, rows[0]);
        (rows[1], rows[2])
    } else {
        (rows[0], rows[1])
    };
    app.main_table_rect = top_rect;

    if app.guard_show_trace {
        let t_title = format!(
            " Tool Trace · {} calls · {}% err · {} alerts · [t] Guard ",
            app.tool_trace.total_calls,
            app.tool_trace.error_rate_pct,
            app.tool_trace.loop_alerts.len()
        );
        let events = app.filtered_trace_events();
        if events.is_empty() {
            render_empty_table_state(f, top_rect, t_title, "No tool trace events recorded");
        } else {
            let t_header = Row::new(["TIME", "STATUS", "SERVER", "TOOL", "MS", "TOK", "EXCERPT"])
                .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));
            let t_rows: Vec<Row> = events
                .into_iter()
                .map(|ev| {
                    Row::new(vec![
                        Cell::from(ev.timestamp.with_timezone(&Local).format("%H:%M:%S").to_string()),
                        Cell::from(ev.status.clone()),
                        Cell::from(redact_secrets_in_text(&ev.server)),
                        Cell::from(redact_secrets_in_text(&ev.tool)),
                        Cell::from(ev.latency_ms.to_string()),
                        Cell::from(ev.response_tokens_est.to_string()),
                        Cell::from(redact_secrets_in_text(&ev.excerpt)),
                    ])
                })
                .collect();
            let t_table = Table::new(
                t_rows,
                [
                    Constraint::Length(9),
                    Constraint::Length(8),
                    Constraint::Length(12),
                    Constraint::Length(16),
                    Constraint::Length(6),
                    Constraint::Length(7),
                    Constraint::Min(18),
                ],
            )
            .header(t_header)
            .block(Block::default().borders(Borders::ALL).title(t_title))
            .row_highlight_style(
                Style::default()
                    .bg(Color::DarkGray)
                    .add_modifier(Modifier::BOLD),
            );
            f.render_stateful_widget(t_table, top_rect, &mut app.guard_table);
        }
    } else {
        let g_title = format!(
            " Guard Events · {} · [t] Trace · {} ",
            app.snapshot.guard_events.len(),
            app.tool_trace.total_calls
        );
        let events = app.filtered_guard_events();
        if events.is_empty() {
            render_empty_table_state(f, top_rect, g_title, "No guard interceptions recorded");
        } else {
            let g_header = Row::new(["TIME", "DECISION", "RULE", "TOOL", "EXCERPT / REASON"])
                .style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD));
            let g_rows: Vec<Row> = events
                .into_iter()
                .map(|ev| {
                    let excerpt = redact_secrets_in_text(&ev.excerpt);
                    let reason = redact_secrets_in_text(&ev.reason);
                    let summary = if excerpt.is_empty() {
                        reason
                    } else {
                        format!("{excerpt} · {reason}")
                    };
                    Row::new(vec![
                        Cell::from(ev.timestamp.with_timezone(&Local).format("%H:%M:%S").to_string()),
                        Cell::from(format!("{:?}", ev.decision)),
                        Cell::from(ev.rule_id.as_deref().unwrap_or("-").to_string()),
                        Cell::from(redact_secrets_in_text(&ev.tool_name)),
                        Cell::from(summary),
                    ])
                })
                .collect();
            let g_table = Table::new(
                g_rows,
                [
                    Constraint::Length(9),
                    Constraint::Length(9),
                    Constraint::Length(10),
                    Constraint::Length(12),
                    Constraint::Min(24),
                ],
            )
            .header(g_header)
            .block(Block::default().borders(Borders::ALL).title(g_title))
            .row_highlight_style(
                Style::default()
                    .bg(Color::DarkGray)
                    .add_modifier(Modifier::BOLD),
            );
            f.render_stateful_widget(g_table, top_rect, &mut app.guard_table);
        }
    }

    let bot_cols = Layout::default()
        .direction(if narrow {
            Direction::Vertical
        } else {
            Direction::Horizontal
        })
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(bot_rect);

    let f_title = format!(
        " Security Audit · Grade {} · {}/100 ",
        app.snapshot.audit.grade, app.snapshot.audit.score
    );
    if app.snapshot.audit.findings.is_empty() {
        render_empty_table_state(f, bot_cols[0], f_title, "No audit findings");
    } else {
        let f_header = Row::new(["SEV", "ID", "FINDING", "TARGET"])
            .style(Style::default().fg(Color::Red).add_modifier(Modifier::BOLD));
        let f_rows: Vec<Row> = app
            .snapshot
            .audit
            .findings
            .iter()
            .map(|item| {
                Row::new(vec![
                    Cell::from(format!("{:?}", item.severity)),
                    Cell::from(item.id.clone()),
                    Cell::from(redact_secrets_in_text(&item.title)),
                    Cell::from(redact_secrets_in_text(&item.target)),
                ])
            })
            .collect();
        let f_table = Table::new(
            f_rows,
            [
                Constraint::Length(9),
                Constraint::Length(12),
                Constraint::Percentage(50),
                Constraint::Percentage(30),
            ],
        )
        .header(f_header)
        .block(Block::default().borders(Borders::ALL).title(f_title));
        f.render_widget(f_table, bot_cols[0]);
    }

    let m_title = format!(" MCP Servers · {} ", app.snapshot.audit.mcp_servers.len());
    if app.snapshot.audit.mcp_servers.is_empty() {
        render_empty_table_state(f, bot_cols[1], m_title, "No MCP servers discovered");
    } else {
        let m_header = Row::new(["SOURCE", "MCP SERVER", "TYPE", "RISKS"])
            .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));
        let m_rows: Vec<Row> = app
            .snapshot
            .audit
            .mcp_servers
            .iter()
            .map(|s| {
                let risk = if s.risk_flags.is_empty() {
                    "clean".to_string()
                } else {
                    redact_secrets_in_text(&s.risk_flags.join(", "))
                };
                Row::new(vec![
                    Cell::from(s.source.clone()),
                    Cell::from(s.name.clone()),
                    Cell::from(s.transport.clone()),
                    Cell::from(risk),
                ])
            })
            .collect();
        let m_table = Table::new(
            m_rows,
            [
                Constraint::Length(14),
                Constraint::Length(18),
                Constraint::Length(8),
                Constraint::Min(14),
            ],
        )
        .header(m_header)
        .block(Block::default().borders(Borders::ALL).title(m_title));
        f.render_widget(m_table, bot_cols[1]);
    }
}

fn draw_checkpoints(f: &mut Frame, area: Rect, app: &mut AppState) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(8)])
        .split(area);

    let repo_label = app
        .cwd
        .as_ref()
        .map(|p| redact_secrets_in_text(&p.display().to_string()))
        .unwrap_or_else(|| "-".into());
    let summary = Paragraph::new(Line::from(format!(
        "Workspace: {} · Snapshots: {}",
        repo_label,
        app.checkpoints.len()
    )))
    .block(Block::default().borders(Borders::ALL).title(" Shadow Checkpoints "));
    f.render_widget(summary, rows[0]);

    app.main_table_rect = rows[1];
    let items = app.filtered_checkpoints();
    let title = format!(" Snapshots · {} · [n] New  [Enter/d] Diff  [R] Restore  [p] Prune ", items.len());
    if items.is_empty() {
        render_empty_table_state(
            f,
            rows[1],
            title,
            "No shadow checkpoints yet · press [n] to create one",
        );
        return;
    }

    let header = Row::new(["ID", "LABEL", "BRANCH", "FILES", "AGENT", "CREATED"])
        .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));
    let ckpt_rows: Vec<Row> = items
        .into_iter()
        .map(|c| {
            Row::new(vec![
                Cell::from(c.id.clone()),
                Cell::from(redact_secrets_in_text(&c.label)),
                Cell::from(redact_secrets_in_text(&c.branch)),
                Cell::from(c.changed_files.to_string()),
                Cell::from(c.agent.clone()),
                Cell::from(
                    c.created_at
                        .with_timezone(&Local)
                        .format("%m-%d %H:%M:%S")
                        .to_string(),
                ),
            ])
        })
        .collect();
    let table = Table::new(
        ckpt_rows,
        [
            Constraint::Length(25),
            Constraint::Min(18),
            Constraint::Length(16),
            Constraint::Length(6),
            Constraint::Length(12),
            Constraint::Length(15),
        ],
    )
    .header(header)
    .block(Block::default().borders(Borders::ALL).title(title))
    .row_highlight_style(
        Style::default()
            .bg(Color::DarkGray)
            .add_modifier(Modifier::BOLD),
    );
    f.render_stateful_widget(table, rows[1], &mut app.checkpoint_table);
}

fn centered_rect_min(percent_x: u16, percent_y: u16, min_w: u16, min_h: u16, r: Rect) -> Rect {
    let target_w = ((r.width as u32 * percent_x as u32) / 100) as u16;
    let w = target_w.max(min_w).min(r.width);
    let target_h = ((r.height as u32 * percent_y as u32) / 100) as u16;
    let h = target_h.max(min_h).min(r.height);
    let x = r.x + r.width.saturating_sub(w) / 2;
    let y = r.y + r.height.saturating_sub(h) / 2;
    Rect::new(x, y, w, h)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cage_core::agents::DetectedAgent;
    use cage_core::audit::{AuditFinding, AuditReport, DockerSummary};
    use cage_core::cleaner::CleanerReport;
    use cage_core::config::CageConfig;
    use cage_core::cost::{ActiveBlock5h, CostReport, TokenBucket};
    use cage_core::git_gate::StagedSecretsReport;
    use cage_core::guard::{GuardDecision, GuardEvent};
    use cage_core::mcp::McpOverview;
    use cage_core::memory::MemoryOverview;
    use cage_core::system::SystemMetrics;
    use cage_core::worktrees::{WorktreeDiffFile, WorktreeRepoGroup};
    use chrono::Utc;
    use ratatui::backend::TestBackend;

    fn empty_collected_state() -> CollectedState {
        let now = Utc::now();
        let empty_cost = CostReport {
            days_window: Some(30),
            files_scanned: 0,
            total: TokenBucket::default(),
            by_source: Vec::new(),
            by_model: Vec::new(),
            by_project: Vec::new(),
            by_day: Vec::new(),
            top_sessions: Vec::new(),
            notes: Vec::new(),
        };
        let snapshot = StatusSnapshot {
            generated_at: now,
            system: SystemMetrics {
                cpu_percent: 12.0,
                memory_used_bytes: 1024 * 1024 * 1024,
                memory_total_bytes: 16 * 1024 * 1024 * 1024,
                memory_percent: 6.2,
                disk_used_bytes: 50 * 1024 * 1024 * 1024,
                disk_total_bytes: 200 * 1024 * 1024 * 1024,
                disk_free_bytes: 150 * 1024 * 1024 * 1024,
                uptime_secs: 3600,
            },
            ports: Vec::new(),
            dev_port_count: 0,
            total_dev_memory_bytes: 0,
            today_cost_usd: 0.0,
            active_block_5h: ActiveBlock5h {
                active: false,
                block_start: None,
                block_end: None,
                reset_in_minutes: 0,
                cost_usd: 0.0,
                usd_per_hour: 0.0,
                projected_usd: 0.0,
                tokens: 0,
                turns: 0,
                limit_usd: 20.0,
                status: "ok".into(),
                sparkline: Vec::new(),
            },
            cost_7d: empty_cost.clone(),
            cost_30d: empty_cost,
            audit: AuditReport {
                score: 100,
                grade: "A".into(),
                findings: Vec::new(),
                mcp_servers: Vec::new(),
                ai_processes: Vec::new(),
                docker: DockerSummary {
                    available: false,
                    running_containers: 0,
                    stopped_containers: 0,
                    containers: Vec::new(),
                },
            },
            mcp_overview: McpOverview {
                servers: Vec::new(),
                enabled_count: 0,
                total_raw_tokens: 0,
                effective_tokens: 0,
                tool_search_enabled: false,
                duplicate_browser_warning: false,
                skills: Vec::new(),
                measured_server_count: 0,
                monthly_overhead_usd: 0.0,
                idle_bloat_count: 0,
                pinned_count: 0,
            },
            cleaner: CleanerReport {
                total_reclaimable_bytes: 0,
                safe_reclaimable_bytes: 0,
                categories: Vec::new(),
                items: Vec::new(),
            },
            guard_installed: false,
            agent_hooks: Vec::new(),
            guard_rules: Vec::new(),
            guard_events: Vec::new(),
            detected_agents: Vec::<DetectedAgent>::new(),
            memory_overview: MemoryOverview {
                projects: Vec::new(),
                total_projects: 0,
                total_sources: 0,
                total_hallucinations: 0,
                total_conflicts: 0,
            },
            installed_apps: Vec::new(),
            config: CageConfig::default(),
            autostart_enabled: false,
        };
        CollectedState {
            snapshot,
            sessions: LiveSessionsReport {
                generated_at: now,
                working_count: 0,
                waiting_count: 0,
                stalled_count: 0,
                total_count: 0,
                sessions: Vec::new(),
            },
            attention_events: Vec::new(),
            pending_approvals: Vec::new(),
            worktrees: WorktreeRadarReport {
                generated_at: now,
                total_repos: 0,
                multi_worktree_repos: 0,
                total_worktrees: 0,
                collision_count: 0,
                critical_collisions: 0,
                missing_env_count: 0,
                prunable_count: 0,
                total_bloat_bytes: 0,
                repos: Vec::new(),
                collisions: Vec::new(),
            },
            orphans: Vec::new(),
            quotas: Vec::new(),
            cache_waste: CacheWasteReport {
                days_window: 30,
                total_cost_usd: 0.0,
                total_wasted_usd: 0.0,
                ttl_expiry_waste_usd: 0.0,
                cache_thrash_waste_usd: 0.0,
                uncompacted_tail_waste_usd: 0.0,
                ttl_expiry_events: 0,
                thrash_events: 0,
                uncompacted_turns: 0,
                overall_cache_hit_pct: 0,
                top_waste_sessions: Vec::new(),
            },
            tool_trace: ToolTraceReport {
                hours_window: 24,
                total_calls: 0,
                error_calls: 0,
                blocked_calls: 0,
                error_rate_pct: 0,
                avg_latency_ms: 0,
                total_response_tokens_est: 0,
                loop_alerts: Vec::new(),
                top_servers: Vec::new(),
                top_bloated_tools: Vec::new(),
                recent_events: Vec::new(),
            },
            doctor: DoctorReport {
                generated_at: now,
                score: 100,
                healthy_count: 8,
                warn_count: 0,
                fail_count: 0,
                fixed_count: 0,
                checks: Vec::new(),
            },
            checkpoints: Vec::new(),
        }
    }

    fn buffer_to_string(terminal: &Terminal<TestBackend>) -> String {
        let buf = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn tab_index_and_7_tab_cycling_wrap_around() {
        assert_eq!(Tab::from_index(0), Tab::Overview);
        assert_eq!(Tab::from_index(1), Tab::Sessions);
        assert_eq!(Tab::from_index(2), Tab::Worktrees);
        assert_eq!(Tab::from_index(3), Tab::Ports);
        assert_eq!(Tab::from_index(4), Tab::Cost);
        assert_eq!(Tab::from_index(5), Tab::Guard);
        assert_eq!(Tab::from_index(6), Tab::Checkpoints);
        assert_eq!(Tab::from_index(7), Tab::Overview);

        let mut app = AppState::from_parts(None, empty_collected_state());
        for expected in [
            Tab::Sessions,
            Tab::Worktrees,
            Tab::Ports,
            Tab::Cost,
            Tab::Guard,
            Tab::Checkpoints,
            Tab::Overview,
        ] {
            assert!(handle_key_event(&mut app, KeyCode::Tab).is_continue());
            assert_eq!(app.tab, expected);
        }
        assert!(handle_key_event(&mut app, KeyCode::BackTab).is_continue());
        assert_eq!(app.tab, Tab::Checkpoints);
    }

    #[test]
    fn key_handling_jumps_tabs_toggles_diff_modal_and_esc_closes_modal_before_quit() {
        let mut app = AppState::from_parts(None, empty_collected_state());
        assert!(handle_key_event(&mut app, KeyCode::Char('2')).is_continue());
        assert_eq!(app.tab, Tab::Sessions);
        assert!(handle_key_event(&mut app, KeyCode::Char('3')).is_continue());
        assert_eq!(app.tab, Tab::Worktrees);
        assert!(handle_key_event(&mut app, KeyCode::Char('6')).is_continue());
        assert_eq!(app.tab, Tab::Guard);

        app.diff_modal = Some(DiffModalState {
            worktree_path: "/tmp/wt".into(),
            report: None,
            error: Some("none".into()),
            loading: false,
            scroll: 0,
        });
        assert!(handle_key_event(&mut app, KeyCode::Char('j')).is_continue());
        assert_eq!(app.diff_modal.as_ref().unwrap().scroll, 1);
        assert!(handle_key_event(&mut app, KeyCode::Esc).is_continue());
        assert!(app.diff_modal.is_none());

        // Coalesced Esc+q (Alt+q) closes diff modal and quits cleanly
        app.diff_modal = Some(DiffModalState {
            worktree_path: "/tmp/wt".into(),
            report: None,
            error: Some("none".into()),
            loading: false,
            scroll: 0,
        });
        assert!(handle_key_event_with_mods(&mut app, KeyCode::Char('q'), KeyModifiers::ALT).is_break());
        assert!(app.diff_modal.is_none());

        assert!(handle_key_event(&mut app, KeyCode::Char('q')).is_break());
    }

    #[test]
    fn test_backend_renders_all_6_tabs_and_redacts_secrets_in_sessions_diff_modal_and_guard() {
        let secret = ["sk-", "ant-", "api03-", "TUITESTREDACTSECRET123456"].concat();
        let mut state = empty_collected_state();
        let now = Utc::now();

        state.sessions.total_count = 1;
        state.sessions.waiting_count = 1;
        state.sessions.sessions.push(LiveAgentSession {
            id: "s1".into(),
            agent_id: "claude".into(),
            agent_name: "Claude Code".into(),
            project_name: "moves".into(),
            project_path: "/tmp/moves".into(),
            state: "waiting_approval".into(),
            model: Some("claude-sonnet-4-5".into()),
            last_tool: Some(format!("Bash: echo {secret}")),
            git_branch: Some("main".into()),
            attention_message: Some(format!("Approve {secret}")),
            last_activity_at: now.to_rfc3339(),
            active_duration_secs: 60,
            idle_secs: 5,
            turns: 3,
            context_tokens: 42_000,
            context_limit_tokens: 100_000,
            context_pct: 42,
            pid: None,
            memory_bytes: 0,
            session_cost_usd: 1.25,
            cache_hit_pct: 80,
            transcript_path: None,
        });
        state.attention_events.push(AttentionEvent {
            id: "att-1".into(),
            agent: "Claude".into(),
            event_type: AttentionKind::ApprovalWait,
            project: "moves".into(),
            message: format!("Need key {secret}"),
            cwd: None,
            timestamp: now,
            acknowledged: false,
        });
        state.worktrees.total_repos = 1;
        state.worktrees.total_worktrees = 1;
        state.worktrees.repos.push(WorktreeRepoGroup {
            repo_name: "moves".into(),
            common_dir: "/tmp/moves/.git".into(),
            main_worktree_path: "/tmp/moves".into(),
            worktrees: vec![WorktreeItem {
                path: "/tmp/moves".into(),
                name: "moves".into(),
                branch: "feat/test".into(),
                head_short: "abc1234".into(),
                is_main: true,
                is_detached: false,
                is_locked: false,
                is_prunable: false,
                is_merged: false,
                is_stale_clean: false,
                dirty_files: vec!["app.py".into()],
                dirty_count: 1,
                bloat_bytes: 0,
                last_commit_at: None,
                missing_env_files: Vec::new(),
                active_sessions: Vec::new(),
                active_ports: Vec::new(),
                safe_to_prune: false,
                prune_block_reason: Some("main worktree".into()),
            }],
            collisions: Vec::new(),
            total_bloat_bytes: 0,
        });
        state.snapshot.guard_events.push(GuardEvent {
            timestamp: now,
            tool_name: "Bash".into(),
            decision: GuardDecision::Block,
            rule_id: Some("DLP-01".into()),
            reason: format!("Blocked {secret}"),
            excerpt: format!("export K={secret}"),
        });
        state.snapshot.audit.findings.push(AuditFinding {
            id: "AUD-1".into(),
            severity: Severity::High,
            category: "secret".into(),
            title: format!("Key {secret}"),
            target: ".env".into(),
            detail: "secret".into(),
            remediation: "remove".into(),
        });

        let mut app = AppState::from_parts(None, state);
        let backend = TestBackend::new(120, 32);
        let mut terminal = Terminal::new(backend).unwrap();

        for tab in [
            Tab::Overview,
            Tab::Sessions,
            Tab::Worktrees,
            Tab::Ports,
            Tab::Cost,
            Tab::Guard,
            Tab::Checkpoints,
        ] {
            app.tab = tab;
            terminal.draw(|f| draw_ui(f, &mut app)).unwrap();
            let rendered = buffer_to_string(&terminal);
            for title in [
                "Overview",
                "Sessions",
                "Worktrees",
                "Ports",
                "Cost",
                "Guard",
                "Checkpoints",
            ] {
                assert!(rendered.contains(title), "missing tab header {title}");
            }
            assert!(
                !rendered.contains(&secret),
                "raw secret leaked on tab {tab:?}: {rendered}"
            );
        }

        // Also test Worktree diff modal redaction
        app.tab = Tab::Worktrees;
        app.diff_modal = Some(DiffModalState {
            worktree_path: "/tmp/moves".into(),
            report: Some(WorktreeDiffReport {
                worktree_path: "/tmp/moves".into(),
                branch: format!("feat/{secret}"),
                base_ref: format!("origin/{secret}"),
                total_files: 1,
                total_additions: 1,
                total_deletions: 0,
                truncated_total: false,
                files: vec![WorktreeDiffFile {
                    path: "app.py".into(),
                    status: "M".into(),
                    additions: 1,
                    deletions: 0,
                    is_binary: false,
                    truncated: false,
                    patch: format!("+API_KEY = \"{secret}\"\n"),
                }],
                secret_scan: StagedSecretsReport {
                    repo_path: "/tmp/moves".into(),
                    mode: "working-tree".into(),
                    scanned_files: 1,
                    skipped_ignored_files: 0,
                    findings: Vec::new(),
                },
                diff_impact: None,
            }),
            error: None,
            loading: false,
            scroll: 0,
        });
        terminal.draw(|f| draw_ui(f, &mut app)).unwrap();
        let modal_out = buffer_to_string(&terminal);
        assert!(!modal_out.contains(&secret), "raw secret leaked in diff modal");
    }

    #[test]
    fn empty_state_renders_all_6_tabs_without_panic() {
        let mut app = AppState::from_parts(None, empty_collected_state());
        let backend = TestBackend::new(100, 30);
        let mut terminal = Terminal::new(backend).unwrap();
        for tab in [
            Tab::Overview,
            Tab::Sessions,
            Tab::Worktrees,
            Tab::Ports,
            Tab::Cost,
            Tab::Guard,
        ] {
            app.tab = tab;
            terminal.draw(|f| draw_ui(f, &mut app)).unwrap();
        }
    }

    #[test]
    fn tui_v2_ctrl_c_help_filter_and_diff_paging_work() {
        let mut app = AppState::from_parts(None, empty_collected_state());
        // Esc without modal does NOT quit anymore; q and Ctrl+C do
        assert!(handle_key_event(&mut app, KeyCode::Esc).is_continue());
        assert!(handle_key_event_with_mods(&mut app, KeyCode::Char('c'), KeyModifiers::CONTROL).is_break());

        // Help overlay toggles on '?' and closes on Esc
        assert!(handle_key_event(&mut app, KeyCode::Char('?')).is_continue());
        assert!(app.help_modal);
        assert!(handle_key_event(&mut app, KeyCode::Esc).is_continue());
        assert!(!app.help_modal);

        // Live filter via '/'
        assert!(handle_key_event(&mut app, KeyCode::Char('/')).is_continue());
        assert!(app.filter_mode);
        assert!(handle_key_event(&mut app, KeyCode::Char('c')).is_continue());
        assert!(handle_key_event(&mut app, KeyCode::Char('l')).is_continue());
        assert!(handle_key_event(&mut app, KeyCode::Enter).is_continue());
        assert!(!app.filter_mode);
        assert_eq!(app.filter_query, "cl");
        assert!(handle_key_event(&mut app, KeyCode::Esc).is_continue());
        assert!(app.filter_query.is_empty());

        // Diff modal PgDn / g / G paging
        app.diff_modal = Some(DiffModalState {
            worktree_path: "/tmp/wt".into(),
            report: None,
            error: None,
            loading: false,
            scroll: 0,
        });
        assert!(handle_key_event(&mut app, KeyCode::PageDown).is_continue());
        assert_eq!(app.diff_modal.as_ref().unwrap().scroll, 15);
        assert!(handle_key_event(&mut app, KeyCode::Char('g')).is_continue());
        assert_eq!(app.diff_modal.as_ref().unwrap().scroll, 0);
        assert!(handle_key_event(&mut app, KeyCode::Char('G')).is_continue());
        assert!(app.diff_modal.as_ref().unwrap().scroll > 100);
        app.diff_modal = None;

        // Wave 6 TUI v3: Guard [t] trace toggle, [7] Checkpoints tab, dynamic mouse row click
        assert!(handle_key_event(&mut app, KeyCode::Char('6')).is_continue());
        assert_eq!(app.tab, Tab::Guard);
        assert!(!app.guard_show_trace);
        assert!(handle_key_event(&mut app, KeyCode::Char('t')).is_continue());
        assert!(app.guard_show_trace);

        assert!(handle_key_event(&mut app, KeyCode::Char('7')).is_continue());
        assert_eq!(app.tab, Tab::Checkpoints);
        let now = Utc::now();
        app.checkpoints.push(CheckpointItem {
            id: "cp-1".into(),
            ref_name: "refs/cage/checkpoints/cp-1".into(),
            commit_sha: "abc".into(),
            tree_sha: "def".into(),
            label: "first".into(),
            agent: "manual".into(),
            branch: "main".into(),
            head_sha: "111".into(),
            changed_files: 1,
            created_at: now,
        });
        app.checkpoints.push(CheckpointItem {
            id: "cp-2".into(),
            ref_name: "refs/cage/checkpoints/cp-2".into(),
            commit_sha: "abc2".into(),
            tree_sha: "def2".into(),
            label: "second".into(),
            agent: "manual".into(),
            branch: "main".into(),
            head_sha: "111".into(),
            changed_files: 2,
            created_at: now,
        });
        app.clamp_selections();
        let backend = TestBackend::new(120, 32);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw_ui(f, &mut app)).unwrap();
        // Click row index 1 inside rendered main_table_rect
        let tr = app.main_table_rect;
        let clicked = handle_mouse_event(
            &mut app,
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: tr.x + 3,
                row: tr.y + 3,
                modifiers: KeyModifiers::NONE,
            },
        );
        assert!(clicked);
        assert_eq!(app.checkpoint_table.selected(), Some(1));
        // Pressing 'R' opens restore confirmation modal
        assert!(handle_key_event(&mut app, KeyCode::Char('R')).is_continue());
        assert_eq!(app.confirm_restore.as_ref().map(|c| c.id.as_str()), Some("cp-2"));
        assert!(handle_key_event(&mut app, KeyCode::Esc).is_continue());
        assert!(app.confirm_restore.is_none());
    }

    #[test]
    fn tui_v35_narrow_80x24_tabs_global_approval_strip_and_prune_confirm() {
        let now = Utc::now();
        let mut state = empty_collected_state();
        state.pending_approvals.push(PendingApprovalRequest {
            request_id: "req-w7-1".into(),
            agent: "Claude".into(),
            project: "acme-api".into(),
            cwd: Some("/tmp/acme-api".into()),
            tool_name: "Bash".into(),
            summary: "npm publish --dry-run".into(),
            rule_verdict: Some("warn".into()),
            created_at: now,
            expires_at: now + chrono::Duration::seconds(30),
        });
        let mut app = AppState::from_parts(Some(PathBuf::from("/tmp/acme-api")), state);

        // 1. 80x24 narrow layout must show ALL 7 full tab names including [7]Checkpoints without clipping,
        // and render global approval strip on every tab
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).unwrap();
        for tab in [
            Tab::Overview,
            Tab::Sessions,
            Tab::Worktrees,
            Tab::Ports,
            Tab::Cost,
            Tab::Guard,
            Tab::Checkpoints,
        ] {
            app.tab = tab;
            terminal.draw(|f| draw_ui(f, &mut app)).unwrap();
            let rendered = buffer_to_string(&terminal);
            assert!(
                rendered.contains("[7]Checkpoints"),
                "80x24 tab bar clipped [7]Checkpoints on {tab:?}:\n{rendered}"
            );
            assert!(
                rendered.contains("APPROVAL · 1") && rendered.contains("[A] Allow"),
                "global approval strip missing on {tab:?}:\n{rendered}"
            );
        }

        // Ultra-narrow 64x24 switches cleanly to compact [7]Ckpt without clipping
        let ultra_backend = TestBackend::new(64, 24);
        let mut ultra_term = Terminal::new(ultra_backend).unwrap();
        ultra_term.draw(|f| draw_ui(f, &mut app)).unwrap();
        let ultra_out = buffer_to_string(&ultra_term);
        assert!(
            ultra_out.contains("[7]Ckpt"),
            "64x24 ultra-narrow tab bar clipped [7]Ckpt:\n{ultra_out}"
        );

        // 2. Dynamic tab_hitboxes click accurately switches from Overview to Checkpoints at 80x24
        app.tab = Tab::Overview;
        terminal.draw(|f| draw_ui(f, &mut app)).unwrap();
        let ckpt_box = app
            .tab_hitboxes
            .iter()
            .find(|(t, _, _)| *t == Tab::Checkpoints)
            .copied()
            .expect("Checkpoints hitbox recorded");
        let tab_row = app.tab_bar_rect.y + 1;
        let switched = handle_mouse_event(
            &mut app,
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: ckpt_box.1,
                row: tab_row,
                modifiers: KeyModifiers::NONE,
            },
        );
        assert!(switched);
        assert_eq!(app.tab, Tab::Checkpoints);

        // 3. Pressing 'v' opens approval inspector modal from any tab, Esc closes
        assert!(handle_key_event(&mut app, KeyCode::Char('v')).is_continue());
        assert_eq!(
            app.approval_inspect_modal.as_ref().map(|r| r.request_id.as_str()),
            Some("req-w7-1")
        );
        terminal.draw(|f| draw_ui(f, &mut app)).unwrap();
        let inspect_out = buffer_to_string(&terminal);
        assert!(inspect_out.contains("PermissionRequest Inspector"));
        assert!(handle_key_event(&mut app, KeyCode::Esc).is_continue());
        assert!(app.approval_inspect_modal.is_none());

        // 4. Pressing 'p' on Checkpoints opens prune confirmation modal instead of immediately deleting
        assert!(handle_key_event(&mut app, KeyCode::Char('p')).is_continue());
        assert_eq!(app.confirm_prune, Some(DEFAULT_PRUNE_KEEP));
        terminal.draw(|f| draw_ui(f, &mut app)).unwrap();
        let prune_out = buffer_to_string(&terminal);
        assert!(prune_out.contains("Confirm Checkpoint Prune"));
        assert!(handle_key_event(&mut app, KeyCode::Esc).is_continue());
        assert!(app.confirm_prune.is_none());

        // 5. Fast refresh clears ghost ports and recomputes total_dev_memory_bytes when Some(vec![]) arrives
        app.snapshot.dev_port_count = 1;
        app.snapshot.total_dev_memory_bytes = 123_456;
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(FastCollectedState {
            sessions: app.sessions.clone(),
            attention_events: Vec::new(),
            pending_approvals: Vec::new(),
            orphans: Vec::new(),
            tool_trace: app.tool_trace.clone(),
            checkpoints: Vec::new(),
            ports: Some(Vec::new()),
        })
        .unwrap();
        app.fast_refresh_rx = Some(rx);
        assert!(app.poll_refresh_rx());
        assert_eq!(app.snapshot.dev_port_count, 0);
        assert_eq!(app.snapshot.total_dev_memory_bytes, 0);
        assert!(app.snapshot.ports.is_empty());
    }
}
