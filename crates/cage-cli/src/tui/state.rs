use cage_core::approval::{
    list_pending_approvals, send_approval_resolution, ApprovalDecision, PendingApprovalRequest,
};
use cage_core::attention::{read_attention_events, AttentionEvent};
use cage_core::checkpoint::{
    create_checkpoint, diff_checkpoint, list_checkpoints, prune_checkpoints, restore_checkpoint,
    CheckpointDiffResult, CheckpointItem,
};
use cage_core::cost::{analyze_cache_waste, CacheWasteReport};
use cage_core::doctor::{run_doctor, run_doctor_cached, DoctorReport};
use cage_core::orphans::{scan_orphan_processes_cached, OrphanProcess};
use cage_core::ports::PortEntry;
use cage_core::quota::{collect_subscription_quotas_cached, SubscriptionQuota};
use cage_core::sessions::{scan_live_sessions_cached, LiveAgentSession, LiveSessionsReport};
use cage_core::trace::{summarize_tool_traces, ToolTraceReport};
use cage_core::worktrees::{
    inspect_worktree_diff, scan_worktrees, WorktreeDiffReport, WorktreeItem, WorktreeRadarReport,
};
use cage_core::{collect_status, StatusSnapshot};
use chrono::Local;
use ratatui::layout::Rect;
use ratatui::widgets::TableState;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Tab {
    Overview = 0,
    Sessions = 1,
    Worktrees = 2,
    Ports = 3,
    Cost = 4,
    Guard = 5,
    Checkpoints = 6,
}

impl Tab {
    pub(super) fn from_index(i: usize) -> Self {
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
pub(super) enum KillTarget {
    Port(PortEntry),
    Session {
        pid: u32,
        start_time: Option<u64>,
        agent_name: String,
        project_name: String,
        memory_bytes: u64,
    },
}

#[derive(Debug, Clone)]
pub(super) struct DiffModalState {
    pub(super) worktree_path: String,
    pub(super) report: Option<WorktreeDiffReport>,
    pub(super) error: Option<String>,
    pub(super) loading: bool,
    pub(super) scroll: u16,
}

#[derive(Debug, Clone)]
pub(super) struct CheckpointDiffModalState {
    pub(super) request_seq: u64,
    pub(super) checkpoint_id: String,
    pub(super) report: Option<CheckpointDiffResult>,
    pub(super) error: Option<String>,
    pub(super) loading: bool,
    pub(super) scroll: u16,
}

pub(super) enum CheckpointActionResult {
    Created {
        toast: String,
        checkpoints: Option<Vec<CheckpointItem>>,
    },
    Diff {
        request_seq: u64,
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

pub(super) struct CollectedState {
    pub(super) snapshot: StatusSnapshot,
    pub(super) sessions: LiveSessionsReport,
    pub(super) attention_events: Vec<AttentionEvent>,
    pub(super) pending_approvals: Vec<PendingApprovalRequest>,
    pub(super) worktrees: WorktreeRadarReport,
    pub(super) orphans: Vec<OrphanProcess>,
    pub(super) quotas: Vec<SubscriptionQuota>,
    pub(super) cache_waste: CacheWasteReport,
    pub(super) tool_trace: ToolTraceReport,
    pub(super) doctor: DoctorReport,
    pub(super) checkpoints: Vec<CheckpointItem>,
}

pub(super) struct FastCollectedState {
    pub(super) sessions: LiveSessionsReport,
    pub(super) attention_events: Vec<AttentionEvent>,
    pub(super) pending_approvals: Vec<PendingApprovalRequest>,
    pub(super) orphans: Vec<OrphanProcess>,
    pub(super) tool_trace: ToolTraceReport,
    pub(super) checkpoints: Vec<CheckpointItem>,
    pub(super) ports: Option<Vec<PortEntry>>,
}

pub(super) fn collect_fast_state(cwd: Option<&Path>) -> FastCollectedState {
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

pub(super) fn collect_all_state(cwd: Option<&Path>, fresh: bool) -> CollectedState {
    if fresh {
        cage_core::invalidate_all_caches();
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

pub(super) type DiffRx = std::sync::mpsc::Receiver<(String, Result<WorktreeDiffReport, String>)>;
pub(super) type RefreshRx = std::sync::mpsc::Receiver<CollectedState>;
pub(super) type FastRefreshRx = std::sync::mpsc::Receiver<FastCollectedState>;
pub(super) type ApprovalPollRx = std::sync::mpsc::Receiver<Vec<PendingApprovalRequest>>;
pub(super) type ApprovalResolveTx = std::sync::mpsc::Sender<(String, bool, String)>;
pub(super) type ApprovalResolveRx = std::sync::mpsc::Receiver<(String, bool, String)>;
pub(super) type KillActionTx = std::sync::mpsc::Sender<Result<String, String>>;
pub(super) type KillActionRx = std::sync::mpsc::Receiver<Result<String, String>>;
pub(super) type CheckpointActionTx = std::sync::mpsc::Sender<CheckpointActionResult>;
pub(super) type CheckpointActionRx = std::sync::mpsc::Receiver<CheckpointActionResult>;
pub(super) type AttentionAckResult = (String, Result<bool, String>, Option<Vec<AttentionEvent>>);
pub(super) type AttentionAckTx = std::sync::mpsc::Sender<AttentionAckResult>;
pub(super) type AttentionAckRx = std::sync::mpsc::Receiver<AttentionAckResult>;

const RESOLVED_SUPPRESS_TTL: Duration = Duration::from_secs(5);

pub(super) const FAST_REFRESH_INTERVAL: Duration = Duration::from_secs(6);
pub(super) const SLOW_REFRESH_INTERVAL: Duration = Duration::from_secs(30);
pub(super) const APPROVAL_POLL_INTERVAL: Duration = Duration::from_secs(1);
pub(super) const DEFAULT_PRUNE_KEEP: usize = 10;

struct ChannelPanicGuard<T, F: FnOnce() -> T> {
    tx: Option<std::sync::mpsc::Sender<T>>,
    fallback: Option<F>,
}

impl<T, F: FnOnce() -> T> ChannelPanicGuard<T, F> {
    fn new(tx: std::sync::mpsc::Sender<T>, fallback: F) -> Self {
        Self {
            tx: Some(tx),
            fallback: Some(fallback),
        }
    }

    fn finish(mut self, val: T) {
        self.fallback = None;
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(val);
        }
    }
}

impl<T, F: FnOnce() -> T> Drop for ChannelPanicGuard<T, F> {
    fn drop(&mut self) {
        if let (Some(tx), Some(make)) = (self.tx.take(), self.fallback.take()) {
            let _ = tx.send(make());
        }
    }
}

fn spawn_guarded_worker<T, P, W>(
    tx: std::sync::mpsc::Sender<T>,
    on_panic: P,
    work: W,
) -> std::io::Result<()>
where
    T: Send + 'static,
    P: FnOnce() -> T + Send + 'static,
    W: FnOnce() -> T + Send + 'static,
{
    std::thread::Builder::new()
        .spawn(move || {
            let guard = ChannelPanicGuard::new(tx, on_panic);
            guard.finish(work());
        })
        .map(|_| ())
}

pub(super) struct AppState {
    pub(super) tab: Tab,
    pub(super) snapshot: StatusSnapshot,
    pub(super) sessions: LiveSessionsReport,
    pub(super) attention_events: Vec<AttentionEvent>,
    pub(super) pending_approvals: Vec<PendingApprovalRequest>,
    pub(super) worktrees: WorktreeRadarReport,
    pub(super) orphans: Vec<OrphanProcess>,
    pub(super) quotas: Vec<SubscriptionQuota>,
    pub(super) cache_waste: CacheWasteReport,
    pub(super) tool_trace: ToolTraceReport,
    pub(super) doctor: DoctorReport,
    pub(super) checkpoints: Vec<CheckpointItem>,
    pub(super) cwd: Option<PathBuf>,
    pub(super) show_all_ports: bool,
    pub(super) guard_show_trace: bool,
    pub(super) session_table: TableState,
    pub(super) worktree_table: TableState,
    pub(super) port_table: TableState,
    pub(super) guard_table: TableState,
    pub(super) checkpoint_table: TableState,
    pub(super) confirm_kill: Option<KillTarget>,
    pub(super) confirm_restore: Option<CheckpointItem>,
    pub(super) confirm_prune: Option<usize>,
    pub(super) approval_inspect_modal: Option<PendingApprovalRequest>,
    pub(super) diff_modal: Option<DiffModalState>,
    pub(super) checkpoint_diff_modal: Option<CheckpointDiffModalState>,
    pub(super) ckpt_diff_seq: u64,
    pub(super) diff_rx: Option<DiffRx>,
    pub(super) refresh_rx: Option<RefreshRx>,
    pub(super) fast_refresh_rx: Option<FastRefreshRx>,
    pub(super) approval_poll_rx: Option<ApprovalPollRx>,
    pub(super) approval_resolve_tx: ApprovalResolveTx,
    pub(super) approval_resolve_rx: ApprovalResolveRx,
    pub(super) kill_action_tx: KillActionTx,
    pub(super) kill_action_rx: KillActionRx,
    pub(super) ckpt_action_tx: CheckpointActionTx,
    pub(super) ckpt_action_rx: CheckpointActionRx,
    pub(super) attention_ack_tx: AttentionAckTx,
    pub(super) attention_ack_rx: AttentionAckRx,
    pub(super) ack_in_flight: Option<String>,
    pub(super) kill_in_flight: Option<u32>,
    pub(super) checkpoint_creating: bool,
    pub(super) checkpoint_mutating: bool,
    pub(super) recently_resolved_approvals: std::collections::HashMap<String, Instant>,
    pub(super) refreshing: bool,
    pub(super) refresh_is_manual: bool,
    pub(super) pending_refresh_dirty: bool,
    pub(super) last_refresh: Instant,
    pub(super) last_slow_refresh: Instant,
    pub(super) last_approval_poll: Instant,
    pub(super) last_countdown_tick: Instant,
    pub(super) tab_bar_rect: Rect,
    pub(super) tab_hitboxes: Vec<(Tab, u16, u16)>,
    pub(super) approval_allow_rect: Rect,
    pub(super) approval_deny_rect: Rect,
    pub(super) approval_inspect_rect: Rect,
    pub(super) main_table_rect: Rect,
    pub(super) help_modal: bool,
    pub(super) filter_mode: bool,
    pub(super) filter_query: String,
    pub(super) last_updated_local: String,
    pub(super) toast: String,
}

impl AppState {
    pub(super) fn new(cwd: Option<PathBuf>) -> Self {
        let state = collect_all_state(cwd.as_deref(), false);
        Self::from_parts(cwd, state)
    }

    pub(super) fn from_parts(cwd: Option<PathBuf>, collected: CollectedState) -> Self {
        let now = Instant::now();
        let (approval_resolve_tx, approval_resolve_rx) = std::sync::mpsc::channel();
        let (kill_action_tx, kill_action_rx) = std::sync::mpsc::channel();
        let (ckpt_action_tx, ckpt_action_rx) = std::sync::mpsc::channel();
        let (attention_ack_tx, attention_ack_rx) = std::sync::mpsc::channel();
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
            ckpt_diff_seq: 0,
            diff_rx: None,
            refresh_rx: None,
            fast_refresh_rx: None,
            approval_poll_rx: None,
            approval_resolve_tx,
            approval_resolve_rx,
            kill_action_tx,
            kill_action_rx,
            ckpt_action_tx,
            ckpt_action_rx,
            attention_ack_tx,
            attention_ack_rx,
            ack_in_flight: None,
            kill_in_flight: None,
            checkpoint_creating: false,
            checkpoint_mutating: false,
            recently_resolved_approvals: std::collections::HashMap::new(),
            refreshing: false,
            refresh_is_manual: false,
            pending_refresh_dirty: false,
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

    pub(super) fn select_cwd_worktree(&mut self) {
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

    fn apply_pending_approvals(&mut self, next: Vec<PendingApprovalRequest>) -> bool {
        let now = Instant::now();
        self.recently_resolved_approvals
            .retain(|_, ts| now.saturating_duration_since(*ts) < RESOLVED_SUPPRESS_TTL);
        let filtered: Vec<PendingApprovalRequest> = next
            .into_iter()
            .filter(|r| !self.recently_resolved_approvals.contains_key(&r.request_id))
            .collect();
        let mut changed = false;
        if let Some(ref modal) = self.approval_inspect_modal {
            if !filtered.iter().any(|r| r.request_id == modal.request_id) {
                self.approval_inspect_modal = None;
                self.toast = "Approval request expired or already resolved.".into();
                changed = true;
            }
        }
        let prev_ids: Vec<&str> = self
            .pending_approvals
            .iter()
            .map(|r| r.request_id.as_str())
            .collect();
        let next_ids: Vec<&str> = filtered.iter().map(|r| r.request_id.as_str()).collect();
        if prev_ids != next_ids {
            self.pending_approvals = filtered;
            changed = true;
        }
        changed
    }

    pub(super) fn poll_diff_rx(&mut self) -> bool {
        let res = match self.diff_rx {
            Some(ref rx) => rx.try_recv(),
            None => return false,
        };
        match res {
            Ok((path, res)) => {
                if let Some(ref mut modal) = self.diff_modal {
                    if modal.worktree_path == path {
                        modal.loading = false;
                        modal.scroll = 0;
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
                true
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => false,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                if let Some(ref mut modal) = self.diff_modal {
                    if modal.loading {
                        modal.loading = false;
                        modal.error = Some("Background diff worker disconnected.".into());
                    }
                }
                self.diff_rx = None;
                true
            }
        }
    }

    pub(super) fn trigger_async_refresh(&mut self, fresh: bool, manual: bool) {
        if self.refreshing {
            if fresh {
                self.pending_refresh_dirty = true;
            }
            return;
        }
        self.pending_refresh_dirty = false;
        let (tx, rx) = std::sync::mpsc::channel();
        let cwd = self.cwd.clone();
        std::thread::spawn(move || {
            let collected = collect_all_state(cwd.as_deref(), fresh);
            let _ = tx.send(collected);
        });
        self.fast_refresh_rx = None;
        self.refresh_rx = Some(rx);
        self.refreshing = true;
        self.refresh_is_manual = manual;
        self.last_refresh = Instant::now();
        self.last_slow_refresh = Instant::now();
        if manual {
            self.toast = "Refreshing in background...".into();
        }
    }

    pub(super) fn trigger_fast_refresh(&mut self) {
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

    pub(super) fn poll_refresh_rx(&mut self) -> bool {
        let mut changed = false;
        if let Some(ref rx) = self.refresh_rx {
            match rx.try_recv() {
                Ok(collected) => {
                    self.snapshot = collected.snapshot;
                    self.sessions = collected.sessions;
                    self.attention_events = collected.attention_events;
                    self.apply_pending_approvals(collected.pending_approvals);
                    self.worktrees = collected.worktrees;
                    self.orphans = collected.orphans;
                    self.quotas = collected.quotas;
                    self.cache_waste = collected.cache_waste;
                    self.tool_trace = collected.tool_trace;
                    self.doctor = collected.doctor;
                    self.checkpoints = collected.checkpoints;
                    self.refresh_rx = None;
                    self.fast_refresh_rx = None;
                    self.refreshing = false;
                    let was_manual = self.refresh_is_manual;
                    self.refresh_is_manual = false;
                    let now = Instant::now();
                    self.last_refresh = now;
                    self.last_slow_refresh = now;
                    self.last_updated_local = Local::now().format("%H:%M:%S").to_string();
                    self.clamp_selections();
                    if was_manual {
                        self.toast = format!("Updated {}", self.last_updated_local);
                    }
                    changed = true;
                    if self.pending_refresh_dirty {
                        self.trigger_async_refresh(true, false);
                    }
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.refresh_rx = None;
                    self.fast_refresh_rx = None;
                    self.refreshing = false;
                    self.toast = "Refresh interrupted.".into();
                    changed = true;
                    if self.pending_refresh_dirty {
                        self.trigger_async_refresh(true, false);
                    }
                }
            }
        }
        if let Some(ref rx) = self.fast_refresh_rx {
            match rx.try_recv() {
                Ok(fast) => {
                    self.sessions = fast.sessions;
                    self.attention_events = fast.attention_events;
                    self.apply_pending_approvals(fast.pending_approvals);
                    self.orphans = fast.orphans;
                    self.tool_trace = fast.tool_trace;
                    self.checkpoints = fast.checkpoints;
                    if let Some(ports) = fast.ports {
                        self.snapshot.dev_port_count = ports.iter().filter(|p| p.is_dev).count();
                        let mut seen_pids = std::collections::HashSet::new();
                        self.snapshot.total_dev_memory_bytes = ports
                            .iter()
                            .filter(|p| p.is_dev && seen_pids.insert(p.pid))
                            .fold(0u64, |acc, p| acc.saturating_add(p.memory_bytes));
                        self.snapshot.ports = ports;
                    }
                    self.fast_refresh_rx = None;
                    self.last_refresh = Instant::now();
                    self.last_updated_local = Local::now().format("%H:%M:%S").to_string();
                    self.clamp_selections();
                    changed = true;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.fast_refresh_rx = None;
                    changed = true;
                }
            }
        }
        changed
    }

    pub(super) fn poll_approvals_async(&mut self) -> bool {
        let mut changed = false;
        if let Some(ref rx) = self.approval_poll_rx {
            match rx.try_recv() {
                Ok(next) => {
                    if self.apply_pending_approvals(next) {
                        changed = true;
                    }
                    self.approval_poll_rx = None;
                    self.last_approval_poll = Instant::now();
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.approval_poll_rx = None;
                    self.last_approval_poll = Instant::now();
                }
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

    pub(super) fn poll_approval_resolve_rx(&mut self) -> bool {
        let mut changed = false;
        while let Ok((req_id, succeeded, msg)) = self.approval_resolve_rx.try_recv() {
            self.toast = msg;
            if !succeeded {
                self.recently_resolved_approvals.remove(&req_id);
                if let Some(past) = Instant::now().checked_sub(APPROVAL_POLL_INTERVAL) {
                    self.last_approval_poll = past;
                }
            }
            changed = true;
        }
        changed
    }

    fn invalidate_inflight_refreshes(&mut self) {
        self.fast_refresh_rx = None;
        if self.refreshing {
            self.pending_refresh_dirty = true;
        }
    }

    pub(super) fn spawn_kill_target(&mut self, target: KillTarget) {
        if let Some(active) = self.kill_in_flight {
            self.toast = format!("Stop operation already in progress for PID {active}.");
            return;
        }
        let pid = match &target {
            KillTarget::Port(p) => p.pid,
            KillTarget::Session { pid, .. } => *pid,
        };
        self.kill_in_flight = Some(pid);
        self.toast = match &target {
            KillTarget::Port(p) => format!("Releasing port :{} (PID {})...", p.port, p.pid),
            KillTarget::Session { pid, agent_name, .. } => {
                format!("Stopping PID {pid} ({agent_name})...")
            }
        };
        if let Err(err) = spawn_guarded_worker(
            self.kill_action_tx.clone(),
            || Err("kill worker panicked".into()),
            move || match target {
                KillTarget::Port(p) => cage_core::ports::kill_port(p.port, false, false)
                    .map(|r| r.message)
                    .map_err(|e| e.to_string()),
                KillTarget::Session {
                    pid, start_time, ..
                } => cage_core::sessions::terminate_live_session_checked(
                    pid, start_time, false, false,
                )
                .map_err(|e| e.to_string()),
            },
        ) {
            self.kill_in_flight = None;
            self.toast = format!("Kill worker spawn failed: {err}");
        }
    }

    pub(super) fn poll_kill_action_rx(&mut self) -> bool {
        let mut changed = false;
        while let Ok(res) = self.kill_action_rx.try_recv() {
            self.kill_in_flight = None;
            match res {
                Ok(msg) => {
                    self.toast = msg;
                    self.trigger_async_refresh(true, false);
                }
                Err(err) => {
                    self.toast = format!("Kill aborted: {err}");
                }
            }
            changed = true;
        }
        changed
    }

    pub(super) fn poll_ckpt_action_rx(&mut self) -> bool {
        let mut changed = false;
        while let Ok(res) = self.ckpt_action_rx.try_recv() {
            match res {
                CheckpointActionResult::Created { toast, checkpoints } => {
                    self.checkpoint_creating = false;
                    self.toast = toast;
                    if let Some(list) = checkpoints {
                        self.invalidate_inflight_refreshes();
                        self.checkpoints = list;
                        self.clamp_selections();
                    }
                }
                CheckpointActionResult::Diff {
                    request_seq,
                    checkpoint_id,
                    result,
                } => {
                    if let Some(ref mut modal) = self.checkpoint_diff_modal {
                        if modal.request_seq == request_seq && modal.checkpoint_id == checkpoint_id
                        {
                            modal.loading = false;
                            modal.scroll = 0;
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
                    self.checkpoint_mutating = false;
                    self.toast = toast;
                    if trigger_refresh {
                        self.trigger_async_refresh(true, false);
                    }
                }
                CheckpointActionResult::Pruned { toast, checkpoints } => {
                    self.checkpoint_mutating = false;
                    self.toast = toast;
                    if let Some(list) = checkpoints {
                        self.invalidate_inflight_refreshes();
                        self.checkpoints = list;
                        self.clamp_selections();
                    }
                }
            }
            changed = true;
        }
        changed
    }

    pub(super) fn trigger_attention_ack(&mut self, event_id: String) {
        if self.ack_in_flight.is_some() {
            self.toast = "Attention acknowledgement already in progress.".into();
            return;
        }
        self.invalidate_inflight_refreshes();
        self.ack_in_flight = Some(event_id.clone());
        let tx = self.attention_ack_tx.clone();
        self.toast = format!("Acknowledging attention event {event_id}...");
        let spawn_id = event_id.clone();
        if let Err(err) = std::thread::Builder::new().spawn(move || {
            let panic_id = spawn_id.clone();
            let guard = ChannelPanicGuard::new(tx, move || {
                (panic_id, Err("attention ack worker panicked".into()), None)
            });
            let res = cage_core::attention::acknowledge_attention_event(&spawn_id)
                .map_err(|e| e.to_string());
            let refreshed = if matches!(res, Ok(true)) {
                Some(cage_core::attention::read_attention_events(50))
            } else {
                None
            };
            guard.finish((spawn_id, res, refreshed));
        }) {
            self.ack_in_flight = None;
            self.toast = format!("Ack worker spawn failed: {err}");
        }
    }

    pub(super) fn poll_attention_ack_rx(&mut self) -> bool {
        let mut changed = false;
        while let Ok((event_id, res, refreshed)) = self.attention_ack_rx.try_recv() {
            if self.ack_in_flight.as_deref() == Some(event_id.as_str()) {
                self.ack_in_flight = None;
            }
            match res {
                Ok(true) => {
                    self.invalidate_inflight_refreshes();
                    if let Some(events) = refreshed {
                        self.attention_events = events;
                    }
                    self.toast = format!("Acknowledged attention event {event_id}");
                }
                Ok(false) => {
                    self.toast = format!("Attention event {event_id} not found.");
                }
                Err(err) => {
                    self.toast = format!("Ack failed: {err}");
                }
            }
            changed = true;
        }
        changed
    }

    pub(super) fn resolve_top_approval(&mut self, decision: ApprovalDecision) {
        let Some(top_id) = self.pending_approvals.first().map(|r| r.request_id.clone()) else {
            return;
        };
        self.resolve_approval_by_id(&top_id, decision);
    }

    pub(super) fn resolve_approval_by_id(&mut self, request_id: &str, decision: ApprovalDecision) {
        let Some(pos) = self
            .pending_approvals
            .iter()
            .position(|r| r.request_id == request_id)
        else {
            self.toast = "Approval request expired or already resolved.".into();
            return;
        };
        let req = self.pending_approvals.remove(pos);
        self.recently_resolved_approvals
            .insert(req.request_id.clone(), Instant::now());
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
        let panic_id = req_id.clone();
        if let Err(err) = spawn_guarded_worker(
            self.approval_resolve_tx.clone(),
            move || (panic_id, false, "Approval worker panicked".into()),
            move || {
                let reason = match decision {
                    ApprovalDecision::Allow => None,
                    ApprovalDecision::Deny | ApprovalDecision::Timeout => {
                        Some("Denied from cage tui")
                    }
                };
                let (succeeded, msg) = match send_approval_resolution(&req_id, decision, reason) {
                    Ok(true) => (
                        true,
                        match decision {
                            ApprovalDecision::Allow => format!("Allowed {tool_name} · {agent}"),
                            ApprovalDecision::Deny | ApprovalDecision::Timeout => {
                                format!("Denied {tool_name} · {agent}")
                            }
                        },
                    ),
                    Ok(false) => (true, format!("Approval {req_id} already resolved or expired.")),
                    Err(err) => (false, format!("Approval resolution failed: {err}")),
                };
                (req_id, succeeded, msg)
            },
        ) {
            self.recently_resolved_approvals.remove(&req.request_id);
            self.pending_approvals
                .insert(pos.min(self.pending_approvals.len()), req);
            self.toast = format!("Approval worker spawn failed: {err}");
        }
    }

    pub(super) fn spawn_create_checkpoint(&mut self) {
        if self.checkpoint_creating || self.checkpoint_mutating {
            self.toast = "Checkpoint operation already in progress.".into();
            return;
        }
        let Some(ref cwd) = self.cwd else {
            self.toast = "No Git workspace in current directory.".into();
            return;
        };
        let dir = cwd.display().to_string();
        self.checkpoint_creating = true;
        self.invalidate_inflight_refreshes();
        self.toast = "Creating shadow checkpoint...".into();
        if let Err(err) = spawn_guarded_worker(
            self.ckpt_action_tx.clone(),
            || CheckpointActionResult::Created {
                toast: "Create checkpoint worker panicked".into(),
                checkpoints: None,
            },
            move || match create_checkpoint(&dir, Some("tui-manual"), Some("tui"), true) {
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
            },
        ) {
            self.checkpoint_creating = false;
            self.toast = format!("Create checkpoint worker spawn failed: {err}");
        }
    }

    pub(super) fn spawn_diff_checkpoint(&mut self) {
        let (Some(ref cwd), Some(idx)) = (&self.cwd, self.checkpoint_table.selected()) else {
            return;
        };
        let Some(ckpt) = self.filtered_checkpoints().get(idx).cloned() else {
            return;
        };
        let ckpt_id = ckpt.id.clone();
        let dir = cwd.display().to_string();
        self.ckpt_diff_seq = self.ckpt_diff_seq.wrapping_add(1);
        let req_seq = self.ckpt_diff_seq;
        self.checkpoint_diff_modal = Some(CheckpointDiffModalState {
            request_seq: req_seq,
            checkpoint_id: ckpt_id.clone(),
            report: None,
            error: None,
            loading: true,
            scroll: 0,
        });
        let id_for_thread = ckpt_id.clone();
        let panic_id = ckpt_id;
        if let Err(err) = spawn_guarded_worker(
            self.ckpt_action_tx.clone(),
            move || CheckpointActionResult::Diff {
                request_seq: req_seq,
                checkpoint_id: panic_id,
                result: Err("Checkpoint diff worker panicked".into()),
            },
            move || {
                let result = diff_checkpoint(&dir, &id_for_thread).map_err(|e| e.to_string());
                CheckpointActionResult::Diff {
                    request_seq: req_seq,
                    checkpoint_id: id_for_thread,
                    result,
                }
            },
        ) {
            if let Some(ref mut modal) = self.checkpoint_diff_modal {
                modal.loading = false;
                modal.error = Some(format!("Diff worker spawn failed: {err}"));
            }
            self.toast = format!("Checkpoint diff worker spawn failed: {err}");
        }
    }

    pub(super) fn spawn_restore_checkpoint(&mut self, ckpt: CheckpointItem) {
        if self.checkpoint_mutating || self.checkpoint_creating {
            self.toast = "Checkpoint operation already in progress.".into();
            return;
        }
        let Some(ref cwd) = self.cwd else {
            self.toast = "No repository directory available.".into();
            return;
        };
        let dir = cwd.display().to_string();
        self.checkpoint_mutating = true;
        self.invalidate_inflight_refreshes();
        self.toast = format!("Restoring checkpoint {}...", ckpt.id);
        if let Err(err) = spawn_guarded_worker(
            self.ckpt_action_tx.clone(),
            || CheckpointActionResult::Restored {
                toast: "Restore checkpoint worker panicked".into(),
                trigger_refresh: false,
            },
            move || match restore_checkpoint(&dir, &ckpt.id, &[], false) {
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
            },
        ) {
            self.checkpoint_mutating = false;
            self.toast = format!("Restore worker spawn failed: {err}");
        }
    }

    pub(super) fn spawn_prune_checkpoints(&mut self, keep: usize) {
        if self.checkpoint_mutating || self.checkpoint_creating {
            self.toast = "Checkpoint operation already in progress.".into();
            return;
        }
        let Some(ref cwd) = self.cwd else {
            self.toast = "No repository directory available.".into();
            return;
        };
        let dir = cwd.display().to_string();
        self.checkpoint_mutating = true;
        self.invalidate_inflight_refreshes();
        self.toast = format!("Pruning checkpoints keeping newest {keep}...");
        if let Err(err) = spawn_guarded_worker(
            self.ckpt_action_tx.clone(),
            || CheckpointActionResult::Pruned {
                toast: "Prune checkpoints worker panicked".into(),
                checkpoints: None,
            },
            move || match prune_checkpoints(&dir, keep, false) {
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
            },
        ) {
            self.checkpoint_mutating = false;
            self.toast = format!("Prune worker spawn failed: {err}");
        }
    }

    pub(super) fn open_selected_worktree_diff(&mut self) {
        if let Some(idx) = self.worktree_table.selected() {
            let items = self.worktree_items();
            if let Some((_, wt)) = items.get(idx) {
                let wt_path = wt.path.clone();
                let (tx, rx) = std::sync::mpsc::channel();
                let spawn_path = wt_path.clone();
                let panic_path = wt_path.clone();
                if let Err(err) = spawn_guarded_worker(
                    tx,
                    move || (panic_path, Err("Worktree diff worker panicked".into())),
                    move || {
                        let res = inspect_worktree_diff(&spawn_path, None, true)
                            .map_err(|e| e.to_string());
                        (spawn_path, res)
                    },
                ) {
                    self.toast = format!("Diff worker spawn failed: {err}");
                    return;
                }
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

    pub(super) fn matches_filter(&self, haystack: &str) -> bool {
        let q = self.filter_query.trim();
        if q.is_empty() {
            return true;
        }
        haystack
            .to_ascii_lowercase()
            .contains(&q.to_ascii_lowercase())
    }

    pub(super) fn filtered_sessions(&self) -> Vec<&LiveAgentSession> {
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

    pub(super) fn visible_ports(&self) -> Vec<&PortEntry> {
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

    pub(super) fn worktree_items(&self) -> Vec<(&str, &WorktreeItem)> {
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

    pub(super) fn filtered_guard_events(&self) -> Vec<&cage_core::guard::GuardEvent> {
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

    pub(super) fn filtered_trace_events(&self) -> Vec<&cage_core::trace::ToolTraceEvent> {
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

    pub(super) fn filtered_checkpoints(&self) -> Vec<&CheckpointItem> {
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

    pub(super) fn clamp_selections(&mut self) {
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

    pub(super) fn move_selection(&mut self, delta: isize) {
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

    pub(super) fn jump_selection(&mut self, to_end: bool) {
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

    pub(super) fn context_keybar(&self) -> &'static str {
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

pub(super) fn clamp_table_state(state: &mut TableState, len: usize) {
    if len == 0 {
        state.select(None);
    } else {
        let cur = state.selected().unwrap_or(0).min(len - 1);
        state.select(Some(cur));
    }
}

pub(super) fn move_table_state(state: &mut TableState, len: usize, delta: isize) {
    if len == 0 {
        state.select(None);
        return;
    }
    let cur = state.selected().unwrap_or(0) as isize;
    let next = (cur + delta).rem_euclid(len as isize) as usize;
    state.select(Some(next));
}

