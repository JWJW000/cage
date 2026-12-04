mod license;

use cage_core::agents::{
    build_agent_uninstall_plan, discover_local_agents, uninstall_agent as core_uninstall_agent,
    AgentUninstallPlan, AgentUninstallResult, DetectedAgent,
};
use cage_core::approval::{
    bind_approval_listener_at, constant_time_eq, default_approval_admin_socket_path,
    default_approval_admin_token_path, default_approval_socket_path, generate_admin_token,
    verify_peer_uid, write_approval_admin_token, ApprovalDecision, ApprovalDecisionMessage,
    ApprovalListResponse, ApprovalWireMessage, PendingApprovalRequest,
};
use cage_core::attention::{
    acknowledge_attention_event as core_acknowledge_attention_event, attention_events_path,
    clear_attention_events as core_clear_attention_events, count_unacknowledged_attention_events,
    focus_attention_target as core_focus_attention_target, list_attention_events,
    read_attention_events, AttentionEvent, AttentionKind,
};
use cage_core::audit::{
    docker_container_action, docker_prune_stopped, fix_audit_finding, fix_file_permissions,
    fix_gitignore_env, run_audit_multi, AuditReport,
};
use cage_core::checkpoint::{
    create_checkpoint as core_create_checkpoint, diff_checkpoint as core_diff_checkpoint,
    list_checkpoints as core_list_checkpoints, prune_checkpoints as core_prune_checkpoints,
    restore_checkpoint as core_restore_checkpoint, CheckpointCreateResult, CheckpointDiffResult,
    CheckpointItem, CheckpointPruneResult, CheckpointRestoreResult,
};
use cage_core::cleaner::{clean_caches, scan_caches, CleanResult, CleanerReport};
use cage_core::config::{
    delete_launch_preset as core_delete_launch_preset,
    delete_model_pricing_override as core_delete_model_pricing_override, load_config, save_config,
    upsert_launch_preset as core_upsert_launch_preset,
    upsert_model_pricing_override as core_upsert_model_pricing_override,
    write_runtime_policy_snapshot, CageConfig, LaunchPreset, LlmProviderConfig,
    ModelPricingOverride,
};
use cage_core::cost::{
    analyze_cache_waste, analyze_cost_windows, analyze_costs, default_cache_rates_for_pattern,
    export_cost_csv, export_cost_json, ActiveBlock5h, CacheWasteReport, CostReport,
};
use cage_core::diet::{
    analyze_context_diet_for_agent as core_analyze_context_diet_for_agent,
    apply_claudeignore_diet as core_apply_claudeignore_diet, ClaudeIgnoreApplyResult,
    ContextDietReport,
};
use cage_core::doctor::DoctorReport;
use cage_core::guard::{
    add_custom_rule, claude_hook_status, count_guard_events, delete_custom_rule, evaluate_command,
    guard_events_path, install_agent_hook, install_cage_cli_to_path as core_install_cage_cli_to_path,
    install_claude_hook, list_agent_hooks, list_guard_rules, read_guard_events,
    redact_secrets_in_text, resolve_cage_cli_bin, set_rule_mode, uninstall_agent_hook,
    uninstall_claude_hook, AgentHookInfo, GuardEvent, GuardRuleInfo, GuardVerdict,
    HookInstallResult, HookStatus,
};
use cage_core::llm::{
    builtin_presets, discover_local_sources, fetch_provider_models, import_local_sources,
    test_provider_model, LlmFetchModelsResult, LlmPresetDef, LlmTestResult, LocalImportPick,
    LocalImportResult, LocalImportSource,
};
use cage_core::mcp::{
    enable_claude_tool_search, get_cage_mcp_status as core_get_cage_mcp_status, get_mcp_overview,
    list_mcp_servers, register_cage_mcp_multi, sync_mcp_servers, toggle_mcp_server,
    uninstall_mcp_server, uninstall_skill_or_rule, CageMcpStatusOverview, ManagedMcpServer,
    McpActionResult, McpOverview, McpSyncResult, McpUninstallResult, SkillUninstallResult,
};
use cage_core::mcp_security::{
    default_pin_store_path, pin_mcp_server_with_options, probe_all_mcp_servers_with_options,
    unpin_mcp_server_with_options as core_unpin_mcp_server_with_options, McpPinRecord,
    McpSecurityReport,
};
use cage_core::memory::{
    distill_project_memory_with_llm, export_project_graph_report as core_export_project_graph_report,
    get_memory_overview, inspect_project_memory, inspect_project_memory_fresh,
    invalidate_memory_cache, test_llm_connection, toggle_dismiss_memory_fact,
    toggle_pin_memory_fact, GraphReportExportResult, MemoryLineEditResult, MemoryOverview,
    ProjectMemoryDetail,
};
use cage_core::memory_distill::{
    approve_memory_candidate as core_approve_memory_candidate,
    dismiss_memory_candidate as core_dismiss_memory_candidate,
    harvest_session_memory_candidates, CandidateApproveResult, CandidateHarvestResult,
};
use cage_core::memory_fix::{
    analyze_memory_fact_with_llm, batch_apply_memory_fixes, draft_memory_rewrite_with_llm,
    find_cross_file_occurrences, promote_memory_to_doc, remove_memory_line_checked,
    replace_memory_line_checked, resolve_memory_conflict, undo_memory_edit_checked, BatchFixItem,
    CrossFileSyncCandidate, CrossFileSyncItem, MemoryFactAnalysis, MemoryMutationResult,
    MemoryRewriteDraft,
};
use cage_core::memory_graph::{
    analyze_git_diff_impact_with_options, trace_code_impact, GitDiffImpactReport, ImpactReport,
};
use cage_core::memory_qa::{query_project_memory as core_query_project_memory, MemoryQueryAnswer};
use cage_core::git_gate::{
    run_pre_commit_gate as core_run_pre_commit_gate, scan_git_diff_secrets as core_scan_git_diff_secrets,
    PreCommitGateReport, StagedSecretsReport,
};
use cage_core::mcp_gateway::{
    get_mcp_gateway_clients_status as core_get_mcp_gateway_clients_status,
    get_mcp_gateway_status as core_get_mcp_gateway_status,
    refresh_gateway_catalog as core_refresh_gateway_catalog,
    register_gateway_multi as core_register_gateway_multi, McpGatewayStatus,
};
use cage_core::memory_sync::{
    apply_canonical_rule_sync, get_memory_git_hook_status as core_get_memory_git_hook_status,
    get_pre_commit_git_hook_status as core_get_pre_commit_git_hook_status,
    install_memory_git_hook as core_install_memory_git_hook,
    install_pre_commit_git_hook as core_install_pre_commit_git_hook, preview_canonical_rule_sync,
    uninstall_memory_git_hook as core_uninstall_memory_git_hook,
    uninstall_pre_commit_git_hook as core_uninstall_pre_commit_git_hook, MemoryGitHookResult,
    MemoryGitHookStatus, RuleSyncPlan,
};
use cage_core::transcripts::{
    export_session_transcript as core_export_session_transcript,
    replay_session_transcript as core_replay_session_transcript,
    search_session_transcripts as core_search_session_transcripts, SessionExportResult,
    SessionReplayReport, SessionSearchReport,
};
use cage_core::worktrees::{
    commit_worktree as core_commit_worktree, create_agent_worktree as core_create_agent_worktree,
    discard_worktree_changes as core_discard_worktree_changes,
    inspect_worktree_diff as core_inspect_worktree_diff, prune_worktree as core_prune_worktree,
    scan_worktrees as core_scan_worktrees, WorktreeCommitResult, WorktreeCreateOptions,
    WorktreeCreateResult, WorktreeDiffReport, WorktreeDiscardResult, WorktreePruneResult,
    WorktreeRadarReport,
};
use cage_core::orphans::{
    cleanup_orphan_processes as core_cleanup_orphan_processes,
    scan_orphan_processes_cached as core_scan_orphan_processes_cached, OrphanCleanupResult,
    OrphanProcess,
};
use cage_core::policy::{
    init_repo_policy as core_init_repo_policy, inspect_repo_policy as core_inspect_repo_policy,
    revoke_repo_policy as core_revoke_repo_policy, trust_repo_policy as core_trust_repo_policy,
    write_repo_policy_spec as core_write_repo_policy_spec, RepoPolicyReport, RepoPolicySpec,
};
use cage_core::ports::{kill_port, scan_ports_cached, KillResult, PortEntry};
use cage_core::quota::{collect_subscription_quotas_cached, SubscriptionQuota};
use cage_core::report::{generate_weekly_report, WeeklyReportResult};
use cage_core::sandbox::{
    preview_sandbox_profile_with_options, SandboxEnvPolicy, SandboxProfileKind,
    SandboxProfilePreview,
};
use cage_core::sessions::{
    build_resume_command as core_build_resume_command, focus_live_session as core_focus_live_session,
    generate_session_handoff as core_generate_session_handoff, scan_live_sessions_cached,
    terminate_live_session as core_terminate_live_session, LiveSessionsReport, ResumePlan,
    SessionHandoffReport,
};
use cage_core::trace::{
    default_trace_path, detect_loop_alerts, read_tool_traces_at,
    summarize_tool_traces as core_summarize_tool_traces, LoopAlert, ToolTraceReport,
};
use cage_core::skills_guard::{
    audit_repo_trust as core_audit_repo_trust, scan_skills_security as core_scan_skills_security,
    scrub_repo_local_settings as core_scrub_repo_local_settings,
    sync_skill_to_agents as core_sync_skill_to_agents, RepoTrustReport, ScrubLocalSettingsResult,
    SkillSyncResult, SkillsSecurityReport,
};
use cage_core::system::{
    autostart_status, detect_installed_apps, launch_command_in_terminal, list_available_terminals,
    open_dir_in_app, safe_kill_managed_pid, send_macos_notification_with_sound, set_autostart,
    InstalledApp, TerminalLaunchResult,
};
use cage_core::updater::{
    check_for_updates, install_latest_update, spawn_relaunch_helper, AppUpdateInfo,
    AppUpdateInstallResult,
};
use cage_core::{
    collect_status, collect_status_fresh, collect_tray_summary, StatusSnapshot, TraySummary,
};
use chrono::Utc;
use license::LicenseState;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime};
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, Monitor, PhysicalPosition, WindowEvent};

const TRAY_ID: &str = "cage-tray";
const POPOVER_BLUR_DEBOUNCE: Duration = Duration::from_millis(250);
static LAST_GUARD_EVENT_COUNT: AtomicUsize = AtomicUsize::new(0);
static LAST_AUDIT_HIGH_ALERT: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static LAST_BUDGET_ALERT_KEY: OnceLock<Mutex<String>> = OnceLock::new();
static LAST_STALLED_NOTIFIED: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
static LAST_SESSION_COST_NOTIFIED: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
static LAST_UNACKED_ATTENTION: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
static LAST_STALLED_COUNT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
static LAST_POPOVER_BLUR: OnceLock<Mutex<Option<Instant>>> = OnceLock::new();
static APPROVAL_LISTENER_ONLINE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static APPROVAL_ADMIN_LISTENER_ONLINE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static ACTIVE_APPROVAL_WORKERS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
const MAX_APPROVAL_WORKERS: usize = 64;
static APPROVAL_LISTENER_ERROR: OnceLock<Mutex<Option<String>>> = OnceLock::new();

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalBridgeHealth {
    pub online: bool,
    pub socket_path: Option<String>,
    pub last_error: Option<String>,
}

fn remove_if_unix_socket(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        if let Ok(meta) = fs::symlink_metadata(path) {
            if !meta.file_type().is_symlink() && meta.file_type().is_socket() {
                let _ = fs::remove_file(path);
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn cleanup_approval_socket_on_exit() {
    if APPROVAL_LISTENER_ONLINE.swap(false, Ordering::SeqCst) {
        if let Some(p) = default_approval_socket_path() {
            remove_if_unix_socket(&p);
        }
    }
    if APPROVAL_ADMIN_LISTENER_ONLINE.swap(false, Ordering::SeqCst) {
        if let Some(p) = default_approval_admin_socket_path() {
            remove_if_unix_socket(&p);
        }
        if let Some(tok_path) = default_approval_admin_token_path() {
            if let Ok(meta) = fs::symlink_metadata(&tok_path) {
                if !meta.file_type().is_symlink() && meta.is_file() {
                    let _ = fs::remove_file(&tok_path);
                }
            }
        }
    }
}

fn format_money_for_cfg(cfg: &CageConfig, usd: f64) -> String {
    let amount = cfg.effective_amount(usd);
    let sym = if cfg.currency.eq_ignore_ascii_case("CNY") {
        "¥"
    } else {
        "$"
    };
    if amount >= 0.01 {
        format!("{sym}{amount:.2}")
    } else if amount > 0.0 {
        format!("{sym}{amount:.3}")
    } else {
        format!("{sym}0")
    }
}

fn format_tray_title_parts(
    cfg: &CageConfig,
    today_cost_usd: f64,
    dev_port_count: usize,
    alert: bool,
) -> String {
    let cost_str = format_money_for_cfg(cfg, today_cost_usd);
    let unacked = LAST_UNACKED_ATTENTION.load(Ordering::Relaxed);
    let stalled = LAST_STALLED_COUNT.load(Ordering::Relaxed);
    if unacked > 0 {
        format!(" {cost_str} · ⏳{unacked}")
    } else if stalled > 0 {
        format!(" {cost_str} · ⚠{stalled}")
    } else {
        let suffix = if alert { " !" } else { "" };
        format!(" {cost_str} · {dev_port_count}p{suffix}")
    }
}

fn update_tray_from_snapshot(app: &AppHandle, snap: &StatusSnapshot) {
    let has_high = snap.audit.findings.iter().any(|f| {
        matches!(
            f.severity,
            cage_core::audit::Severity::Critical | cage_core::audit::Severity::High
        )
    });
    LAST_AUDIT_HIGH_ALERT.store(has_high, Ordering::Relaxed);
    let unacked = LAST_UNACKED_ATTENTION.load(Ordering::Relaxed);
    let title = format_tray_title_parts(
        &snap.config,
        snap.today_cost_usd,
        snap.dev_port_count,
        has_high || snap.active_block_5h.status == "exceeds" || unacked > 0,
    );
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let _ = tray.set_title(Some(title));
    }
}

fn update_tray_from_summary(app: &AppHandle, summary: &TraySummary) {
    let has_high = LAST_AUDIT_HIGH_ALERT.load(Ordering::Relaxed);
    LAST_UNACKED_ATTENTION.store(summary.unacked_attention_count, Ordering::Relaxed);
    let title = format_tray_title_parts(
        &summary.config,
        summary.today_cost_usd,
        summary.dev_port_count,
        has_high
            || summary.active_block_status == "exceeds"
            || summary.unacked_attention_count > 0,
    );
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let _ = tray.set_title(Some(title));
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrayPopoverState {
    pub today_cost_usd: f64,
    pub active_block_5h: ActiveBlock5h,
    pub attention_events: Vec<AttentionEvent>,
    pub unacknowledged_attention_count: usize,
    pub dev_ports: Vec<PortEntry>,
    pub dev_port_count: usize,
    pub orphans: Vec<OrphanProcess>,
    pub orphan_count: usize,
    pub orphan_memory_kb: u64,
    #[serde(default)]
    pub live_sessions: Option<LiveSessionsReport>,
    #[serde(default)]
    pub pending_approvals: Vec<PendingApprovalRequest>,
    #[serde(default)]
    pub quotas: Vec<SubscriptionQuota>,
    #[serde(default)]
    pub loop_alerts: Vec<LoopAlert>,
    pub config: CageConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DashboardBundle {
    pub status: StatusSnapshot,
    pub license: LicenseState,
    pub attention_events: Vec<AttentionEvent>,
    pub pending_approvals: Vec<PendingApprovalRequest>,
    pub orphans: Vec<OrphanProcess>,
    pub live_sessions: LiveSessionsReport,
    pub quotas: Vec<SubscriptionQuota>,
    pub tool_trace: ToolTraceReport,
    pub doctor: DoctorReport,
    pub approval_bridge: ApprovalBridgeHealth,
}

fn should_send_notification(filter: &str, is_approval: bool) -> bool {
    match filter.trim().to_ascii_lowercase().as_str() {
        "off" | "mute" | "none" => false,
        "approvals" | "approval" => is_approval,
        _ => true,
    }
}

fn is_valid_approval_request_id(id: &str) -> bool {
    let trimmed = id.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 128
        && trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

#[derive(Debug, Clone, Serialize)]
struct ApprovalResolvedEvent {
    request_id: String,
    decision: ApprovalDecision,
    reason: Option<String>,
}

struct PendingApprovalEntry {
    request: PendingApprovalRequest,
    responder: mpsc::Sender<ApprovalDecisionMessage>,
}

struct ApprovalBroker {
    pending: Mutex<HashMap<String, PendingApprovalEntry>>,
}

impl ApprovalBroker {
    fn new() -> Self {
        Self {
            pending: Mutex::new(HashMap::new()),
        }
    }

    fn prune_expired_locked(map: &mut HashMap<String, PendingApprovalEntry>) {
        let now = Utc::now();
        let expired: Vec<String> = map
            .iter()
            .filter(|(_, entry)| entry.request.expires_at <= now)
            .map(|(k, _)| k.clone())
            .collect();
        for id in expired {
            if let Some(entry) = map.remove(&id) {
                let _ = entry.responder.send(ApprovalDecisionMessage {
                    request_id: id,
                    decision: ApprovalDecision::Timeout,
                    reason: Some("桌面端审批超时".into()),
                });
            }
        }
    }

    fn register(
        &self,
        mut req: PendingApprovalRequest,
    ) -> Result<(PendingApprovalRequest, mpsc::Receiver<ApprovalDecisionMessage>), String> {
        let clean_id = req.request_id.trim().to_string();
        if !is_valid_approval_request_id(&clean_id) {
            return Err("非法的审批 request_id".into());
        }
        if req.expires_at <= Utc::now() {
            return Err("审批请求已过期".into());
        }
        req.request_id = clean_id;
        req.agent = redact_secrets_in_text(&req.agent);
        req.project = redact_secrets_in_text(&req.project);
        req.cwd = req.cwd.map(|c| redact_secrets_in_text(&c));
        req.tool_name = redact_secrets_in_text(&req.tool_name);
        req.summary = redact_secrets_in_text(&req.summary);
        req.rule_verdict = req.rule_verdict.map(|v| redact_secrets_in_text(&v));

        let mut map = self
            .pending
            .lock()
            .map_err(|_| "审批状态锁已损坏".to_string())?;
        Self::prune_expired_locked(&mut map);
        if map.contains_key(&req.request_id) {
            return Err("重复的审批 request_id".into());
        }
        if map.len() >= 64 {
            return Err("待审批队列已满".into());
        }
        let (tx, rx) = mpsc::channel();
        map.insert(
            req.request_id.clone(),
            PendingApprovalEntry {
                request: req.clone(),
                responder: tx,
            },
        );
        Ok((req, rx))
    }

    fn list_pending(&self) -> Vec<PendingApprovalRequest> {
        let Ok(mut map) = self.pending.lock() else {
            return Vec::new();
        };
        Self::prune_expired_locked(&mut map);
        let mut out: Vec<PendingApprovalRequest> =
            map.values().map(|e| e.request.clone()).collect();
        out.sort_by_key(|a| a.created_at);
        out
    }

    fn resolve(
        &self,
        request_id: &str,
        decision: ApprovalDecision,
        reason: Option<String>,
    ) -> bool {
        let clean_id = request_id.trim();
        if !is_valid_approval_request_id(clean_id) {
            return false;
        }
        let entry = {
            let Ok(mut map) = self.pending.lock() else {
                return false;
            };
            Self::prune_expired_locked(&mut map);
            map.remove(clean_id)
        };
        let Some(entry) = entry else {
            return false;
        };
        entry
            .responder
            .send(ApprovalDecisionMessage {
                request_id: clean_id.to_string(),
                decision,
                reason: reason.map(|r| r.trim().to_string()).filter(|r| !r.is_empty()),
            })
            .is_ok()
    }

    fn remove_if_present(&self, request_id: &str) -> bool {
        let Ok(mut map) = self.pending.lock() else {
            return false;
        };
        map.remove(request_id.trim()).is_some()
    }
}

fn resolve_approval_stream_message(
    broker: &ApprovalBroker,
    request_id: &str,
    decision: ApprovalDecision,
    reason: Option<String>,
) -> (bool, Option<ApprovalResolvedEvent>) {
    let clean_id = request_id.trim().to_string();
    let ok = is_valid_approval_request_id(&clean_id)
        && broker.resolve(&clean_id, decision, reason.clone());
    let event = if ok {
        Some(ApprovalResolvedEvent {
            request_id: clean_id,
            decision,
            reason,
        })
    } else {
        None
    };
    (ok, event)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ApprovalSocketRole {
    /// Hook-facing `approval.sock`: strictly Request + telemetry relay only (NEVER List/Resolve).
    HookRequestOnly,
    /// Operator-facing `approval-admin.sock`: requires per-launch 256-bit bearer token for List/Resolve.
    OperatorAdmin,
}

struct ApprovalWorkerGuard;
impl Drop for ApprovalWorkerGuard {
    fn drop(&mut self) {
        ACTIVE_APPROVAL_WORKERS.fetch_sub(1, Ordering::SeqCst);
    }
}

fn handle_approval_stream(
    mut stream: UnixStream,
    broker: Arc<ApprovalBroker>,
    app: Option<AppHandle>,
    role: ApprovalSocketRole,
    admin_token: Option<Arc<String>>,
) {
    if verify_peer_uid(&stream).is_err() {
        return;
    }
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

    let mut line = String::new();
    let read_res = {
        let mut reader = BufReader::new(&stream).take(64 * 1024);
        reader.read_line(&mut line)
    };
    let Ok(n) = read_res else {
        return;
    };
    if n == 0 || line.trim().is_empty() {
        return;
    }

    let Ok(msg) = serde_json::from_str::<ApprovalWireMessage>(line.trim()) else {
        return;
    };

    match msg {
        ApprovalWireMessage::Request { payload } => {
            if role != ApprovalSocketRole::HookRequestOnly {
                let ack = serde_json::json!({ "ok": false, "error": "request not accepted on admin socket" });
                let _ = stream.write_all(format!("{ack}\n").as_bytes());
                let _ = stream.flush();
                return;
            }
            let wait_ms = (payload.expires_at - Utc::now())
                .num_milliseconds()
                .clamp(250, 125_000) as u64;
            let deadline = Instant::now() + Duration::from_millis(wait_ms);
            let Ok((sanitized_req, rx)) = broker.register(payload) else {
                return;
            };
            let req_id = sanitized_req.request_id.clone();

            if let Some(ref handle) = app {
                let _ = handle.emit("cage://approval-request", &sanitized_req);
                let cfg = load_config();
                if should_send_notification(&cfg.notify_filter, true) {
                    let title = format!("{} 请求权限审批", sanitized_req.agent);
                    let subtitle = sanitized_req.project.clone();
                    let body = format!("{} · {}", sanitized_req.tool_name, sanitized_req.summary);
                    let play_sound = cfg.notify_sound;
                    thread::spawn(move || {
                        let _ = send_macos_notification_with_sound(
                            &title,
                            &subtitle,
                            &body,
                            play_sound,
                        );
                    });
                }
            }

            let mut peer_closed = false;
            let _ = stream.set_nonblocking(true);
            let decision_msg = loop {
                let now = Instant::now();
                if now >= deadline {
                    broker.remove_if_present(&req_id);
                    if let Some(ref handle) = app {
                        let _ = handle.emit(
                            "cage://approval-resolved",
                            ApprovalResolvedEvent {
                                request_id: req_id.clone(),
                                decision: ApprovalDecision::Timeout,
                                reason: Some("桌面端审批超时".into()),
                            },
                        );
                    }
                    break ApprovalDecisionMessage {
                        request_id: req_id,
                        decision: ApprovalDecision::Timeout,
                        reason: Some("桌面端审批超时".into()),
                    };
                }
                let slice = (deadline - now).min(Duration::from_millis(200));
                match rx.recv_timeout(slice) {
                    Ok(m) => {
                        if m.decision == ApprovalDecision::Timeout {
                            if let Some(ref handle) = app {
                                let _ = handle.emit(
                                    "cage://approval-resolved",
                                    ApprovalResolvedEvent {
                                        request_id: m.request_id.clone(),
                                        decision: ApprovalDecision::Timeout,
                                        reason: m.reason.clone(),
                                    },
                                );
                            }
                        }
                        break m;
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        let mut probe = [0u8; 1];
                        match stream.read(&mut probe) {
                            Ok(0) => {
                                // CLI peer disconnected / cancelled before approval finished
                                peer_closed = true;
                                broker.remove_if_present(&req_id);
                                if let Some(ref handle) = app {
                                    let _ = handle.emit(
                                        "cage://approval-resolved",
                                        ApprovalResolvedEvent {
                                            request_id: req_id.clone(),
                                            decision: ApprovalDecision::Timeout,
                                            reason: Some("调用方已取消请求".into()),
                                        },
                                    );
                                }
                                break ApprovalDecisionMessage {
                                    request_id: req_id,
                                    decision: ApprovalDecision::Timeout,
                                    reason: Some("调用方已取消请求".into()),
                                };
                            }
                            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                            Err(_) => {
                                peer_closed = true;
                                broker.remove_if_present(&req_id);
                                break ApprovalDecisionMessage {
                                    request_id: req_id,
                                    decision: ApprovalDecision::Timeout,
                                    reason: Some("审批连接已断开".into()),
                                };
                            }
                            Ok(_) => {}
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        broker.remove_if_present(&req_id);
                        break ApprovalDecisionMessage {
                            request_id: req_id,
                            decision: ApprovalDecision::Timeout,
                            reason: Some("桌面端审批通道已关闭".into()),
                        };
                    }
                }
            };
            let _ = stream.set_nonblocking(false);

            if !peer_closed {
                if let Ok(resp_json) = serde_json::to_string(&decision_msg) {
                    let _ = stream.write_all(format!("{resp_json}\n").as_bytes());
                    let _ = stream.flush();
                }
            }
        }
        ApprovalWireMessage::Resolve {
            request_id,
            decision,
            reason,
            token,
        } => {
            let authorized = role == ApprovalSocketRole::OperatorAdmin
                && admin_token
                    .as_deref()
                    .zip(token.as_deref())
                    .is_some_and(|(expected, got)| constant_time_eq(expected, got));
            if !authorized {
                let ack = serde_json::json!({ "ok": false, "error": "unauthorized" });
                let _ = stream.write_all(format!("{ack}\n").as_bytes());
                let _ = stream.flush();
                return;
            }
            let (ok, resolved_ev) =
                resolve_approval_stream_message(&broker, &request_id, decision, reason);
            let ack = serde_json::json!({ "ok": ok });
            let _ = stream.write_all(format!("{ack}\n").as_bytes());
            let _ = stream.flush();
            if let Some(ev) = resolved_ev {
                if let Some(ref handle) = app {
                    let _ = handle.emit("cage://approval-resolved", ev);
                }
            }
        }
        ApprovalWireMessage::List { token } => {
            let authorized = role == ApprovalSocketRole::OperatorAdmin
                && admin_token
                    .as_deref()
                    .zip(token.as_deref())
                    .is_some_and(|(expected, got)| constant_time_eq(expected, got));
            if !authorized {
                let ack = serde_json::json!({ "ok": false, "error": "unauthorized" });
                let _ = stream.write_all(format!("{ack}\n").as_bytes());
                let _ = stream.flush();
                return;
            }
            let resp = ApprovalListResponse {
                pending: broker.list_pending(),
            };
            if let Ok(json_line) = serde_json::to_string(&resp) {
                let _ = stream.write_all(format!("{json_line}\n").as_bytes());
                let _ = stream.flush();
            }
        }
        ApprovalWireMessage::RecordGuardEvent { event } => {
            if role != ApprovalSocketRole::HookRequestOnly {
                return;
            }
            let ok = if let Ok(ev) = serde_json::from_value::<GuardEvent>(event) {
                cage_core::guard::append_guard_event(&ev).is_ok()
            } else {
                false
            };
            let ack = serde_json::json!({ "ok": ok });
            let _ = stream.write_all(format!("{ack}\n").as_bytes());
            let _ = stream.flush();
        }
        ApprovalWireMessage::RecordTraceEvent { event } => {
            if role != ApprovalSocketRole::HookRequestOnly {
                return;
            }
            let ok = if let Ok(mut ev) =
                serde_json::from_value::<cage_core::trace::ToolTraceEvent>(event)
            {
                // Never let untrusted hook/sandbox clients forge operator-only `reset` barriers
                // or future-dated timestamps to disable CAGE-LOOP-BREAK.
                if ev.status.trim().eq_ignore_ascii_case("reset") {
                    false
                } else {
                    let now = chrono::Utc::now();
                    if ev.timestamp > now + chrono::Duration::seconds(5) {
                        ev.timestamp = now;
                    }
                    cage_core::trace::append_tool_trace(&ev).is_ok()
                }
            } else {
                false
            };
            let ack = serde_json::json!({ "ok": ok });
            let _ = stream.write_all(format!("{ack}\n").as_bytes());
            let _ = stream.flush();
        }
    }
}

fn spawn_approval_listener_with_role_at(
    sock_path: PathBuf,
    broker: Arc<ApprovalBroker>,
    app: Option<AppHandle>,
    role: ApprovalSocketRole,
    admin_token: Option<Arc<String>>,
) -> cage_core::Result<thread::JoinHandle<()>> {
    let listener = bind_approval_listener_at(&sock_path)?;
    Ok(thread::spawn(move || {
        for incoming in listener.incoming() {
            match incoming {
                Ok(stream) => {
                    let prev = ACTIVE_APPROVAL_WORKERS.fetch_add(1, Ordering::SeqCst);
                    if prev >= MAX_APPROVAL_WORKERS {
                        ACTIVE_APPROVAL_WORKERS.fetch_sub(1, Ordering::SeqCst);
                        drop(stream);
                        continue;
                    }
                    let b = Arc::clone(&broker);
                    let h = app.clone();
                    let tok = admin_token.clone();
                    thread::spawn(move || {
                        let _guard = ApprovalWorkerGuard;
                        handle_approval_stream(stream, b, h, role, tok);
                    });
                }
                Err(_) => {
                    thread::sleep(Duration::from_millis(25));
                }
            }
        }
    }))
}

fn spawn_approval_listener_at(
    sock_path: PathBuf,
    broker: Arc<ApprovalBroker>,
    app: Option<AppHandle>,
) -> cage_core::Result<thread::JoinHandle<()>> {
    spawn_approval_listener_with_role_at(
        sock_path,
        broker,
        app,
        ApprovalSocketRole::HookRequestOnly,
        None,
    )
}

fn spawn_approval_admin_listener_at(
    sock_path: PathBuf,
    broker: Arc<ApprovalBroker>,
    app: Option<AppHandle>,
    admin_token: Arc<String>,
) -> cage_core::Result<thread::JoinHandle<()>> {
    spawn_approval_listener_with_role_at(
        sock_path,
        broker,
        app,
        ApprovalSocketRole::OperatorAdmin,
        Some(admin_token),
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CostExportResult {
    pub format: String,
    pub window: String,
    pub file_name: String,
    pub content: String,
    pub written_path: Option<String>,
    pub bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RectI32 {
    x: i32,
    y: i32,
    width: i32,
    height: i32,
}

fn record_popover_blur_at(now: Instant) {
    let lock = LAST_POPOVER_BLUR.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = lock.lock() {
        *guard = Some(now);
    }
}

fn record_popover_blur() {
    record_popover_blur_at(Instant::now());
}

fn last_popover_blur() -> Option<Instant> {
    LAST_POPOVER_BLUR
        .get_or_init(|| Mutex::new(None))
        .lock()
        .ok()
        .and_then(|g| *g)
}

fn should_open_popover_on_tray_click(
    is_visible: bool,
    last_blur: Option<Instant>,
    now: Instant,
    debounce: Duration,
) -> bool {
    !is_visible && last_blur.is_none_or(|t| now.saturating_duration_since(t) >= debounce)
}

#[allow(clippy::too_many_arguments)]
fn compute_popover_physical_position(
    tray_x: f64,
    tray_y: f64,
    tray_w: f64,
    tray_h: f64,
    click_x: f64,
    work_area: RectI32,
    win_w: i32,
    win_h: i32,
    scale: f64,
) -> (i32, i32) {
    let scale = scale.max(1.0);
    let gap = (6.0 * scale).round() as i32;
    let margin = (8.0 * scale).round() as i32;

    let anchor_x = if tray_w > 0.0 {
        tray_x + tray_w / 2.0
    } else {
        click_x
    };
    let raw_x = (anchor_x - (win_w as f64) / 2.0).round() as i32;
    let raw_y = if tray_h > 0.0 {
        (tray_y + tray_h).round() as i32 + gap
    } else {
        work_area.y + gap
    };

    let min_x = if work_area.width >= win_w + 2 * margin {
        work_area.x + margin
    } else {
        work_area.x
    };
    let max_x = (work_area.x + work_area.width - win_w - margin).max(min_x);
    let clamped_x = raw_x.clamp(min_x, max_x);

    let min_y = work_area.y;
    let max_y = (work_area.y + work_area.height - win_h - margin).max(min_y);
    let clamped_y = raw_y.clamp(min_y, max_y);

    (clamped_x, clamped_y)
}

fn find_monitor_for_physical_point(monitors: &[Monitor], px: f64, py: f64) -> Option<&Monitor> {
    monitors.iter().find(|m| {
        let pos = m.position();
        let size = m.size();
        let mx = pos.x as f64;
        let my = pos.y as f64;
        let mw = size.width as f64;
        let mh = size.height as f64;
        px >= mx && px < mx + mw && py >= my && py < my + mh
    })
}

fn show_main_window_impl(app: &AppHandle) {
    if let Some(pop) = app.get_webview_window("popover") {
        if pop.is_visible().unwrap_or(false) {
            let _ = pop.hide();
        }
    }
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}

fn toggle_popover_window(
    app: &AppHandle,
    click_pos: PhysicalPosition<f64>,
    tray_rect: tauri::Rect,
) {
    let Some(pop) = app.get_webview_window("popover") else {
        show_main_window_impl(app);
        return;
    };

    let is_visible = pop.is_visible().unwrap_or(false);
    if !should_open_popover_on_tray_click(
        is_visible,
        last_popover_blur(),
        Instant::now(),
        POPOVER_BLUR_DEBOUNCE,
    ) {
        if is_visible {
            let _ = pop.hide();
        }
        return;
    }

    let monitors = pop.available_monitors().unwrap_or_default();
    let monitor = find_monitor_for_physical_point(&monitors, click_pos.x, click_pos.y)
        .cloned()
        .or_else(|| pop.current_monitor().ok().flatten())
        .or_else(|| pop.primary_monitor().ok().flatten());

    if let Some(mon) = monitor {
        let scale = mon.scale_factor();
        let wa = mon.work_area();
        let work_area = RectI32 {
            x: wa.position.x,
            y: wa.position.y,
            width: wa.size.width as i32,
            height: wa.size.height as i32,
        };
        let outer = pop.outer_size().ok().filter(|s| s.width > 0 && s.height > 0);
        let fallback = tauri::LogicalSize::new(360.0, 480.0).to_physical::<u32>(scale);
        let win_w = outer.map(|s| s.width).unwrap_or(fallback.width) as i32;
        let win_h = outer.map(|s| s.height).unwrap_or(fallback.height) as i32;

        let t_pos = tray_rect.position.to_physical::<f64>(scale);
        let t_size = tray_rect.size.to_physical::<f64>(scale);
        let (x, y) = compute_popover_physical_position(
            t_pos.x,
            t_pos.y,
            t_size.width,
            t_size.height,
            click_pos.x,
            work_area,
            win_w,
            win_h,
            scale,
        );
        let _ = pop.set_position(PhysicalPosition::new(x, y));
    }

    let _ = pop.show();
    let _ = pop.set_focus();
    let _ = pop.emit("cage://popover-opened", ());
}

fn file_fingerprint(path: &Path) -> Option<(u64, Option<SystemTime>)> {
    let meta = fs::metadata(path).ok()?;
    Some((meta.len(), meta.modified().ok()))
}

fn guard_event_sig(ev: &GuardEvent) -> String {
    format!(
        "{}|{}|{}|{}",
        ev.timestamp.to_rfc3339(),
        ev.tool_name,
        ev.rule_id.as_deref().unwrap_or(""),
        ev.excerpt
    )
}

fn spawn_fast_event_watcher(app: AppHandle) {
    let mut seen_attention_ids: HashSet<String> = read_attention_events(0)
        .into_iter()
        .map(|e| e.id)
        .collect();
    LAST_GUARD_EVENT_COUNT.store(count_guard_events(), Ordering::Relaxed);
    let mut last_guard_sig: Option<String> =
        read_guard_events(1).into_iter().next().map(|e| guard_event_sig(&e));

    let attn_path = attention_events_path();
    let guard_path = guard_events_path();
    let trace_path = default_trace_path();
    let mut last_attn_fp = attn_path.as_deref().and_then(file_fingerprint);
    let mut last_guard_fp = guard_path.as_deref().and_then(file_fingerprint);
    let mut last_trace_fp = trace_path.as_deref().and_then(file_fingerprint);
    let mut last_loop_alert_sent: HashMap<String, Instant> = HashMap::new();

    thread::spawn(move || loop {
        thread::sleep(Duration::from_millis(120));

        let cur_attn_fp = attn_path.as_deref().and_then(file_fingerprint);
        if cur_attn_fp != last_attn_fp {
            last_attn_fp = cur_attn_fp;
            let events = read_attention_events(0);
            let unacked = events.iter().filter(|e| !e.acknowledged).count();
            LAST_UNACKED_ATTENTION.store(unacked, Ordering::Relaxed);
            let _ = app.emit("cage://attention-changed", unacked);
            let tray_app = app.clone();
            thread::spawn(move || {
                let summary = collect_tray_summary();
                update_tray_from_summary(&tray_app, &summary);
            });

            let mut new_unacked = Vec::new();
            for ev in events.iter().rev() {
                if seen_attention_ids.insert(ev.id.clone()) && !ev.acknowledged {
                    let _ = app.emit("cage://attention", ev);
                    new_unacked.push(ev.clone());
                }
            }

            if !new_unacked.is_empty() {
                let cfg = load_config();
                let start = new_unacked.len().saturating_sub(3);
                for ev in new_unacked.into_iter().skip(start) {
                    let is_approval = matches!(ev.event_type, AttentionKind::ApprovalWait);
                    if !should_send_notification(&cfg.notify_filter, is_approval) {
                        continue;
                    }
                    let title = match ev.event_type {
                        AttentionKind::ApprovalWait => format!("{} 等待审批", ev.agent),
                        AttentionKind::TaskCompleted => format!("{} 已完成任务", ev.agent),
                    };
                    let subtitle = ev.project;
                    let body = ev.message;
                    let play_sound = cfg.notify_sound;
                    thread::spawn(move || {
                        let _ = send_macos_notification_with_sound(
                            &title,
                            &subtitle,
                            &body,
                            play_sound,
                        );
                    });
                }
            }

            if seen_attention_ids.len() > 2000 {
                let current_ids: HashSet<String> = events.into_iter().map(|e| e.id).collect();
                seen_attention_ids = current_ids;
            }
        }

        let cur_guard_fp = guard_path.as_deref().and_then(file_fingerprint);
        if cur_guard_fp != last_guard_fp {
            last_guard_fp = cur_guard_fp;
            LAST_GUARD_EVENT_COUNT.store(count_guard_events(), Ordering::Relaxed);
            // Detect new events by latest event signature rather than line-count growth so 2000-line
            // rotation never silences real-time UI events or macOS notifications.
            if let Some(latest) = read_guard_events(1).into_iter().next() {
                let sig = guard_event_sig(&latest);
                if last_guard_sig.as_deref() != Some(sig.as_str()) {
                    last_guard_sig = Some(sig);
                    let _ = app.emit("cage://guard-event", &latest);
                    let cfg = load_config();
                    if cfg.notify_on_guard_block
                        && should_send_notification(&cfg.notify_filter, false)
                    {
                        let rule = latest.rule_id.unwrap_or_else(|| "CAGE".into());
                        let subtitle = format!("[{rule}] {}", latest.tool_name);
                        let body = latest.excerpt;
                        let play_sound = cfg.notify_sound;
                        thread::spawn(move || {
                            let _ = send_macos_notification_with_sound(
                                "Cage 已拦截高危 Agent 操作",
                                &subtitle,
                                &body,
                                play_sound,
                            );
                        });
                    }
                }
            }
        }

        let cur_trace_fp = trace_path.as_deref().and_then(file_fingerprint);
        if cur_trace_fp != last_trace_fp {
            last_trace_fp = cur_trace_fp;
            if let Some(ref tp) = trace_path {
                let recent = read_tool_traces_at(tp, 48);
                let alerts = detect_loop_alerts(&recent, 300);
                let _ = app.emit("cage://trace-updated", alerts.len());
                if !alerts.is_empty() {
                    let now = Instant::now();
                    let dedup_window = Duration::from_secs(300);
                    let cfg = load_config();
                    for alert in alerts.into_iter().take(2) {
                        let key = format!("{}|{}|{}", alert.kind, alert.server, alert.tool);
                        let should_emit = last_loop_alert_sent
                            .get(&key)
                            .is_none_or(|prev| now.saturating_duration_since(*prev) >= dedup_window);
                        if should_emit {
                            last_loop_alert_sent.insert(key, now);
                            let _ = app.emit("cage://loop-alert", &alert);
                            if should_send_notification(&cfg.notify_filter, true) {
                                let subtitle = format!("{} · {}", alert.server, alert.tool);
                                let body = alert.detail.clone();
                                let play_sound = cfg.notify_sound;
                                thread::spawn(move || {
                                    let _ = send_macos_notification_with_sound(
                                        "Cage 检测到 Agent 异常循环",
                                        &subtitle,
                                        &body,
                                        play_sound,
                                    );
                                });
                            }
                        }
                    }
                    if last_loop_alert_sent.len() > 64 {
                        last_loop_alert_sent
                            .retain(|_, ts| now.saturating_duration_since(*ts) < dedup_window);
                    }
                }
            }
        }
    });
}

fn parse_cost_window(window: &str) -> Result<Option<u32>, String> {
    match window.trim().to_ascii_lowercase().as_str() {
        "today" | "1d" => Ok(Some(1)),
        "7d" => Ok(Some(7)),
        "30d" => Ok(Some(30)),
        "all" => Ok(None),
        other => Err(format!("不支持的统计周期: {other}")),
    }
}

fn build_cost_export_from_report(
    report: &CostReport,
    window: &str,
    format: &str,
) -> Result<CostExportResult, String> {
    let norm_fmt = format.trim().to_ascii_lowercase();
    let norm_win = window.trim().to_ascii_lowercase();
    let (content, ext) = match norm_fmt.as_str() {
        "csv" => (export_cost_csv(report), "csv"),
        "json" => {
            let s = export_cost_json(report).map_err(|e| e.to_string())?;
            (format!("{s}\n"), "json")
        }
        other => return Err(format!("不支持的导出格式: {other}")),
    };
    let bytes = content.len();
    let file_name = format!("cage-cost-{norm_win}.{ext}");
    Ok(CostExportResult {
        format: norm_fmt,
        window: norm_win,
        file_name,
        content,
        written_path: None,
        bytes,
    })
}

fn expand_tilde_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("~/") {
        if let Some(h) = dirs::home_dir() {
            return h.join(rest);
        }
    }
    PathBuf::from(trimmed)
}

#[tauri::command]
async fn get_dashboard_bundle(
    app: AppHandle,
    force_refresh: Option<bool>,
) -> Result<DashboardBundle, String> {
    let fresh = force_refresh.unwrap_or(false);
    let broker = Arc::clone(&*app.state::<Arc<ApprovalBroker>>());
    let bundle = tauri::async_runtime::spawn_blocking(move || {
        let cwd = std::env::current_dir().ok();
        let cfg = load_config();
        let approval_online = Some(APPROVAL_LISTENER_ONLINE.load(Ordering::Relaxed));
        let (
            status,
            license_state,
            attention_events,
            orphans,
            live_sessions,
            quotas,
            tool_trace,
            doctor,
        ) = std::thread::scope(|s| {
            let cfg_ref = &cfg;
            let cwd_ref = cwd.as_deref();
            let h_status = s.spawn(move || {
                if fresh {
                    collect_status_fresh(cwd_ref)
                } else {
                    collect_status(cwd_ref)
                }
            });
            let h_lic = s.spawn(license::load_license);
            let h_attn = s.spawn(|| list_attention_events(Some(20)));
            let h_orphans = s.spawn(|| {
                core_scan_orphan_processes_cached(if fresh {
                    Duration::ZERO
                } else {
                    Duration::from_secs(5)
                })
            });
            let h_sessions = s.spawn(|| {
                scan_live_sessions_cached(
                    90,
                    if fresh {
                        Duration::ZERO
                    } else {
                        Duration::from_secs(10)
                    },
                )
            });
            let h_quotas = s.spawn(move || collect_subscription_quotas_cached(cfg_ref, fresh));
            let h_trace = s.spawn(|| core_summarize_tool_traces(24, 60));
            let h_doc = s.spawn(move || {
                cage_core::doctor::run_doctor_cached(
                    if fresh {
                        Duration::ZERO
                    } else {
                        Duration::from_secs(45)
                    },
                    approval_online,
                )
            });
            (
                h_status
                    .join()
                    .unwrap_or_else(|_| collect_status(cwd_ref)),
                h_lic.join().unwrap_or_else(|_| license::load_license()),
                h_attn.join().unwrap_or_default(),
                h_orphans.join().unwrap_or_default(),
                h_sessions
                    .join()
                    .unwrap_or_else(|_| scan_live_sessions_cached(90, Duration::from_secs(10))),
                h_quotas.join().unwrap_or_default(),
                h_trace
                    .join()
                    .unwrap_or_else(|_| core_summarize_tool_traces(24, 60)),
                h_doc.join().unwrap_or_else(|_| {
                    cage_core::doctor::run_doctor_with_options(false, approval_online)
                }),
            )
        });

        LAST_STALLED_COUNT.store(live_sessions.stalled_count, Ordering::Relaxed);
        let pending_approvals = broker.list_pending();
        let approval_bridge = current_approval_bridge_health();

        DashboardBundle {
            status,
            license: license_state,
            attention_events,
            pending_approvals,
            orphans,
            live_sessions,
            quotas,
            tool_trace,
            doctor,
            approval_bridge,
        }
    })
    .await
    .map_err(|e| format!("仪表盘批量刷新线程异常: {e}"))?;
    update_tray_from_snapshot(&app, &bundle.status);
    Ok(bundle)
}

#[tauri::command]
async fn get_attention_events(limit: Option<usize>) -> Result<Vec<AttentionEvent>, String> {
    let lim = limit.unwrap_or(20).clamp(1, 100);
    tauri::async_runtime::spawn_blocking(move || list_attention_events(Some(lim)))
        .await
        .map_err(|e| format!("读取提醒事件异常: {e}"))
}

#[tauri::command]
async fn get_status(
    app: AppHandle,
    force_refresh: Option<bool>,
) -> Result<StatusSnapshot, String> {
    let fresh = force_refresh.unwrap_or(false);
    let snap = tauri::async_runtime::spawn_blocking(move || {
        let cwd = std::env::current_dir().ok();
        if fresh {
            collect_status_fresh(cwd.as_deref())
        } else {
            collect_status(cwd.as_deref())
        }
    })
    .await
    .map_err(|e| format!("状态刷新线程异常: {e}"))?;
    update_tray_from_snapshot(&app, &snap);
    Ok(snap)
}

#[tauri::command]
async fn get_ports(show_all: bool) -> Result<Vec<PortEntry>, String> {
    tauri::async_runtime::spawn_blocking(move || scan_ports_cached(!show_all, Duration::from_secs(3)))
        .await
        .map_err(|e| format!("端口扫描异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn release_port(port: u16, dry_run: bool, force: bool) -> Result<KillResult, String> {
    tauri::async_runtime::spawn_blocking(move || kill_port(port, dry_run, force))
        .await
        .map_err(|e| format!("释放端口异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_cost(days: Option<u32>) -> Result<CostReport, String> {
    tauri::async_runtime::spawn_blocking(move || analyze_costs(days))
        .await
        .map_err(|e| format!("账单分析异常: {e}"))
}

#[tauri::command]
async fn get_audit() -> Result<AuditReport, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let mut dirs_to_check: Vec<PathBuf> = Vec::new();
        if let Ok(ports) = scan_ports_cached(true, Duration::from_secs(3)) {
            for p in ports {
                if let Some(c) = p.cwd {
                    let pb = PathBuf::from(c);
                    if pb.exists() {
                        dirs_to_check.push(pb);
                    }
                }
            }
        }
        run_audit_multi(&dirs_to_check)
    })
    .await
    .map_err(|e| format!("安全审计异常: {e}"))
}

#[tauri::command]
async fn get_mcp_servers() -> Result<Vec<ManagedMcpServer>, String> {
    tauri::async_runtime::spawn_blocking(list_mcp_servers)
        .await
        .map_err(|e| format!("读取 MCP 异常: {e}"))
}

#[tauri::command]
async fn get_mcp_hub() -> Result<McpOverview, String> {
    tauri::async_runtime::spawn_blocking(get_mcp_overview)
        .await
        .map_err(|e| format!("读取 MCP 中心异常: {e}"))
}

#[tauri::command]
async fn set_mcp_enabled(
    source_id: String,
    name: String,
    enabled: bool,
    dry_run: bool,
) -> Result<McpActionResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        toggle_mcp_server(&source_id, &name, enabled, dry_run)
    })
    .await
    .map_err(|e| format!("切换 MCP 异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn sync_mcp(from_id: String, to_id: String, dry_run: bool) -> Result<McpSyncResult, String> {
    tauri::async_runtime::spawn_blocking(move || sync_mcp_servers(&from_id, &to_id, dry_run))
        .await
        .map_err(|e| format!("同步 MCP 异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn optimize_tool_search(dry_run: bool) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || enable_claude_tool_search(dry_run))
        .await
        .map_err(|e| format!("优化配置异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn uninstall_mcp(
    source_id: String,
    name: String,
    dry_run: bool,
) -> Result<McpUninstallResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        uninstall_mcp_server(&source_id, &name, dry_run)
    })
    .await
    .map_err(|e| format!("卸载 MCP 异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn uninstall_skill(path: String, dry_run: bool) -> Result<SkillUninstallResult, String> {
    tauri::async_runtime::spawn_blocking(move || uninstall_skill_or_rule(&path, dry_run))
        .await
        .map_err(|e| format!("卸载技能异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_agent_uninstall_plan(agent_id: String) -> Result<AgentUninstallPlan, String> {
    tauri::async_runtime::spawn_blocking(move || build_agent_uninstall_plan(&agent_id))
        .await
        .map_err(|e| format!("扫描卸载计划线程异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn uninstall_agent(
    agent_id: String,
    remove_config: bool,
    dry_run: bool,
) -> Result<AgentUninstallResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        core_uninstall_agent(&agent_id, remove_config, dry_run)
    })
    .await
    .map_err(|e| format!("执行卸载线程异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn scan_dev_caches() -> Result<CleanerReport, String> {
    tauri::async_runtime::spawn_blocking(scan_caches)
        .await
        .map_err(|e| format!("扫描缓存异常: {e}"))
}

#[tauri::command]
async fn clean_dev_caches(ids: Vec<String>, dry_run: bool) -> Result<CleanResult, String> {
    tauri::async_runtime::spawn_blocking(move || clean_caches(&ids, dry_run))
        .await
        .map_err(|e| format!("清理缓存异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn check_guard_command(command: String) -> Result<GuardVerdict, String> {
    tauri::async_runtime::spawn_blocking(move || evaluate_command(&command))
        .await
        .map_err(|e| format!("检测护栏命令异常: {e}"))
}

#[tauri::command]
async fn get_guard_status() -> Result<HookStatus, String> {
    tauri::async_runtime::spawn_blocking(claude_hook_status)
        .await
        .map_err(|e| format!("读取护栏状态异常: {e}"))
}

#[tauri::command]
async fn get_agent_hooks() -> Result<Vec<AgentHookInfo>, String> {
    tauri::async_runtime::spawn_blocking(list_agent_hooks)
        .await
        .map_err(|e| format!("读取 Agent 钩子状态异常: {e}"))
}

#[tauri::command]
async fn install_guard(dry_run: bool) -> Result<HookInstallResult, String> {
    tauri::async_runtime::spawn_blocking(move || install_claude_hook(dry_run, None))
        .await
        .map_err(|e| format!("安装护栏钩子线程异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn uninstall_guard(dry_run: bool) -> Result<HookInstallResult, String> {
    tauri::async_runtime::spawn_blocking(move || uninstall_claude_hook(dry_run))
        .await
        .map_err(|e| format!("卸载护栏钩子线程异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn install_hook_for_agent(
    agent_id: String,
    dry_run: bool,
) -> Result<HookInstallResult, String> {
    tauri::async_runtime::spawn_blocking(move || install_agent_hook(&agent_id, dry_run, None))
        .await
        .map_err(|e| format!("安装护栏钩子线程异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn uninstall_hook_for_agent(
    agent_id: String,
    dry_run: bool,
) -> Result<HookInstallResult, String> {
    tauri::async_runtime::spawn_blocking(move || uninstall_agent_hook(&agent_id, dry_run))
        .await
        .map_err(|e| format!("卸载护栏钩子线程异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_guard_rules() -> Result<Vec<GuardRuleInfo>, String> {
    tauri::async_runtime::spawn_blocking(list_guard_rules)
        .await
        .map_err(|e| format!("读取护栏规则异常: {e}"))
}

#[tauri::command]
async fn update_guard_rule_mode(
    rule_id: String,
    mode: String,
) -> Result<Vec<GuardRuleInfo>, String> {
    tauri::async_runtime::spawn_blocking(move || set_rule_mode(&rule_id, &mode))
        .await
        .map_err(|e| format!("更新规则模式线程异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn create_custom_guard_rule(
    name: String,
    pattern: String,
    decision: String,
    reason: String,
) -> Result<Vec<GuardRuleInfo>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        add_custom_rule(&name, &pattern, &decision, &reason)
    })
    .await
    .map_err(|e| format!("创建自定义规则线程异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn remove_custom_guard_rule(rule_id: String) -> Result<Vec<GuardRuleInfo>, String> {
    tauri::async_runtime::spawn_blocking(move || delete_custom_rule(&rule_id))
        .await
        .map_err(|e| format!("删除自定义规则线程异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_guard_events(limit: usize) -> Result<Vec<GuardEvent>, String> {
    tauri::async_runtime::spawn_blocking(move || read_guard_events(limit.clamp(1, 100)))
        .await
        .map_err(|e| format!("读取护栏事件异常: {e}"))
}

#[tauri::command]
async fn fix_audit_permissions(target: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || fix_file_permissions(&target))
        .await
        .map_err(|e| format!("修复权限线程异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn fix_audit_gitignore(repo_dir: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || fix_gitignore_env(&repo_dir))
        .await
        .map_err(|e| format!("修复 .gitignore 线程异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn docker_action(id: String, action: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || docker_container_action(&id, &action))
        .await
        .map_err(|e| format!("Docker 操作异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn docker_prune() -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(docker_prune_stopped)
        .await
        .map_err(|e| format!("Docker 清理异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_installed_apps() -> Result<Vec<InstalledApp>, String> {
    tauri::async_runtime::spawn_blocking(detect_installed_apps)
        .await
        .map_err(|e| format!("检测已安装应用异常: {e}"))
}

#[tauri::command]
async fn open_in_app(bundle_id: String, path: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || open_dir_in_app(&bundle_id, &path))
        .await
        .map_err(|e| format!("打开应用线程异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn open_local_url(port: u16) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let url = format!("http://localhost:{port}");
        Command::new("/usr/bin/open")
            .arg(&url)
            .spawn()
            .map_err(|e| format!("无法打开浏览器: {e}"))?;
        Ok(format!("已在默认浏览器打开 {url}"))
    })
    .await
    .map_err(|e| format!("打开浏览器线程异常: {e}"))?
}

const MACOS_BUNDLE_EXTENSIONS: &[&str] = &[
    "app",
    "workflow",
    "action",
    "pkg",
    "mpkg",
    "scptd",
    "prefpane",
    "saver",
    "slidesaver",
    "bundle",
    "framework",
    "plugin",
    "xpc",
    "kext",
    "dext",
    "appex",
    "service",
    "qlgenerator",
    "mdimporter",
    "component",
    "osax",
    "menu",
    "docktileplugin",
    "monitorpanel",
    "importer",
    "colorpicker",
    "clr",
    "tdtheme",
    "vst",
    "vst3",
    "audiounit",
    "sparsebundle",
    "sparseimage",
    "xcodeproj",
    "xcworkspace",
    "playground",
    "rtfd",
    "key",
    "pages",
    "numbers",
    "band",
    "logicx",
    "fcpbundle",
    "photoslibrary",
    "aplibrary",
    "savedsearch",
    "cannedsearch",
];

fn is_macos_bundle_or_package_dir(canon: &Path) -> bool {
    let has_bundle_ext = canon
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            MACOS_BUNDLE_EXTENSIONS
                .iter()
                .any(|b| ext.eq_ignore_ascii_case(b))
        });
    if has_bundle_ext {
        return true;
    }
    canon.join("Contents").join("Info.plist").exists()
        || canon.join("Contents").join("PkgInfo").exists()
}

fn resolve_safe_open_folder_target(path: &str) -> Result<(PathBuf, bool), String> {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
        return Err("路径不能为空或包含非法控制字符".into());
    }
    if Path::new(trimmed)
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
        || trimmed.split(['/', '\\']).any(|seg| seg == "..")
    {
        return Err("路径禁止包含 `..` 目录跳转".into());
    }
    let pb = expand_tilde_path(trimmed);
    if !pb.exists() {
        return Err(format!("路径不存在: {path}"));
    }
    let canon = fs::canonicalize(&pb).map_err(|e| format!("无法解析路径: {e}"))?;
    let is_plain_dir = canon.is_dir() && !is_macos_bundle_or_package_dir(&canon);
    Ok((canon, is_plain_dir))
}

#[tauri::command]
async fn open_folder(path: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let (canon, is_plain_dir) = resolve_safe_open_folder_target(&path)?;
        let mut cmd = Command::new("/usr/bin/open");
        if is_plain_dir {
            cmd.arg(&canon);
        } else {
            cmd.arg("-R").arg(&canon);
        }
        cmd.spawn()
            .map_err(|e| format!("无法打开路径: {e}"))?;
        Ok(format!("已打开 {path}"))
    })
    .await
    .map_err(|e| format!("打开路径线程异常: {e}"))?
}

#[tauri::command]
async fn open_in_terminal(path: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || open_dir_in_app("com.apple.Terminal", &path))
        .await
        .map_err(|e| format!("打开终端线程异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn kill_process_pid(pid: u32) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || safe_kill_managed_pid(pid))
        .await
        .map_err(|e| format!("终止进程线程异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_config() -> Result<CageConfig, String> {
    tauri::async_runtime::spawn_blocking(load_config)
        .await
        .map_err(|e| format!("读取配置异常: {e}"))
}

#[tauri::command]
async fn update_config(app: AppHandle, config: CageConfig) -> Result<CageConfig, String> {
    let cfg_clone = config.clone();
    let summary = tauri::async_runtime::spawn_blocking(move || -> Result<TraySummary, String> {
        let prev = load_config();
        save_config(&cfg_clone).map_err(|e| e.to_string())?;
        if prev.memory_watch_roots != cfg_clone.memory_watch_roots {
            invalidate_memory_cache();
        }
        if prev.disable_cache_discount != cfg_clone.disable_cache_discount
            || prev.custom_model_pricing.len() != cfg_clone.custom_model_pricing.len()
        {
            cage_core::sessions::invalidate_sessions_cache();
        }
        if prev.block_limit_usd != cfg_clone.block_limit_usd
            || prev.monthly_budget_usd != cfg_clone.monthly_budget_usd
            || prev.disable_cache_discount != cfg_clone.disable_cache_discount
        {
            let (t, _, d30, blk) = analyze_cost_windows(&cfg_clone);
            cage_core::guard::write_budget_cache_snapshot_full(
                t.total.cost_usd,
                if blk.active { blk.cost_usd } else { 0.0 },
                d30.total.cost_usd,
            );
        }
        Ok(collect_tray_summary())
    })
    .await
    .map_err(|e| format!("保存配置异常: {e}"))??;
    update_tray_from_summary(&app, &summary);
    Ok(config)
}

#[tauri::command]
async fn get_autostart() -> Result<bool, String> {
    tauri::async_runtime::spawn_blocking(autostart_status)
        .await
        .map_err(|e| format!("读取自启状态异常: {e}"))
}

#[tauri::command]
async fn update_autostart(enabled: bool) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || set_autostart(enabled, None))
        .await
        .map_err(|e| format!("更新开机自启线程异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn test_notification() -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let cfg = load_config();
        send_macos_notification_with_sound(
            "Cage 安全护栏测试",
            "本地桌面通知已就绪",
            "当 AI Agent 触发高危拦截或达到预算阈值时，将第一时间在此提醒。",
            cfg.notify_sound,
        )
        .map_err(|e| e.to_string())?;
        Ok("已发送测试系统通知".into())
    })
    .await
    .map_err(|e| format!("发送测试通知线程异常: {e}"))?
}

#[tauri::command]
async fn get_local_agents() -> Result<Vec<DetectedAgent>, String> {
    tauri::async_runtime::spawn_blocking(discover_local_agents)
        .await
        .map_err(|e| format!("扫描本机 Agent 异常: {e}"))
}

#[tauri::command]
async fn get_memory_hub() -> Result<MemoryOverview, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let mut dirs_to_check: Vec<PathBuf> = Vec::new();
        if let Ok(ports) = scan_ports_cached(true, Duration::from_secs(3)) {
            for p in ports {
                if let Some(c) = p.cwd {
                    let pb = PathBuf::from(c);
                    if pb.exists() {
                        dirs_to_check.push(pb);
                    }
                }
            }
        }
        get_memory_overview(&dirs_to_check)
    })
    .await
    .map_err(|e| format!("扫描项目记忆异常: {e}"))
}

#[tauri::command]
async fn get_project_memory(
    project_path: String,
    force_refresh: Option<bool>,
) -> Result<ProjectMemoryDetail, String> {
    let force = force_refresh.unwrap_or(false);
    tauri::async_runtime::spawn_blocking(move || {
        if force {
            inspect_project_memory_fresh(&project_path)
        } else {
            inspect_project_memory(&project_path)
        }
    })
    .await
    .map_err(|e| format!("内存扫描线程异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn pin_memory_fact(fact_id: String, pinned: bool) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        toggle_pin_memory_fact(&fact_id, pinned).map_err(|e| e.to_string())?;
        Ok(if pinned {
            "已锁定为人工确认真相".into()
        } else {
            "已取消锁定".into()
        })
    })
    .await
    .map_err(|e| format!("锁定记忆线程异常: {e}"))?
}

#[tauri::command]
async fn dismiss_memory_fact(fact_id: String, dismissed: bool) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        toggle_dismiss_memory_fact(&fact_id, dismissed).map_err(|e| e.to_string())?;
        Ok(if dismissed {
            "已忽略此条记忆告警".into()
        } else {
            "已恢复此条记忆".into()
        })
    })
    .await
    .map_err(|e| format!("忽略记忆线程异常: {e}"))?
}

#[tauri::command]
async fn distill_project_memory(project_path: String) -> Result<ProjectMemoryDetail, String> {
    tauri::async_runtime::spawn_blocking(move || distill_project_memory_with_llm(&project_path))
        .await
        .map_err(|e| format!("AI 提炼任务异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn remove_memory_fact_line(
    source_path: String,
    line_number: usize,
    dry_run: bool,
    project_path: Option<String>,
    expected_old_line: Option<String>,
    expected_file_sha256: Option<String>,
) -> Result<MemoryLineEditResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        remove_memory_line_checked(
            project_path.as_deref(),
            &source_path,
            line_number,
            expected_old_line.as_deref(),
            expected_file_sha256.as_deref(),
            dry_run,
        )
    })
    .await
    .map_err(|e| format!("移除记忆行线程异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn replace_memory_fact_line(
    project_path: String,
    source_path: String,
    line_number: usize,
    new_line: String,
    sync_items: Vec<CrossFileSyncItem>,
    dry_run: bool,
    expected_old_line: Option<String>,
    expected_file_sha256: Option<String>,
) -> Result<MemoryMutationResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        replace_memory_line_checked(
            &project_path,
            &source_path,
            line_number,
            &new_line,
            expected_old_line.as_deref(),
            expected_file_sha256.as_deref(),
            &sync_items,
            dry_run,
        )
    })
    .await
    .map_err(|e| format!("改写记忆线程异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn find_memory_cross_file_sync(
    project_path: String,
    exclude_path: String,
    old_token: String,
    new_token: String,
) -> Result<Vec<CrossFileSyncCandidate>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        find_cross_file_occurrences(&project_path, &exclude_path, &old_token, &new_token)
    })
    .await
    .map_err(|e| format!("扫描跨文件引用异常: {e}"))
}

#[tauri::command]
async fn resolve_memory_conflict_cmd(
    project_path: String,
    winner_fact_id: String,
    loser_fact_id: String,
    custom_replacement: Option<String>,
    dry_run: bool,
) -> Result<MemoryMutationResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        resolve_memory_conflict(
            &project_path,
            &winner_fact_id,
            &loser_fact_id,
            custom_replacement.as_deref(),
            dry_run,
        )
    })
    .await
    .map_err(|e| format!("裁决冲突线程异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn batch_fix_memory_facts(
    project_path: String,
    items: Vec<BatchFixItem>,
    dry_run: bool,
) -> Result<MemoryMutationResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        batch_apply_memory_fixes(&project_path, &items, dry_run)
    })
    .await
    .map_err(|e| format!("批量修复线程异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn analyze_memory_fact(
    project_path: String,
    fact_id: String,
) -> Result<MemoryFactAnalysis, String> {
    tauri::async_runtime::spawn_blocking(move || {
        analyze_memory_fact_with_llm(&project_path, &fact_id)
    })
    .await
    .map_err(|e| format!("AI 解析记忆线程异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn draft_memory_rewrite(
    project_path: String,
    fact_id: String,
    user_instruction: Option<String>,
    current_draft: Option<String>,
    previous_analysis: Option<String>,
) -> Result<MemoryRewriteDraft, String> {
    tauri::async_runtime::spawn_blocking(move || {
        draft_memory_rewrite_with_llm(
            &project_path,
            &fact_id,
            user_instruction.as_deref(),
            current_draft.as_deref(),
            previous_analysis.as_deref(),
        )
    })
    .await
    .map_err(|e| format!("AI 改写线程异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn promote_memory_fact_to_doc(
    project_path: String,
    target_rel_path: String,
    content_line: String,
    dismiss_fact_id: Option<String>,
    dry_run: bool,
) -> Result<MemoryMutationResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        promote_memory_to_doc(
            &project_path,
            &target_rel_path,
            &content_line,
            dismiss_fact_id.as_deref(),
            dry_run,
        )
    })
    .await
    .map_err(|e| format!("沉淀记忆线程异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn undo_memory_mutation(
    undo_id: String,
    force: Option<bool>,
) -> Result<MemoryMutationResult, String> {
    let allow_force = force.unwrap_or(true);
    tauri::async_runtime::spawn_blocking(move || undo_memory_edit_checked(&undo_id, allow_force))
        .await
        .map_err(|e| format!("撤销记忆修改线程异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn query_project_memory(
    project_path: String,
    query: String,
    use_ai: bool,
) -> Result<MemoryQueryAnswer, String> {
    tauri::async_runtime::spawn_blocking(move || {
        core_query_project_memory(&project_path, &query, use_ai)
    })
    .await
    .map_err(|e| format!("记忆检索线程异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn export_project_graph_report(
    project_path: String,
    write_to_repo: bool,
) -> Result<GraphReportExportResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        core_export_project_graph_report(&project_path, write_to_repo)
    })
    .await
    .map_err(|e| format!("导出图谱报告线程异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn install_cage_cli_to_path() -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(core_install_cage_cli_to_path)
        .await
        .map_err(|e| format!("安装 CLI 线程异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_cage_cli_path() -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(|| {
        resolve_cage_cli_bin().map(|p| p.display().to_string())
    })
    .await
    .map_err(|e| format!("定位 CLI 路径异常: {e}"))
}

#[tauri::command]
async fn get_cage_mcp_status() -> Result<CageMcpStatusOverview, String> {
    tauri::async_runtime::spawn_blocking(core_get_cage_mcp_status)
        .await
        .map_err(|e| format!("读取 Cage MCP 状态异常: {e}"))
}

#[tauri::command]
async fn register_cage_mcp(agent_id: String, dry_run: bool) -> Result<Vec<McpActionResult>, String> {
    tauri::async_runtime::spawn_blocking(move || register_cage_mcp_multi(&agent_id, dry_run))
        .await
        .map_err(|e| format!("注册 Cage MCP 线程异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn trace_project_impact(
    project_path: String,
    target: String,
) -> Result<ImpactReport, String> {
    tauri::async_runtime::spawn_blocking(move || trace_code_impact(&project_path, &target))
        .await
        .map_err(|e| format!("影响半径分析线程异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn preview_rule_sync(
    project_path: String,
    canonical_rel_path: Option<String>,
) -> Result<RuleSyncPlan, String> {
    tauri::async_runtime::spawn_blocking(move || {
        preview_canonical_rule_sync(&project_path, canonical_rel_path.as_deref())
    })
    .await
    .map_err(|e| format!("预览规则同步线程异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn apply_rule_sync(
    project_path: String,
    canonical_rel_path: Option<String>,
    target_ids: Vec<String>,
    dry_run: bool,
) -> Result<MemoryMutationResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        apply_canonical_rule_sync(
            &project_path,
            canonical_rel_path.as_deref(),
            &target_ids,
            dry_run,
        )
    })
    .await
    .map_err(|e| format!("应用规则同步线程异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_memory_git_hook_status(project_path: String) -> Result<MemoryGitHookStatus, String> {
    tauri::async_runtime::spawn_blocking(move || core_get_memory_git_hook_status(&project_path))
        .await
        .map_err(|e| format!("读取 Git 钩子状态异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn install_memory_git_hook(
    project_path: String,
    dry_run: bool,
) -> Result<MemoryGitHookResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        core_install_memory_git_hook(&project_path, dry_run)
    })
    .await
    .map_err(|e| format!("安装 Git 钩子异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn uninstall_memory_git_hook(project_path: String) -> Result<MemoryGitHookResult, String> {
    tauri::async_runtime::spawn_blocking(move || core_uninstall_memory_git_hook(&project_path))
        .await
        .map_err(|e| format!("卸载 Git 钩子异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_live_sessions(max_age_mins: Option<u64>) -> Result<LiveSessionsReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let rpt = scan_live_sessions_cached(max_age_mins.unwrap_or(90), Duration::from_secs(5));
        LAST_STALLED_COUNT.store(rpt.stalled_count, Ordering::Relaxed);
        rpt
    })
    .await
    .map_err(|e| format!("扫描实时会话异常: {e}"))
}

#[tauri::command]
async fn focus_live_session_cmd(
    agent_name: String,
    project_path: String,
) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || core_focus_live_session(&agent_name, &project_path))
        .await
        .map_err(|e| format!("聚焦会话窗口异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn terminate_live_session_cmd(
    pid: u32,
    force: Option<bool>,
) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        core_terminate_live_session(pid, force.unwrap_or(false), false)
    })
    .await
    .map_err(|e| format!("终止会话进程异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_cache_waste_report(days: Option<u32>) -> Result<CacheWasteReport, String> {
    tauri::async_runtime::spawn_blocking(move || analyze_cache_waste(days.unwrap_or(7)))
        .await
        .map_err(|e| format!("缓存浪费取证异常: {e}"))
}

#[tauri::command]
async fn audit_repo_trust_cmd(project_path: String) -> Result<RepoTrustReport, String> {
    tauri::async_runtime::spawn_blocking(move || core_audit_repo_trust(&project_path))
        .await
        .map_err(|e| format!("仓库信任前体检异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn scrub_repo_local_settings_cmd(
    project_path: String,
    dry_run: Option<bool>,
) -> Result<ScrubLocalSettingsResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        core_scrub_repo_local_settings(&project_path, dry_run.unwrap_or(false))
    })
    .await
    .map_err(|e| format!("清洗本地权限白名单异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn scan_skills_security_cmd() -> Result<SkillsSecurityReport, String> {
    tauri::async_runtime::spawn_blocking(core_scan_skills_security)
        .await
        .map_err(|e| format!("扫描技能安全异常: {e}"))
}

#[tauri::command]
async fn sync_skill_cross_agent(
    skill_name: String,
    targets: Vec<String>,
    dry_run: Option<bool>,
) -> Result<SkillSyncResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        core_sync_skill_to_agents(&skill_name, &targets, dry_run.unwrap_or(false))
    })
    .await
    .map_err(|e| format!("跨 Agent 同步技能异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn preview_sandbox_profile_cmd(
    profile: String,
    workspace: Option<String>,
    env_policy: Option<String>,
    allow_write: Option<Vec<String>>,
    pass_env: Option<Vec<String>>,
) -> Result<SandboxProfilePreview, String> {
    tauri::async_runtime::spawn_blocking(move || -> Result<SandboxProfilePreview, String> {
        let kind = SandboxProfileKind::parse(&profile).map_err(|e| e.to_string())?;
        let parsed_env = match env_policy
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(ep) => Some(SandboxEnvPolicy::parse(ep).map_err(|e| e.to_string())?),
            None => None,
        };
        let ws = workspace
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(|s| expand_tilde_path(&s))
            .or_else(|| std::env::current_dir().ok())
            .unwrap_or_else(|| PathBuf::from("."));
        let extra_paths: Vec<PathBuf> = allow_write
            .unwrap_or_default()
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(|s| expand_tilde_path(&s))
            .collect();
        let clean_pass_env: Vec<String> = pass_env
            .unwrap_or_default()
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        Ok(preview_sandbox_profile_with_options(
            kind,
            &ws,
            &extra_paths,
            parsed_env,
            &clean_pass_env,
        ))
    })
    .await
    .map_err(|e| format!("生成沙箱配置预览异常: {e}"))?
}

#[tauri::command]
async fn analyze_project_diff_impact(
    project_path: String,
    base_ref: Option<String>,
    staged_only: Option<bool>,
) -> Result<GitDiffImpactReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        analyze_git_diff_impact_with_options(
            &project_path,
            base_ref.as_deref(),
            staged_only.unwrap_or(false),
        )
    })
    .await
    .map_err(|e| format!("改动影响体检线程异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn harvest_project_memory_candidates(
    project_path: String,
    use_ai: bool,
) -> Result<CandidateHarvestResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        harvest_session_memory_candidates(&project_path, use_ai)
    })
    .await
    .map_err(|e| format!("会话沉淀扫描线程异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn approve_project_memory_candidate(
    project_path: String,
    candidate_id: String,
    target_rel_path: String,
    content_line: String,
    also_sync_all: bool,
) -> Result<CandidateApproveResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        core_approve_memory_candidate(
            &project_path,
            &candidate_id,
            &target_rel_path,
            &content_line,
            also_sync_all,
        )
    })
    .await
    .map_err(|e| format!("批准候选记忆异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn dismiss_project_memory_candidate(candidate_id: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || core_dismiss_memory_candidate(&candidate_id))
        .await
        .map_err(|e| format!("忽略候选记忆异常: {e}"))?
        .map_err(|e| e.to_string())
}

fn validate_safe_export_path(path: &Path, allowed_exts: &[&str]) -> Result<PathBuf, String> {
    cage_core::system::validate_safe_export_path(path, allowed_exts).map_err(|e| e.to_string())
}

#[tauri::command]
async fn export_weekly_report(
    days: u32,
    format: String,
    out_path: Option<String>,
) -> Result<WeeklyReportResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let ext = if format.eq_ignore_ascii_case("html") {
            "html"
        } else {
            "md"
        };
        let default_name = format!(
            "~/Downloads/cage-weekly-report-{}.{ext}",
            chrono::Local::now().format("%Y%m%d-%H%M")
        );
        let raw_target = out_path
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or(default_name);
        let out_pb = expand_tilde_path(&raw_target);
        let safe_pb = validate_safe_export_path(&out_pb, &["md", "markdown", "html", "htm"])?;
        generate_weekly_report(days, &format, Some(&safe_pb))
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("生成周报线程异常: {e}"))?
}

#[tauri::command]
async fn test_llm_config() -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(test_llm_connection)
        .await
        .map_err(|e| format!("LLM 测试线程异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn get_llm_presets() -> Vec<LlmPresetDef> {
    builtin_presets()
}

#[tauri::command]
async fn discover_local_llm_sources() -> Result<Vec<LocalImportSource>, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let cfg = load_config();
        discover_local_sources(&cfg)
    })
    .await
    .map_err(|e| format!("扫描本机模型源异常: {e}"))
}

#[tauri::command]
async fn import_local_llm_sources(
    picks: Vec<LocalImportPick>,
) -> Result<LocalImportResult, String> {
    tauri::async_runtime::spawn_blocking(move || import_local_sources(&picks))
        .await
        .map_err(|e| format!("导入本机模型源异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn fetch_llm_models(provider: LlmProviderConfig) -> Result<LlmFetchModelsResult, String> {
    tauri::async_runtime::spawn_blocking(move || fetch_provider_models(&provider))
        .await
        .map_err(|e| format!("拉取模型列表异常: {e}"))
}

#[tauri::command]
async fn test_llm_provider(
    provider: LlmProviderConfig,
    model_id: Option<String>,
) -> Result<LlmTestResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        test_provider_model(&provider, model_id.as_deref())
    })
    .await
    .map_err(|e| format!("连通测试异常: {e}"))
}

#[tauri::command]
async fn get_license() -> Result<LicenseState, String> {
    tauri::async_runtime::spawn_blocking(license::load_license)
        .await
        .map_err(|e| format!("读取授权信息异常: {e}"))
}

#[tauri::command]
async fn activate_license_key(key: String) -> Result<LicenseState, String> {
    tauri::async_runtime::spawn_blocking(move || license::activate_license(&key))
        .await
        .map_err(|e| format!("激活授权线程异常: {e}"))?
}

#[tauri::command]
async fn clear_license_key() -> Result<LicenseState, String> {
    tauri::async_runtime::spawn_blocking(license::deactivate_license)
        .await
        .map_err(|e| format!("清除授权线程异常: {e}"))?
}

#[tauri::command]
async fn check_app_update() -> Result<AppUpdateInfo, String> {
    tauri::async_runtime::spawn_blocking(check_for_updates)
        .await
        .map_err(|e| format!("检查更新线程异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn install_app_update(
    app: AppHandle,
    dry_run: bool,
) -> Result<AppUpdateInstallResult, String> {
    let res = tauri::async_runtime::spawn_blocking(move || install_latest_update(dry_run))
        .await
        .map_err(|e| format!("安装更新线程异常: {e}"))?
        .map_err(|e| e.to_string())?;

    if res.should_relaunch && !dry_run {
        let relaunch_target = res.target_path.clone();
        let handle = app.clone();
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(600));
            cleanup_approval_socket_on_exit();
            spawn_relaunch_helper(&relaunch_target);
            handle.exit(0);
        });
    }

    Ok(res)
}

fn validate_external_https_url(url: &str) -> Result<String, String> {
    let trimmed = url.trim();
    if !trimmed.starts_with("https://")
        || trimmed.len() <= 8
        || trimmed[8..].starts_with('/')
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("仅允许打开安全的 HTTPS 外部链接".into());
    }
    Ok(trimmed.to_string())
}

#[tauri::command]
async fn open_external_url(url: String) -> Result<String, String> {
    let safe_url = validate_external_https_url(&url)?;
    tauri::async_runtime::spawn_blocking(move || {
        Command::new("/usr/bin/open")
            .arg(&safe_url)
            .spawn()
            .map_err(|e| format!("无法打开浏览器: {e}"))?;
        Ok("已在默认浏览器打开链接".into())
    })
    .await
    .map_err(|e| format!("打开链接线程异常: {e}"))?
}

#[tauri::command]
async fn get_tray_popover_state(app: AppHandle) -> Result<TrayPopoverState, String> {
    let broker = Arc::clone(&*app.state::<Arc<ApprovalBroker>>());
    let (state, tray_summary) = tauri::async_runtime::spawn_blocking(move || {
        let cfg = load_config();
        let (
            (today_cost_usd, active_block_5h),
            all_dev_ports,
            (attention_events, unacknowledged_attention_count),
            orphans,
            live_sessions,
            quotas,
            loop_alerts,
            (guard_event_count, latest_guard_event),
        ) = std::thread::scope(|s| {
            let cfg_ref = &cfg;
            let h_cost = s.spawn(move || cage_core::cost::analyze_today_and_5h_block_full(cfg_ref));
            let h_ports =
                s.spawn(|| scan_ports_cached(true, Duration::from_secs(3)).unwrap_or_default());
            let h_attn = s.spawn(|| {
                (
                    list_attention_events(Some(20)),
                    count_unacknowledged_attention_events(),
                )
            });
            let h_orphans = s.spawn(|| core_scan_orphan_processes_cached(Duration::from_secs(5)));
            let h_sessions = s.spawn(|| scan_live_sessions_cached(90, Duration::from_secs(10)));
            let h_quotas = s.spawn(move || collect_subscription_quotas_cached(cfg_ref, false));
            let h_loops = s.spawn(|| {
                cage_core::trace::default_trace_path()
                    .map(|tp| {
                        let recent = cage_core::trace::read_tool_traces_at(&tp, 48);
                        cage_core::trace::detect_loop_alerts(&recent, 300)
                    })
                    .unwrap_or_default()
            });
            let h_guard = s.spawn(|| {
                (
                    count_guard_events(),
                    read_guard_events(1).into_iter().next(),
                )
            });
            (
                h_cost
                    .join()
                    .unwrap_or_else(|_| cage_core::cost::analyze_today_and_5h_block_full(cfg_ref)),
                h_ports.join().unwrap_or_default(),
                h_attn.join().unwrap_or_default(),
                h_orphans.join().unwrap_or_default(),
                h_sessions.join().ok(),
                h_quotas.join().unwrap_or_default(),
                h_loops.join().unwrap_or_default(),
                h_guard.join().unwrap_or((0, None)),
            )
        });

        if let Some(ref ls) = live_sessions {
            LAST_STALLED_COUNT.store(ls.stalled_count, Ordering::Relaxed);
        }

        let dev_port_count = all_dev_ports.len();
        let mut dev_ports = all_dev_ports;
        dev_ports.truncate(5);

        let latest_attention_event = attention_events.first().cloned();
        let orphan_count = orphans.len();
        let orphan_memory_kb: u64 = orphans.iter().map(|o| o.memory_kb).sum();
        let pending_approvals = broker.list_pending();

        let summary = TraySummary {
            dev_port_count,
            today_cost_usd,
            active_block_status: active_block_5h.status.clone(),
            guard_event_count,
            latest_guard_event,
            unacked_attention_count: unacknowledged_attention_count,
            latest_attention_event,
            config: cfg.clone(),
        };

        let popover_state = TrayPopoverState {
            today_cost_usd,
            active_block_5h,
            attention_events,
            unacknowledged_attention_count,
            dev_ports,
            dev_port_count,
            orphans,
            orphan_count,
            orphan_memory_kb,
            live_sessions,
            pending_approvals,
            quotas,
            loop_alerts,
            config: cfg,
        };
        (popover_state, summary)
    })
    .await
    .map_err(|e| format!("读取托盘控制中心状态异常: {e}"))?;

    update_tray_from_summary(&app, &tray_summary);
    Ok(state)
}

#[tauri::command]
async fn acknowledge_attention_event(app: AppHandle, id: String) -> Result<bool, String> {
    let (ok, unacked) = tauri::async_runtime::spawn_blocking(move || -> Result<(bool, usize), String> {
        let ok = core_acknowledge_attention_event(&id).map_err(|e| e.to_string())?;
        let unacked = read_attention_events(0)
            .into_iter()
            .filter(|e| !e.acknowledged)
            .count();
        Ok((ok, unacked))
    })
    .await
    .map_err(|e| format!("确认提醒事件异常: {e}"))??;
    let _ = app.emit("cage://attention-changed", unacked);
    Ok(ok)
}

#[tauri::command]
async fn clear_attention_events(
    app: AppHandle,
    acknowledged_only: Option<bool>,
) -> Result<usize, String> {
    let ack_only = acknowledged_only.unwrap_or(false);
    let (removed, unacked) =
        tauri::async_runtime::spawn_blocking(move || -> Result<(usize, usize), String> {
            let removed = core_clear_attention_events(ack_only).map_err(|e| e.to_string())?;
            let unacked = read_attention_events(0)
                .into_iter()
                .filter(|e| !e.acknowledged)
                .count();
            Ok((removed, unacked))
        })
        .await
        .map_err(|e| format!("清理提醒事件异常: {e}"))??;
    let _ = app.emit("cage://attention-changed", unacked);
    Ok(removed)
}

#[tauri::command]
async fn focus_attention_target(
    app: AppHandle,
    cwd: Option<String>,
    agent: Option<String>,
    event_id: Option<String>,
) -> Result<String, String> {
    let (msg, acked_unacked) =
        tauri::async_runtime::spawn_blocking(move || -> Result<(String, Option<usize>), String> {
            let agent_name = agent.unwrap_or_else(|| "Claude Code".to_string());
            let msg = core_focus_attention_target(&agent_name, cwd.as_deref())
                .map_err(|e| e.to_string())?;
            let unacked = if let Some(ref eid) = event_id {
                let _ = core_acknowledge_attention_event(eid);
                Some(
                    read_attention_events(0)
                        .into_iter()
                        .filter(|e| !e.acknowledged)
                        .count(),
                )
            } else {
                None
            };
            Ok((msg, unacked))
        })
        .await
        .map_err(|e| format!("聚焦目标窗口异常: {e}"))??;

    if let Some(unacked) = acked_unacked {
        let _ = app.emit("cage://attention-changed", unacked);
    }
    Ok(msg)
}

#[tauri::command]
fn open_main_window(app: AppHandle, view: Option<String>) -> Result<(), String> {
    show_main_window_impl(&app);
    if let Some(target_view) = view.filter(|v| !v.trim().is_empty()) {
        let _ = app.emit("cage://navigate", target_view);
    }
    Ok(())
}

#[tauri::command]
async fn scan_orphan_processes() -> Result<Vec<OrphanProcess>, String> {
    tauri::async_runtime::spawn_blocking(|| core_scan_orphan_processes_cached(Duration::from_secs(5)))
        .await
        .map_err(|e| format!("扫描孤儿进程异常: {e}"))
}

#[tauri::command]
async fn cleanup_orphan_processes(
    pids: Option<Vec<u32>>,
    dry_run: bool,
) -> Result<OrphanCleanupResult, String> {
    tauri::async_runtime::spawn_blocking(move || core_cleanup_orphan_processes(pids, dry_run))
        .await
        .map_err(|e| format!("清理孤儿进程异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn probe_mcp_servers(cwd: Option<String>) -> Result<McpSecurityReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let cwd_pb = cwd
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let pin_path = default_pin_store_path();
        probe_all_mcp_servers_with_options(
            cwd_pb.as_deref(),
            Duration::from_secs(5),
            pin_path.as_deref(),
        )
    })
    .await
    .map_err(|e| format!("探测 MCP 安全状态异常: {e}"))
}

#[tauri::command]
async fn pin_mcp_server(
    source: String,
    server_name: String,
    cwd: Option<String>,
) -> Result<McpPinRecord, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let cwd_pb = cwd
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let pin_path = default_pin_store_path();
        pin_mcp_server_with_options(
            &source,
            &server_name,
            cwd_pb.as_deref(),
            Duration::from_secs(5),
            pin_path.as_deref(),
        )
    })
    .await
    .map_err(|e| format!("锁定 MCP 工具签名异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn unpin_mcp_server(
    source: String,
    server_name: String,
    cwd: Option<String>,
) -> Result<bool, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let cwd_pb = cwd.map(std::path::PathBuf::from);
        let pin_path = default_pin_store_path();
        core_unpin_mcp_server_with_options(
            &source,
            &server_name,
            cwd_pb.as_deref(),
            pin_path.as_deref(),
        )
    })
    .await
    .map_err(|e| format!("解除 MCP 工具锁定异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn auto_fix_audit_finding(id: String, target: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || fix_audit_finding(&id, &target))
        .await
        .map_err(|e| format!("自动修复审计项异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_subscription_quotas() -> Result<Vec<SubscriptionQuota>, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let cfg = load_config();
        collect_subscription_quotas_cached(&cfg, false)
    })
    .await
    .map_err(|e| format!("读取订阅配额异常: {e}"))
}

#[derive(serde::Deserialize)]
struct ModelPricingOverrideInput {
    model_pattern: String,
    input_per_m: f64,
    output_per_m: f64,
    #[serde(default)]
    cache_read_per_m: Option<f64>,
    #[serde(default)]
    cache_write_per_m: Option<f64>,
}

#[tauri::command]
async fn upsert_model_pricing_override(
    override_entry: ModelPricingOverrideInput,
) -> Result<CageConfig, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let (default_cache_read, default_cache_write) = default_cache_rates_for_pattern(
            &override_entry.model_pattern,
            override_entry.input_per_m,
        );
        let entry = ModelPricingOverride {
            model_pattern: override_entry.model_pattern,
            input_per_m: override_entry.input_per_m,
            output_per_m: override_entry.output_per_m,
            cache_read_per_m: override_entry.cache_read_per_m.unwrap_or(default_cache_read),
            cache_write_per_m: override_entry
                .cache_write_per_m
                .unwrap_or(default_cache_write),
        };
        let cfg = core_upsert_model_pricing_override(entry)?;
        cage_core::sessions::invalidate_sessions_cache();
        let (t, _, d30, blk) = analyze_cost_windows(&cfg);
        cage_core::guard::write_budget_cache_snapshot_full(
            t.total.cost_usd,
            if blk.active { blk.cost_usd } else { 0.0 },
            d30.total.cost_usd,
        );
        Ok(cfg)
    })
    .await
    .map_err(|e| format!("保存自定义定价异常: {e}"))?
    .map_err(|e: cage_core::CageError| e.to_string())
}

#[tauri::command]
async fn delete_model_pricing_override(model_pattern: String) -> Result<CageConfig, String> {
    tauri::async_runtime::spawn_blocking(move || -> Result<CageConfig, String> {
        core_delete_model_pricing_override(&model_pattern).map_err(|e| e.to_string())?;
        cage_core::sessions::invalidate_sessions_cache();
        let cfg = load_config();
        let (t, _, d30, blk) = analyze_cost_windows(&cfg);
        cage_core::guard::write_budget_cache_snapshot_full(
            t.total.cost_usd,
            if blk.active { blk.cost_usd } else { 0.0 },
            d30.total.cost_usd,
        );
        Ok(cfg)
    })
    .await
    .map_err(|e| format!("删除自定义定价异常: {e}"))?
}

#[tauri::command]
async fn export_cost_report(
    window: String,
    format: String,
    output_path: Option<String>,
) -> Result<CostExportResult, String> {
    let days = parse_cost_window(&window)?;
    tauri::async_runtime::spawn_blocking(move || -> Result<CostExportResult, String> {
        let report = analyze_costs(days);
        let mut res = build_cost_export_from_report(&report, &window, &format)?;
        if let Some(raw_out) = output_path.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
            let path = expand_tilde_path(&raw_out);
            let safe_path = validate_safe_export_path(&path, &[res.format.as_str()])?;
            if let Some(parent) = safe_path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent).map_err(|e| format!("创建导出目录失败: {e}"))?;
                }
            }
            fs::write(&safe_path, res.content.as_bytes())
                .map_err(|e| format!("写入导出文件失败: {e}"))?;
            res.written_path = Some(safe_path.display().to_string());
        }
        Ok(res)
    })
    .await
    .map_err(|e| format!("导出账单报告异常: {e}"))?
}

#[tauri::command]
async fn scan_staged_secrets_cmd(
    project_path: String,
    base_ref: Option<String>,
) -> Result<StagedSecretsReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        core_scan_git_diff_secrets(&project_path, true, base_ref.as_deref())
    })
    .await
    .map_err(|e| format!("扫描暂存区密钥线程异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn run_pre_commit_gate_cmd(
    project_path: String,
    fail_on_broken_memory: bool,
) -> Result<PreCommitGateReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        core_run_pre_commit_gate(&project_path, fail_on_broken_memory)
    })
    .await
    .map_err(|e| format!("执行提交门禁线程异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_pre_commit_hook_status_cmd(
    project_path: String,
) -> Result<MemoryGitHookStatus, String> {
    tauri::async_runtime::spawn_blocking(move || {
        core_get_pre_commit_git_hook_status(&project_path)
    })
    .await
    .map_err(|e| format!("读取提交门禁状态异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn install_pre_commit_hook_cmd(
    project_path: String,
    fail_on_broken_memory: bool,
    dry_run: bool,
) -> Result<MemoryGitHookResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        core_install_pre_commit_git_hook(&project_path, fail_on_broken_memory, dry_run)
    })
    .await
    .map_err(|e| format!("安装提交门禁钩子异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn uninstall_pre_commit_hook_cmd(
    project_path: String,
) -> Result<MemoryGitHookResult, String> {
    tauri::async_runtime::spawn_blocking(move || core_uninstall_pre_commit_git_hook(&project_path))
        .await
        .map_err(|e| format!("卸载提交门禁钩子异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn scan_worktrees_radar_cmd(include_bloat: bool) -> Result<WorktreeRadarReport, String> {
    tauri::async_runtime::spawn_blocking(move || core_scan_worktrees(&[], include_bloat))
        .await
        .map_err(|e| format!("扫描 Worktree 雷达线程异常: {e}"))
}

#[tauri::command]
async fn prune_worktree_cmd(
    worktree_path: String,
    force: bool,
    dry_run: bool,
) -> Result<WorktreePruneResult, String> {
    tauri::async_runtime::spawn_blocking(move || core_prune_worktree(&worktree_path, force, dry_run))
        .await
        .map_err(|e| format!("清理 Worktree 线程异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn search_session_transcripts_cmd(
    query: String,
    agent: Option<String>,
    project: Option<String>,
    days: Option<u32>,
    limit: Option<usize>,
) -> Result<SessionSearchReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        core_search_session_transcripts(
            &query,
            agent.as_deref(),
            project.as_deref(),
            days.or(Some(30)),
            limit.unwrap_or(18),
        )
    })
    .await
    .map_err(|e| format!("检索历史会话线程异常: {e}"))
}

#[tauri::command]
async fn replay_session_transcript_cmd(
    session_ref: String,
    redact: bool,
    anonymize_paths: bool,
    limit: Option<usize>,
) -> Result<SessionReplayReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        core_replay_session_transcript(&session_ref, redact, anonymize_paths, limit.unwrap_or(150))
    })
    .await
    .map_err(|e| format!("回放历史会话线程异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn export_session_transcript_cmd(
    session_ref: String,
    format: String,
    redact: bool,
    anonymize_paths: bool,
    out_path: Option<String>,
) -> Result<SessionExportResult, String> {
    tauri::async_runtime::spawn_blocking(move || -> Result<SessionExportResult, String> {
        let ext = if format.eq_ignore_ascii_case("html") {
            "html"
        } else {
            "md"
        };
        let default_name = format!(
            "~/Downloads/cage-session-replay-{}.{ext}",
            chrono::Local::now().format("%Y%m%d-%H%M%S")
        );
        let raw_target = out_path
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or(default_name);
        let pb = expand_tilde_path(&raw_target);
        let safe_pb = validate_safe_export_path(&pb, &["md", "markdown", "html", "htm"])?;
        core_export_session_transcript(&session_ref, &format, redact, anonymize_paths, Some(&safe_pb))
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("导出会话回放线程异常: {e}"))?
}

#[tauri::command]
async fn get_mcp_gateway_status_cmd(
    source_filter: Option<String>,
) -> Result<McpGatewayStatus, String> {
    tauri::async_runtime::spawn_blocking(move || {
        core_get_mcp_gateway_status(source_filter.as_deref())
    })
    .await
    .map_err(|e| format!("读取 MCP 网关状态异常: {e}"))
}

#[tauri::command]
async fn refresh_mcp_gateway_catalog_cmd(
    source_filter: Option<String>,
) -> Result<McpGatewayStatus, String> {
    tauri::async_runtime::spawn_blocking(move || {
        core_refresh_gateway_catalog(source_filter.as_deref(), Duration::from_secs(6))
    })
    .await
    .map_err(|e| format!("刷新 MCP 网关目录异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn list_checkpoints_cmd(repo_path: String) -> Result<Vec<CheckpointItem>, String> {
    tauri::async_runtime::spawn_blocking(move || core_list_checkpoints(&repo_path))
        .await
        .map_err(|e| format!("读取影子快照列表异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn create_checkpoint_cmd(
    repo_path: String,
    label: Option<String>,
    agent: Option<String>,
) -> Result<CheckpointCreateResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        core_create_checkpoint(&repo_path, label.as_deref(), agent.as_deref(), false)
    })
    .await
    .map_err(|e| format!("创建影子快照异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn diff_checkpoint_cmd(
    repo_path: String,
    checkpoint_id: String,
) -> Result<CheckpointDiffResult, String> {
    tauri::async_runtime::spawn_blocking(move || core_diff_checkpoint(&repo_path, &checkpoint_id))
        .await
        .map_err(|e| format!("比对影子快照异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn restore_checkpoint_cmd(
    repo_path: String,
    checkpoint_id: String,
    files: Vec<String>,
    dry_run: bool,
) -> Result<CheckpointRestoreResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        core_restore_checkpoint(&repo_path, &checkpoint_id, &files, dry_run)
    })
    .await
    .map_err(|e| format!("回滚影子快照异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn prune_checkpoints_cmd(
    repo_path: String,
    keep: usize,
    dry_run: bool,
) -> Result<CheckpointPruneResult, String> {
    tauri::async_runtime::spawn_blocking(move || core_prune_checkpoints(&repo_path, keep, dry_run))
        .await
        .map_err(|e| format!("清理影子快照异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_tool_trace_cmd(
    hours: Option<u32>,
    limit: Option<usize>,
) -> Result<ToolTraceReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        core_summarize_tool_traces(hours.unwrap_or(24), limit.unwrap_or(40))
    })
    .await
    .map_err(|e| format!("读取工具追踪异常: {e}"))
}

#[tauri::command]
async fn run_doctor_cmd(fix: bool) -> Result<DoctorReport, String> {
    let approval_online = Some(APPROVAL_LISTENER_ONLINE.load(Ordering::Relaxed));
    tauri::async_runtime::spawn_blocking(move || {
        if fix {
            cage_core::doctor::run_doctor_with_options(true, approval_online)
        } else {
            cage_core::doctor::run_doctor_cached(Duration::from_secs(15), approval_online)
        }
    })
    .await
    .map_err(|e| format!("执行系统体检异常: {e}"))
}

#[tauri::command]
async fn analyze_context_diet_cmd(
    project_path: String,
    agent: Option<String>,
) -> Result<ContextDietReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        core_analyze_context_diet_for_agent(&project_path, agent.as_deref())
    })
    .await
    .map_err(|e| format!("分析上下文瘦身异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn apply_claudeignore_diet_cmd(
    project_path: String,
    patterns: Vec<String>,
    dry_run: bool,
) -> Result<ClaudeIgnoreApplyResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        core_apply_claudeignore_diet(&project_path, &patterns, dry_run)
    })
    .await
    .map_err(|e| format!("更新 .claudeignore 异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn inspect_repo_policy_cmd(project_path: String) -> Result<RepoPolicyReport, String> {
    tauri::async_runtime::spawn_blocking(move || core_inspect_repo_policy(&project_path))
        .await
        .map_err(|e| format!("检查仓级策略异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn init_repo_policy_cmd(
    project_path: String,
    preset: String,
    force: bool,
    auto_trust: bool,
) -> Result<RepoPolicyReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        core_init_repo_policy(&project_path, &preset, force, auto_trust)
    })
    .await
    .map_err(|e| format!("初始化仓级策略异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn write_repo_policy_cmd(
    project_path: String,
    spec: RepoPolicySpec,
    force: bool,
    auto_trust: bool,
) -> Result<RepoPolicyReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        core_write_repo_policy_spec(&project_path, &spec, force, auto_trust)
    })
    .await
    .map_err(|e| format!("保存仓级策略异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn trust_repo_policy_cmd(
    project_path: String,
    force: bool,
) -> Result<RepoPolicyReport, String> {
    tauri::async_runtime::spawn_blocking(move || core_trust_repo_policy(&project_path, force))
        .await
        .map_err(|e| format!("信任仓级策略异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn revoke_repo_policy_cmd(project_path: String) -> Result<RepoPolicyReport, String> {
    tauri::async_runtime::spawn_blocking(move || core_revoke_repo_policy(&project_path))
        .await
        .map_err(|e| format!("撤销仓级策略信任异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn check_repo_policy_cmd(
    project_path: String,
    cmd: Option<String>,
    write_path: Option<String>,
    mcp_call: Option<String>,
) -> Result<cage_core::policy::PolicyCheckReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        cage_core::policy::evaluate_policy_check(
            &project_path,
            cmd.as_deref(),
            write_path.as_deref(),
            mcp_call.as_deref(),
        )
    })
    .await
    .map_err(|e| format!("模拟仓级策略检查异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn reset_tool_trace_loop_cmd(cwd: Option<String>) -> Result<bool, String> {
    tauri::async_runtime::spawn_blocking(move || {
        cage_core::trace::record_loop_reset_marker(cwd.as_deref(), None)?;
        Ok::<bool, cage_core::CageError>(true)
    })
    .await
    .map_err(|e| format!("重置死循环熔断异常: {e}"))?
    .map_err(|e| e.to_string())
}

fn current_approval_bridge_health() -> ApprovalBridgeHealth {
    ApprovalBridgeHealth {
        online: APPROVAL_LISTENER_ONLINE.load(Ordering::Relaxed),
        socket_path: default_approval_socket_path().map(|p| p.display().to_string()),
        last_error: APPROVAL_LISTENER_ERROR
            .get_or_init(|| Mutex::new(None))
            .lock()
            .ok()
            .and_then(|g| g.clone()),
    }
}

#[tauri::command]
fn get_approval_bridge_health_cmd() -> ApprovalBridgeHealth {
    current_approval_bridge_health()
}

fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn build_sandbox_cli_command(
    profile: &str,
    agent: &str,
    env_policy: Option<&str>,
    allow_write: &[String],
    pass_env: &[String],
) -> Result<String, String> {
    let kind = SandboxProfileKind::parse(profile).map_err(|e| e.to_string())?;
    let agent_clean = agent.trim().to_ascii_lowercase();
    let allowed_agent = match agent_clean.as_str() {
        "claude" | "codex" | "opencode" | "gemini" | "aider" | "zsh" => agent_clean,
        other => return Err(format!("不支持的沙箱启动目标：{other}")),
    };
    let parsed_env = match env_policy.map(str::trim).filter(|s| !s.is_empty()) {
        Some(ep) => Some(SandboxEnvPolicy::parse(ep).map_err(|e| e.to_string())?),
        None => None,
    };

    let cli_bin = resolve_cage_cli_bin()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "cage".to_string());

    let mut parts = vec![
        shell_single_quote(&cli_bin),
        "run".to_string(),
        "--profile".to_string(),
        kind.as_str().to_string(),
    ];
    if let Some(ep) = parsed_env {
        parts.push("--env-policy".to_string());
        parts.push(ep.as_str().to_string());
    }
    if kind != SandboxProfileKind::Review {
        for raw_dir in allow_write {
            let trimmed = raw_dir.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.chars().any(|c| matches!(c, '\0' | '\r' | '\n')) {
                return Err("额外可写目录包含非法控制字符".into());
            }
            let expanded = expand_tilde_path(trimmed);
            parts.push("--allow-write".to_string());
            parts.push(shell_single_quote(&expanded.display().to_string()));
        }
    }
    for raw_var in pass_env {
        let var = raw_var.trim();
        if var.is_empty() {
            continue;
        }
        if var.contains('=') || !var.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(format!("非法的环境变量白名单名称：{var}"));
        }
        parts.push("--pass-env".to_string());
        parts.push(var.to_string());
    }
    parts.push("--".to_string());
    parts.push(allowed_agent);
    Ok(parts.join(" "))
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn launch_sandbox_terminal(
    profile: String,
    workspace: String,
    agent: String,
    env_policy: Option<String>,
    allow_write: Option<Vec<String>>,
    terminal: Option<String>,
    pass_env: Option<Vec<String>>,
    checkpoint: Option<bool>,
) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || -> Result<String, String> {
        let ws = expand_tilde_path(workspace.trim());
        if !ws.is_dir() {
            return Err(format!("所选工作区目录不存在：{}", ws.display()));
        }
        let allow_list = allow_write.unwrap_or_default();
        let pass_list = pass_env.unwrap_or_default();
        let cmd_str = build_sandbox_cli_command(
            &profile,
            &agent,
            env_policy.as_deref(),
            &allow_list,
            &pass_list,
        )?;
        let cfg = load_config();
        let should_ckpt = checkpoint.unwrap_or(!cfg.auto_checkpoint_mode.eq_ignore_ascii_case("off"));
        if should_ckpt && !profile.eq_ignore_ascii_case("review") {
            let _ = cage_core::checkpoint::maybe_auto_checkpoint(
                &ws.display().to_string(),
                "sandbox",
                &agent,
                cfg.auto_checkpoint_keep,
                60,
            );
        }
        let term_id = terminal
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(cfg.preferred_terminal.as_str());
        let res = launch_command_in_terminal(term_id, &ws, &cmd_str).map_err(|e| e.to_string())?;
        Ok(res.message)
    })
    .await
    .map_err(|e| format!("启动沙箱终端异常: {e}"))?
}

#[tauri::command]
async fn inspect_worktree_diff_cmd(
    worktree_path: String,
    base_ref: Option<String>,
    include_untracked: Option<bool>,
) -> Result<WorktreeDiffReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let wt = expand_tilde_path(worktree_path.trim())
            .display()
            .to_string();
        core_inspect_worktree_diff(&wt, base_ref.as_deref(), include_untracked.unwrap_or(true))
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("检查 Worktree 变更线程异常: {e}"))?
}

#[tauri::command]
async fn commit_worktree_cmd(
    worktree_path: String,
    message: String,
    stage_all: bool,
    bypass_gate: Option<bool>,
) -> Result<WorktreeCommitResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let wt = expand_tilde_path(worktree_path.trim())
            .display()
            .to_string();
        core_commit_worktree(&wt, &message, stage_all, bypass_gate.unwrap_or(false))
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("提交 Worktree 变更线程异常: {e}"))?
}

#[tauri::command]
async fn discard_worktree_changes_cmd(
    worktree_path: String,
    files: Vec<String>,
    dry_run: bool,
) -> Result<WorktreeDiscardResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let wt = expand_tilde_path(worktree_path.trim())
            .display()
            .to_string();
        core_discard_worktree_changes(&wt, &files, dry_run).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("丢弃 Worktree 变更线程异常: {e}"))?
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
async fn create_agent_worktree_cmd(
    repo_path: String,
    branch: String,
    base_ref: Option<String>,
    copy_env: bool,
    allocate_port: bool,
    agent: Option<String>,
    profile: Option<String>,
    terminal: Option<String>,
) -> Result<WorktreeCreateResult, String> {
    tauri::async_runtime::spawn_blocking(move || -> Result<WorktreeCreateResult, String> {
        let repo = expand_tilde_path(repo_path.trim()).display().to_string();
        let mut res = core_create_agent_worktree(&WorktreeCreateOptions {
            repo_path: repo,
            branch,
            base_ref,
            copy_env,
            allocate_port,
            link_deps: false,
        })
        .map_err(|e| e.to_string())?;

        if let Some(ag) = agent
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let prof = profile.as_deref().unwrap_or("strict");
            let cmd = build_sandbox_cli_command(prof, ag, None, &[], &[])?;
            let cfg = load_config();
            let term_id = terminal
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(cfg.preferred_terminal.as_str());
            let launch = launch_command_in_terminal(term_id, Path::new(&res.worktree_path), &cmd)
                .map_err(|e| e.to_string())?;
            res.launched_terminal = Some(launch.terminal_name);
        }
        Ok(res)
    })
    .await
    .map_err(|e| format!("创建隔离工作区线程异常: {e}"))?
}

#[tauri::command]
async fn get_available_terminals_cmd() -> Result<Vec<InstalledApp>, String> {
    tauri::async_runtime::spawn_blocking(list_available_terminals)
        .await
        .map_err(|e| format!("读取可用终端列表异常: {e}"))
}

#[tauri::command]
async fn generate_session_handoff_cmd(
    session_ref: String,
    target_agent: String,
    max_chars: Option<usize>,
) -> Result<SessionHandoffReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        core_generate_session_handoff(
            &session_ref,
            &target_agent,
            max_chars.unwrap_or(6000),
            None,
        )
        .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("生成交接摘要线程异常: {e}"))?
}

#[tauri::command]
async fn save_session_handoff_cmd(
    session_ref: String,
    target_agent: String,
    out_path: Option<String>,
) -> Result<SessionHandoffReport, String> {
    tauri::async_runtime::spawn_blocking(move || -> Result<SessionHandoffReport, String> {
        let default_name = format!(
            "~/Downloads/cage-handoff-{}.md",
            chrono::Local::now().format("%Y%m%d-%H%M%S")
        );
        let raw_target = out_path
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or(default_name);
        let pb = expand_tilde_path(&raw_target);
        let safe_pb = validate_safe_export_path(&pb, &["md", "markdown"])?;
        core_generate_session_handoff(&session_ref, &target_agent, 6000, Some(&safe_pb))
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("保存交接摘要线程异常: {e}"))?
}

#[tauri::command]
async fn resume_session_in_terminal_cmd(
    session_ref: String,
    terminal: Option<String>,
) -> Result<TerminalLaunchResult, String> {
    tauri::async_runtime::spawn_blocking(move || -> Result<TerminalLaunchResult, String> {
        let plan: ResumePlan =
            core_build_resume_command(&session_ref).map_err(|e| e.to_string())?;
        if !plan.supported || plan.shell_command.trim().is_empty() {
            return Err(plan.note);
        }
        let cwd = PathBuf::from(&plan.cwd);
        if !cwd.is_dir() {
            return Err(format!("会话工作目录不存在：{}", cwd.display()));
        }
        let cfg = load_config();
        let term_id = terminal
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(cfg.preferred_terminal.as_str());
        launch_command_in_terminal(term_id, &cwd, &plan.shell_command).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("恢复会话线程异常: {e}"))?
}

#[tauri::command]
fn list_pending_approvals_cmd(
    broker: tauri::State<'_, Arc<ApprovalBroker>>,
) -> Vec<PendingApprovalRequest> {
    broker.list_pending()
}

#[tauri::command]
fn resolve_approval_request_cmd(
    app: AppHandle,
    broker: tauri::State<'_, Arc<ApprovalBroker>>,
    request_id: String,
    allow: bool,
    reason: Option<String>,
) -> Result<bool, String> {
    let clean_id = request_id.trim();
    if !is_valid_approval_request_id(clean_id) {
        return Err("非法的审批 request_id".into());
    }
    let decision = if allow {
        ApprovalDecision::Allow
    } else {
        ApprovalDecision::Deny
    };
    let ok = broker.resolve(clean_id, decision, reason.clone());
    if ok {
        let _ = app.emit(
            "cage://approval-resolved",
            ApprovalResolvedEvent {
                request_id: clean_id.to_string(),
                decision,
                reason,
            },
        );
    }
    Ok(ok)
}

#[tauri::command]
async fn register_mcp_gateway_cmd(
    agent_id: String,
    dry_run: bool,
) -> Result<Vec<McpActionResult>, String> {
    tauri::async_runtime::spawn_blocking(move || core_register_gateway_multi(&agent_id, dry_run))
        .await
        .map_err(|e| format!("接入 MCP 网关线程异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_mcp_gateway_clients_status_cmd() -> Result<CageMcpStatusOverview, String> {
    tauri::async_runtime::spawn_blocking(core_get_mcp_gateway_clients_status)
        .await
        .map_err(|e| format!("读取 MCP 网关接入状态异常: {e}"))
}

#[tauri::command]
async fn migrate_mcp_gateway_cmd(
    agent_id: String,
    dry_run: bool,
    rollback: bool,
) -> Result<cage_core::mcp_gateway::GatewayMigrateResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        cage_core::mcp_gateway::migrate_client_to_gateway(&agent_id, dry_run, rollback)
    })
    .await
    .map_err(|e| format!("迁移 MCP 网关线程异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn diff_mcp_pin_cmd(
    server_name: String,
    source_id: Option<String>,
) -> Result<cage_core::mcp_security::McpPinDiffReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        cage_core::mcp_security::diff_mcp_pin(&server_name, source_id.as_deref())
    })
    .await
    .map_err(|e| format!("对比 MCP 指纹差异线程异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn upsert_launch_preset_cmd(preset: LaunchPreset) -> Result<CageConfig, String> {
    tauri::async_runtime::spawn_blocking(move || -> Result<CageConfig, String> {
        let mut cfg = load_config();
        core_upsert_launch_preset(&mut cfg, preset).map_err(|e| e.to_string())?;
        save_config(&cfg).map_err(|e| e.to_string())?;
        Ok(cfg)
    })
    .await
    .map_err(|e| format!("保存启动预设线程异常: {e}"))?
}

#[tauri::command]
async fn delete_launch_preset_cmd(name: String) -> Result<CageConfig, String> {
    tauri::async_runtime::spawn_blocking(move || -> Result<CageConfig, String> {
        let mut cfg = load_config();
        if !core_delete_launch_preset(&mut cfg, &name) {
            return Err(format!("未找到启动预设：{name}"));
        }
        save_config(&cfg).map_err(|e| e.to_string())?;
        Ok(cfg)
    })
    .await
    .map_err(|e| format!("删除启动预设线程异常: {e}"))?
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let start_minimized = std::env::args().any(|a| a == "--minimized");

    tauri::Builder::default()
        .setup(move |app| {
            if start_minimized {
                if let Some(win) = app.get_webview_window("main") {
                    let _ = win.hide();
                }
            }

            let show_item = MenuItem::with_id(app, "show", "打开 Cage 主面板", true, None::<&str>)?;
            let refresh_item = MenuItem::with_id(app, "refresh", "立即刷新状态", true, None::<&str>)?;
            let sep = PredefinedMenuItem::separator(app)?;
            let quit_item = MenuItem::with_id(app, "quit", "退出 Cage", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show_item, &refresh_item, &sep, &quit_item])?;

            let tray_bytes = include_bytes!("../icons/tray-icon.png");
            let tray_img = Image::from_bytes(tray_bytes)?;

            let mut builder = TrayIconBuilder::with_id(TRAY_ID)
                .icon(tray_img)
                .menu(&menu)
                .show_menu_on_left_click(false)
                .tooltip("Cage — 本地 AI 运行时与开发守护者")
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "show" => {
                        show_main_window_impl(app);
                    }
                    "refresh" => {
                        let handle = app.clone();
                        thread::spawn(move || {
                            let summary = collect_tray_summary();
                            update_tray_from_summary(&handle, &summary);
                        });
                    }
                    "quit" => {
                        cleanup_approval_socket_on_exit();
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        position,
                        rect,
                        ..
                    } = event
                    {
                        toggle_popover_window(tray.app_handle(), position, rect);
                    }
                });

            #[cfg(target_os = "macos")]
            {
                builder = builder.icon_as_template(true);
            }

            let _tray = builder.build(app)?;

            // Ensure sanitized runtime-policy-snapshot.json exists for Seatbelt-sandboxed hooks
            let _ = write_runtime_policy_snapshot(&load_config());

            let approval_broker = Arc::new(ApprovalBroker::new());
            app.manage(Arc::clone(&approval_broker));

            // Spawn operator-only admin socket with a per-launch 256-bit random bearer token (0600).
            if let (Some(admin_sock), Some(token_path)) = (
                default_approval_admin_socket_path(),
                default_approval_admin_token_path(),
            ) {
                let admin_token = Arc::new(generate_admin_token());
                if write_approval_admin_token(&token_path, &admin_token).is_ok()
                    && spawn_approval_admin_listener_at(
                        admin_sock,
                        Arc::clone(&approval_broker),
                        Some(app.handle().clone()),
                        Arc::clone(&admin_token),
                    )
                    .is_ok()
                {
                    APPROVAL_ADMIN_LISTENER_ONLINE.store(true, Ordering::SeqCst);
                }
            }

            if let Some(sock_path) = default_approval_socket_path() {
                match spawn_approval_listener_at(
                    sock_path.clone(),
                    Arc::clone(&approval_broker),
                    Some(app.handle().clone()),
                ) {
                    Ok(_) => {
                        APPROVAL_LISTENER_ONLINE.store(true, Ordering::Relaxed);
                        if let Ok(mut err_g) = APPROVAL_LISTENER_ERROR
                            .get_or_init(|| Mutex::new(None))
                            .lock()
                        {
                            *err_g = None;
                        }
                    }
                    Err(first_err) => {
                        let retry_broker = Arc::clone(&approval_broker);
                        let retry_handle = app.handle().clone();
                        let first_msg = first_err.to_string();
                        if let Ok(mut err_g) = APPROVAL_LISTENER_ERROR
                            .get_or_init(|| Mutex::new(None))
                            .lock()
                        {
                            *err_g = Some(first_msg.clone());
                        }
                        thread::spawn(move || {
                            thread::sleep(Duration::from_millis(500));
                            match spawn_approval_listener_at(
                                sock_path,
                                retry_broker,
                                Some(retry_handle),
                            ) {
                                Ok(_) => {
                                    APPROVAL_LISTENER_ONLINE.store(true, Ordering::Relaxed);
                                    if let Ok(mut err_g) = APPROVAL_LISTENER_ERROR
                                        .get_or_init(|| Mutex::new(None))
                                        .lock()
                                    {
                                        *err_g = None;
                                    }
                                }
                                Err(e2) => {
                                    APPROVAL_LISTENER_ONLINE.store(false, Ordering::Relaxed);
                                    if let Ok(mut err_g) = APPROVAL_LISTENER_ERROR
                                        .get_or_init(|| Mutex::new(None))
                                        .lock()
                                    {
                                        *err_g = Some(e2.to_string());
                                    }
                                    eprintln!("Approval socket listener error: {e2}");
                                }
                            }
                        });
                    }
                }
            }

            // Fast 120ms watcher for instant attention & guard event alerts
            spawn_fast_event_watcher(app.handle().clone());

            // Background ultra-lightweight 30s guardian ticker (delayed 8s at launch so it doesn't compete with initial get_status)
            let bg_handle = app.handle().clone();
            thread::spawn(move || {
                thread::sleep(Duration::from_secs(8));
                loop {
                    let summary = collect_tray_summary();
                    let live_sess = scan_live_sessions_cached(90, Duration::from_secs(10));
                    LAST_STALLED_COUNT.store(live_sess.stalled_count, Ordering::Relaxed);
                    update_tray_from_summary(&bg_handle, &summary);

                    // Prune LAST_STALLED_NOTIFIED to currently stalled IDs so unstalled -> re-stalled alerts fire again
                    // and the set never grows unboundedly.
                    let current_stalled: HashSet<String> = live_sess
                        .sessions
                        .iter()
                        .filter(|s| s.state == "stalled")
                        .map(|s| s.id.clone())
                        .collect();
                    if let Ok(mut seen) = LAST_STALLED_NOTIFIED
                        .get_or_init(|| Mutex::new(HashSet::new()))
                        .lock()
                    {
                        seen.retain(|id| current_stalled.contains(id));
                    }

                    // Proactive stalled-session & single-session cost alerts (notifications spawned off-thread)
                    for s in &live_sess.sessions {
                        if s.state == "stalled"
                            && should_send_notification(&summary.config.notify_filter, false)
                        {
                            let lock =
                                LAST_STALLED_NOTIFIED.get_or_init(|| Mutex::new(HashSet::new()));
                            if let Ok(mut seen) = lock.lock() {
                                if seen.insert(s.id.clone()) {
                                    let title = format!("{} 会话疑似卡住", s.agent_name);
                                    let subtitle = s.project_name.clone();
                                    let body = format!(
                                        "{} · 最近工具 {} · 已静默 {} 分钟",
                                        s.project_name,
                                        s.last_tool.as_deref().unwrap_or("—"),
                                        (s.idle_secs / 60).max(1)
                                    );
                                    let play_sound = summary.config.notify_sound;
                                    thread::spawn(move || {
                                        let _ = send_macos_notification_with_sound(
                                            &title,
                                            &subtitle,
                                            &body,
                                            play_sound,
                                        );
                                    });
                                }
                            }
                        }
                        if summary.config.notify_on_budget_alert
                            && should_send_notification(&summary.config.notify_filter, false)
                            && summary.config.session_cost_warn_usd > 0.0
                            && s.session_cost_usd >= summary.config.session_cost_warn_usd
                        {
                            let lock = LAST_SESSION_COST_NOTIFIED
                                .get_or_init(|| Mutex::new(HashSet::new()));
                            if let Ok(mut seen) = lock.lock() {
                                if seen.len() > 256 {
                                    seen.clear();
                                }
                                if seen.insert(s.id.clone()) {
                                    let spent =
                                        format_money_for_cfg(&summary.config, s.session_cost_usd);
                                    let thresh = format_money_for_cfg(
                                        &summary.config,
                                        summary.config.session_cost_warn_usd,
                                    );
                                    let subtitle = s.agent_name.clone();
                                    let body = format!(
                                        "{} 当前会话已消耗 {spent} · 超过单会话阈值 {thresh}，建议 /compact",
                                        s.project_name
                                    );
                                    let play_sound = summary.config.notify_sound;
                                    thread::spawn(move || {
                                        let _ = send_macos_notification_with_sound(
                                            "Cage 单会话高消耗提醒",
                                            &subtitle,
                                            &body,
                                            play_sound,
                                        );
                                    });
                                }
                            }
                        }
                    }

                    // Check for 5h rolling block or daily budget threshold alerts (currency-aware)
                    if summary.config.notify_on_budget_alert
                        && should_send_notification(&summary.config.notify_filter, false)
                    {
                        let daily_warn_usd = (summary.config.monthly_budget_usd / 15.0).max(5.0);
                        let trigger_reason = if summary.active_block_status == "exceeds" {
                            Some(format!(
                                "5 小时窗口消耗已超阈值 · 上限 {}",
                                format_money_for_cfg(
                                    &summary.config,
                                    summary.config.block_limit_usd
                                )
                            ))
                        } else if summary.today_cost_usd >= daily_warn_usd {
                            Some(format!(
                                "今日累计消耗已达 {} · 日均警戒 {}",
                                format_money_for_cfg(&summary.config, summary.today_cost_usd),
                                format_money_for_cfg(&summary.config, daily_warn_usd)
                            ))
                        } else {
                            None
                        };
                        if let Some(reason) = trigger_reason {
                            let day_key = format!(
                                "{}:{}",
                                chrono::Local::now().format("%Y-%m-%d-%H"),
                                summary.active_block_status
                            );
                            let lock =
                                LAST_BUDGET_ALERT_KEY.get_or_init(|| Mutex::new(String::new()));
                            if let Ok(mut guard) = lock.lock() {
                                if *guard != day_key {
                                    *guard = day_key;
                                    let play_sound = summary.config.notify_sound;
                                    thread::spawn(move || {
                                        let _ = send_macos_notification_with_sound(
                                            "Cage AI 账单预算提醒",
                                            "消耗速度接近或超出预算阈值",
                                            &reason,
                                            play_sound,
                                        );
                                    });
                                }
                            }
                        }
                    }

                    thread::sleep(Duration::from_secs(30));
                }
            });

            Ok(())
        })
        .on_window_event(|window, event| match event {
            WindowEvent::CloseRequested { api, .. } => {
                api.prevent_close();
                let _ = window.hide();
            }
            WindowEvent::Focused(false) if window.label() == "popover" => {
                record_popover_blur();
                let _ = window.hide();
            }
            _ => {}
        })
        .invoke_handler(tauri::generate_handler![
            get_status,
            get_ports,
            release_port,
            get_cost,
            get_audit,
            get_mcp_servers,
            get_mcp_hub,
            set_mcp_enabled,
            sync_mcp,
            optimize_tool_search,
            uninstall_mcp,
            uninstall_skill,
            get_agent_uninstall_plan,
            uninstall_agent,
            scan_dev_caches,
            clean_dev_caches,
            check_guard_command,
            get_guard_status,
            get_agent_hooks,
            install_guard,
            uninstall_guard,
            install_hook_for_agent,
            uninstall_hook_for_agent,
            get_guard_rules,
            update_guard_rule_mode,
            create_custom_guard_rule,
            remove_custom_guard_rule,
            get_guard_events,
            fix_audit_permissions,
            fix_audit_gitignore,
            docker_action,
            docker_prune,
            get_installed_apps,
            open_in_app,
            open_local_url,
            open_folder,
            open_in_terminal,
            kill_process_pid,
            get_config,
            update_config,
            get_autostart,
            update_autostart,
            test_notification,
            get_local_agents,
            get_memory_hub,
            get_project_memory,
            pin_memory_fact,
            dismiss_memory_fact,
            distill_project_memory,
            remove_memory_fact_line,
            replace_memory_fact_line,
            find_memory_cross_file_sync,
            resolve_memory_conflict_cmd,
            batch_fix_memory_facts,
            analyze_memory_fact,
            draft_memory_rewrite,
            promote_memory_fact_to_doc,
            undo_memory_mutation,
            query_project_memory,
            export_project_graph_report,
            install_cage_cli_to_path,
            get_cage_cli_path,
            get_cage_mcp_status,
            register_cage_mcp,
            trace_project_impact,
            preview_rule_sync,
            apply_rule_sync,
            get_memory_git_hook_status,
            install_memory_git_hook,
            uninstall_memory_git_hook,
            get_live_sessions,
            focus_live_session_cmd,
            terminate_live_session_cmd,
            get_cache_waste_report,
            audit_repo_trust_cmd,
            scrub_repo_local_settings_cmd,
            scan_skills_security_cmd,
            sync_skill_cross_agent,
            preview_sandbox_profile_cmd,
            analyze_project_diff_impact,
            harvest_project_memory_candidates,
            approve_project_memory_candidate,
            dismiss_project_memory_candidate,
            export_weekly_report,
            test_llm_config,
            get_llm_presets,
            discover_local_llm_sources,
            import_local_llm_sources,
            fetch_llm_models,
            test_llm_provider,
            get_license,
            activate_license_key,
            clear_license_key,
            check_app_update,
            install_app_update,
            open_external_url,
            get_tray_popover_state,
            acknowledge_attention_event,
            clear_attention_events,
            focus_attention_target,
            open_main_window,
            scan_orphan_processes,
            cleanup_orphan_processes,
            probe_mcp_servers,
            pin_mcp_server,
            unpin_mcp_server,
            auto_fix_audit_finding,
            get_subscription_quotas,
            upsert_model_pricing_override,
            delete_model_pricing_override,
            export_cost_report,
            scan_staged_secrets_cmd,
            run_pre_commit_gate_cmd,
            get_pre_commit_hook_status_cmd,
            install_pre_commit_hook_cmd,
            uninstall_pre_commit_hook_cmd,
            scan_worktrees_radar_cmd,
            prune_worktree_cmd,
            search_session_transcripts_cmd,
            replay_session_transcript_cmd,
            export_session_transcript_cmd,
            get_mcp_gateway_status_cmd,
            refresh_mcp_gateway_catalog_cmd,
            launch_sandbox_terminal,
            inspect_worktree_diff_cmd,
            commit_worktree_cmd,
            discard_worktree_changes_cmd,
            create_agent_worktree_cmd,
            get_available_terminals_cmd,
            generate_session_handoff_cmd,
            save_session_handoff_cmd,
            resume_session_in_terminal_cmd,
            list_pending_approvals_cmd,
            resolve_approval_request_cmd,
            register_mcp_gateway_cmd,
            get_mcp_gateway_clients_status_cmd,
            migrate_mcp_gateway_cmd,
            diff_mcp_pin_cmd,
            upsert_launch_preset_cmd,
            delete_launch_preset_cmd,
            list_checkpoints_cmd,
            create_checkpoint_cmd,
            diff_checkpoint_cmd,
            restore_checkpoint_cmd,
            prune_checkpoints_cmd,
            get_tool_trace_cmd,
            reset_tool_trace_loop_cmd,
            run_doctor_cmd,
            analyze_context_diet_cmd,
            apply_claudeignore_diet_cmd,
            inspect_repo_policy_cmd,
            init_repo_policy_cmd,
            write_repo_policy_cmd,
            trust_repo_policy_cmd,
            revoke_repo_policy_cmd,
            check_repo_policy_cmd,
            get_approval_bridge_health_cmd,
            get_dashboard_bundle,
            get_attention_events
        ])
        .build(tauri::generate_context!())
        .expect("error while building Cage desktop application")
        .run(|_app_handle, event| {
            if let tauri::RunEvent::Exit = event {
                cleanup_approval_socket_on_exit();
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use cage_core::attention::pick_focus_bundle_id;
    use cage_core::cost::TokenBucket;

    #[test]
    fn popover_geometry_centers_under_tray_and_clamps_to_work_area() {
        let wa_1x = RectI32 {
            x: 0,
            y: 25,
            width: 1440,
            height: 875,
        };
        assert_eq!(
            compute_popover_physical_position(700.0, 0.0, 40.0, 24.0, 720.0, wa_1x, 360, 480, 1.0),
            (540, 30)
        );
        // Right edge clamp
        assert_eq!(
            compute_popover_physical_position(1400.0, 0.0, 40.0, 24.0, 1420.0, wa_1x, 360, 480, 1.0),
            (1072, 30)
        );
        // Left edge clamp
        assert_eq!(
            compute_popover_physical_position(0.0, 0.0, 20.0, 24.0, 10.0, wa_1x, 360, 480, 1.0),
            (8, 30)
        );

        // 2x Retina centering and clamping
        let wa_2x = RectI32 {
            x: 0,
            y: 50,
            width: 3024,
            height: 1914,
        };
        let (x2, y2) =
            compute_popover_physical_position(2900.0, 0.0, 80.0, 48.0, 2940.0, wa_2x, 720, 960, 2.0);
        assert_eq!(x2, 3024 - 720 - 16);
        assert_eq!(y2, 48 + 12);

        // Narrow monitor fallback
        let wa_narrow = RectI32 {
            x: 100,
            y: 25,
            width: 320,
            height: 400,
        };
        let (xn, yn) =
            compute_popover_physical_position(150.0, 0.0, 20.0, 24.0, 160.0, wa_narrow, 360, 480, 1.0);
        assert_eq!(xn, 100);
        assert_eq!(yn, 25);
    }

    #[test]
    fn popover_blur_debounce_prevents_immediate_reopen_on_tray_click() {
        let now = Instant::now();
        assert!(!should_open_popover_on_tray_click(
            true,
            None,
            now,
            POPOVER_BLUR_DEBOUNCE
        ));
        assert!(!should_open_popover_on_tray_click(
            false,
            Some(now),
            now + Duration::from_millis(120),
            POPOVER_BLUR_DEBOUNCE
        ));
        assert!(should_open_popover_on_tray_click(
            false,
            Some(now),
            now + Duration::from_millis(260),
            POPOVER_BLUR_DEBOUNCE
        ));
        assert!(should_open_popover_on_tray_click(
            false,
            None,
            now,
            POPOVER_BLUR_DEBOUNCE
        ));
    }

    #[test]
    fn focus_target_picks_ide_for_ide_agents_and_terminal_for_cli_agents() {
        let apps = vec![
            InstalledApp {
                id: "cursor".into(),
                name: "Cursor".into(),
                kind: "ide".into(),
                bundle_id: "com.todesktop.230313mzl4w4u92".into(),
                app_path: "/Applications/Cursor.app".into(),
            },
            InstalledApp {
                id: "vscode".into(),
                name: "VS Code".into(),
                kind: "ide".into(),
                bundle_id: "com.microsoft.VSCode".into(),
                app_path: "/Applications/Visual Studio Code.app".into(),
            },
            InstalledApp {
                id: "warp".into(),
                name: "Warp".into(),
                kind: "terminal".into(),
                bundle_id: "dev.warp.Warp-Stable".into(),
                app_path: "/Applications/Warp.app".into(),
            },
        ];
        assert_eq!(
            pick_focus_bundle_id("Cursor", &apps),
            "com.todesktop.230313mzl4w4u92"
        );
        assert_eq!(pick_focus_bundle_id("Roo Code", &apps), "com.microsoft.VSCode");
        assert_eq!(pick_focus_bundle_id("Claude Code", &apps), "dev.warp.Warp-Stable");
    }

    #[test]
    fn cost_export_helper_formats_csv_and_json_and_writes_file() {
        assert_eq!(parse_cost_window("today").unwrap(), Some(1));
        assert_eq!(parse_cost_window("7d").unwrap(), Some(7));
        assert_eq!(parse_cost_window("30d").unwrap(), Some(30));
        assert_eq!(parse_cost_window("all").unwrap(), None);
        assert!(parse_cost_window("99d").is_err());

        let report = CostReport {
            days_window: Some(7),
            files_scanned: 1,
            total: TokenBucket {
                turns: 2,
                cost_usd: 1.5,
                ..Default::default()
            },
            by_source: vec![],
            by_model: vec![],
            by_project: vec![],
            by_day: vec![],
            top_sessions: vec![],
            notes: vec![],
        };

        let csv_res = build_cost_export_from_report(&report, "7d", "csv").unwrap();
        assert_eq!(csv_res.format, "csv");
        assert_eq!(csv_res.file_name, "cage-cost-7d.csv");
        assert!(csv_res.content.contains("cost_usd"));

        let json_res = build_cost_export_from_report(&report, "7d", "json").unwrap();
        assert_eq!(json_res.format, "json");
        let parsed: serde_json::Value = serde_json::from_str(&json_res.content).unwrap();
        assert_eq!(parsed["total"]["cost_usd"], 1.5);

        assert!(build_cost_export_from_report(&report, "7d", "xml").is_err());
    }

    #[test]
    fn tray_popover_state_serializes_expected_json_keys() {
        let state = TrayPopoverState {
            today_cost_usd: 3.25,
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
                limit_usd: 15.0,
                status: "ok".into(),
                sparkline: vec![],
            },
            attention_events: vec![],
            unacknowledged_attention_count: 0,
            dev_ports: vec![],
            dev_port_count: 0,
            orphans: vec![],
            orphan_count: 0,
            orphan_memory_kb: 0,
            live_sessions: None,
            pending_approvals: vec![],
            quotas: vec![],
            loop_alerts: vec![],
            config: CageConfig::default(),
        };
        let v = serde_json::to_value(&state).unwrap();
        for key in [
            "today_cost_usd",
            "active_block_5h",
            "attention_events",
            "unacknowledged_attention_count",
            "dev_ports",
            "dev_port_count",
            "orphans",
            "orphan_count",
            "orphan_memory_kb",
            "pending_approvals",
            "config",
        ] {
            assert!(v.get(key).is_some(), "missing key {key}");
        }
    }

    #[test]
    fn validate_safe_export_path_enforces_canonical_and_blocks_escapes() {
        let base = PathBuf::from(format!("/tmp/cg_tauri_exp_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let ok_file = base.join("report.md");
        let canon = validate_safe_export_path(&ok_file, &["md", "markdown"]).unwrap();
        assert!(canon.is_absolute());
        assert_eq!(canon.file_name().and_then(|s| s.to_str()), Some("report.md"));

        assert!(validate_safe_export_path(&base.join("../escape.md"), &["md"]).is_err());
        assert!(validate_safe_export_path(&base.join(".git/config"), &["md", "config"]).is_err());
        assert!(validate_safe_export_path(&base.join(".env"), &["env"]).is_err());
        assert!(validate_safe_export_path(&base.join(".zshrc"), &["zshrc"]).is_err());
        assert!(validate_safe_export_path(&base.join("bad.exe"), &["md"]).is_err());

        #[cfg(unix)]
        {
            let link_dir = base.join("link_etc");
            std::os::unix::fs::symlink("/etc", &link_dir).unwrap();
            assert!(validate_safe_export_path(&link_dir.join("out.md"), &["md"]).is_err());

            let link_file = base.join("sym.md");
            std::os::unix::fs::symlink(base.join("target.md"), &link_file).unwrap();
            assert!(validate_safe_export_path(&link_file, &["md"]).is_err());
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn build_sandbox_cli_command_validates_agents_review_and_env_args() {
        let review_cmd = build_sandbox_cli_command(
            "review",
            "claude",
            Some("scrub"),
            &["/tmp/should_be_ignored".into()],
            &["OPENAI_API_KEY".into()],
        )
        .unwrap();
        assert!(review_cmd.contains("--profile review"));
        assert!(review_cmd.contains("--env-policy scrub"));
        assert!(!review_cmd.contains("--allow-write"));
        assert!(review_cmd.contains("--pass-env OPENAI_API_KEY"));
        assert!(review_cmd.ends_with("-- claude"));

        let strict_cmd = build_sandbox_cli_command(
            "strict",
            "codex",
            Some("inherit"),
            &["/tmp/extra dir".into()],
            &[],
        )
        .unwrap();
        assert!(strict_cmd.contains("--allow-write '/tmp/extra dir'"));
        assert!(strict_cmd.ends_with("-- codex"));

        assert!(build_sandbox_cli_command("strict", "bash;rm -rf /", None, &[], &[]).is_err());
        assert!(build_sandbox_cli_command("strict", "claude", None, &[], &["BAD=VAL".into()]).is_err());
        assert!(build_sandbox_cli_command("strict", "claude", None, &["bad\npath".into()], &[]).is_err());
    }

    #[test]
    fn approval_broker_and_socket_listener_roundtrip_allow_deny_timeout_and_replay() {
        use cage_core::approval::{
            generate_request_id, request_interactive_approval_at, send_approval_resolution_at,
        };

        let base = PathBuf::from(format!("/tmp/cg_tauri_ap_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let sock = base.join("a.sock");
        assert!(sock.as_os_str().len() <= 103);

        // Oversized path > 103 bytes must fail synchronously
        let long_sock = PathBuf::from(format!("/tmp/{}/a.sock", "x".repeat(100)));
        assert!(long_sock.as_os_str().len() > 103);
        let broker = Arc::new(ApprovalBroker::new());
        assert!(spawn_approval_listener_at(long_sock, Arc::clone(&broker), None).is_err());

        let admin_sock = base.join("admin.sock");
        let admin_token = Arc::new(generate_admin_token());
        let _handle = spawn_approval_listener_at(sock.clone(), Arc::clone(&broker), None).unwrap();
        let _admin_handle = spawn_approval_admin_listener_at(
            admin_sock.clone(),
            Arc::clone(&broker),
            None,
            Arc::clone(&admin_token),
        )
        .unwrap();

        let make_req = |ttl_secs: i64| {
            let now = Utc::now();
            PendingApprovalRequest {
                request_id: generate_request_id(),
                agent: "Claude Code".into(),
                project: "moves".into(),
                cwd: Some("/tmp/moves".into()),
                tool_name: "Bash".into(),
                summary: "cargo test".into(),
                rule_verdict: None,
                created_at: now,
                expires_at: now + chrono::Duration::seconds(ttl_secs),
            }
        };

        // 1. Allow roundtrip via authenticated admin socket + self-approval rejection on hook socket + replay rejection
        let req1 = make_req(10);
        let req1_id = req1.request_id.clone();
        let sock_req = sock.clone();
        let client_t = thread::spawn(move || {
            request_interactive_approval_at(&sock_req, &req1, Duration::from_secs(5))
        });

        let mut resolved = false;
        for _ in 0..40 {
            if !broker.list_pending().is_empty() {
                // Self-approval on hook-facing approval.sock MUST be rejected!
                assert!(!send_approval_resolution_at(
                    &sock,
                    &req1_id,
                    ApprovalDecision::Allow,
                    None,
                )
                .unwrap());
                // Admin socket without valid token MUST be rejected!
                assert!(!cage_core::approval::send_approval_resolution_with_token_at(
                    &admin_sock,
                    &req1_id,
                    ApprovalDecision::Allow,
                    None,
                    Some("wrong-token"),
                )
                .unwrap());
                // Admin socket with valid token SUCCEEDS!
                resolved = cage_core::approval::send_approval_resolution_with_token_at(
                    &admin_sock,
                    &req1_id,
                    ApprovalDecision::Allow,
                    None,
                    Some(admin_token.as_str()),
                )
                .unwrap();
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(resolved);
        let resp1 = client_t.join().unwrap().unwrap().unwrap();
        assert_eq!(resp1.request_id, req1_id);
        assert_eq!(resp1.decision, ApprovalDecision::Allow);

        // Replay of the same single-use request_id must return Ok(false)
        assert!(!cage_core::approval::send_approval_resolution_with_token_at(
            &admin_sock,
            &req1_id,
            ApprovalDecision::Allow,
            None,
            Some(admin_token.as_str()),
        )
        .unwrap());

        // 2. In-process Deny resolution
        let req2 = make_req(10);
        let req2_id = req2.request_id.clone();
        let sock_req2 = sock.clone();
        let client_t2 = thread::spawn(move || {
            request_interactive_approval_at(&sock_req2, &req2, Duration::from_secs(5))
        });
        let mut denied = false;
        for _ in 0..40 {
            if broker.list_pending().iter().any(|r| r.request_id == req2_id) {
                denied = broker.resolve(&req2_id, ApprovalDecision::Deny, Some("nope".into()));
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(denied);
        let resp2 = client_t2.join().unwrap().unwrap().unwrap();
        assert_eq!(resp2.decision, ApprovalDecision::Deny);

        // 3. Silent timeout removes entry from pending list
        let req3 = make_req(1);
        let req3_id = req3.request_id.clone();
        let resp3 = request_interactive_approval_at(&sock, &req3, Duration::from_secs(4))
            .unwrap()
            .unwrap();
        assert_eq!(resp3.decision, ApprovalDecision::Timeout);
        assert!(!broker.list_pending().iter().any(|r| r.request_id == req3_id));

        // 4. Admin socket Resolve trims padded request_id and emits clean_id
        let req4 = make_req(10);
        let req4_id = req4.request_id.clone();
        let sock_req4 = sock.clone();
        let client_t4 = thread::spawn(move || {
            request_interactive_approval_at(&sock_req4, &req4, Duration::from_secs(5))
        });

        let mut sent_padded = false;
        for _ in 0..40 {
            if broker.list_pending().iter().any(|r| r.request_id == req4_id) {
                let mut stream = UnixStream::connect(&admin_sock).unwrap();
                let wire = ApprovalWireMessage::Resolve {
                    request_id: format!("  {req4_id}  "),
                    decision: ApprovalDecision::Allow,
                    reason: None,
                    token: Some(admin_token.to_string()),
                };
                let line = format!("{}\n", serde_json::to_string(&wire).unwrap());
                stream.write_all(line.as_bytes()).unwrap();
                stream.flush().unwrap();
                let mut ack = String::new();
                BufReader::new(&stream).read_line(&mut ack).unwrap();
                let ack_json: serde_json::Value = serde_json::from_str(ack.trim()).unwrap();
                assert_eq!(ack_json["ok"], true);
                sent_padded = true;
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(sent_padded);
        let resp4 = client_t4.join().unwrap().unwrap().unwrap();
        assert_eq!(resp4.request_id, req4_id);
        assert_eq!(resp4.decision, ApprovalDecision::Allow);

        // Verify resolve_approval_stream_message returns trimmed request_id for event emission
        let req5 = make_req(10);
        let req5_id = req5.request_id.clone();
        let (_sanitized5, _rx5) = broker.register(req5).unwrap();
        let (ok5, ev5) = resolve_approval_stream_message(
            &broker,
            &format!("  {req5_id}\t"),
            ApprovalDecision::Deny,
            Some(" trimmed ".into()),
        );
        assert!(ok5);
        let ev5 = ev5.unwrap();
        assert_eq!(ev5.request_id, req5_id);
        assert_eq!(ev5.decision, ApprovalDecision::Deny);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn notify_filter_respects_all_approvals_and_off() {
        assert!(should_send_notification("all", true));
        assert!(should_send_notification("all", false));
        assert!(should_send_notification("approvals", true));
        assert!(!should_send_notification("approvals", false));
        assert!(!should_send_notification("off", true));
        assert!(!should_send_notification("off", false));
    }

    #[test]
    fn open_folder_and_approval_broker_enforce_l02_and_i01_hardening() {
        let base = PathBuf::from(format!("/tmp/cg_tauri_m5_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let dir = base.join("proj");
        let file = base.join("evil.command");
        let app_dir = base.join("Evil.app");
        fs::create_dir_all(&dir).unwrap();
        fs::create_dir_all(&app_dir).unwrap();
        fs::write(&file, "#!/bin/sh\necho hi\n").unwrap();

        // L-02: rejects .. and control chars; files, .app, and macOS bundle/package dirs use `open -R` (is_plain_dir = false)
        assert!(resolve_safe_open_folder_target("../etc").is_err());
        assert!(resolve_safe_open_folder_target("bad\0path").is_err());
        let (_canon_dir, is_dir_true) =
            resolve_safe_open_folder_target(&dir.display().to_string()).unwrap();
        assert!(is_dir_true);
        for plain_name in ["my.project", "v1.0", ".worktrees"] {
            let plain_dir = base.join(plain_name);
            fs::create_dir_all(&plain_dir).unwrap();
            let (_canon_plain, is_plain_true) =
                resolve_safe_open_folder_target(&plain_dir.display().to_string()).unwrap();
            assert!(is_plain_true, "expected is_plain_dir == true for {plain_name}");
        }

        let (_canon_file, is_dir_file) =
            resolve_safe_open_folder_target(&file.display().to_string()).unwrap();
        assert!(!is_dir_file);
        let (_canon_app, is_dir_app) =
            resolve_safe_open_folder_target(&app_dir.display().to_string()).unwrap();
        assert!(!is_dir_app);

        for bundle_name in [
            "Evil.workflow",
            "Evil.pkg",
            "Evil.mpkg",
            "Evil.scptd",
            "Evil.bundle",
            "Evil.prefPane",
            "Evil.sparsebundle",
        ] {
            let bundle_dir = base.join(bundle_name);
            fs::create_dir_all(&bundle_dir).unwrap();
            let (_canon_bundle, is_bundle_plain) =
                resolve_safe_open_folder_target(&bundle_dir.display().to_string()).unwrap();
            assert!(
                !is_bundle_plain,
                "expected is_plain_dir == false for {bundle_name}"
            );
        }

        let custom_plist_bundle = base.join("Custom.myext");
        fs::create_dir_all(custom_plist_bundle.join("Contents")).unwrap();
        fs::write(
            custom_plist_bundle.join("Contents").join("Info.plist"),
            "<plist/>",
        )
        .unwrap();
        let (_canon_custom, is_custom_plain) =
            resolve_safe_open_folder_target(&custom_plist_bundle.display().to_string()).unwrap();
        assert!(
            !is_custom_plain,
            "expected is_plain_dir == false for directory with Contents/Info.plist"
        );

        // I-01: expired request rejected synchronously; cwd & rule_verdict redacted
        let broker = ApprovalBroker::new();
        let past = Utc::now() - chrono::Duration::seconds(5);
        assert!(broker
            .register(PendingApprovalRequest {
                request_id: "expired-req-1".into(),
                agent: "Claude Code".into(),
                project: "moves".into(),
                cwd: None,
                tool_name: "Bash".into(),
                summary: "ls".into(),
                rule_verdict: None,
                created_at: past,
                expires_at: past,
            })
            .is_err());

        let secret = ["sk-", "ant-", "api03-", "ApprovalCwdSecret1234567890abcd"].concat();
        let future = Utc::now() + chrono::Duration::seconds(30);
        let (sanitized, _rx) = broker
            .register(PendingApprovalRequest {
                request_id: "valid-req-1".into(),
                agent: format!("Agent-{secret}"),
                project: format!("Proj-{secret}"),
                cwd: Some(format!("/tmp/work_{secret}")),
                tool_name: format!("Tool-{secret}"),
                summary: format!("run {secret}"),
                rule_verdict: Some(format!("warn:{secret}")),
                created_at: Utc::now(),
                expires_at: future,
            })
            .unwrap();
        assert!(!sanitized.agent.contains(&secret));
        assert!(!sanitized.project.contains(&secret));
        assert!(!sanitized.tool_name.contains(&secret));
        assert!(!sanitized.summary.contains(&secret));
        assert!(!sanitized.cwd.unwrap().contains(&secret));
        assert!(!sanitized.rule_verdict.unwrap().contains(&secret));

        // I-03: open_external_url rejects whitespace & control characters
        assert!(validate_external_https_url("https://example.com\tbad").is_err());
        assert!(validate_external_https_url("https://example.com\0bad").is_err());
        assert!(validate_external_https_url("http://example.com").is_err());

        // Wave 7: Hook socket rejects List (prevents self-approval), while token-authenticated Admin socket succeeds
        let sock = PathBuf::from(format!("/tmp/cg_list_hook_{}.sock", std::process::id()));
        let admin_sock = PathBuf::from(format!("/tmp/cg_list_adm_{}.sock", std::process::id()));
        let _ = fs::remove_file(&sock);
        let _ = fs::remove_file(&admin_sock);
        let broker_arc = Arc::new(ApprovalBroker::new());
        let (_san2, _rx2) = broker_arc
            .register(PendingApprovalRequest {
                request_id: "list-req-1".into(),
                agent: "Claude Code".into(),
                project: "moves".into(),
                cwd: Some("/tmp/moves".into()),
                tool_name: "Bash".into(),
                summary: "cargo test".into(),
                rule_verdict: None,
                created_at: Utc::now(),
                expires_at: Utc::now() + chrono::Duration::seconds(30),
            })
            .unwrap();
        let tok = Arc::new(generate_admin_token());
        let _listener =
            spawn_approval_listener_at(sock.clone(), Arc::clone(&broker_arc), None).unwrap();
        let _admin_listener = spawn_approval_admin_listener_at(
            admin_sock.clone(),
            Arc::clone(&broker_arc),
            None,
            Arc::clone(&tok),
        )
        .unwrap();
        // Hook-facing socket must return empty/unauthorized (no pending list leak)
        let hook_listed = cage_core::approval::list_pending_approvals_at(&sock).unwrap_or_default();
        assert!(hook_listed.is_empty());
        // Admin socket without token must fail/empty
        let unauth_listed =
            cage_core::approval::list_pending_approvals_at(&admin_sock).unwrap_or_default();
        assert!(unauth_listed.is_empty());
        // Admin socket with valid bearer token returns pending requests
        let listed = cage_core::approval::list_pending_approvals_with_token_at(
            &admin_sock,
            Some(tok.as_str()),
        )
        .unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].request_id, "list-req-1");
        assert_eq!(listed[0].summary, "cargo test");
        let _ = fs::remove_file(&sock);
        let _ = fs::remove_file(&admin_sock);

        let _ = fs::remove_dir_all(&base);
    }
}
