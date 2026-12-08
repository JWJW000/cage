use crate::approval_bridge::{
    current_approval_bridge_health, is_valid_approval_request_id, ApprovalBridgeHealth,
    ApprovalBroker, ApprovalResolvedEvent,
};
use crate::commands::{expand_trimmed_path, spawn_blocking_res};
use crate::tray::LAST_UNACKED_ATTENTION;
use cage_core::approval::{ApprovalDecision, PendingApprovalRequest};
use cage_core::attention::{
    acknowledge_attention_event as core_acknowledge_attention_event,
    clear_attention_events as core_clear_attention_events, count_unacknowledged_attention_events,
    focus_attention_target as core_focus_attention_target,
};
use cage_core::config::load_config;
use cage_core::guard::{
    install_agent_hook, list_agent_hooks, read_guard_events, uninstall_agent_hook, AgentHookInfo,
    GuardEvent, HookInstallResult,
};
use cage_core::sessions::{
    build_resume_command as core_build_resume_command,
    focus_live_session as core_focus_live_session,
    generate_session_handoff as core_generate_session_handoff,
    launch_handoff_for_worktree as core_launch_handoff_for_worktree,
    terminate_live_session_checked as core_terminate_live_session_checked, HandoffLaunchOptions,
    HandoffLaunchResult, ResumePlan, SessionHandoffReport,
};
use cage_core::system::{launch_command_in_terminal, TerminalLaunchResult};
use cage_core::transcripts::{
    replay_session_transcript as core_replay_session_transcript,
    search_session_transcripts as core_search_session_transcripts, SessionReplayReport,
    SessionSearchReport,
};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tauri::{AppHandle, Emitter};

#[tauri::command]
pub(crate) async fn launch_handoff_for_worktree(
    mut opts: HandoffLaunchOptions,
) -> Result<HandoffLaunchResult, String> {
    spawn_blocking_res("发起跨 Agent 接力失败", move || {
        opts.worktree_path = expand_trimmed_path(&opts.worktree_path);
        core_launch_handoff_for_worktree(&opts)
    })
    .await
}

#[tauri::command]
pub(crate) async fn generate_session_handoff(
    session_ref: String,
    target_agent: String,
    max_chars: Option<usize>,
) -> Result<SessionHandoffReport, String> {
    spawn_blocking_res("生成交接摘要失败", move || {
        core_generate_session_handoff(&session_ref, &target_agent, max_chars.unwrap_or(6000), None)
    })
    .await
}

#[tauri::command]
pub(crate) async fn replay_session_transcript(
    session_ref: String,
    redact: bool,
    anonymize_paths: bool,
    limit: Option<usize>,
) -> Result<SessionReplayReport, String> {
    spawn_blocking_res("读取会话回放失败", move || {
        core_replay_session_transcript(&session_ref, redact, anonymize_paths, limit.unwrap_or(150))
    })
    .await
}

#[tauri::command]
pub(crate) async fn search_session_transcripts(
    query: String,
    project: Option<String>,
    agent: Option<String>,
    days: Option<u32>,
    limit: Option<usize>,
) -> Result<SessionSearchReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        core_search_session_transcripts(
            &query,
            project.as_deref(),
            agent.as_deref(),
            days,
            limit.unwrap_or(20),
        )
    })
    .await
    .map_err(|e| format!("检索历史会话失败: {e}"))
}

#[tauri::command]
pub(crate) async fn resume_session_in_terminal(
    session_ref: String,
    terminal: Option<String>,
) -> Result<TerminalLaunchResult, String> {
    spawn_blocking_res("恢复会话失败", move || -> Result<TerminalLaunchResult, String> {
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
}

#[tauri::command]
pub(crate) async fn focus_live_session(
    agent_name: String,
    project_path: String,
) -> Result<String, String> {
    spawn_blocking_res("聚焦会话窗口失败", move || {
        let proj = expand_trimmed_path(&project_path);
        core_focus_live_session(&agent_name, &proj)
    })
    .await
}

#[tauri::command]
pub(crate) async fn terminate_live_session(
    pid: u32,
    force: Option<bool>,
    expected_start_time: Option<u64>,
) -> Result<String, String> {
    spawn_blocking_res("终止会话进程失败", move || {
        core_terminate_live_session_checked(
            pid,
            expected_start_time,
            force.unwrap_or(false),
            false,
        )
    })
    .await
}

#[tauri::command]
pub(crate) async fn acknowledge_attention_event(app: AppHandle, id: String) -> Result<bool, String> {
    let (ok, unacked) = spawn_blocking_res(
        "确认提醒事件失败",
        move || -> Result<(bool, usize), String> {
            let ok = core_acknowledge_attention_event(&id).map_err(|e| e.to_string())?;
            let unacked = count_unacknowledged_attention_events();
            LAST_UNACKED_ATTENTION.store(unacked, Ordering::Relaxed);
            Ok((ok, unacked))
        },
    )
    .await?;
    let _ = app.emit("cage://attention-changed", unacked);
    Ok(ok)
}

#[tauri::command]
pub(crate) async fn clear_attention_events(
    app: AppHandle,
    acknowledged_only: Option<bool>,
) -> Result<usize, String> {
    let ack_only = acknowledged_only.unwrap_or(false);
    let (removed, unacked) = spawn_blocking_res(
        "清理提醒事件失败",
        move || -> Result<(usize, usize), String> {
            let removed = core_clear_attention_events(ack_only).map_err(|e| e.to_string())?;
            let unacked = count_unacknowledged_attention_events();
            LAST_UNACKED_ATTENTION.store(unacked, Ordering::Relaxed);
            Ok((removed, unacked))
        },
    )
    .await?;
    let _ = app.emit("cage://attention-changed", unacked);
    Ok(removed)
}

#[tauri::command]
pub(crate) async fn focus_attention_target(
    app: AppHandle,
    cwd: Option<String>,
    agent: Option<String>,
    event_id: Option<String>,
) -> Result<String, String> {
    let (msg, acked_unacked) = spawn_blocking_res(
        "聚焦目标终端失败",
        move || -> Result<(String, Option<usize>), String> {
            let agent_name = agent.unwrap_or_else(|| "Claude Code".to_string());
            let expanded_cwd = cwd
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(expand_trimmed_path);
            let msg = core_focus_attention_target(&agent_name, expanded_cwd.as_deref())
                .map_err(|e| e.to_string())?;
            let unacked = if let Some(ref eid) = event_id {
                let _ = core_acknowledge_attention_event(eid);
                let cnt = count_unacknowledged_attention_events();
                LAST_UNACKED_ATTENTION.store(cnt, Ordering::Relaxed);
                Some(cnt)
            } else {
                None
            };
            Ok((msg, unacked))
        },
    )
    .await?;

    if let Some(unacked) = acked_unacked {
        let _ = app.emit("cage://attention-changed", unacked);
    }
    Ok(msg)
}

#[tauri::command]
pub(crate) fn get_approval_bridge_health() -> ApprovalBridgeHealth {
    current_approval_bridge_health()
}

#[tauri::command]
pub(crate) fn list_pending_approvals(
    broker: tauri::State<'_, Arc<ApprovalBroker>>,
) -> Vec<PendingApprovalRequest> {
    broker.list_pending()
}

#[tauri::command]
pub(crate) fn resolve_approval_request(
    app: AppHandle,
    broker: tauri::State<'_, Arc<ApprovalBroker>>,
    request_id: String,
    allow: bool,
    reason: Option<String>,
) -> Result<bool, String> {
    let clean_id = request_id.trim();
    if !is_valid_approval_request_id(clean_id) {
        return Err("非法的审批编号".into());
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
pub(crate) async fn get_agent_hooks() -> Result<Vec<AgentHookInfo>, String> {
    tauri::async_runtime::spawn_blocking(list_agent_hooks)
        .await
        .map_err(|e| format!("读取 Agent Hook 状态失败: {e}"))
}

#[tauri::command]
pub(crate) async fn toggle_agent_hook(
    agent_id: String,
    install: bool,
) -> Result<HookInstallResult, String> {
    spawn_blocking_res("切换 Agent Hook 失败", move || {
        if install {
            install_agent_hook(&agent_id, false, None)
        } else {
            uninstall_agent_hook(&agent_id, false)
        }
    })
    .await
}

#[tauri::command]
pub(crate) async fn get_guard_events(limit: Option<usize>) -> Result<Vec<GuardEvent>, String> {
    let lim = limit.unwrap_or(30).clamp(1, 200);
    tauri::async_runtime::spawn_blocking(move || read_guard_events(lim))
        .await
        .map_err(|e| format!("读取拦截日志失败: {e}"))
}
