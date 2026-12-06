use super::sandbox::build_sandbox_cli_command;
use crate::commands::spawn_blocking_res;
use crate::tray::{expand_tilde_path, LAST_STALLED_COUNT};
use cage_core::checkpoint::{
    create_checkpoint as core_create_checkpoint, diff_checkpoint as core_diff_checkpoint,
    list_checkpoints as core_list_checkpoints, prune_checkpoints as core_prune_checkpoints,
    restore_checkpoint as core_restore_checkpoint, CheckpointCreateResult, CheckpointDiffResult,
    CheckpointItem, CheckpointPruneResult, CheckpointRestoreResult,
};
use cage_core::config::load_config;
use cage_core::sessions::{
    build_resume_command as core_build_resume_command,
    focus_live_session as core_focus_live_session,
    generate_session_handoff as core_generate_session_handoff, scan_live_sessions_cached,
    terminate_live_session as core_terminate_live_session, LiveSessionsReport, ResumePlan,
    SessionHandoffReport,
};
use cage_core::system::{
    launch_command_in_terminal, resolve_preferred_terminal, TerminalLaunchResult,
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
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::Duration;

#[tauri::command]
pub(crate) async fn get_live_sessions(
    max_age_mins: Option<u64>,
) -> Result<LiveSessionsReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let rpt = scan_live_sessions_cached(max_age_mins.unwrap_or(90), Duration::from_secs(5));
        LAST_STALLED_COUNT.store(rpt.stalled_count, Ordering::Relaxed);
        rpt
    })
    .await
    .map_err(|e| format!("扫描实时会话异常: {e}"))
}

#[tauri::command]
pub(crate) async fn focus_live_session_cmd(
    agent_name: String,
    project_path: String,
) -> Result<String, String> {
    spawn_blocking_res("聚焦会话窗口异常", move || {
        core_focus_live_session(&agent_name, &project_path)
    })
    .await
}

#[tauri::command]
pub(crate) async fn terminate_live_session_cmd(
    pid: u32,
    force: Option<bool>,
) -> Result<String, String> {
    spawn_blocking_res("终止会话进程异常", move || {
        core_terminate_live_session(pid, force.unwrap_or(false), false)
    })
    .await
}

#[tauri::command]
pub(crate) async fn scan_worktrees_radar_cmd(
    include_bloat: bool,
) -> Result<WorktreeRadarReport, String> {
    tauri::async_runtime::spawn_blocking(move || core_scan_worktrees(&[], include_bloat))
        .await
        .map_err(|e| format!("扫描 Worktree 雷达线程异常: {e}"))
}

#[tauri::command]
pub(crate) async fn prune_worktree_cmd(
    worktree_path: String,
    force: bool,
    dry_run: bool,
) -> Result<WorktreePruneResult, String> {
    spawn_blocking_res("清理 Worktree 线程异常", move || {
        let wt = expand_tilde_path(worktree_path.trim())
            .display()
            .to_string();
        core_prune_worktree(&wt, force, dry_run)
    })
    .await
}

#[tauri::command]
pub(crate) async fn search_session_transcripts_cmd(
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
            days,
            limit.unwrap_or(18),
        )
    })
    .await
    .map_err(|e| format!("检索历史会话线程异常: {e}"))
}

#[tauri::command]
pub(crate) async fn replay_session_transcript_cmd(
    session_ref: String,
    redact: bool,
    anonymize_paths: bool,
    limit: Option<usize>,
) -> Result<SessionReplayReport, String> {
    spawn_blocking_res("回放历史会话线程异常", move || {
        core_replay_session_transcript(&session_ref, redact, anonymize_paths, limit.unwrap_or(150))
    })
    .await
}

#[tauri::command]
pub(crate) async fn export_session_transcript_cmd(
    session_ref: String,
    format: String,
    redact: bool,
    anonymize_paths: bool,
    out_path: Option<String>,
) -> Result<SessionExportResult, String> {
    spawn_blocking_res("导出会话回放线程异常", move || -> Result<SessionExportResult, String> {
        let ext = if format.eq_ignore_ascii_case("html") {
            "html"
        } else {
            "md"
        };
        let pb = crate::commands::resolve_default_export_path(out_path, "session-replay", ext);
        let safe_pb = crate::commands::billing::validate_safe_export_path(
            &pb,
            &["md", "markdown", "html", "htm"],
        )?;
        core_export_session_transcript(&session_ref, &format, redact, anonymize_paths, Some(&safe_pb))
            .map_err(|e| e.to_string())
    })
    .await
}

#[tauri::command]
pub(crate) async fn list_checkpoints_cmd(repo_path: String) -> Result<Vec<CheckpointItem>, String> {
    spawn_blocking_res("读取影子快照列表异常", move || {
        let repo = expand_tilde_path(repo_path.trim()).display().to_string();
        core_list_checkpoints(&repo)
    })
    .await
}

#[tauri::command]
pub(crate) async fn create_checkpoint_cmd(
    repo_path: String,
    label: Option<String>,
    agent: Option<String>,
) -> Result<CheckpointCreateResult, String> {
    spawn_blocking_res("创建影子快照异常", move || {
        let repo = expand_tilde_path(repo_path.trim()).display().to_string();
        core_create_checkpoint(&repo, label.as_deref(), agent.as_deref(), false)
    })
    .await
}

#[tauri::command]
pub(crate) async fn diff_checkpoint_cmd(
    repo_path: String,
    checkpoint_id: String,
) -> Result<CheckpointDiffResult, String> {
    spawn_blocking_res("比对影子快照异常", move || {
        let repo = expand_tilde_path(repo_path.trim()).display().to_string();
        core_diff_checkpoint(&repo, &checkpoint_id)
    })
    .await
}

#[tauri::command]
pub(crate) async fn restore_checkpoint_cmd(
    repo_path: String,
    checkpoint_id: String,
    files: Vec<String>,
    dry_run: bool,
) -> Result<CheckpointRestoreResult, String> {
    spawn_blocking_res("回滚影子快照异常", move || {
        let repo = expand_tilde_path(repo_path.trim()).display().to_string();
        core_restore_checkpoint(&repo, &checkpoint_id, &files, dry_run)
    })
    .await
}

#[tauri::command]
pub(crate) async fn prune_checkpoints_cmd(
    repo_path: String,
    keep: usize,
    dry_run: bool,
) -> Result<CheckpointPruneResult, String> {
    spawn_blocking_res("清理影子快照异常", move || {
        let repo = expand_tilde_path(repo_path.trim()).display().to_string();
        core_prune_checkpoints(&repo, keep, dry_run)
    })
    .await
}

#[tauri::command]
pub(crate) async fn inspect_worktree_diff_cmd(
    worktree_path: String,
    base_ref: Option<String>,
    include_untracked: Option<bool>,
) -> Result<WorktreeDiffReport, String> {
    spawn_blocking_res("检查 Worktree 变更线程异常", move || {
        let wt = expand_tilde_path(worktree_path.trim())
            .display()
            .to_string();
        core_inspect_worktree_diff(&wt, base_ref.as_deref(), include_untracked.unwrap_or(true))
    })
    .await
}

#[tauri::command]
pub(crate) async fn commit_worktree_cmd(
    worktree_path: String,
    message: String,
    stage_all: bool,
    bypass_gate: Option<bool>,
) -> Result<WorktreeCommitResult, String> {
    spawn_blocking_res("提交 Worktree 变更线程异常", move || {
        let wt = expand_tilde_path(worktree_path.trim())
            .display()
            .to_string();
        core_commit_worktree(&wt, &message, stage_all, bypass_gate.unwrap_or(false))
    })
    .await
}

#[tauri::command]
pub(crate) async fn discard_worktree_changes_cmd(
    worktree_path: String,
    files: Vec<String>,
    dry_run: bool,
) -> Result<WorktreeDiscardResult, String> {
    spawn_blocking_res("丢弃 Worktree 变更线程异常", move || {
        let wt = expand_tilde_path(worktree_path.trim())
            .display()
            .to_string();
        core_discard_worktree_changes(&wt, &files, dry_run)
    })
    .await
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub(crate) async fn create_agent_worktree_cmd(
    repo_path: String,
    branch: String,
    base_ref: Option<String>,
    copy_env: bool,
    allocate_port: bool,
    agent: Option<String>,
    profile: Option<String>,
    terminal: Option<String>,
) -> Result<WorktreeCreateResult, String> {
    spawn_blocking_res("创建隔离工作区失败", move || -> Result<WorktreeCreateResult, String> {
        let planned_launch = if let Some(ag) = agent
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
                .unwrap_or(cfg.preferred_terminal.as_str())
                .to_string();
            if resolve_preferred_terminal(&term_id).is_none() {
                let label = if term_id.is_empty() {
                    "auto"
                } else {
                    term_id.as_str()
                };
                return Err(format!("未检测到可用的终端应用（{label}）"));
            }
            Some((cmd, term_id))
        } else {
            None
        };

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

        if let Some((cmd, term_id)) = planned_launch {
            match launch_command_in_terminal(&term_id, Path::new(&res.worktree_path), &cmd) {
                Ok(launch) => {
                    res.launched_terminal = Some(launch.terminal_name);
                }
                Err(err) => {
                    res.launched_terminal = None;
                    res.message = format!("{}；但启动终端失败：{err}", res.message);
                }
            }
        }
        Ok(res)
    })
    .await
}

#[tauri::command]
pub(crate) async fn generate_session_handoff_cmd(
    session_ref: String,
    target_agent: String,
    max_chars: Option<usize>,
) -> Result<SessionHandoffReport, String> {
    spawn_blocking_res("生成交接摘要线程异常", move || {
        core_generate_session_handoff(&session_ref, &target_agent, max_chars.unwrap_or(6000), None)
    })
    .await
}

#[tauri::command]
pub(crate) async fn save_session_handoff_cmd(
    session_ref: String,
    target_agent: String,
    out_path: Option<String>,
) -> Result<SessionHandoffReport, String> {
    spawn_blocking_res("保存交接摘要线程异常", move || -> Result<SessionHandoffReport, String> {
        let pb = crate::commands::resolve_default_export_path(out_path, "handoff", "md");
        let safe_pb =
            crate::commands::billing::validate_safe_export_path(&pb, &["md", "markdown"])?;
        core_generate_session_handoff(&session_ref, &target_agent, 6000, Some(&safe_pb))
            .map_err(|e| e.to_string())
    })
    .await
}

#[tauri::command]
pub(crate) async fn resume_session_in_terminal_cmd(
    session_ref: String,
    terminal: Option<String>,
) -> Result<TerminalLaunchResult, String> {
    spawn_blocking_res("恢复会话线程异常", move || -> Result<TerminalLaunchResult, String> {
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
