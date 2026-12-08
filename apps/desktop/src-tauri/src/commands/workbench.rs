use crate::approval_bridge::{current_approval_bridge_health, ApprovalBroker};
use crate::commands::{expand_trimmed_path, spawn_blocking_res};
use crate::tray::{
    update_tray_from_snapshot, update_tray_from_summary, TrayPopoverState, WorkbenchBundle,
};
use cage_core::checkpoint::{
    create_checkpoint as core_create_checkpoint, diff_checkpoint as core_diff_checkpoint,
    list_checkpoints as core_list_checkpoints, prune_checkpoints as core_prune_checkpoints,
    restore_checkpoint as core_restore_checkpoint, CheckpointCreateResult, CheckpointDiffResult,
    CheckpointItem, CheckpointPruneResult, CheckpointRestoreResult,
};
use cage_core::config::{add_pinned_repo, remove_pinned_repo, CageConfig};
use cage_core::worktrees::{
    commit_worktree as core_commit_worktree, compare_worktree_file as core_compare_worktree_file,
    create_agent_worktree as core_create_agent_worktree,
    discard_worktree_changes as core_discard_worktree_changes,
    dispatch_agent_worktree as core_dispatch_agent_worktree,
    inspect_worktree_diff as core_inspect_worktree_diff, land_worktree as core_land_worktree,
    preview_land_worktree as core_preview_land_worktree, prune_worktree as core_prune_worktree,
    sync_worktree_from_base as core_sync_worktree_from_base, WorktreeCommitResult,
    WorktreeCreateOptions, WorktreeCreateResult, WorktreeDiffReport, WorktreeDiscardResult,
    WorktreeDispatchOptions, WorktreeDispatchResult, WorktreeFileCompareReport,
    WorktreeLandOptions, WorktreeLandPreview, WorktreeLandResult, WorktreePruneResult,
    WorktreeSyncResult,
};
use cage_core::{collect_workbench_snapshot, TraySummary};
use std::sync::Arc;
use tauri::{AppHandle, Manager};

#[tauri::command]
pub(crate) async fn get_workbench_bundle(
    app: AppHandle,
    force_refresh: Option<bool>,
) -> Result<WorkbenchBundle, String> {
    let fresh = force_refresh.unwrap_or(false);
    let broker = Arc::clone(&*app.state::<Arc<ApprovalBroker>>());
    let bundle = tauri::async_runtime::spawn_blocking(move || {
        let snapshot = collect_workbench_snapshot(&[], fresh);
        let pending_approvals = broker.list_pending();
        let approval_bridge = current_approval_bridge_health();
        WorkbenchBundle {
            snapshot,
            pending_approvals,
            approval_bridge,
        }
    })
    .await
    .map_err(|e| format!("刷新工作台状态失败: {e}"))?;

    update_tray_from_snapshot(&app, &bundle.snapshot);
    Ok(bundle)
}

#[tauri::command]
pub(crate) async fn get_tray_popover_state(app: AppHandle) -> Result<TrayPopoverState, String> {
    let broker = Arc::clone(&*app.state::<Arc<ApprovalBroker>>());
    let (state, summary) = tauri::async_runtime::spawn_blocking(move || {
        let snap = collect_workbench_snapshot(&[], false);
        let unacked = snap
            .attention_events
            .iter()
            .filter(|e| !e.acknowledged)
            .count();
        let latest_attention_event = snap.attention_events.first().cloned();
        let summary = TraySummary {
            active_sessions: snap.live_sessions.working_count,
            attention_sessions: snap.live_sessions.waiting_count + snap.live_sessions.stalled_count,
            total_worktrees: snap.worktrees.total_worktrees,
            collision_count: snap.worktrees.collision_count,
            dev_port_count: snap.ports.len(),
            unacked_attention_count: unacked,
            latest_attention_event,
            config: snap.config.clone(),
        };
        let mut dev_ports = snap.ports;
        dev_ports.truncate(6);
        let state = TrayPopoverState {
            summary: summary.clone(),
            worktrees: snap.worktrees,
            live_sessions: snap.live_sessions,
            attention_events: snap.attention_events,
            pending_approvals: broker.list_pending(),
            dev_ports,
        };
        (state, summary)
    })
    .await
    .map_err(|e| format!("读取托盘工作台状态失败: {e}"))?;

    update_tray_from_summary(&app, &summary);
    Ok(state)
}

#[tauri::command]
pub(crate) async fn dispatch_agent_worktree(
    mut opts: WorktreeDispatchOptions,
) -> Result<WorktreeDispatchResult, String> {
    spawn_blocking_res("派发并行任务失败", move || {
        opts.repo_path = expand_trimmed_path(&opts.repo_path);
        core_dispatch_agent_worktree(&opts)
    })
    .await
}

#[tauri::command]
pub(crate) async fn create_agent_worktree(
    mut opts: WorktreeCreateOptions,
) -> Result<WorktreeCreateResult, String> {
    spawn_blocking_res("创建工作区失败", move || {
        opts.repo_path = expand_trimmed_path(&opts.repo_path);
        core_create_agent_worktree(&opts)
    })
    .await
}

#[tauri::command]
pub(crate) async fn inspect_worktree_diff(
    worktree_path: String,
    base_ref: Option<String>,
    include_untracked: Option<bool>,
) -> Result<WorktreeDiffReport, String> {
    spawn_blocking_res("读取工作区变更失败", move || {
        let wt = expand_trimmed_path(&worktree_path);
        core_inspect_worktree_diff(&wt, base_ref.as_deref(), include_untracked.unwrap_or(true))
    })
    .await
}

#[tauri::command]
pub(crate) async fn compare_worktree_file(
    worktree_a: String,
    worktree_b: String,
    rel_path: String,
) -> Result<WorktreeFileCompareReport, String> {
    spawn_blocking_res("对比跨工作区文件失败", move || {
        let a = expand_trimmed_path(&worktree_a);
        let b = expand_trimmed_path(&worktree_b);
        core_compare_worktree_file(&a, &b, &rel_path)
    })
    .await
}

#[tauri::command]
pub(crate) async fn commit_worktree(
    worktree_path: String,
    message: String,
    stage_all: bool,
    bypass_gate: Option<bool>,
) -> Result<WorktreeCommitResult, String> {
    spawn_blocking_res("提交工作区改动失败", move || {
        let wt = expand_trimmed_path(&worktree_path);
        core_commit_worktree(&wt, &message, stage_all, bypass_gate.unwrap_or(false))
    })
    .await
}

#[tauri::command]
pub(crate) async fn preview_land_worktree(
    worktree_path: String,
    target_branch: Option<String>,
    strategy: Option<String>,
) -> Result<WorktreeLandPreview, String> {
    spawn_blocking_res("预检合入状态失败", move || {
        let wt = expand_trimmed_path(&worktree_path);
        let strat = strategy.as_deref().unwrap_or("squash");
        core_preview_land_worktree(&wt, target_branch.as_deref(), strat)
    })
    .await
}

#[tauri::command]
pub(crate) async fn land_worktree(mut opts: WorktreeLandOptions) -> Result<WorktreeLandResult, String> {
    spawn_blocking_res("合入主分支失败", move || {
        opts.worktree_path = expand_trimmed_path(&opts.worktree_path);
        core_land_worktree(&opts)
    })
    .await
}

#[tauri::command]
pub(crate) async fn sync_worktree_from_base(
    worktree_path: String,
    base_branch: Option<String>,
    mode: Option<String>,
) -> Result<WorktreeSyncResult, String> {
    spawn_blocking_res("同步主分支失败", move || {
        let wt = expand_trimmed_path(&worktree_path);
        let m = mode.as_deref().unwrap_or("merge");
        core_sync_worktree_from_base(&wt, base_branch.as_deref(), m)
    })
    .await
}

#[tauri::command]
pub(crate) async fn discard_worktree_changes(
    worktree_path: String,
    files: Vec<String>,
    dry_run: bool,
) -> Result<WorktreeDiscardResult, String> {
    spawn_blocking_res("还原工作区改动失败", move || {
        let wt = expand_trimmed_path(&worktree_path);
        core_discard_worktree_changes(&wt, &files, dry_run)
    })
    .await
}

#[tauri::command]
pub(crate) async fn prune_worktree(
    worktree_path: String,
    force: bool,
    dry_run: bool,
) -> Result<WorktreePruneResult, String> {
    spawn_blocking_res("移除工作区失败", move || {
        let wt = expand_trimmed_path(&worktree_path);
        core_prune_worktree(&wt, force, dry_run)
    })
    .await
}

#[tauri::command]
pub(crate) async fn list_checkpoints(repo_path: String) -> Result<Vec<CheckpointItem>, String> {
    spawn_blocking_res("读取快照列表失败", move || {
        let repo = expand_trimmed_path(&repo_path);
        core_list_checkpoints(&repo)
    })
    .await
}

#[tauri::command]
pub(crate) async fn create_checkpoint(
    repo_path: String,
    label: Option<String>,
    agent: Option<String>,
) -> Result<CheckpointCreateResult, String> {
    spawn_blocking_res("创建快照失败", move || {
        let repo = expand_trimmed_path(&repo_path);
        core_create_checkpoint(&repo, label.as_deref(), agent.as_deref(), false)
    })
    .await
}

#[tauri::command]
pub(crate) async fn diff_checkpoint(
    repo_path: String,
    checkpoint_id: String,
) -> Result<CheckpointDiffResult, String> {
    spawn_blocking_res("查看快照差异失败", move || {
        let repo = expand_trimmed_path(&repo_path);
        core_diff_checkpoint(&repo, &checkpoint_id)
    })
    .await
}

#[tauri::command]
pub(crate) async fn restore_checkpoint(
    repo_path: String,
    checkpoint_id: String,
    files: Vec<String>,
    dry_run: bool,
) -> Result<CheckpointRestoreResult, String> {
    spawn_blocking_res("恢复快照失败", move || {
        let repo = expand_trimmed_path(&repo_path);
        core_restore_checkpoint(&repo, &checkpoint_id, &files, dry_run)
    })
    .await
}

#[tauri::command]
pub(crate) async fn prune_checkpoints(
    repo_path: String,
    keep: usize,
    dry_run: bool,
) -> Result<CheckpointPruneResult, String> {
    spawn_blocking_res("清理快照失败", move || {
        let repo = expand_trimmed_path(&repo_path);
        core_prune_checkpoints(&repo, keep, dry_run)
    })
    .await
}

#[tauri::command]
pub(crate) async fn pin_repo(path: String) -> Result<CageConfig, String> {
    spawn_blocking_res("添加仓库失败", move || {
        let expanded = expand_trimmed_path(&path);
        add_pinned_repo(&expanded)
    })
    .await
}

#[tauri::command]
pub(crate) async fn unpin_repo(path: String) -> Result<CageConfig, String> {
    spawn_blocking_res("移除仓库失败", move || {
        let expanded = expand_trimmed_path(&path);
        remove_pinned_repo(&expanded)
    })
    .await
}
