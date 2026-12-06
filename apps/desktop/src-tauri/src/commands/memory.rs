use super::{
    active_dev_port_cwds, expand_memory_project_path, expand_trimmed_path, spawn_blocking_ok,
    spawn_blocking_res,
};
use cage_core::memory::{
    distill_project_memory_with_llm, export_project_graph_report as core_export_project_graph_report,
    get_memory_overview, inspect_project_memory, inspect_project_memory_fresh,
    toggle_dismiss_memory_fact, toggle_pin_memory_fact, GraphReportExportResult,
    MemoryLineEditResult, MemoryOverview, ProjectMemoryDetail,
};
use cage_core::memory_distill::{
    approve_memory_candidate as core_approve_memory_candidate,
    dismiss_memory_candidate as core_dismiss_memory_candidate, harvest_session_memory_candidates,
    CandidateApproveResult, CandidateHarvestResult,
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
use cage_core::memory_sync::{
    apply_canonical_rule_sync, get_memory_git_hook_status as core_get_memory_git_hook_status,
    install_memory_git_hook as core_install_memory_git_hook, preview_canonical_rule_sync,
    uninstall_memory_git_hook as core_uninstall_memory_git_hook, MemoryGitHookResult,
    MemoryGitHookStatus, RuleSyncPlan,
};

#[tauri::command]
pub(crate) async fn get_memory_hub() -> Result<MemoryOverview, String> {
    spawn_blocking_ok("扫描项目记忆异常", || {
        let dirs_to_check = active_dev_port_cwds();
        get_memory_overview(&dirs_to_check)
    })
    .await
}

#[tauri::command]
pub(crate) async fn get_project_memory(
    project_path: String,
    force_refresh: Option<bool>,
) -> Result<ProjectMemoryDetail, String> {
    let force = force_refresh.unwrap_or(false);
    spawn_blocking_res("项目记忆扫描失败", move || {
        let proj = expand_memory_project_path(&project_path);
        if force {
            inspect_project_memory_fresh(&proj)
        } else {
            inspect_project_memory(&proj)
        }
    })
    .await
}

#[tauri::command]
pub(crate) async fn pin_memory_fact(fact_id: String, pinned: bool) -> Result<String, String> {
    spawn_blocking_res("锁定记忆失败", move || -> cage_core::Result<String> {
        toggle_pin_memory_fact(&fact_id, pinned)?;
        Ok(if pinned {
            "已锁定为人工确认真相".into()
        } else {
            "已取消锁定".into()
        })
    })
    .await
}

#[tauri::command]
pub(crate) async fn dismiss_memory_fact(fact_id: String, dismissed: bool) -> Result<String, String> {
    spawn_blocking_res("忽略记忆线程异常", move || -> cage_core::Result<String> {
        toggle_dismiss_memory_fact(&fact_id, dismissed)?;
        Ok(if dismissed {
            "已忽略此条记忆告警".into()
        } else {
            "已恢复此条记忆".into()
        })
    })
    .await
}

#[tauri::command]
pub(crate) async fn distill_project_memory(project_path: String) -> Result<ProjectMemoryDetail, String> {
    spawn_blocking_res("AI 提炼任务异常", move || {
        let proj = expand_memory_project_path(&project_path);
        distill_project_memory_with_llm(&proj)
    })
    .await
}

#[tauri::command]
pub(crate) async fn remove_memory_fact_line(
    source_path: String,
    line_number: usize,
    dry_run: bool,
    project_path: Option<String>,
    expected_old_line: Option<String>,
    expected_file_sha256: Option<String>,
) -> Result<MemoryLineEditResult, String> {
    spawn_blocking_res("移除记忆行线程异常", move || {
        let proj = project_path.as_deref().map(expand_memory_project_path);
        let src = expand_trimmed_path(&source_path);
        remove_memory_line_checked(
            proj.as_deref(),
            &src,
            line_number,
            expected_old_line.as_deref(),
            expected_file_sha256.as_deref(),
            dry_run,
        )
    })
    .await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn replace_memory_fact_line(
    project_path: String,
    source_path: String,
    line_number: usize,
    new_line: String,
    mut sync_items: Vec<CrossFileSyncItem>,
    dry_run: bool,
    expected_old_line: Option<String>,
    expected_file_sha256: Option<String>,
) -> Result<MemoryMutationResult, String> {
    spawn_blocking_res("改写记忆线程异常", move || {
        let proj = expand_memory_project_path(&project_path);
        let src = expand_trimmed_path(&source_path);
        for item in &mut sync_items {
            item.path = expand_trimmed_path(&item.path);
        }
        replace_memory_line_checked(
            &proj,
            BatchFixItem {
                source_path: src,
                line_number,
                new_line,
                expected_old_line,
                expected_file_sha256,
            },
            &sync_items,
            dry_run,
        )
    })
    .await
}

#[tauri::command]
pub(crate) async fn find_memory_cross_file_sync(
    project_path: String,
    exclude_path: String,
    old_token: String,
    new_token: String,
) -> Result<Vec<CrossFileSyncCandidate>, String> {
    spawn_blocking_ok("扫描跨文件引用异常", move || {
        let proj = expand_memory_project_path(&project_path);
        let excl = expand_trimmed_path(&exclude_path);
        find_cross_file_occurrences(&proj, &excl, &old_token, &new_token)
    })
    .await
}

#[tauri::command]
pub(crate) async fn resolve_memory_conflict_cmd(
    project_path: String,
    winner_fact_id: String,
    loser_fact_id: String,
    custom_replacement: Option<String>,
    dry_run: bool,
) -> Result<MemoryMutationResult, String> {
    spawn_blocking_res("裁决冲突线程异常", move || {
        let proj = expand_memory_project_path(&project_path);
        resolve_memory_conflict(
            &proj,
            &winner_fact_id,
            &loser_fact_id,
            custom_replacement.as_deref(),
            dry_run,
        )
    })
    .await
}

#[tauri::command]
pub(crate) async fn batch_fix_memory_facts(
    project_path: String,
    mut items: Vec<BatchFixItem>,
    dry_run: bool,
) -> Result<MemoryMutationResult, String> {
    spawn_blocking_res("批量修复线程异常", move || {
        let proj = expand_memory_project_path(&project_path);
        for item in &mut items {
            item.source_path = expand_trimmed_path(&item.source_path);
        }
        batch_apply_memory_fixes(&proj, &items, dry_run)
    })
    .await
}

#[tauri::command]
pub(crate) async fn analyze_memory_fact(
    project_path: String,
    fact_id: String,
) -> Result<MemoryFactAnalysis, String> {
    spawn_blocking_res("AI 解析记忆线程异常", move || {
        let proj = expand_memory_project_path(&project_path);
        analyze_memory_fact_with_llm(&proj, &fact_id)
    })
    .await
}

#[tauri::command]
pub(crate) async fn draft_memory_rewrite(
    project_path: String,
    fact_id: String,
    user_instruction: Option<String>,
    current_draft: Option<String>,
    previous_analysis: Option<String>,
) -> Result<MemoryRewriteDraft, String> {
    spawn_blocking_res("AI 改写线程异常", move || {
        let proj = expand_memory_project_path(&project_path);
        draft_memory_rewrite_with_llm(
            &proj,
            &fact_id,
            user_instruction.as_deref(),
            current_draft.as_deref(),
            previous_analysis.as_deref(),
        )
    })
    .await
}

#[tauri::command]
pub(crate) async fn promote_memory_fact_to_doc(
    project_path: String,
    target_rel_path: String,
    content_line: String,
    dismiss_fact_id: Option<String>,
    dry_run: bool,
) -> Result<MemoryMutationResult, String> {
    spawn_blocking_res("沉淀记忆线程异常", move || {
        let proj = expand_memory_project_path(&project_path);
        promote_memory_to_doc(
            &proj,
            &target_rel_path,
            &content_line,
            dismiss_fact_id.as_deref(),
            dry_run,
        )
    })
    .await
}

#[tauri::command]
pub(crate) async fn undo_memory_mutation(
    undo_id: String,
    force: Option<bool>,
) -> Result<MemoryMutationResult, String> {
    let allow_force = force.unwrap_or(false);
    spawn_blocking_res("撤销记忆修改线程异常", move || {
        undo_memory_edit_checked(&undo_id, allow_force)
    })
    .await
}

#[tauri::command]
pub(crate) async fn query_project_memory(
    project_path: String,
    query: String,
    use_ai: bool,
) -> Result<MemoryQueryAnswer, String> {
    spawn_blocking_res("记忆检索线程异常", move || {
        let proj = expand_memory_project_path(&project_path);
        core_query_project_memory(&proj, &query, use_ai)
    })
    .await
}

#[tauri::command]
pub(crate) async fn export_project_graph_report(
    project_path: String,
    write_to_repo: bool,
) -> Result<GraphReportExportResult, String> {
    spawn_blocking_res("导出图谱报告线程异常", move || {
        let proj = expand_memory_project_path(&project_path);
        core_export_project_graph_report(&proj, write_to_repo)
    })
    .await
}

#[tauri::command]
pub(crate) async fn trace_project_impact(
    project_path: String,
    target: String,
) -> Result<ImpactReport, String> {
    spawn_blocking_res("影响半径分析线程异常", move || {
        let proj = expand_trimmed_path(&project_path);
        trace_code_impact(&proj, &target)
    })
    .await
}

#[tauri::command]
pub(crate) async fn preview_rule_sync(
    project_path: String,
    canonical_rel_path: Option<String>,
) -> Result<RuleSyncPlan, String> {
    spawn_blocking_res("预览规则同步线程异常", move || {
        let proj = expand_trimmed_path(&project_path);
        preview_canonical_rule_sync(&proj, canonical_rel_path.as_deref())
    })
    .await
}

#[tauri::command]
pub(crate) async fn apply_rule_sync(
    project_path: String,
    canonical_rel_path: Option<String>,
    target_ids: Vec<String>,
    dry_run: bool,
) -> Result<MemoryMutationResult, String> {
    spawn_blocking_res("应用规则同步线程异常", move || {
        let proj = expand_trimmed_path(&project_path);
        apply_canonical_rule_sync(&proj, canonical_rel_path.as_deref(), &target_ids, dry_run)
    })
    .await
}

#[tauri::command]
pub(crate) async fn get_memory_git_hook_status(project_path: String) -> Result<MemoryGitHookStatus, String> {
    spawn_blocking_res("读取 Git 钩子状态异常", move || {
        let proj = expand_trimmed_path(&project_path);
        core_get_memory_git_hook_status(&proj)
    })
    .await
}

#[tauri::command]
pub(crate) async fn install_memory_git_hook(
    project_path: String,
    dry_run: bool,
) -> Result<MemoryGitHookResult, String> {
    spawn_blocking_res("安装 Git 钩子异常", move || {
        let proj = expand_trimmed_path(&project_path);
        core_install_memory_git_hook(&proj, dry_run)
    })
    .await
}

#[tauri::command]
pub(crate) async fn uninstall_memory_git_hook(project_path: String) -> Result<MemoryGitHookResult, String> {
    spawn_blocking_res("卸载 Git 钩子异常", move || {
        let proj = expand_trimmed_path(&project_path);
        core_uninstall_memory_git_hook(&proj)
    })
    .await
}

#[tauri::command]
pub(crate) async fn analyze_project_diff_impact(
    project_path: String,
    base_ref: Option<String>,
    staged_only: Option<bool>,
) -> Result<GitDiffImpactReport, String> {
    spawn_blocking_res("改动影响体检线程异常", move || {
        let proj = expand_trimmed_path(&project_path);
        analyze_git_diff_impact_with_options(&proj, base_ref.as_deref(), staged_only.unwrap_or(false))
    })
    .await
}

#[tauri::command]
pub(crate) async fn harvest_project_memory_candidates(
    project_path: String,
    use_ai: bool,
) -> Result<CandidateHarvestResult, String> {
    spawn_blocking_res("会话沉淀扫描线程异常", move || {
        let proj = expand_memory_project_path(&project_path);
        harvest_session_memory_candidates(&proj, use_ai)
    })
    .await
}

#[tauri::command]
pub(crate) async fn approve_project_memory_candidate(
    project_path: String,
    candidate_id: String,
    target_rel_path: String,
    content_line: String,
    also_sync_all: bool,
) -> Result<CandidateApproveResult, String> {
    spawn_blocking_res("批准候选记忆异常", move || {
        let proj = expand_memory_project_path(&project_path);
        core_approve_memory_candidate(
            &proj,
            &candidate_id,
            &target_rel_path,
            &content_line,
            also_sync_all,
        )
    })
    .await
}

#[tauri::command]
pub(crate) async fn dismiss_project_memory_candidate(candidate_id: String) -> Result<String, String> {
    spawn_blocking_res("忽略候选记忆异常", move || {
        core_dismiss_memory_candidate(&candidate_id)
    })
    .await
}

