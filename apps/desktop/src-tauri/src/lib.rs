mod license;

use cage_core::agents::{
    build_agent_uninstall_plan, discover_local_agents, uninstall_agent as core_uninstall_agent,
    AgentUninstallPlan, AgentUninstallResult, DetectedAgent,
};
use cage_core::audit::{
    docker_container_action, docker_prune_stopped, fix_file_permissions, fix_gitignore_env,
    run_audit_multi, AuditReport,
};
use cage_core::cleaner::{clean_caches, scan_caches, CleanResult, CleanerReport};
use cage_core::config::{load_config, save_config, CageConfig, LlmProviderConfig};
use cage_core::cost::{analyze_costs, CostReport};
use cage_core::guard::{
    add_custom_rule, claude_hook_status, delete_custom_rule, evaluate_command, install_agent_hook,
    install_claude_hook, list_agent_hooks, list_guard_rules, read_guard_events, set_rule_mode,
    uninstall_agent_hook, uninstall_claude_hook, AgentHookInfo, GuardEvent, GuardRuleInfo,
    GuardVerdict, HookInstallResult, HookStatus,
};
use cage_core::llm::{
    builtin_presets, discover_local_sources, fetch_provider_models, import_local_sources,
    test_provider_model, LlmFetchModelsResult, LlmPresetDef, LlmTestResult, LocalImportPick,
    LocalImportResult, LocalImportSource,
};
use cage_core::mcp::{
    enable_claude_tool_search, get_mcp_overview, list_mcp_servers, sync_mcp_servers,
    toggle_mcp_server, uninstall_mcp_server, uninstall_skill_or_rule, ManagedMcpServer,
    McpActionResult, McpOverview, McpSyncResult, McpUninstallResult, SkillUninstallResult,
};
use cage_core::memory::{
    distill_project_memory_with_llm, export_project_graph_report as core_export_project_graph_report,
    get_memory_overview, inspect_project_memory, invalidate_memory_cache, remove_memory_line,
    test_llm_connection, toggle_dismiss_memory_fact, toggle_pin_memory_fact,
    GraphReportExportResult, MemoryLineEditResult, MemoryOverview, ProjectMemoryDetail,
};
use cage_core::memory_fix::{
    analyze_memory_fact_with_llm, batch_apply_memory_fixes, draft_memory_rewrite_with_llm,
    find_cross_file_occurrences, promote_memory_to_doc, replace_memory_line,
    resolve_memory_conflict, undo_memory_edit, BatchFixItem, CrossFileSyncCandidate,
    CrossFileSyncItem, MemoryFactAnalysis, MemoryMutationResult, MemoryRewriteDraft,
};
use cage_core::memory_qa::{query_project_memory as core_query_project_memory, MemoryQueryAnswer};
use cage_core::ports::{kill_port, scan_ports, KillResult, PortEntry};
use cage_core::system::{
    autostart_status, detect_installed_apps, open_dir_in_app, send_macos_notification,
    set_autostart, InstalledApp,
};
use cage_core::updater::{
    check_for_updates, install_latest_update, spawn_relaunch_helper, AppUpdateInfo,
    AppUpdateInstallResult,
};
use cage_core::{
    collect_status, collect_status_fresh, collect_tray_summary, StatusSnapshot, TraySummary,
};
use license::LicenseState;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, WindowEvent};

const TRAY_ID: &str = "cage-tray";
static LAST_GUARD_EVENT_COUNT: AtomicUsize = AtomicUsize::new(0);

fn format_tray_title_parts(
    cfg: &CageConfig,
    today_cost_usd: f64,
    dev_port_count: usize,
    alert: bool,
) -> String {
    let amount = cfg.effective_amount(today_cost_usd);
    let sym = if cfg.currency.eq_ignore_ascii_case("CNY") {
        "¥"
    } else {
        "$"
    };
    let cost_str = if amount >= 0.01 {
        format!("{sym}{amount:.2}")
    } else if amount > 0.0 {
        format!("{sym}{amount:.3}")
    } else {
        format!("{sym}0")
    };
    let suffix = if alert { " !" } else { "" };
    format!(" {cost_str} · {dev_port_count}p{suffix}")
}

fn update_tray_from_snapshot(app: &AppHandle, snap: &StatusSnapshot) {
    let has_high = snap.audit.findings.iter().any(|f| {
        matches!(
            f.severity,
            cage_core::audit::Severity::Critical | cage_core::audit::Severity::High
        )
    });
    let title = format_tray_title_parts(
        &snap.config,
        snap.today_cost_usd,
        snap.dev_port_count,
        has_high || snap.active_block_5h.status == "exceeds",
    );
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let _ = tray.set_title(Some(title));
    }
}

fn update_tray_from_summary(app: &AppHandle, summary: &TraySummary) {
    let title = format_tray_title_parts(
        &summary.config,
        summary.today_cost_usd,
        summary.dev_port_count,
        summary.active_block_status == "exceeds",
    );
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let _ = tray.set_title(Some(title));
    }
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
    tauri::async_runtime::spawn_blocking(move || scan_ports(!show_all))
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
        if let Ok(ports) = scan_ports(true) {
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
fn check_guard_command(command: String) -> GuardVerdict {
    evaluate_command(&command)
}

#[tauri::command]
fn get_guard_status() -> HookStatus {
    claude_hook_status()
}

#[tauri::command]
fn get_agent_hooks() -> Vec<AgentHookInfo> {
    list_agent_hooks()
}

#[tauri::command]
fn install_guard(dry_run: bool) -> Result<HookInstallResult, String> {
    install_claude_hook(dry_run, None).map_err(|e| e.to_string())
}

#[tauri::command]
fn uninstall_guard(dry_run: bool) -> Result<HookInstallResult, String> {
    uninstall_claude_hook(dry_run).map_err(|e| e.to_string())
}

#[tauri::command]
fn install_hook_for_agent(agent_id: String, dry_run: bool) -> Result<HookInstallResult, String> {
    install_agent_hook(&agent_id, dry_run, None).map_err(|e| e.to_string())
}

#[tauri::command]
fn uninstall_hook_for_agent(agent_id: String, dry_run: bool) -> Result<HookInstallResult, String> {
    uninstall_agent_hook(&agent_id, dry_run).map_err(|e| e.to_string())
}

#[tauri::command]
fn get_guard_rules() -> Vec<GuardRuleInfo> {
    list_guard_rules()
}

#[tauri::command]
fn update_guard_rule_mode(rule_id: String, mode: String) -> Result<Vec<GuardRuleInfo>, String> {
    set_rule_mode(&rule_id, &mode).map_err(|e| e.to_string())
}

#[tauri::command]
fn create_custom_guard_rule(
    name: String,
    pattern: String,
    decision: String,
    reason: String,
) -> Result<Vec<GuardRuleInfo>, String> {
    add_custom_rule(&name, &pattern, &decision, &reason).map_err(|e| e.to_string())
}

#[tauri::command]
fn remove_custom_guard_rule(rule_id: String) -> Result<Vec<GuardRuleInfo>, String> {
    delete_custom_rule(&rule_id).map_err(|e| e.to_string())
}

#[tauri::command]
fn get_guard_events(limit: usize) -> Vec<GuardEvent> {
    read_guard_events(limit.clamp(1, 100))
}

#[tauri::command]
fn fix_audit_permissions(target: String) -> Result<String, String> {
    fix_file_permissions(&target).map_err(|e| e.to_string())
}

#[tauri::command]
fn fix_audit_gitignore(repo_dir: String) -> Result<String, String> {
    fix_gitignore_env(&repo_dir).map_err(|e| e.to_string())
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
fn get_installed_apps() -> Vec<InstalledApp> {
    detect_installed_apps()
}

#[tauri::command]
fn open_in_app(bundle_id: String, path: String) -> Result<String, String> {
    open_dir_in_app(&bundle_id, &path).map_err(|e| e.to_string())
}

#[tauri::command]
fn open_local_url(port: u16) -> Result<String, String> {
    let url = format!("http://localhost:{port}");
    Command::new("/usr/bin/open")
        .arg(&url)
        .spawn()
        .map_err(|e| format!("无法打开浏览器: {e}"))?;
    Ok(format!("已在默认浏览器打开 {url}"))
}

#[tauri::command]
fn open_folder(path: String) -> Result<String, String> {
    let pb = if let Some(rest) = path.strip_prefix("~/") {
        dirs::home_dir()
            .map(|h| h.join(rest))
            .unwrap_or_else(|| PathBuf::from(&path))
    } else {
        PathBuf::from(&path)
    };
    if !pb.exists() {
        return Err(format!("路径不存在: {path}"));
    }
    Command::new("/usr/bin/open")
        .arg(&pb)
        .spawn()
        .map_err(|e| format!("无法打开路径: {e}"))?;
    Ok(format!("已打开 {path}"))
}

#[tauri::command]
fn open_in_terminal(path: String) -> Result<String, String> {
    open_dir_in_app("com.apple.Terminal", &path).map_err(|e| e.to_string())
}

#[tauri::command]
fn kill_process_pid(pid: u32) -> Result<String, String> {
    if pid <= 1 {
        return Err("拒绝终止系统核心进程".into());
    }
    let st = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .map_err(|e| format!("终止进程失败: {e}"))?;
    if !st.success() {
        return Err(format!("向 PID {pid} 发送 SIGTERM 失败"));
    }
    Ok(format!("已向 PID {pid} 发送 SIGTERM"))
}

#[tauri::command]
fn get_config() -> CageConfig {
    load_config()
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
        Ok(collect_tray_summary())
    })
    .await
    .map_err(|e| format!("保存配置异常: {e}"))??;
    update_tray_from_summary(&app, &summary);
    Ok(config)
}

#[tauri::command]
fn get_autostart() -> bool {
    autostart_status()
}

#[tauri::command]
fn update_autostart(enabled: bool) -> Result<String, String> {
    set_autostart(enabled, None).map_err(|e| e.to_string())
}

#[tauri::command]
fn test_notification() -> Result<String, String> {
    send_macos_notification(
        "Cage 安全护栏测试",
        "本地桌面通知已就绪",
        "当 AI Agent 触发高危拦截或达到预算阈值时，将第一时间在此提醒。",
    )
    .map_err(|e| e.to_string())?;
    Ok("已发送测试系统通知".into())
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
        if let Ok(ports) = scan_ports(true) {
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
async fn get_project_memory(project_path: String) -> Result<ProjectMemoryDetail, String> {
    tauri::async_runtime::spawn_blocking(move || inspect_project_memory(&project_path))
        .await
        .map_err(|e| format!("内存扫描线程异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn pin_memory_fact(fact_id: String, pinned: bool) -> Result<String, String> {
    toggle_pin_memory_fact(&fact_id, pinned).map_err(|e| e.to_string())?;
    Ok(if pinned {
        "已锁定为人工确认真相".into()
    } else {
        "已取消锁定".into()
    })
}

#[tauri::command]
fn dismiss_memory_fact(fact_id: String, dismissed: bool) -> Result<String, String> {
    toggle_dismiss_memory_fact(&fact_id, dismissed).map_err(|e| e.to_string())?;
    Ok(if dismissed {
        "已忽略此条记忆告警".into()
    } else {
        "已恢复此条记忆".into()
    })
}

#[tauri::command]
async fn distill_project_memory(project_path: String) -> Result<ProjectMemoryDetail, String> {
    tauri::async_runtime::spawn_blocking(move || distill_project_memory_with_llm(&project_path))
        .await
        .map_err(|e| format!("AI 提炼任务异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn remove_memory_fact_line(
    source_path: String,
    line_number: usize,
    dry_run: bool,
) -> Result<MemoryLineEditResult, String> {
    remove_memory_line(&source_path, line_number, dry_run).map_err(|e| e.to_string())
}

#[tauri::command]
async fn replace_memory_fact_line(
    project_path: String,
    source_path: String,
    line_number: usize,
    new_line: String,
    sync_items: Vec<CrossFileSyncItem>,
    dry_run: bool,
) -> Result<MemoryMutationResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        replace_memory_line(
            &project_path,
            &source_path,
            line_number,
            &new_line,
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
async fn undo_memory_mutation(undo_id: String) -> Result<MemoryMutationResult, String> {
    tauri::async_runtime::spawn_blocking(move || undo_memory_edit(&undo_id))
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
fn get_license() -> LicenseState {
    license::load_license()
}

#[tauri::command]
fn activate_license_key(key: String) -> Result<LicenseState, String> {
    license::activate_license(&key)
}

#[tauri::command]
fn clear_license_key() -> Result<LicenseState, String> {
    license::deactivate_license()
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
            spawn_relaunch_helper(&relaunch_target);
            handle.exit(0);
        });
    }

    Ok(res)
}

#[tauri::command]
fn open_external_url(url: String) -> Result<String, String> {
    if !url.starts_with("https://") || url.contains('\n') || url.contains('\r') {
        return Err("仅允许打开安全的 HTTPS 外部链接".into());
    }
    Command::new("/usr/bin/open")
        .arg(&url)
        .spawn()
        .map_err(|e| format!("无法打开浏览器: {e}"))?;
    Ok("已在默认浏览器打开链接".into())
}

fn toggle_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        if win.is_visible().unwrap_or(false) {
            let _ = win.hide();
        } else {
            let _ = win.show();
            let _ = win.set_focus();
        }
    }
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
                        if let Some(win) = app.get_webview_window("main") {
                            let _ = win.show();
                            let _ = win.set_focus();
                        }
                    }
                    "refresh" => {
                        let handle = app.clone();
                        thread::spawn(move || {
                            let summary = collect_tray_summary();
                            update_tray_from_summary(&handle, &summary);
                        });
                    }
                    "quit" => {
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        toggle_main_window(tray.app_handle());
                    }
                });

            #[cfg(target_os = "macos")]
            {
                builder = builder.icon_as_template(true);
            }

            let _tray = builder.build(app)?;

            // Seed initial guard event count so we only notify on brand-new interceptions
            let initial_events = read_guard_events(100);
            LAST_GUARD_EVENT_COUNT.store(initial_events.len(), Ordering::Relaxed);

            // Background ultra-lightweight 30s guardian ticker (~15ms vs ~2,100ms full scan)
            let bg_handle = app.handle().clone();
            thread::spawn(move || loop {
                let summary = collect_tray_summary();
                update_tray_from_summary(&bg_handle, &summary);

                // Check for new Guard interceptions and alert natively
                let prev = LAST_GUARD_EVENT_COUNT.swap(summary.guard_event_count, Ordering::Relaxed);
                if summary.guard_event_count > prev && summary.config.notify_on_guard_block {
                    if let Some(ref latest) = summary.latest_guard_event {
                        let rule = latest.rule_id.as_deref().unwrap_or("CAGE");
                        let _ = send_macos_notification(
                            "Cage 已拦截高危 Agent 操作",
                            &format!("[{rule}] {}", latest.tool_name),
                            &latest.excerpt,
                        );
                    }
                }

                thread::sleep(Duration::from_secs(30));
            });

            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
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
            open_external_url
        ])
        .run(tauri::generate_context!())
        .expect("error while running Cage desktop application");
}
