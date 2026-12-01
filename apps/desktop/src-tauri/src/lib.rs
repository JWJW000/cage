mod license;

use cage_core::agents::{
    build_agent_uninstall_plan, discover_local_agents, uninstall_agent as core_uninstall_agent,
    AgentUninstallPlan, AgentUninstallResult, DetectedAgent,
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
use cage_core::cleaner::{clean_caches, scan_caches, CleanResult, CleanerReport};
use cage_core::config::{
    delete_model_pricing_override as core_delete_model_pricing_override, load_config, save_config,
    upsert_model_pricing_override as core_upsert_model_pricing_override, CageConfig,
    LlmProviderConfig, ModelPricingOverride,
};
use cage_core::cost::{
    analyze_cost_windows, analyze_costs, default_cache_rates_for_pattern, export_cost_csv,
    export_cost_json, ActiveBlock5h, CostReport,
};
use cage_core::guard::{
    add_custom_rule, claude_hook_status, count_guard_events, delete_custom_rule, evaluate_command,
    guard_events_path, install_agent_hook, install_cage_cli_to_path as core_install_cage_cli_to_path,
    install_claude_hook, list_agent_hooks, list_guard_rules, read_guard_events,
    resolve_cage_cli_bin, set_rule_mode, uninstall_agent_hook, uninstall_claude_hook,
    AgentHookInfo, GuardEvent, GuardRuleInfo, GuardVerdict, HookInstallResult, HookStatus,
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
use cage_core::memory_graph::{trace_code_impact, ImpactReport};
use cage_core::memory_qa::{query_project_memory as core_query_project_memory, MemoryQueryAnswer};
use cage_core::memory_sync::{
    apply_canonical_rule_sync, get_memory_git_hook_status as core_get_memory_git_hook_status,
    install_memory_git_hook as core_install_memory_git_hook, preview_canonical_rule_sync,
    uninstall_memory_git_hook as core_uninstall_memory_git_hook, MemoryGitHookResult,
    MemoryGitHookStatus, RuleSyncPlan,
};
use cage_core::orphans::{
    cleanup_orphan_processes as core_cleanup_orphan_processes,
    scan_orphan_processes as core_scan_orphan_processes, OrphanCleanupResult, OrphanProcess,
};
use cage_core::ports::{kill_port, scan_ports, KillResult, PortEntry};
use cage_core::quota::{collect_subscription_quotas, SubscriptionQuota};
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
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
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
static LAST_POPOVER_BLUR: OnceLock<Mutex<Option<Instant>>> = OnceLock::new();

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
    LAST_AUDIT_HIGH_ALERT.store(has_high, Ordering::Relaxed);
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
    let has_high = LAST_AUDIT_HIGH_ALERT.load(Ordering::Relaxed);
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
    pub config: CageConfig,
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
    if is_visible {
        return false;
    }
    if last_blur.is_some_and(|t| now.saturating_duration_since(t) < debounce) {
        return false;
    }
    true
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

fn spawn_fast_event_watcher(app: AppHandle) {
    let mut seen_attention_ids: HashSet<String> = read_attention_events(0)
        .into_iter()
        .map(|e| e.id)
        .collect();
    LAST_GUARD_EVENT_COUNT.store(count_guard_events(), Ordering::Relaxed);

    let attn_path = attention_events_path();
    let guard_path = guard_events_path();
    let mut last_attn_fp = attn_path.as_deref().and_then(file_fingerprint);
    let mut last_guard_fp = guard_path.as_deref().and_then(file_fingerprint);

    thread::spawn(move || loop {
        thread::sleep(Duration::from_millis(120));

        let cur_attn_fp = attn_path.as_deref().and_then(file_fingerprint);
        if cur_attn_fp != last_attn_fp {
            last_attn_fp = cur_attn_fp;
            let events = read_attention_events(0);
            let unacked = events.iter().filter(|e| !e.acknowledged).count();
            let _ = app.emit("cage://attention-changed", unacked);

            let mut new_unacked = Vec::new();
            for ev in events.iter().rev() {
                if seen_attention_ids.insert(ev.id.clone()) && !ev.acknowledged {
                    let _ = app.emit("cage://attention", ev);
                    new_unacked.push(ev.clone());
                }
            }

            if !new_unacked.is_empty() {
                let start = new_unacked.len().saturating_sub(3);
                for ev in new_unacked.into_iter().skip(start) {
                    let title = match ev.event_type {
                        AttentionKind::ApprovalWait => format!("{} 等待审批", ev.agent),
                        AttentionKind::TaskCompleted => format!("{} 已完成任务", ev.agent),
                    };
                    let subtitle = ev.project;
                    let body = ev.message;
                    thread::spawn(move || {
                        let _ = send_macos_notification(&title, &subtitle, &body);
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
            let new_count = count_guard_events();
            let prev = LAST_GUARD_EVENT_COUNT.swap(new_count, Ordering::Relaxed);
            if new_count > prev {
                if let Some(latest) = read_guard_events(1).into_iter().next() {
                    let _ = app.emit("cage://guard-event", &latest);
                    if load_config().notify_on_guard_block {
                        let rule = latest.rule_id.unwrap_or_else(|| "CAGE".into());
                        let subtitle = format!("[{rule}] {}", latest.tool_name);
                        let body = latest.excerpt;
                        thread::spawn(move || {
                            let _ = send_macos_notification(
                                "Cage 已拦截高危 Agent 操作",
                                &subtitle,
                                &body,
                            );
                        });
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
async fn install_cage_cli_to_path() -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(core_install_cage_cli_to_path)
        .await
        .map_err(|e| format!("安装 CLI 线程异常: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn get_cage_cli_path() -> Option<String> {
    resolve_cage_cli_bin().map(|p| p.display().to_string())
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

#[tauri::command]
async fn get_tray_popover_state(app: AppHandle) -> Result<TrayPopoverState, String> {
    let (state, tray_summary) = tauri::async_runtime::spawn_blocking(|| {
        let cfg = load_config();
        let (cost_tuple, all_dev_ports, (attention_events, unacknowledged_attention_count), orphans) =
            std::thread::scope(|s| {
                let cfg_ref = &cfg;
                let h_cost = s.spawn(move || analyze_cost_windows(cfg_ref));
                let h_ports = s.spawn(|| scan_ports(true).unwrap_or_default());
                let h_attn = s.spawn(|| {
                    (
                        list_attention_events(Some(20)),
                        count_unacknowledged_attention_events(),
                    )
                });
                let h_orphans = s.spawn(core_scan_orphan_processes);
                (
                    h_cost.join().unwrap_or_else(|_| analyze_cost_windows(cfg_ref)),
                    h_ports.join().unwrap_or_default(),
                    h_attn.join().unwrap_or_default(),
                    h_orphans.join().unwrap_or_default(),
                )
            });

        let (today, _, _, active_block_5h) = cost_tuple;
        let dev_port_count = all_dev_ports.len();
        let mut dev_ports = all_dev_ports;
        dev_ports.truncate(5);

        let latest_attention_event = attention_events.first().cloned();
        let orphan_count = orphans.len();
        let orphan_memory_kb: u64 = orphans.iter().map(|o| o.memory_kb).sum();

        let summary = TraySummary {
            dev_port_count,
            today_cost_usd: today.total.cost_usd,
            active_block_status: active_block_5h.status.clone(),
            guard_event_count: count_guard_events(),
            latest_guard_event: read_guard_events(1).into_iter().next(),
            unacked_attention_count: unacknowledged_attention_count,
            latest_attention_event,
            config: cfg.clone(),
        };

        let popover_state = TrayPopoverState {
            today_cost_usd: today.total.cost_usd,
            active_block_5h,
            attention_events,
            unacknowledged_attention_count,
            dev_ports,
            dev_port_count,
            orphans,
            orphan_count,
            orphan_memory_kb,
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
fn open_main_window(app: AppHandle) -> Result<(), String> {
    show_main_window_impl(&app);
    Ok(())
}

#[tauri::command]
async fn scan_orphan_processes() -> Result<Vec<OrphanProcess>, String> {
    tauri::async_runtime::spawn_blocking(core_scan_orphan_processes)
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
        collect_subscription_quotas(&cfg)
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
        core_upsert_model_pricing_override(entry)
    })
    .await
    .map_err(|e| format!("保存自定义定价异常: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn delete_model_pricing_override(model_pattern: String) -> Result<CageConfig, String> {
    tauri::async_runtime::spawn_blocking(move || -> Result<CageConfig, String> {
        core_delete_model_pricing_override(&model_pattern).map_err(|e| e.to_string())?;
        Ok(load_config())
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
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent).map_err(|e| format!("创建导出目录失败: {e}"))?;
                }
            }
            fs::write(&path, res.content.as_bytes())
                .map_err(|e| format!("写入导出文件失败: {e}"))?;
            res.written_path = Some(path.display().to_string());
        }
        Ok(res)
    })
    .await
    .map_err(|e| format!("导出账单报告异常: {e}"))?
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

            // Fast 120ms watcher for instant attention & guard event alerts
            spawn_fast_event_watcher(app.handle().clone());

            // Background ultra-lightweight 30s guardian ticker
            let bg_handle = app.handle().clone();
            thread::spawn(move || loop {
                let summary = collect_tray_summary();
                update_tray_from_summary(&bg_handle, &summary);

                // Check for 5h rolling block or daily budget threshold alerts
                if summary.config.notify_on_budget_alert {
                    let daily_warn_usd = (summary.config.monthly_budget_usd / 15.0).max(5.0);
                    let trigger_reason = if summary.active_block_status == "exceeds" {
                        Some(format!(
                            "5 小时窗口消耗已超阈值 · 上限 ${:.0}",
                            summary.config.block_limit_usd
                        ))
                    } else if summary.today_cost_usd >= daily_warn_usd {
                        Some(format!(
                            "今日累计消耗已达 ${:.2} · 日均警戒 ${:.0}",
                            summary.today_cost_usd, daily_warn_usd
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
                        let lock = LAST_BUDGET_ALERT_KEY.get_or_init(|| Mutex::new(String::new()));
                        if let Ok(mut guard) = lock.lock() {
                            if *guard != day_key {
                                *guard = day_key;
                                let _ = send_macos_notification(
                                    "Cage AI 账单预算提醒",
                                    "消耗速度接近或超出预算阈值",
                                    &reason,
                                );
                            }
                        }
                    }
                }

                thread::sleep(Duration::from_secs(30));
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
            export_cost_report
        ])
        .run(tauri::generate_context!())
        .expect("error while running Cage desktop application");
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
            "config",
        ] {
            assert!(v.get(key).is_some(), "missing key {key}");
        }
    }
}
