use crate::approval_bridge::{
    cleanup_approval_socket_on_exit, current_approval_bridge_health, is_valid_approval_request_id,
    ApprovalBridgeHealth, ApprovalBroker, ApprovalResolvedEvent, APPROVAL_LISTENER_ONLINE,
};
use crate::commands::billing::validate_safe_export_path;
use crate::license;
use crate::tray::*;
use cage_core::approval::{ApprovalDecision, PendingApprovalRequest};
use cage_core::attention::{acknowledge_attention_event as core_acknowledge_attention_event, clear_attention_events as core_clear_attention_events, count_unacknowledged_attention_events, focus_attention_target as core_focus_attention_target, list_attention_events, read_attention_events, AttentionEvent};
use cage_core::audit::{docker_container_action, docker_prune_stopped};
use cage_core::checkpoint::{create_checkpoint as core_create_checkpoint, diff_checkpoint as core_diff_checkpoint, list_checkpoints as core_list_checkpoints, prune_checkpoints as core_prune_checkpoints, restore_checkpoint as core_restore_checkpoint, CheckpointCreateResult, CheckpointDiffResult, CheckpointItem, CheckpointPruneResult, CheckpointRestoreResult};
use cage_core::cleaner::{clean_caches, scan_caches, CleanResult, CleanerReport};
use cage_core::config::{delete_launch_preset as core_delete_launch_preset, load_config, save_config, upsert_launch_preset as core_upsert_launch_preset, CageConfig, LaunchPreset};
use cage_core::cost::analyze_cost_windows;
use cage_core::guard::{count_guard_events, install_cage_cli_to_path as core_install_cage_cli_to_path, read_guard_events, resolve_cage_cli_bin};
use cage_core::memory::invalidate_memory_cache;
use cage_core::transcripts::{export_session_transcript as core_export_session_transcript, replay_session_transcript as core_replay_session_transcript, search_session_transcripts as core_search_session_transcripts, SessionExportResult, SessionReplayReport, SessionSearchReport};
use cage_core::worktrees::{commit_worktree as core_commit_worktree, create_agent_worktree as core_create_agent_worktree, discard_worktree_changes as core_discard_worktree_changes, inspect_worktree_diff as core_inspect_worktree_diff, prune_worktree as core_prune_worktree, scan_worktrees as core_scan_worktrees, WorktreeCommitResult, WorktreeCreateOptions, WorktreeCreateResult, WorktreeDiffReport, WorktreeDiscardResult, WorktreePruneResult, WorktreeRadarReport};
use cage_core::orphans::{cleanup_orphan_processes as core_cleanup_orphan_processes, scan_orphan_processes_cached as core_scan_orphan_processes_cached, OrphanCleanupResult, OrphanProcess};
use cage_core::ports::{kill_port, scan_ports_cached, KillResult, PortEntry};
use cage_core::quota::collect_subscription_quotas_cached;
use cage_core::sandbox::{SandboxEnvPolicy, SandboxProfileKind};
use cage_core::sessions::{build_resume_command as core_build_resume_command, focus_live_session as core_focus_live_session, generate_session_handoff as core_generate_session_handoff, scan_live_sessions_cached, terminate_live_session as core_terminate_live_session, LiveSessionsReport, ResumePlan, SessionHandoffReport};
use cage_core::trace::summarize_tool_traces as core_summarize_tool_traces;
use cage_core::system::{autostart_status, detect_installed_apps, launch_command_in_terminal, list_available_terminals, open_dir_in_app, resolve_preferred_terminal, safe_kill_managed_pid, send_macos_notification_with_sound, set_autostart, InstalledApp, TerminalLaunchResult};
use cage_core::updater::{check_for_updates, install_latest_update, spawn_relaunch_helper, AppUpdateInfo, AppUpdateInstallResult};
use cage_core::{collect_status, collect_status_fresh, collect_tray_summary, StatusSnapshot, TraySummary};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use tauri::{AppHandle, Emitter, Manager};

static INSTALL_UPDATE_IN_FLIGHT: AtomicBool = AtomicBool::new(false);

struct UpdateInstallGuard;
impl Drop for UpdateInstallGuard {
    fn drop(&mut self) {
        INSTALL_UPDATE_IN_FLIGHT.store(false, Ordering::SeqCst);
    }
}

#[tauri::command]
pub(crate) async fn get_dashboard_bundle(
    app: AppHandle,
    force_refresh: Option<bool>,
) -> Result<DashboardBundle, String> {
    let fresh = force_refresh.unwrap_or(false);
    let broker = Arc::clone(&*app.state::<Arc<ApprovalBroker>>());
    let bundle = tauri::async_runtime::spawn_blocking(move || {
        let cwd = std::env::current_dir().ok();
        let cfg = load_config();
        let approval_online = Some(APPROVAL_LISTENER_ONLINE.load(Ordering::Relaxed));
        if fresh {
            cage_core::cost::invalidate_cost_events_cache();
            cage_core::ports::invalidate_ports_cache();
            cage_core::orphans::invalidate_orphans_cache();
            cage_core::quota::invalidate_quota_cache();
            cage_core::cleaner::invalidate_cleaner_cache();
            cage_core::memory::invalidate_memory_cache();
            cage_core::system::invalidate_apps_cache();
            cage_core::system::invalidate_autostart_cache();
            cage_core::doctor::invalidate_doctor_cache();
            cage_core::sessions::invalidate_sessions_cache();
        }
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
            let h_status = s.spawn(move || collect_status(cwd_ref));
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
            let h_quotas = s.spawn(move || collect_subscription_quotas_cached(cfg_ref, false));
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
    .map_err(|e| format!("仪表盘批量刷新失败: {e}"))?;
    update_tray_from_snapshot(&app, &bundle.status);
    let mut safe_bundle = bundle;
    safe_bundle.status.config = safe_bundle.status.config.masked_for_output();
    Ok(safe_bundle)
}


#[tauri::command]
pub(crate) async fn get_attention_events(limit: Option<usize>) -> Result<Vec<AttentionEvent>, String> {
    let lim = limit.unwrap_or(20).clamp(1, 100);
    tauri::async_runtime::spawn_blocking(move || list_attention_events(Some(lim)))
        .await
        .map_err(|e| format!("读取提醒事件异常: {e}"))
}


#[tauri::command]
pub(crate) async fn get_status(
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
    .map_err(|e| format!("状态刷新失败: {e}"))?;
    update_tray_from_snapshot(&app, &snap);
    let mut safe_snap = snap;
    safe_snap.config = safe_snap.config.masked_for_output();
    Ok(safe_snap)
}


#[tauri::command]
pub(crate) async fn get_ports(show_all: bool) -> Result<Vec<PortEntry>, String> {
    tauri::async_runtime::spawn_blocking(move || scan_ports_cached(!show_all, Duration::from_secs(3)))
        .await
        .map_err(|e| format!("端口扫描异常: {e}"))?
        .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn release_port(port: u16, dry_run: bool, force: bool) -> Result<KillResult, String> {
    tauri::async_runtime::spawn_blocking(move || kill_port(port, dry_run, force))
        .await
        .map_err(|e| format!("释放端口异常: {e}"))?
        .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn scan_dev_caches() -> Result<CleanerReport, String> {
    tauri::async_runtime::spawn_blocking(scan_caches)
        .await
        .map_err(|e| format!("扫描缓存异常: {e}"))
}


#[tauri::command]
pub(crate) async fn clean_dev_caches(ids: Vec<String>, dry_run: bool) -> Result<CleanResult, String> {
    tauri::async_runtime::spawn_blocking(move || clean_caches(&ids, dry_run))
        .await
        .map_err(|e| format!("清理缓存异常: {e}"))?
        .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn docker_action(id: String, action: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || docker_container_action(&id, &action))
        .await
        .map_err(|e| format!("Docker 操作异常: {e}"))?
        .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn docker_prune() -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(docker_prune_stopped)
        .await
        .map_err(|e| format!("Docker 清理异常: {e}"))?
        .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn get_installed_apps() -> Result<Vec<InstalledApp>, String> {
    tauri::async_runtime::spawn_blocking(detect_installed_apps)
        .await
        .map_err(|e| format!("检测已安装应用异常: {e}"))
}


#[tauri::command]
pub(crate) async fn open_in_app(bundle_id: String, path: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || open_dir_in_app(&bundle_id, &path))
        .await
        .map_err(|e| format!("打开应用线程异常: {e}"))?
        .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn open_local_url(port: u16) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let url = format!("http://localhost:{port}");
        let status = Command::new("/usr/bin/open")
            .arg(&url)
            .status()
            .map_err(|e| format!("无法打开浏览器: {e}"))?;
        if !status.success() {
            return Err(format!("打开浏览器失败（退出码 {:?}）", status.code()));
        }
        Ok(format!("已在默认浏览器打开 {url}"))
    })
    .await
    .map_err(|e| format!("打开浏览器线程异常: {e}"))?
}


pub(crate) const MACOS_BUNDLE_EXTENSIONS: &[&str] = &[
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


pub(crate) fn is_macos_bundle_or_package_dir(canon: &Path) -> bool {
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


pub(crate) fn resolve_safe_open_folder_target(path: &str) -> Result<(PathBuf, bool), String> {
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
pub(crate) async fn open_folder(path: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let (canon, is_plain_dir) = resolve_safe_open_folder_target(&path)?;
        let mut cmd = Command::new("/usr/bin/open");
        if is_plain_dir {
            cmd.arg(&canon);
        } else {
            cmd.arg("-R").arg(&canon);
        }
        let status = cmd.status().map_err(|e| format!("无法打开路径: {e}"))?;
        if !status.success() {
            return Err(format!("打开路径失败（退出码 {:?}）", status.code()));
        }
        Ok(format!("已打开 {path}"))
    })
    .await
    .map_err(|e| format!("打开路径线程异常: {e}"))?
}


#[tauri::command]
pub(crate) async fn open_in_terminal(path: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || open_dir_in_app("com.apple.Terminal", &path))
        .await
        .map_err(|e| format!("打开终端线程异常: {e}"))?
        .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn kill_process_pid(pid: u32) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || safe_kill_managed_pid(pid))
        .await
        .map_err(|e| format!("终止进程线程异常: {e}"))?
        .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn get_config() -> Result<CageConfig, String> {
    tauri::async_runtime::spawn_blocking(|| load_config().masked_for_output())
        .await
        .map_err(|e| format!("读取配置失败: {e}"))
}


#[tauri::command]
pub(crate) async fn update_config(app: AppHandle, mut config: CageConfig) -> Result<CageConfig, String> {
    let (masked_validated, summary) = tauri::async_runtime::spawn_blocking(
        move || -> Result<(CageConfig, TraySummary), String> {
            let prev = load_config();
            if !prev.llm_hub.providers.is_empty() && config.llm_hub.providers.is_empty() {
                config.llm.enabled = false;
                config.llm.api_key.clear();
                config.llm.base_url.clear();
                config.llm.model.clear();
                config.llm_hub.default_model = None;
                config.llm_hub.audit_model = None;
                config.llm_hub.fallback_model = None;
            }
            config
                .try_restore_masked_secrets_from(&prev)
                .map_err(|e| e.to_string())?;
            let validated = cage_core::config::validate_and_normalize_config(&config)
                .map_err(|e| e.to_string())?;
            save_config(&validated).map_err(|e| e.to_string())?;
            if prev.memory_watch_roots != validated.memory_watch_roots {
                invalidate_memory_cache();
            }
            let pricing_changed = prev.disable_cache_discount != validated.disable_cache_discount
                || prev.custom_model_pricing != validated.custom_model_pricing;
            if pricing_changed {
                cage_core::sessions::invalidate_sessions_cache();
            }
            if prev.block_limit_usd != validated.block_limit_usd
                || prev.monthly_budget_usd != validated.monthly_budget_usd
                || pricing_changed
            {
                let (t, _, d30, blk) = analyze_cost_windows(&validated);
                cage_core::guard::write_budget_cache_snapshot_full(
                    t.total.cost_usd,
                    if blk.active { blk.cost_usd } else { 0.0 },
                    d30.total.cost_usd,
                );
            }
            Ok((validated.masked_for_output(), collect_tray_summary()))
        },
    )
    .await
    .map_err(|e| format!("保存配置失败: {e}"))??;
    update_tray_from_summary(&app, &summary);
    Ok(masked_validated)
}


#[tauri::command]
pub(crate) async fn get_autostart() -> Result<bool, String> {
    tauri::async_runtime::spawn_blocking(autostart_status)
        .await
        .map_err(|e| format!("读取自启状态异常: {e}"))
}


#[tauri::command]
pub(crate) async fn update_autostart(enabled: bool) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || set_autostart(enabled, None))
        .await
        .map_err(|e| format!("更新开机自启线程异常: {e}"))?
        .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn test_notification() -> Result<String, String> {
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
pub(crate) async fn install_cage_cli_to_path() -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let res = core_install_cage_cli_to_path();
        if res.is_ok() {
            cage_core::doctor::invalidate_doctor_cache();
        }
        res
    })
    .await
    .map_err(|e| format!("安装 CLI 线程异常: {e}"))?
    .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn get_cage_cli_path() -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(|| {
        resolve_cage_cli_bin().map(|p| p.display().to_string())
    })
    .await
    .map_err(|e| format!("定位 CLI 路径异常: {e}"))
}


#[tauri::command]
pub(crate) async fn get_live_sessions(max_age_mins: Option<u64>) -> Result<LiveSessionsReport, String> {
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
    tauri::async_runtime::spawn_blocking(move || core_focus_live_session(&agent_name, &project_path))
        .await
        .map_err(|e| format!("聚焦会话窗口异常: {e}"))?
        .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn terminate_live_session_cmd(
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
pub(crate) async fn check_app_update() -> Result<AppUpdateInfo, String> {
    tauri::async_runtime::spawn_blocking(check_for_updates)
        .await
        .map_err(|e| format!("检查更新线程异常: {e}"))?
        .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn install_app_update(
    app: AppHandle,
    dry_run: bool,
) -> Result<AppUpdateInstallResult, String> {
    if !dry_run
        && INSTALL_UPDATE_IN_FLIGHT
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
    {
        return Err("正在安装更新，请勿重复操作".into());
    }
    let _guard = (!dry_run).then_some(UpdateInstallGuard);
    let res = tauri::async_runtime::spawn_blocking(move || install_latest_update(dry_run))
        .await
        .map_err(|e| format!("安装更新失败: {e}"))?
        .map_err(|e| e.to_string())?;

    if res.should_relaunch && !dry_run {
        let relaunch_target = res.target_path.clone();
        let handle = app.clone();
        thread::spawn(move || {
            let _held_guard = _guard;
            thread::sleep(Duration::from_millis(600));
            cleanup_approval_socket_on_exit();
            spawn_relaunch_helper(&relaunch_target);
            handle.exit(0);
        });
    }

    Ok(res)
}


pub(crate) fn validate_external_https_url(url: &str) -> Result<String, String> {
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
pub(crate) async fn open_external_url(url: String) -> Result<String, String> {
    let safe_url = validate_external_https_url(&url)?;
    tauri::async_runtime::spawn_blocking(move || {
        let status = Command::new("/usr/bin/open")
            .arg(&safe_url)
            .status()
            .map_err(|e| format!("无法打开浏览器: {e}"))?;
        if !status.success() {
            return Err(format!("打开链接失败（退出码 {:?}）", status.code()));
        }
        Ok("已在默认浏览器打开链接".into())
    })
    .await
    .map_err(|e| format!("打开链接线程异常: {e}"))?
}


#[tauri::command]
pub(crate) async fn get_tray_popover_state(app: AppHandle) -> Result<TrayPopoverState, String> {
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
            config: cfg.masked_for_output(),
        };
        (popover_state, summary)
    })
    .await
    .map_err(|e| format!("读取托盘控制中心状态异常: {e}"))?;

    update_tray_from_summary(&app, &tray_summary);
    Ok(state)
}


#[tauri::command]
pub(crate) async fn acknowledge_attention_event(app: AppHandle, id: String) -> Result<bool, String> {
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
pub(crate) async fn clear_attention_events(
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
pub(crate) async fn focus_attention_target(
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
pub(crate) fn open_main_window(app: AppHandle, view: Option<String>) -> Result<(), String> {
    show_main_window_impl(&app);
    if let Some(target_view) = view.filter(|v| !v.trim().is_empty()) {
        let _ = app.emit("cage://navigate", target_view);
    }
    Ok(())
}


#[tauri::command]
pub(crate) async fn scan_orphan_processes() -> Result<Vec<OrphanProcess>, String> {
    tauri::async_runtime::spawn_blocking(|| core_scan_orphan_processes_cached(Duration::from_secs(5)))
        .await
        .map_err(|e| format!("扫描孤儿进程异常: {e}"))
}


#[tauri::command]
pub(crate) async fn cleanup_orphan_processes(
    pids: Option<Vec<u32>>,
    dry_run: bool,
) -> Result<OrphanCleanupResult, String> {
    tauri::async_runtime::spawn_blocking(move || core_cleanup_orphan_processes(pids, dry_run))
        .await
        .map_err(|e| format!("清理孤儿进程异常: {e}"))?
        .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn scan_worktrees_radar_cmd(include_bloat: bool) -> Result<WorktreeRadarReport, String> {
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
    tauri::async_runtime::spawn_blocking(move || core_prune_worktree(&worktree_path, force, dry_run))
        .await
        .map_err(|e| format!("清理 Worktree 线程异常: {e}"))?
        .map_err(|e| e.to_string())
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
            days.or(Some(30)),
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
    tauri::async_runtime::spawn_blocking(move || {
        core_replay_session_transcript(&session_ref, redact, anonymize_paths, limit.unwrap_or(150))
    })
    .await
    .map_err(|e| format!("回放历史会话线程异常: {e}"))?
    .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn export_session_transcript_cmd(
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
pub(crate) async fn list_checkpoints_cmd(repo_path: String) -> Result<Vec<CheckpointItem>, String> {
    tauri::async_runtime::spawn_blocking(move || core_list_checkpoints(&repo_path))
        .await
        .map_err(|e| format!("读取影子快照列表异常: {e}"))?
        .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn create_checkpoint_cmd(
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
pub(crate) async fn diff_checkpoint_cmd(
    repo_path: String,
    checkpoint_id: String,
) -> Result<CheckpointDiffResult, String> {
    tauri::async_runtime::spawn_blocking(move || core_diff_checkpoint(&repo_path, &checkpoint_id))
        .await
        .map_err(|e| format!("比对影子快照异常: {e}"))?
        .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn restore_checkpoint_cmd(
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
pub(crate) async fn prune_checkpoints_cmd(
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
pub(crate) fn get_approval_bridge_health_cmd() -> ApprovalBridgeHealth {
    current_approval_bridge_health()
}


pub(crate) fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}


pub(crate) fn build_sandbox_cli_command(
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
pub(crate) async fn launch_sandbox_terminal(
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
pub(crate) async fn inspect_worktree_diff_cmd(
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
pub(crate) async fn commit_worktree_cmd(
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
pub(crate) async fn discard_worktree_changes_cmd(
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
    tauri::async_runtime::spawn_blocking(move || -> Result<WorktreeCreateResult, String> {
        // Validate agent/profile and terminal BEFORE mutating git worktree on disk so invalid inputs leave zero orphans.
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
                let label = if term_id.is_empty() { "auto" } else { term_id.as_str() };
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
            let launch = launch_command_in_terminal(&term_id, Path::new(&res.worktree_path), &cmd)
                .map_err(|e| e.to_string())?;
            res.launched_terminal = Some(launch.terminal_name);
        }
        Ok(res)
    })
    .await
    .map_err(|e| format!("创建隔离工作区失败: {e}"))?
}


#[tauri::command]
pub(crate) async fn get_available_terminals_cmd() -> Result<Vec<InstalledApp>, String> {
    tauri::async_runtime::spawn_blocking(list_available_terminals)
        .await
        .map_err(|e| format!("读取可用终端列表异常: {e}"))
}


#[tauri::command]
pub(crate) async fn generate_session_handoff_cmd(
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
pub(crate) async fn save_session_handoff_cmd(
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
pub(crate) async fn resume_session_in_terminal_cmd(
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
pub(crate) fn list_pending_approvals_cmd(
    broker: tauri::State<'_, Arc<ApprovalBroker>>,
) -> Vec<PendingApprovalRequest> {
    broker.list_pending()
}


#[tauri::command]
pub(crate) fn resolve_approval_request_cmd(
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
pub(crate) async fn upsert_launch_preset_cmd(preset: LaunchPreset) -> Result<CageConfig, String> {
    tauri::async_runtime::spawn_blocking(move || -> Result<CageConfig, String> {
        let mut cfg = load_config();
        core_upsert_launch_preset(&mut cfg, preset).map_err(|e| e.to_string())?;
        save_config(&cfg).map_err(|e| e.to_string())?;
        Ok(cfg.masked_for_output())
    })
    .await
    .map_err(|e| format!("保存启动预设失败: {e}"))?
}


#[tauri::command]
pub(crate) async fn delete_launch_preset_cmd(name: String) -> Result<CageConfig, String> {
    tauri::async_runtime::spawn_blocking(move || -> Result<CageConfig, String> {
        let mut cfg = load_config();
        if !core_delete_launch_preset(&mut cfg, &name) {
            return Err(format!("未找到启动预设：{name}"));
        }
        save_config(&cfg).map_err(|e| e.to_string())?;
        Ok(cfg.masked_for_output())
    })
    .await
    .map_err(|e| format!("删除启动预设失败: {e}"))?
}

