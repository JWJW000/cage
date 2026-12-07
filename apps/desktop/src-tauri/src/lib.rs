mod approval_bridge;
mod commands;
mod license;
mod tray;

use approval_bridge::*;
use tray::*;
use cage_core::approval::{
    default_approval_admin_socket_path, default_approval_admin_token_path,
    default_approval_socket_path, generate_admin_token,
};
use cage_core::config::write_runtime_policy_snapshot;
use cage_core::sessions::scan_live_sessions_cached;
use cage_core::collect_tray_summary;
use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Manager, WindowEvent};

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
                        request_tray_summary_refresh(app.clone());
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

            if let Ok(cfg) = cage_core::config::load_config_strict() {
                let _ = write_runtime_policy_snapshot(&cfg);
            }

            let approval_broker = Arc::new(ApprovalBroker::new());
            app.manage(Arc::clone(&approval_broker));

            let hook_sock_opt = default_approval_socket_path();
            if let (Some(admin_sock), Some(token_path)) = (
                default_approval_admin_socket_path(),
                default_approval_admin_token_path(),
            ) {
                if hook_sock_opt.as_ref() != Some(&admin_sock) {
                    let admin_token = Arc::new(generate_admin_token());
                    if spawn_approval_admin_listener_with_token_file_at(
                        admin_sock.clone(),
                        &token_path,
                        Arc::clone(&approval_broker),
                        Some(app.handle().clone()),
                        Arc::clone(&admin_token),
                    )
                    .is_ok()
                    {
                        APPROVAL_ADMIN_LISTENER_ONLINE.store(true, Ordering::SeqCst);
                    } else {
                        let retry_broker = Arc::clone(&approval_broker);
                        let retry_handle = app.handle().clone();
                        let retry_token = Arc::clone(&admin_token);
                        thread::spawn(move || {
                            thread::sleep(Duration::from_millis(500));
                            if approval_bridge::APPROVAL_SHUTDOWN.load(Ordering::SeqCst) {
                                return;
                            }
                            if spawn_approval_admin_listener_with_token_file_at(
                                admin_sock,
                                &token_path,
                                retry_broker,
                                Some(retry_handle),
                                retry_token,
                            )
                            .is_ok()
                            {
                                APPROVAL_ADMIN_LISTENER_ONLINE.store(true, Ordering::SeqCst);
                                if approval_bridge::APPROVAL_SHUTDOWN.load(Ordering::SeqCst) {
                                    cleanup_approval_socket_on_exit();
                                }
                            }
                        });
                    }
                }
            }

            if let Some(sock_path) = hook_sock_opt {
                match spawn_approval_listener_at(
                    sock_path.clone(),
                    Arc::clone(&approval_broker),
                    Some(app.handle().clone()),
                ) {
                    Ok(_) => {
                        APPROVAL_LISTENER_ONLINE.store(true, Ordering::SeqCst);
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
                            if approval_bridge::APPROVAL_SHUTDOWN.load(Ordering::SeqCst) {
                                return;
                            }
                            match spawn_approval_listener_at(
                                sock_path,
                                retry_broker,
                                Some(retry_handle),
                            ) {
                                Ok(_) => {
                                    APPROVAL_LISTENER_ONLINE.store(true, Ordering::SeqCst);
                                    if let Ok(mut err_g) = APPROVAL_LISTENER_ERROR
                                        .get_or_init(|| Mutex::new(None))
                                        .lock()
                                    {
                                        *err_g = None;
                                    }
                                    if approval_bridge::APPROVAL_SHUTDOWN.load(Ordering::SeqCst) {
                                        cleanup_approval_socket_on_exit();
                                    }
                                }
                                Err(e2) => {
                                    APPROVAL_LISTENER_ONLINE.store(false, Ordering::SeqCst);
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

            spawn_fast_event_watcher(app.handle().clone());

            let bg_handle = app.handle().clone();
            thread::spawn(move || {
                thread::sleep(Duration::from_secs(8));
                loop {
                    let summary = collect_tray_summary();
                    let live_sess = scan_live_sessions_cached(90, Duration::from_secs(10));
                    LAST_STALLED_COUNT.store(live_sess.stalled_count, Ordering::Relaxed);
                    update_tray_from_summary(&bg_handle, &summary);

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

                    let active_session_ids: HashSet<String> = live_sess
                        .sessions
                        .iter()
                        .map(|s| s.id.clone())
                        .collect();
                    if let Ok(mut seen) = LAST_SESSION_COST_NOTIFIED
                        .get_or_init(|| Mutex::new(HashSet::new()))
                        .lock()
                    {
                        seen.retain(|id| active_session_ids.contains(id));
                        if seen.len() > 256 {
                            seen.clear();
                        }
                    }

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
                                    enqueue_macos_notification(
                                        &title,
                                        &subtitle,
                                        &body,
                                        summary.config.notify_sound,
                                    );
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
                                    enqueue_macos_notification(
                                        "Cage 单会话高消耗提醒",
                                        &subtitle,
                                        &body,
                                        summary.config.notify_sound,
                                    );
                                }
                            }
                        }
                    }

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
                                    enqueue_macos_notification(
                                        "Cage AI 账单预算提醒",
                                        "消耗速度接近或超出预算阈值",
                                        &reason,
                                        summary.config.notify_sound,
                                    );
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
            commands::runtime::get_status,
            commands::runtime::get_ports,
            commands::runtime::release_port,
            commands::billing::get_cost,
            commands::security::get_audit,
            commands::security::get_mcp_servers,
            commands::security::get_mcp_hub,
            commands::security::set_mcp_enabled,
            commands::security::sync_mcp,
            commands::security::optimize_tool_search,
            commands::security::uninstall_mcp,
            commands::security::uninstall_skill,
            commands::security::get_agent_uninstall_plan,
            commands::security::uninstall_agent,
            commands::runtime::scan_dev_caches,
            commands::runtime::clean_dev_caches,
            commands::security::check_guard_command,
            commands::security::get_guard_status,
            commands::security::get_agent_hooks,
            commands::security::install_guard,
            commands::security::uninstall_guard,
            commands::security::install_hook_for_agent,
            commands::security::uninstall_hook_for_agent,
            commands::security::get_guard_rules,
            commands::security::update_guard_rule_mode,
            commands::security::create_custom_guard_rule,
            commands::security::remove_custom_guard_rule,
            commands::security::get_guard_events,
            commands::security::fix_audit_permissions,
            commands::security::fix_audit_gitignore,
            commands::runtime::docker_action,
            commands::runtime::docker_prune,
            commands::runtime::get_installed_apps,
            commands::runtime::open_in_app,
            commands::runtime::open_local_url,
            commands::runtime::open_folder,
            commands::runtime::open_in_terminal,
            commands::runtime::kill_process_pid,
            commands::runtime::get_config,
            commands::runtime::update_config,
            commands::runtime::get_autostart,
            commands::runtime::update_autostart,
            commands::runtime::test_notification,
            commands::security::get_local_agents,
            commands::memory::get_memory_hub,
            commands::memory::get_project_memory,
            commands::memory::pin_memory_fact,
            commands::memory::dismiss_memory_fact,
            commands::memory::distill_project_memory,
            commands::memory::remove_memory_fact_line,
            commands::memory::replace_memory_fact_line,
            commands::memory::find_memory_cross_file_sync,
            commands::memory::resolve_memory_conflict_cmd,
            commands::memory::batch_fix_memory_facts,
            commands::memory::analyze_memory_fact,
            commands::memory::draft_memory_rewrite,
            commands::memory::promote_memory_fact_to_doc,
            commands::memory::undo_memory_mutation,
            commands::memory::query_project_memory,
            commands::memory::export_project_graph_report,
            commands::runtime::install_cage_cli_to_path,
            commands::runtime::get_cage_cli_path,
            commands::security::get_cage_mcp_status,
            commands::security::register_cage_mcp,
            commands::memory::trace_project_impact,
            commands::memory::preview_rule_sync,
            commands::memory::apply_rule_sync,
            commands::memory::get_memory_git_hook_status,
            commands::memory::install_memory_git_hook,
            commands::memory::uninstall_memory_git_hook,
            commands::runtime::get_live_sessions,
            commands::runtime::focus_live_session_cmd,
            commands::runtime::terminate_live_session_cmd,
            commands::billing::get_cache_waste_report,
            commands::security::audit_repo_trust_cmd,
            commands::security::scrub_repo_local_settings_cmd,
            commands::security::scan_skills_security_cmd,
            commands::security::sync_skill_cross_agent,
            commands::security::preview_sandbox_profile_cmd,
            commands::memory::analyze_project_diff_impact,
            commands::memory::harvest_project_memory_candidates,
            commands::memory::approve_project_memory_candidate,
            commands::memory::dismiss_project_memory_candidate,
            commands::billing::export_weekly_report,
            commands::security::test_llm_config,
            commands::security::get_llm_presets,
            commands::security::discover_local_llm_sources,
            commands::security::import_local_llm_sources,
            commands::security::fetch_llm_models,
            commands::security::test_llm_provider,
            commands::billing::get_license,
            commands::billing::activate_license_key,
            commands::billing::clear_license_key,
            commands::runtime::check_app_update,
            commands::runtime::install_app_update,
            commands::runtime::open_external_url,
            commands::runtime::get_tray_popover_state,
            commands::runtime::acknowledge_attention_event,
            commands::runtime::clear_attention_events,
            commands::runtime::focus_attention_target,
            commands::runtime::open_main_window,
            commands::runtime::scan_orphan_processes,
            commands::runtime::cleanup_orphan_processes,
            commands::security::probe_mcp_servers,
            commands::security::pin_mcp_server,
            commands::security::unpin_mcp_server,
            commands::security::auto_fix_audit_finding,
            commands::billing::get_subscription_quotas,
            commands::billing::upsert_model_pricing_override,
            commands::billing::delete_model_pricing_override,
            commands::billing::export_cost_report,
            commands::security::scan_staged_secrets_cmd,
            commands::security::run_pre_commit_gate_cmd,
            commands::security::get_pre_commit_hook_status_cmd,
            commands::security::install_pre_commit_hook_cmd,
            commands::security::uninstall_pre_commit_hook_cmd,
            commands::runtime::scan_worktrees_radar_cmd,
            commands::runtime::prune_worktree_cmd,
            commands::runtime::search_session_transcripts_cmd,
            commands::runtime::replay_session_transcript_cmd,
            commands::runtime::export_session_transcript_cmd,
            commands::security::get_mcp_gateway_status_cmd,
            commands::security::refresh_mcp_gateway_catalog_cmd,
            commands::runtime::launch_sandbox_terminal,
            commands::runtime::inspect_worktree_diff_cmd,
            commands::runtime::commit_worktree_cmd,
            commands::runtime::discard_worktree_changes_cmd,
            commands::runtime::create_agent_worktree_cmd,
            commands::runtime::get_available_terminals_cmd,
            commands::runtime::generate_session_handoff_cmd,
            commands::runtime::save_session_handoff_cmd,
            commands::runtime::resume_session_in_terminal_cmd,
            commands::runtime::list_pending_approvals_cmd,
            commands::runtime::resolve_approval_request_cmd,
            commands::security::register_mcp_gateway_cmd,
            commands::security::get_mcp_gateway_clients_status_cmd,
            commands::security::migrate_mcp_gateway_cmd,
            commands::security::diff_mcp_pin_cmd,
            commands::runtime::upsert_launch_preset_cmd,
            commands::runtime::delete_launch_preset_cmd,
            commands::runtime::list_checkpoints_cmd,
            commands::runtime::create_checkpoint_cmd,
            commands::runtime::diff_checkpoint_cmd,
            commands::runtime::restore_checkpoint_cmd,
            commands::runtime::prune_checkpoints_cmd,
            commands::security::get_tool_trace_cmd,
            commands::security::reset_tool_trace_loop_cmd,
            commands::security::run_doctor_cmd,
            commands::security::analyze_context_diet_cmd,
            commands::security::apply_claudeignore_diet_cmd,
            commands::security::inspect_repo_policy_cmd,
            commands::security::init_repo_policy_cmd,
            commands::security::write_repo_policy_cmd,
            commands::security::trust_repo_policy_cmd,
            commands::security::revoke_repo_policy_cmd,
            commands::security::check_repo_policy_cmd,
            commands::runtime::get_approval_bridge_health_cmd,
            commands::runtime::get_dashboard_bundle,
            commands::runtime::get_attention_events,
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
    use crate::commands::billing::*;
    use crate::commands::runtime::*;
    use cage_core::approval::{ApprovalDecision, ApprovalWireMessage, PendingApprovalRequest};
    use cage_core::attention::pick_focus_bundle_id;
    use cage_core::config::CageConfig;
    use cage_core::cost::{ActiveBlock5h, CostReport, TokenBucket};
    use cage_core::system::InstalledApp;
    use chrono::Utc;
    use std::fs;
    use std::io::{BufRead, BufReader, Write as _};
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;
    use std::time::Instant;

    #[test]
    fn popover_geometry_centers_under_tray_and_clamps_to_work_area() {
        let wa_1x = RectI32 {
            x: 0,
            y: 25,
            width: 1440,
            height: 875,
        };
        assert_eq!(
            compute_popover_physical_position(PopoverLayoutInput {
                tray: RectF64 { x: 700.0, y: 0.0, width: 40.0, height: 24.0 },
                click_x: 720.0,
                work_area: wa_1x,
                win_w: 360,
                win_h: 480,
                scale: 1.0,
            }),
            (540, 30)
        );
        assert_eq!(
            compute_popover_physical_position(PopoverLayoutInput {
                tray: RectF64 { x: 1400.0, y: 0.0, width: 40.0, height: 24.0 },
                click_x: 1420.0,
                work_area: wa_1x,
                win_w: 360,
                win_h: 480,
                scale: 1.0,
            }),
            (1072, 30)
        );
        assert_eq!(
            compute_popover_physical_position(PopoverLayoutInput {
                tray: RectF64 { x: 0.0, y: 0.0, width: 20.0, height: 24.0 },
                click_x: 10.0,
                work_area: wa_1x,
                win_w: 360,
                win_h: 480,
                scale: 1.0,
            }),
            (8, 30)
        );

        let wa_2x = RectI32 {
            x: 0,
            y: 50,
            width: 3024,
            height: 1914,
        };
        let (x2, y2) = compute_popover_physical_position(PopoverLayoutInput {
            tray: RectF64 { x: 2900.0, y: 0.0, width: 80.0, height: 48.0 },
            click_x: 2940.0,
            work_area: wa_2x,
            win_w: 720,
            win_h: 960,
            scale: 2.0,
        });
        assert_eq!(x2, 3024 - 720 - 16);
        assert_eq!(y2, 48 + 12);

        let wa_narrow = RectI32 {
            x: 100,
            y: 25,
            width: 320,
            height: 400,
        };
        let (xn, yn) = compute_popover_physical_position(PopoverLayoutInput {
            tray: RectF64 { x: 150.0, y: 0.0, width: 20.0, height: 24.0 },
            click_x: 160.0,
            work_area: wa_narrow,
            win_w: 360,
            win_h: 480,
            scale: 1.0,
        });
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

        for alias in ["review", "read-only", "readonly", "READ-ONLY"] {
            assert!(
                !should_create_sandbox_checkpoint(alias, Some(true), "on"),
                "review alias `{alias}` must skip auto-checkpoint"
            );
        }
        assert!(should_create_sandbox_checkpoint("strict", None, "on"));
        assert!(!should_create_sandbox_checkpoint("strict", None, "off"));
    }

    static APPROVAL_WORKER_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct AtomicRestoreGuard {
        target: &'static std::sync::atomic::AtomicUsize,
        prev: usize,
    }
    impl AtomicRestoreGuard {
        fn swap(target: &'static std::sync::atomic::AtomicUsize, val: usize) -> Self {
            Self {
                target,
                prev: target.swap(val, Ordering::SeqCst),
            }
        }
    }
    impl Drop for AtomicRestoreGuard {
        fn drop(&mut self) {
            self.target.store(self.prev, Ordering::SeqCst);
        }
    }

    #[test]
    fn approval_broker_and_socket_listener_roundtrip_allow_deny_timeout_and_replay() {
        let _worker_lock = APPROVAL_WORKER_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        use cage_core::approval::{
            generate_request_id, request_interactive_approval_at, send_approval_resolution_at,
        };

        let base = PathBuf::from(format!("/tmp/cg_tauri_ap_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let sock = base.join("a.sock");
        assert!(sock.as_os_str().len() <= 103);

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

        let req1 = make_req(10);
        let req1_id = req1.request_id.clone();
        let sock_req = sock.clone();
        let client_t = thread::spawn(move || {
            request_interactive_approval_at(&sock_req, &req1, Duration::from_secs(5))
        });

        let mut resolved = false;
        for _ in 0..40 {
            if !broker.list_pending().is_empty() {
                assert!(matches!(
                    send_approval_resolution_at(
                        &sock,
                        &req1_id,
                        ApprovalDecision::Allow,
                        None,
                    ),
                    Err(cage_core::CageError::SafetyBlocked(_))
                ));
                assert!(matches!(
                    cage_core::approval::send_approval_resolution_with_token_at(
                        &admin_sock,
                        &req1_id,
                        ApprovalDecision::Allow,
                        None,
                        Some("wrong-token"),
                    ),
                    Err(cage_core::CageError::SafetyBlocked(_))
                ));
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

        assert!(!cage_core::approval::send_approval_resolution_with_token_at(
            &admin_sock,
            &req1_id,
            ApprovalDecision::Allow,
            None,
            Some(admin_token.as_str()),
        )
        .unwrap());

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

        let req3 = make_req(1);
        let req3_id = req3.request_id.clone();
        let resp3 = request_interactive_approval_at(&sock, &req3, Duration::from_secs(4))
            .unwrap()
            .unwrap();
        assert_eq!(resp3.decision, ApprovalDecision::Timeout);
        assert!(!broker.list_pending().iter().any(|r| r.request_id == req3_id));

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
        let _worker_lock = APPROVAL_WORKER_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let base = PathBuf::from(format!("/tmp/cg_tauri_m5_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let dir = base.join("proj");
        let file = base.join("evil.command");
        let app_dir = base.join("Evil.app");
        fs::create_dir_all(&dir).unwrap();
        fs::create_dir_all(&app_dir).unwrap();
        fs::write(&file, "#!/bin/sh\necho hi\n").unwrap();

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

        assert!(validate_external_https_url("https://example.com\tbad").is_err());
        assert!(validate_external_https_url("https://example.com\0bad").is_err());
        assert!(validate_external_https_url("http://example.com").is_err());

        let list_dir = PathBuf::from(format!("/tmp/cg_list_{}", std::process::id()));
        let _ = fs::remove_dir_all(&list_dir);
        fs::create_dir_all(&list_dir).unwrap();
        let sock = list_dir.join("hook.sock");
        let admin_sock = list_dir.join("adm.sock");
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
        let hook_listed = cage_core::approval::list_pending_approvals_at(&sock).unwrap_or_default();
        assert!(hook_listed.is_empty());
        let unauth_listed =
            cage_core::approval::list_pending_approvals_at(&admin_sock).unwrap_or_default();
        assert!(unauth_listed.is_empty());
        let listed = cage_core::approval::list_pending_approvals_with_token_at(
            &admin_sock,
            Some(tok.as_str()),
        )
        .unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].request_id, "list-req-1");
        assert_eq!(listed[0].summary, "cargo test");
        let (clamped, _rx3) = broker_arc
            .register(PendingApprovalRequest {
                request_id: "clamp-req-1".into(),
                agent: "A".repeat(200),
                project: "P".repeat(400),
                cwd: Some("/".to_string() + &"d".repeat(500)),
                tool_name: "T".repeat(300),
                summary: "S".repeat(2000),
                rule_verdict: Some("V".repeat(300)),
                created_at: Utc::now(),
                expires_at: Utc::now() + chrono::Duration::seconds(30),
            })
            .unwrap();
        assert!(clamped.agent.chars().count() <= 64);
        assert!(clamped.project.chars().count() <= 128);
        assert!(clamped.cwd.as_deref().unwrap().chars().count() <= 256);
        assert!(clamped.tool_name.chars().count() <= 128);
        assert!(clamped.summary.chars().count() <= 512);
        assert!(clamped.rule_verdict.as_deref().unwrap().chars().count() <= 128);

        let listed_under_saturation = {
            let _sat = AtomicRestoreGuard::swap(
                &approval_bridge::ACTIVE_HOOK_WORKERS,
                approval_bridge::MAX_HOOK_WORKERS,
            );
            cage_core::approval::list_pending_approvals_with_token_at(
                &admin_sock,
                Some(tok.as_str()),
            )
            .unwrap()
        };
        assert!(
            listed_under_saturation.iter().any(|r| r.request_id == "list-req-1"),
            "admin socket must not be starved by hook socket worker saturation"
        );

        let _ = fs::remove_file(&sock);
        let _ = fs::remove_file(&admin_sock);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn guard_notifications_only_fire_on_block_and_redact_secrets() {
        let cfg = cage_core::config::CageConfig::default();
        let warn_ev = cage_core::guard::GuardEvent {
            timestamp: Utc::now(),
            tool_name: "Bash".into(),
            decision: cage_core::guard::GuardDecision::Warn,
            rule_id: Some("WARN_RULE".into()),
            excerpt: "echo warn".into(),
            reason: "warn".into(),
        };
        let block_ev = cage_core::guard::GuardEvent {
            decision: cage_core::guard::GuardDecision::Block,
            ..warn_ev.clone()
        };
        assert!(!should_notify_guard_event(&cfg, &warn_ev));
        assert!(should_notify_guard_event(&cfg, &block_ev));

        let fake_tok = format!("{}{}", "ghp_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789");
        let (t, s, b) = sanitize_notification_fields(
            &format!("Title {fake_tok}"),
            &format!("Sub {fake_tok}"),
            &format!("Body {fake_tok}"),
        );
        assert!(!t.contains(&fake_tok));
        assert!(!s.contains(&fake_tok));
        assert!(!b.contains(&fake_tok));
    }

    #[test]
    fn phase8_approval_bridge_clamps_timestamps_rejects_ok_trace_and_masks_ipc_config() {
        let _worker_lock = APPROVAL_WORKER_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let broker = Arc::new(ApprovalBroker::new());
        let now = Utc::now();
        let req = PendingApprovalRequest {
            request_id: "clamp-ts-1".into(),
            agent: "Claude".into(),
            project: "demo".into(),
            cwd: Some("/tmp/demo".into()),
            tool_name: "Bash".into(),
            summary: "echo hi".into(),
            rule_verdict: None,
            created_at: chrono::DateTime::from_timestamp(0, 0).unwrap(),
            expires_at: now + chrono::Duration::days(3650),
        };
        let (registered, _rx) = broker.register(req).unwrap();
        assert!(registered.created_at >= now - chrono::Duration::seconds(2));
        assert!(registered.expires_at <= now + chrono::Duration::seconds(130));

        let base = std::env::temp_dir().join(format!("cage_p8_bridge_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let hook_sock = base.join("hook.sock");
        let _h = spawn_approval_listener_at(hook_sock.clone(), Arc::clone(&broker), None).unwrap();

        for status in ["ok", "reset"] {
            let mut s = UnixStream::connect(&hook_sock).unwrap();
            let msg = ApprovalWireMessage::RecordTraceEvent {
                event: serde_json::json!({
                    "timestamp": Utc::now().to_rfc3339(),
                    "source": "hook",
                    "agent": "claude",
                    "server": "bash",
                    "tool": "Bash",
                    "status": status,
                    "args_fingerprint": "abc",
                    "excerpt": "test",
                    "cwd": "/tmp/demo"
                }),
            };
            let line = format!("{}\n", serde_json::to_string(&msg).unwrap());
            s.write_all(line.as_bytes()).unwrap();
            s.flush().unwrap();
            let mut resp = String::new();
            BufReader::new(s).read_line(&mut resp).unwrap();
            let v: serde_json::Value = serde_json::from_str(resp.trim()).unwrap();
            assert_eq!(v["ok"], false, "status '{status}' must be rejected on HookRequestOnly");
        }

        let admin_sock = base.join("admin.sock");
        let tok_file = base.join("admin.token");
        let tok1 = Arc::new("original-token-1111111111111111".to_string());
        let _a1 = spawn_approval_admin_listener_with_token_file_at(
            admin_sock.clone(),
            &tok_file,
            Arc::clone(&broker),
            None,
            Arc::clone(&tok1),
        )
        .unwrap();
        assert_eq!(fs::read_to_string(&tok_file).unwrap().trim(), tok1.as_str());

        let tok2 = Arc::new("clobber-token-2222222222222222".to_string());
        let second = spawn_approval_admin_listener_with_token_file_at(
            admin_sock.clone(),
            &tok_file,
            Arc::clone(&broker),
            None,
            tok2,
        );
        assert!(second.is_err(), "second bind on live admin socket must fail");
        assert_eq!(
            fs::read_to_string(&tok_file).unwrap().trim(),
            tok1.as_str(),
            "failed bind must NEVER clobber active admin token file"
        );

        let raw_key = format!("{}{}", "sk-ant-api03-", "IpcSecretRoundtrip1234567890ab");
        let raw_hdr = format!("{}{}", "Bearer ", "IpcHeaderSecret9876543210xyzwv");
        let mut disk = CageConfig::default();
        disk.llm.api_key = raw_key.clone();
        let prov = cage_core::config::LlmProviderConfig {
            id: "p1".into(),
            api_key: raw_key.clone(),
            custom_headers: vec![cage_core::config::LlmHeader {
                key: "Authorization".into(),
                value: raw_hdr.clone(),
            }],
            ..Default::default()
        };
        disk.llm_hub.providers.push(prov);

        let mut sent_to_ui = disk.masked_for_output();
        assert!(!sent_to_ui.llm.api_key.contains("IpcSecretRoundtrip"));
        assert!(!sent_to_ui.llm_hub.providers[0].api_key.contains("IpcSecretRoundtrip"));
        assert!(!sent_to_ui.llm_hub.providers[0].custom_headers[0].value.contains("IpcHeaderSecret"));

        sent_to_ui.restore_masked_secrets_from(&disk);
        assert_eq!(sent_to_ui.llm.api_key, raw_key);
        assert_eq!(sent_to_ui.llm_hub.providers[0].api_key, raw_key);
        assert_eq!(sent_to_ui.llm_hub.providers[0].custom_headers[0].value, raw_hdr);

        let empty_fp_msg = ApprovalWireMessage::RecordTraceEvent {
            event: serde_json::json!({
                "timestamp": Utc::now().to_rfc3339(),
                "source": "hook",
                "agent": "claude",
                "server": "local",
                "tool": "Bash",
                "status": "error",
                "args_fingerprint": "",
                "excerpt": "err",
                "cwd": std::env::current_dir().unwrap().display().to_string()
            }),
        };
        let mut s_empty = UnixStream::connect(&hook_sock).unwrap();
        s_empty
            .write_all(format!("{}\n", serde_json::to_string(&empty_fp_msg).unwrap()).as_bytes())
            .unwrap();
        s_empty.flush().unwrap();
        let mut resp_empty = String::new();
        BufReader::new(s_empty).read_line(&mut resp_empty).unwrap();
        let v_empty: serde_json::Value = serde_json::from_str(resp_empty.trim()).unwrap();
        assert_eq!(
            v_empty["ok"], false,
            "empty args_fingerprint relay must be rejected"
        );

        let forged_cwd_msg = ApprovalWireMessage::RecordTraceEvent {
            event: serde_json::json!({
                "timestamp": Utc::now().to_rfc3339(),
                "source": "hook",
                "agent": "claude",
                "server": "local",
                "tool": "Bash",
                "status": "error",
                "args_fingerprint": "fp-cross-ws",
                "excerpt": "err",
                "cwd": "/etc"
            }),
        };
        let mut s_forged = UnixStream::connect(&hook_sock).unwrap();
        s_forged
            .write_all(format!("{}\n", serde_json::to_string(&forged_cwd_msg).unwrap()).as_bytes())
            .unwrap();
        s_forged.flush().unwrap();
        let mut resp_forged = String::new();
        BufReader::new(s_forged).read_line(&mut resp_forged).unwrap();
        let v_forged: serde_json::Value = serde_json::from_str(resp_forged.trim()).unwrap();
        assert_eq!(
            v_forged["ok"], false,
            "forged cross-workspace cwd relay must be rejected"
        );

        let _sat = AtomicRestoreGuard::swap(
            &approval_bridge::ACTIVE_REQUEST_WORKERS,
            approval_bridge::MAX_PENDING_REQUEST_WORKERS,
        );
        let req_when_full = ApprovalWireMessage::Request {
            payload: PendingApprovalRequest {
                request_id: "sat-req-1".into(),
                agent: "Claude".into(),
                project: "demo".into(),
                cwd: None,
                tool_name: "Bash".into(),
                summary: "echo hi".into(),
                rule_verdict: None,
                created_at: Utc::now(),
                expires_at: Utc::now() + chrono::Duration::seconds(10),
            },
        };
        let mut s_full = UnixStream::connect(&hook_sock).unwrap();
        s_full
            .write_all(format!("{}\n", serde_json::to_string(&req_when_full).unwrap()).as_bytes())
            .unwrap();
        s_full.flush().unwrap();
        let mut resp_full = String::new();
        BufReader::new(s_full).read_line(&mut resp_full).unwrap();
        assert!(
            resp_full.contains("concurrency limit"),
            "Request must be bounded below MAX_HOOK_WORKERS: {resp_full}"
        );
        drop(_sat);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn phase14_relay_rate_limit_is_partitioned_per_peer_pid() {
        let noisy_pid = Some(9_000_001);
        let healthy_pid = Some(9_000_002);
        for _ in 0..30 {
            assert!(approval_bridge::allow_relayed_telemetry_event(
                noisy_pid, None
            ));
        }
        assert!(
            !approval_bridge::allow_relayed_telemetry_event(noisy_pid, None),
            "noisy peer PID must be rate-limited after 30 events in window"
        );
        assert!(
            approval_bridge::allow_relayed_telemetry_event(healthy_pid, None),
            "unrelated peer PID must NOT be starved by another sandbox's relay flood"
        );
    }

    #[test]
    fn phase20_relay_rate_limit_cwd_bucket_lru_global_cap_and_tilde_expand() {
        let mut state = approval_bridge::RelayRateState::default();
        let t0 = std::time::Instant::now();
        let ws_noisy = std::path::Path::new("/tmp/ws-noisy");
        let ws_healthy = std::path::Path::new("/tmp/ws-healthy");

        for i in 0..30u32 {
            assert!(
                approval_bridge::allow_relayed_telemetry_event_in(
                    &mut state,
                    Some(1000 + i),
                    Some(ws_noisy),
                    t0,
                ),
                "short-lived PIDs in same workspace should share quota up to 30"
            );
        }
        assert!(
            !approval_bridge::allow_relayed_telemetry_event_in(
                &mut state,
                Some(2000),
                Some(ws_noisy),
                t0,
            ),
            "31st event from new PID in same noisy workspace must be rate-limited"
        );
        assert!(
            approval_bridge::allow_relayed_telemetry_event_in(
                &mut state,
                Some(2001),
                Some(ws_healthy),
                t0,
            ),
            "healthy workspace must not be starved by noisy workspace"
        );

        let mut lru_state = approval_bridge::RelayRateState::default();
        for i in 0..130u32 {
            assert!(
                approval_bridge::allow_relayed_telemetry_event_in(
                    &mut lru_state,
                    Some(3000 + i),
                    None,
                    t0 + Duration::from_millis(i as u64),
                ),
                "bucket table full must evict LRU instead of locking out new healthy peers (i={i})"
            );
        }
        for i in 130..240u32 {
            assert!(approval_bridge::allow_relayed_telemetry_event_in(
                &mut lru_state,
                Some(3000 + i),
                None,
                t0 + Duration::from_millis(i as u64),
            ));
        }
        assert!(
            !approval_bridge::allow_relayed_telemetry_event_in(
                &mut lru_state,
                Some(9999),
                None,
                t0 + Duration::from_millis(241),
            ),
            "global cap (240/10s) must bound aggregate relay volume across rotating PIDs"
        );

        if let Some(home) = dirs::home_dir() {
            assert_eq!(tray::expand_tilde_path("~"), home);
            assert_eq!(tray::expand_tilde_path("  ~  "), home);
            assert_eq!(tray::expand_tilde_path("~/projects"), home.join("projects"));
        }
    }

    #[test]
    fn phase18_tauri_ipc_redaction_url_validation_symlink_fingerprint_and_admin_cleanup() {
        for bad in [
            "https://?x=1",
            "https://#frag",
            "https://user:pass@example.com/path",
            "https://.leading.dot/",
            "https://example.com:notaport/",
            "http://example.com/",
        ] {
            assert!(
                validate_external_https_url(bad).is_err(),
                "invalid URL must be rejected: {bad}"
            );
        }
        assert!(validate_external_https_url("https://github.com/JWJW000/cage").is_ok());
        assert!(validate_external_https_url("https://[::1]:8443/docs").is_ok());

        let fake_tok = format!("sk-{}-api03-{}", "ant", "ABCDEFGHIJKLMNOPQRSTUVWXYZ123456");
        let redacted = commands::redact_ipc_err(format!("command failed: token={fake_tok}"));
        assert!(
            !redacted.contains(&fake_tok),
            "IPC error must redact secret tokens: {redacted}"
        );

        #[cfg(unix)]
        {
            let base = std::env::temp_dir().join(format!(
                "cage_tauri_p18_{}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&base);
            fs::create_dir_all(&base).unwrap();
            let real = base.join("events.jsonl");
            fs::write(&real, "{}\n").unwrap();
            let link = base.join("link.jsonl");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            assert!(tray::file_fingerprint(&real).is_some());
            assert!(tray::file_fingerprint(&link).is_none());
            assert!(tray::file_fingerprint(&base).is_none());

            let sock = base.join("admin.sock");
            let tok_link = base.join("token.link");
            std::os::unix::fs::symlink(base.join("target.tok"), &tok_link).unwrap();
            let broker = Arc::new(approval_bridge::ApprovalBroker::new());
            let res = approval_bridge::spawn_approval_admin_listener_with_token_file_at(
                sock.clone(),
                &tok_link,
                broker,
                None,
                Arc::new("tok123".into()),
            );
            assert!(res.is_err(), "symlink token file must fail");
            assert!(
                !sock.exists(),
                "bound admin socket must be cleaned up when token write fails"
            );
            let _ = fs::remove_dir_all(&base);
        }
    }

    #[test]
    fn phase22_tauri_path_helpers_preserve_global_memory_sentinels_and_expand_tilde() {
        assert_eq!(
            commands::expand_memory_project_path(cage_core::memory::GLOBAL_PROJECT_PATH),
            cage_core::memory::GLOBAL_PROJECT_PATH
        );
        assert_eq!(
            commands::expand_memory_project_path("  __global__  "),
            "__global__"
        );
        if let Some(home) = dirs::home_dir() {
            assert_eq!(
                commands::expand_trimmed_path("  ~/work/demo  "),
                home.join("work/demo").display().to_string()
            );
            assert_eq!(
                commands::expand_memory_project_path("~/work/demo"),
                home.join("work/demo").display().to_string()
            );
        }
    }

    #[test]
    fn phase23_relay_dual_bucket_blocks_chdir_rotation_and_unexpected_request_bytes_cancel() {
        let mut state = approval_bridge::RelayRateState::default();
        let t0 = std::time::Instant::now();
        for i in 0..30usize {
            let p = PathBuf::from(format!("/tmp/rot-ws-{i}"));
            assert!(
                approval_bridge::allow_relayed_telemetry_event_in(&mut state, Some(7777), Some(&p), t0),
                "first 30 events from same PID across rotating cwds allowed (i={i})"
            );
        }
        assert!(
            !approval_bridge::allow_relayed_telemetry_event_in(
                &mut state,
                Some(7777),
                Some(std::path::Path::new("/tmp/rot-ws-31")),
                t0,
            ),
            "31st event from same PID rotating cwd MUST be blocked by PID bucket"
        );

        let mut guard_state = approval_bridge::RelayRateState::default();
        for i in 0..10usize {
            assert!(approval_bridge::allow_relayed_event_with_limits(
                &mut guard_state,
                Some(8888),
                Some(std::path::Path::new("/tmp/ws-guard")),
                t0,
                10,
                60,
            ), "guard relay slot {i}");
        }
        assert!(
            !approval_bridge::allow_relayed_event_with_limits(
                &mut guard_state,
                Some(8888),
                Some(std::path::Path::new("/tmp/ws-guard")),
                t0,
                10,
                60,
            ),
            "guard relay must enforce tighter 10/10s quota"
        );

        #[cfg(unix)]
        {
            use std::io::Write as _;
            use std::os::unix::net::UnixStream;
            let broker = Arc::new(approval_bridge::ApprovalBroker::new());
            let (mut client, server) = UnixStream::pair().unwrap();
            let b_srv = Arc::clone(&broker);
            let h = thread::spawn(move || {
                approval_bridge::handle_approval_stream(
                    server,
                    b_srv,
                    None,
                    approval_bridge::ApprovalSocketRole::HookRequestOnly,
                    None,
                );
            });
            let req_id = cage_core::approval::generate_request_id();
            let now = chrono::Utc::now();
            let wire = cage_core::approval::ApprovalWireMessage::Request {
                payload: cage_core::approval::PendingApprovalRequest {
                    request_id: req_id.clone(),
                    agent: "Test".into(),
                    project: "p23".into(),
                    cwd: Some("/tmp".into()),
                    tool_name: "Bash".into(),
                    summary: "echo hi".into(),
                    rule_verdict: None,
                    created_at: now,
                    expires_at: now + chrono::Duration::seconds(30),
                },
            };
            let line = format!("{}\n", serde_json::to_string(&wire).unwrap());
            client.write_all(line.as_bytes()).unwrap();
            client.flush().unwrap();
            thread::sleep(Duration::from_millis(80));
            assert_eq!(broker.list_pending().len(), 1);
            client.write_all(b"UNEXPECTED\n").unwrap();
            client.flush().unwrap();
            h.join().unwrap();
            assert!(
                broker.list_pending().is_empty(),
                "unexpected bytes on pending Request stream must cancel & remove pending approval"
            );
        }
    }

    #[test]
    fn phase28_tray_notification_throttle_isolates_guard_and_approval_buckets() {
        let mut last_by_key = std::collections::HashMap::new();
        let t0 = Instant::now();
        let gap = Duration::from_millis(1500);

        assert!(should_deliver_throttled_notification(
            &mut last_by_key,
            "guard",
            gap,
            t0
        ));
        assert!(
            !should_deliver_throttled_notification(
                &mut last_by_key,
                "guard",
                gap,
                t0 + Duration::from_millis(200)
            ),
            "rapid duplicate guard alerts within gap must still be throttled"
        );
        assert!(
            should_deliver_throttled_notification(
                &mut last_by_key,
                "approval",
                gap,
                t0 + Duration::from_millis(200)
            ),
            "a recent guard notification must never suppress an interactive approval notification"
        );
        assert!(should_deliver_throttled_notification(
            &mut last_by_key,
            "guard",
            gap,
            t0 + Duration::from_millis(1600)
        ));
    }
}
