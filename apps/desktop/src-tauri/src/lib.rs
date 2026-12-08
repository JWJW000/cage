mod approval_bridge;
mod commands;
mod tray;

use approval_bridge::*;
use cage_core::approval::{
    default_approval_admin_socket_path, default_approval_admin_token_path,
    default_approval_socket_path, generate_admin_token,
};
use cage_core::collect_tray_summary;
use cage_core::config::write_runtime_policy_snapshot;
use cage_core::sessions::scan_live_sessions_cached;
use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Manager, WindowEvent};
use tray::*;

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

            let show_item = MenuItem::with_id(app, "show", "打开 Cage 工作台", true, None::<&str>)?;
            let refresh_item = MenuItem::with_id(app, "refresh", "刷新工作区", true, None::<&str>)?;
            let sep = PredefinedMenuItem::separator(app)?;
            let quit_item = MenuItem::with_id(app, "quit", "退出 Cage", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show_item, &refresh_item, &sep, &quit_item])?;

            let tray_bytes = include_bytes!("../icons/tray-icon.png");
            let tray_img = Image::from_bytes(tray_bytes)?;

            let mut builder = TrayIconBuilder::with_id(TRAY_ID)
                .icon(tray_img)
                .menu(&menu)
                .show_menu_on_left_click(false)
                .tooltip("Cage — 多 Agent 并行工作台")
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
                            *err_g = Some(first_msg);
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
                                }
                            }
                        });
                    }
                }
            }

            spawn_fast_event_watcher(app.handle().clone());

            let bg_handle = app.handle().clone();
            thread::spawn(move || {
                thread::sleep(Duration::from_secs(6));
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
                    }

                    thread::sleep(Duration::from_secs(20));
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
            commands::workbench::get_workbench_bundle,
            commands::workbench::get_tray_popover_state,
            commands::workbench::dispatch_agent_worktree,
            commands::workbench::create_agent_worktree,
            commands::workbench::inspect_worktree_diff,
            commands::workbench::compare_worktree_file,
            commands::workbench::commit_worktree,
            commands::workbench::preview_land_worktree,
            commands::workbench::land_worktree,
            commands::workbench::sync_worktree_from_base,
            commands::workbench::discard_worktree_changes,
            commands::workbench::prune_worktree,
            commands::workbench::list_checkpoints,
            commands::workbench::create_checkpoint,
            commands::workbench::diff_checkpoint,
            commands::workbench::restore_checkpoint,
            commands::workbench::prune_checkpoints,
            commands::workbench::pin_repo,
            commands::workbench::unpin_repo,
            commands::sessions::launch_handoff_for_worktree,
            commands::sessions::generate_session_handoff,
            commands::sessions::replay_session_transcript,
            commands::sessions::search_session_transcripts,
            commands::sessions::resume_session_in_terminal,
            commands::sessions::focus_live_session,
            commands::sessions::terminate_live_session,
            commands::sessions::acknowledge_attention_event,
            commands::sessions::clear_attention_events,
            commands::sessions::focus_attention_target,
            commands::sessions::get_approval_bridge_health,
            commands::sessions::list_pending_approvals,
            commands::sessions::resolve_approval_request,
            commands::sessions::get_agent_hooks,
            commands::sessions::toggle_agent_hook,
            commands::sessions::get_guard_events,
            commands::system::open_main_window,
            commands::system::open_worktree_terminal,
            commands::system::open_folder,
            commands::system::open_local_url,
            commands::system::open_external_url,
            commands::system::release_port,
            commands::system::get_config,
            commands::system::update_config,
            commands::system::get_autostart,
            commands::system::update_autostart,
            commands::system::install_cage_cli_to_path,
            commands::system::get_cage_cli_path,
            commands::system::check_app_update,
            commands::system::install_app_update,
            commands::system::pick_directory_dialog,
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
    use crate::commands::system::{resolve_safe_open_folder_target, validate_external_https_url};
    use cage_core::approval::{ApprovalDecision, ApprovalWireMessage, PendingApprovalRequest};
    use cage_core::attention::pick_focus_bundle_id;
    use cage_core::system::InstalledApp;
    use chrono::Utc;
    use std::fs;
    use std::io::{BufRead, BufReader, Write as _};
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;
    use std::time::Instant;

    #[test]
    fn tray_title_prioritizes_attention_then_collisions_then_active_sessions() {
        assert_eq!(format_tray_title(2, 1, 1, 3, 2), " ⏳1");
        assert_eq!(format_tray_title(2, 0, 1, 3, 2), " ⚡1 · 2a");
        assert_eq!(format_tray_title(2, 0, 0, 3, 2), " 2a · 3wt");
        assert_eq!(format_tray_title(0, 0, 0, 3, 2), " 3wt · 2p");
        assert_eq!(format_tray_title(0, 0, 0, 0, 1), " 1p");
    }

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
                tray: RectF64 {
                    x: 700.0,
                    y: 0.0,
                    width: 40.0,
                    height: 24.0,
                },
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
                tray: RectF64 {
                    x: 1400.0,
                    y: 0.0,
                    width: 40.0,
                    height: 24.0,
                },
                click_x: 1420.0,
                work_area: wa_1x,
                win_w: 360,
                win_h: 480,
                scale: 1.0,
            }),
            (1072, 30)
        );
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
        assert_eq!(
            pick_focus_bundle_id("Claude Code", &apps),
            "dev.warp.Warp-Stable"
        );
    }

    #[test]
    fn external_url_validation_allows_https_and_rejects_dangerous_schemes() {
        assert!(validate_external_https_url("https://github.com/JWJW000/cage").is_ok());
        assert!(validate_external_https_url("http://github.com").is_err());
        assert!(validate_external_https_url("file:///etc/passwd").is_err());
        assert!(validate_external_https_url("https://user:pass@example.com").is_err());
        assert!(validate_external_https_url("https://example.com\nfoo").is_err());
    }

    #[test]
    fn safe_open_folder_rejects_traversal_and_identifies_bundles() {
        let base = PathBuf::from(format!("/tmp/cg_tauri_open_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let plain = base.join("repo");
        let app_bundle = base.join("Fake.app");
        fs::create_dir_all(&plain).unwrap();
        fs::create_dir_all(&app_bundle).unwrap();

        let (_, is_plain) = resolve_safe_open_folder_target(&plain.display().to_string()).unwrap();
        assert!(is_plain);
        let (_, is_bundle_plain) =
            resolve_safe_open_folder_target(&app_bundle.display().to_string()).unwrap();
        assert!(!is_bundle_plain);
        assert!(resolve_safe_open_folder_target("/tmp/../etc").is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn approval_bridge_hook_request_and_admin_resolve_roundtrip() {
        let base = PathBuf::from(format!("/tmp/cg_appr_rt_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let hook_sock = base.join("hook.sock");
        let admin_sock = base.join("admin.sock");
        let broker = Arc::new(ApprovalBroker::new());
        let token = Arc::new("secret-admin-token-123".to_string());

        let _h1 = spawn_approval_listener_at(hook_sock.clone(), Arc::clone(&broker), None).unwrap();
        let _h2 = spawn_approval_admin_listener_at(
            admin_sock.clone(),
            Arc::clone(&broker),
            None,
            Arc::clone(&token),
        )
        .unwrap();

        let req_id = "req_e2e_001".to_string();
        let req = PendingApprovalRequest {
            request_id: req_id.clone(),
            agent: "Claude Code".into(),
            project: "demo".into(),
            cwd: None,
            tool_name: "Bash".into(),
            summary: "npm test".into(),
            rule_verdict: Some("warn".into()),
            created_at: Utc::now(),
            expires_at: Utc::now() + chrono::Duration::seconds(10),
        };

        let hook_sock_bg = hook_sock.clone();
        let handle = thread::spawn(move || {
            let mut stream = UnixStream::connect(&hook_sock_bg).unwrap();
            let line = serde_json::to_string(&ApprovalWireMessage::Request { payload: req }).unwrap();
            stream.write_all(format!("{line}\n").as_bytes()).unwrap();
            stream.flush().unwrap();
            let mut reader = BufReader::new(stream);
            let mut resp = String::new();
            reader.read_line(&mut resp).unwrap();
            serde_json::from_str::<cage_core::approval::ApprovalDecisionMessage>(resp.trim()).unwrap()
        });

        // Wait briefly for broker registration.
        let mut seen = false;
        for _ in 0..40 {
            if !broker.list_pending().is_empty() {
                seen = true;
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(seen, "pending approval should be registered");

        // Resolve via admin socket with valid token.
        let mut admin = UnixStream::connect(&admin_sock).unwrap();
        let resolve_line = serde_json::to_string(&ApprovalWireMessage::Resolve {
            request_id: req_id.clone(),
            decision: ApprovalDecision::Allow,
            reason: Some("looks safe".into()),
            token: Some((*token).clone()),
        })
        .unwrap();
        admin.write_all(format!("{resolve_line}\n").as_bytes()).unwrap();
        admin.flush().unwrap();

        let decision = handle.join().unwrap();
        assert_eq!(decision.request_id, req_id);
        assert_eq!(decision.decision, ApprovalDecision::Allow);

        let _ = fs::remove_dir_all(&base);
    }
}
