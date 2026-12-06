use crate::approval_bridge::{
    current_approval_bridge_health, is_valid_approval_request_id, ApprovalBridgeHealth,
    ApprovalBroker, ApprovalResolvedEvent, APPROVAL_LISTENER_ONLINE,
};
use crate::license;
use crate::tray::*;
use cage_core::approval::{ApprovalDecision, PendingApprovalRequest};
use cage_core::attention::{
    acknowledge_attention_event as core_acknowledge_attention_event,
    clear_attention_events as core_clear_attention_events, count_unacknowledged_attention_events,
    focus_attention_target as core_focus_attention_target, list_attention_events,
    AttentionEvent,
};
use cage_core::config::load_config;
use cage_core::guard::{count_guard_events, read_guard_events};
use cage_core::orphans::scan_orphan_processes_cached as core_scan_orphan_processes_cached;
use cage_core::ports::scan_ports_cached;
use cage_core::quota::collect_subscription_quotas_cached;
use cage_core::sessions::scan_live_sessions_cached;
use cage_core::trace::summarize_tool_traces as core_summarize_tool_traces;
use cage_core::{collect_status, collect_status_fresh, StatusSnapshot, TraySummary};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tauri::{AppHandle, Emitter, Manager};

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
            cage_core::invalidate_all_caches();
        }
        let (
            status,
            license_state,
            (attention_events, unacked_attention_count),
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
            let h_attn = s.spawn(|| {
                (
                    list_attention_events(Some(20)),
                    count_unacknowledged_attention_events(),
                )
            });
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
        crate::tray::LAST_UNACKED_ATTENTION.store(unacked_attention_count, Ordering::Relaxed);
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
pub(crate) async fn get_attention_events(
    limit: Option<usize>,
) -> Result<Vec<AttentionEvent>, String> {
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
            let h_cost =
                s.spawn(move || cage_core::cost::analyze_today_and_5h_block_full(cfg_ref));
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
    let (ok, unacked) = crate::commands::spawn_blocking_res(
        "确认提醒事件异常",
        move || -> Result<(bool, usize), String> {
            let ok = core_acknowledge_attention_event(&id).map_err(|e| e.to_string())?;
            let unacked = count_unacknowledged_attention_events();
            crate::tray::LAST_UNACKED_ATTENTION.store(unacked, Ordering::Relaxed);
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
    let (removed, unacked) = crate::commands::spawn_blocking_res(
        "清理提醒事件异常",
        move || -> Result<(usize, usize), String> {
            let removed = core_clear_attention_events(ack_only).map_err(|e| e.to_string())?;
            let unacked = count_unacknowledged_attention_events();
            crate::tray::LAST_UNACKED_ATTENTION.store(unacked, Ordering::Relaxed);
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
    let (msg, acked_unacked) = crate::commands::spawn_blocking_res(
        "聚焦目标窗口异常",
        move || -> Result<(String, Option<usize>), String> {
            let agent_name = agent.unwrap_or_else(|| "Claude Code".to_string());
            let expanded_cwd = cwd
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(crate::commands::expand_trimmed_path);
            let msg = core_focus_attention_target(&agent_name, expanded_cwd.as_deref())
                .map_err(|e| e.to_string())?;
            let unacked = if let Some(ref eid) = event_id {
                let _ = core_acknowledge_attention_event(eid);
                let cnt = count_unacknowledged_attention_events();
                crate::tray::LAST_UNACKED_ATTENTION.store(cnt, Ordering::Relaxed);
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
pub(crate) fn open_main_window(app: AppHandle, view: Option<String>) -> Result<(), String> {
    show_main_window_impl(&app);
    if let Some(target_view) = view.filter(|v| !v.trim().is_empty()) {
        let _ = app.emit("cage://navigate", target_view);
    }
    Ok(())
}

#[tauri::command]
pub(crate) fn get_approval_bridge_health_cmd() -> ApprovalBridgeHealth {
    current_approval_bridge_health()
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
