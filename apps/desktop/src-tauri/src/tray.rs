use crate::approval_bridge::*;
use cage_core::approval::PendingApprovalRequest;
use cage_core::attention::{attention_events_path, read_attention_events, AttentionEvent, AttentionKind};
use cage_core::config::{load_config, CageConfig};
use cage_core::cost::{export_cost_csv, export_cost_json, ActiveBlock5h, CostReport};
use cage_core::doctor::DoctorReport;
use cage_core::guard::{
    count_guard_events, guard_events_path, read_guard_events, redact_secrets_in_text,
    GuardDecision, GuardEvent,
};
use cage_core::orphans::OrphanProcess;
use cage_core::ports::PortEntry;
use cage_core::quota::SubscriptionQuota;
use cage_core::sessions::LiveSessionsReport;
use cage_core::trace::{default_trace_path, detect_loop_alerts, read_tool_traces_at, LoopAlert, ToolTraceReport};
use cage_core::system::send_macos_notification_with_sound;
use cage_core::{collect_tray_summary, StatusSnapshot, TraySummary};
use crate::license::LicenseState;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime};
use tauri::{AppHandle, Emitter, Manager, Monitor, PhysicalPosition};

pub(crate) const TRAY_ID: &str = "cage-tray";


pub(crate) const POPOVER_BLUR_DEBOUNCE: Duration = Duration::from_millis(250);


pub(crate) static LAST_GUARD_EVENT_COUNT: AtomicUsize = AtomicUsize::new(0);


pub(crate) static LAST_AUDIT_HIGH_ALERT: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);


pub(crate) static LAST_BUDGET_ALERT_KEY: OnceLock<Mutex<String>> = OnceLock::new();


pub(crate) static LAST_STALLED_NOTIFIED: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();


pub(crate) static LAST_SESSION_COST_NOTIFIED: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();


pub(crate) static LAST_UNACKED_ATTENTION: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);


pub(crate) static LAST_STALLED_COUNT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);


pub(crate) static LAST_POPOVER_BLUR: OnceLock<Mutex<Option<Instant>>> = OnceLock::new();

struct NotificationJob {
    title: String,
    subtitle: String,
    body: String,
    play_sound: bool,
    throttle_key: Option<&'static str>,
    min_interval: Option<Duration>,
}

pub(crate) fn should_deliver_throttled_notification(
    last_by_key: &mut HashMap<&'static str, Instant>,
    key: &'static str,
    gap: Duration,
    now: Instant,
) -> bool {
    if last_by_key
        .get(key)
        .is_some_and(|prev| now.saturating_duration_since(*prev) < gap)
    {
        return false;
    }
    last_by_key.insert(key, now);
    true
}

static NOTIFICATION_TX: OnceLock<SyncSender<NotificationJob>> = OnceLock::new();
static TRAY_REFRESH_IN_FLIGHT: AtomicBool = AtomicBool::new(false);
static TRAY_REFRESH_DIRTY: AtomicBool = AtomicBool::new(false);

pub(crate) fn sanitize_notification_fields(
    title: &str,
    subtitle: &str,
    body: &str,
) -> (String, String, String) {
    (
        redact_secrets_in_text(title),
        redact_secrets_in_text(subtitle),
        redact_secrets_in_text(body),
    )
}

pub(crate) fn enqueue_macos_notification(
    title: impl AsRef<str>,
    subtitle: impl AsRef<str>,
    body: impl AsRef<str>,
    play_sound: bool,
) {
    enqueue_macos_notification_with_throttle(title, subtitle, body, play_sound, None, None);
}

pub(crate) fn enqueue_macos_notification_throttled(
    throttle_key: &'static str,
    title: impl AsRef<str>,
    subtitle: impl AsRef<str>,
    body: impl AsRef<str>,
    play_sound: bool,
    min_interval: Duration,
) {
    enqueue_macos_notification_with_throttle(
        title,
        subtitle,
        body,
        play_sound,
        Some(throttle_key),
        Some(min_interval),
    );
}

fn enqueue_macos_notification_with_throttle(
    title: impl AsRef<str>,
    subtitle: impl AsRef<str>,
    body: impl AsRef<str>,
    play_sound: bool,
    throttle_key: Option<&'static str>,
    min_interval: Option<Duration>,
) {
    let (title, subtitle, body) =
        sanitize_notification_fields(title.as_ref(), subtitle.as_ref(), body.as_ref());
    let tx = NOTIFICATION_TX.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel::<NotificationJob>(16);
        thread::spawn(move || {
            let mut last_throttled: HashMap<&'static str, Instant> = HashMap::new();
            while let Ok(job) = rx.recv() {
                if let (Some(key), Some(gap)) = (job.throttle_key, job.min_interval) {
                    if !should_deliver_throttled_notification(
                        &mut last_throttled,
                        key,
                        gap,
                        Instant::now(),
                    ) {
                        continue;
                    }
                }
                let _ = send_macos_notification_with_sound(
                    &job.title,
                    &job.subtitle,
                    &job.body,
                    job.play_sound,
                );
            }
        });
        tx
    });
    let _ = tx.try_send(NotificationJob {
        title,
        subtitle,
        body,
        play_sound,
        throttle_key,
        min_interval,
    });
}

pub(crate) fn request_tray_summary_refresh(app: AppHandle) {
    TRAY_REFRESH_DIRTY.store(true, Ordering::SeqCst);
    if TRAY_REFRESH_IN_FLIGHT
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    thread::spawn(move || loop {
        TRAY_REFRESH_DIRTY.store(false, Ordering::SeqCst);
        let summary = collect_tray_summary();
        update_tray_from_summary(&app, &summary);
        if !TRAY_REFRESH_DIRTY.load(Ordering::SeqCst) {
            TRAY_REFRESH_IN_FLIGHT.store(false, Ordering::SeqCst);
            if TRAY_REFRESH_DIRTY.load(Ordering::SeqCst)
                && TRAY_REFRESH_IN_FLIGHT
                    .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
            {
                continue;
            }
            break;
        }
    });
}

pub(crate) fn should_notify_guard_event(cfg: &CageConfig, ev: &GuardEvent) -> bool {
    ev.decision == GuardDecision::Block
        && cfg.notify_on_guard_block
        && should_send_notification(&cfg.notify_filter, false)
}


pub(crate) fn format_money_for_cfg(cfg: &CageConfig, usd: f64) -> String {
    let amount = cfg.effective_amount(usd);
    let sym = if cfg.currency.eq_ignore_ascii_case("CNY") {
        "¥"
    } else {
        "$"
    };
    if amount >= 0.01 {
        format!("{sym}{amount:.2}")
    } else if amount > 0.0 {
        format!("{sym}{amount:.3}")
    } else {
        format!("{sym}0")
    }
}


pub(crate) fn format_tray_title_parts(
    cfg: &CageConfig,
    today_cost_usd: f64,
    dev_port_count: usize,
    alert: bool,
) -> String {
    let cost_str = format_money_for_cfg(cfg, today_cost_usd);
    let unacked = LAST_UNACKED_ATTENTION.load(Ordering::Relaxed);
    let stalled = LAST_STALLED_COUNT.load(Ordering::Relaxed);
    if unacked > 0 {
        format!(" {cost_str} · ⏳{unacked}")
    } else if stalled > 0 {
        format!(" {cost_str} · ⚠{stalled}")
    } else {
        let suffix = if alert { " !" } else { "" };
        format!(" {cost_str} · {dev_port_count}p{suffix}")
    }
}


pub(crate) fn update_tray_from_snapshot(app: &AppHandle, snap: &StatusSnapshot) {
    let has_high = snap.audit.findings.iter().any(|f| {
        matches!(
            f.severity,
            cage_core::audit::Severity::Critical | cage_core::audit::Severity::High
        )
    });
    LAST_AUDIT_HIGH_ALERT.store(has_high, Ordering::Relaxed);
    let unacked = LAST_UNACKED_ATTENTION.load(Ordering::Relaxed);
    let title = format_tray_title_parts(
        &snap.config,
        snap.today_cost_usd,
        snap.dev_port_count,
        has_high || snap.active_block_5h.status == "exceeds" || unacked > 0,
    );
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let _ = tray.set_title(Some(title));
    }
}


pub(crate) fn update_tray_from_summary(app: &AppHandle, summary: &TraySummary) {
    let has_high = LAST_AUDIT_HIGH_ALERT.load(Ordering::Relaxed);
    LAST_UNACKED_ATTENTION.store(summary.unacked_attention_count, Ordering::Relaxed);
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
    #[serde(default)]
    pub live_sessions: Option<LiveSessionsReport>,
    #[serde(default)]
    pub pending_approvals: Vec<PendingApprovalRequest>,
    #[serde(default)]
    pub quotas: Vec<SubscriptionQuota>,
    #[serde(default)]
    pub loop_alerts: Vec<LoopAlert>,
    pub config: CageConfig,
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DashboardBundle {
    pub status: StatusSnapshot,
    pub license: LicenseState,
    pub attention_events: Vec<AttentionEvent>,
    pub pending_approvals: Vec<PendingApprovalRequest>,
    pub orphans: Vec<OrphanProcess>,
    pub live_sessions: LiveSessionsReport,
    pub quotas: Vec<SubscriptionQuota>,
    pub tool_trace: ToolTraceReport,
    pub doctor: DoctorReport,
    pub approval_bridge: ApprovalBridgeHealth,
}


pub(crate) fn should_send_notification(filter: &str, is_approval: bool) -> bool {
    match filter.trim().to_ascii_lowercase().as_str() {
        "off" | "mute" | "none" => false,
        "approvals" | "approval" => is_approval,
        _ => true,
    }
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
pub(crate) struct RectI32 {
    pub(crate) x: i32,
    pub(crate) y: i32,
    pub(crate) width: i32,
    pub(crate) height: i32,
}


pub(crate) fn record_popover_blur_at(now: Instant) {
    let lock = LAST_POPOVER_BLUR.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = lock.lock() {
        *guard = Some(now);
    }
}


pub(crate) fn record_popover_blur() {
    record_popover_blur_at(Instant::now());
}


pub(crate) fn last_popover_blur() -> Option<Instant> {
    LAST_POPOVER_BLUR
        .get_or_init(|| Mutex::new(None))
        .lock()
        .ok()
        .and_then(|g| *g)
}


pub(crate) fn should_open_popover_on_tray_click(
    is_visible: bool,
    last_blur: Option<Instant>,
    now: Instant,
    debounce: Duration,
) -> bool {
    !is_visible && last_blur.is_none_or(|t| now.saturating_duration_since(t) >= debounce)
}


#[derive(Debug, Clone, Copy)]
pub(crate) struct RectF64 {
    pub(crate) x: f64,
    pub(crate) y: f64,
    pub(crate) width: f64,
    pub(crate) height: f64,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct PopoverLayoutInput {
    pub(crate) tray: RectF64,
    pub(crate) click_x: f64,
    pub(crate) work_area: RectI32,
    pub(crate) win_w: i32,
    pub(crate) win_h: i32,
    pub(crate) scale: f64,
}

pub(crate) fn compute_popover_physical_position(input: PopoverLayoutInput) -> (i32, i32) {
    let PopoverLayoutInput {
        tray,
        click_x,
        work_area,
        win_w,
        win_h,
        scale,
    } = input;
    let scale = scale.max(1.0);
    let gap = (6.0 * scale).round() as i32;
    let margin = (8.0 * scale).round() as i32;

    let anchor_x = if tray.width > 0.0 {
        tray.x + tray.width / 2.0
    } else {
        click_x
    };
    let raw_x = (anchor_x - (win_w as f64) / 2.0).round() as i32;
    let raw_y = if tray.height > 0.0 {
        (tray.y + tray.height).round() as i32 + gap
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


pub(crate) fn find_monitor_for_physical_point(monitors: &[Monitor], px: f64, py: f64) -> Option<&Monitor> {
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


pub(crate) fn show_main_window_impl(app: &AppHandle) {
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


pub(crate) fn toggle_popover_window(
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
        let cur_scale = pop.scale_factor().unwrap_or(scale).max(1.0);
        let outer = pop
            .outer_size()
            .ok()
            .filter(|s| s.width > 0 && s.height > 0)
            .map(|s| s.to_logical::<f64>(cur_scale).to_physical::<u32>(scale));
        let fallback = tauri::LogicalSize::new(360.0, 480.0).to_physical::<u32>(scale);
        let win_w = outer.map(|s| s.width).unwrap_or(fallback.width) as i32;
        let win_h = outer.map(|s| s.height).unwrap_or(fallback.height) as i32;

        let t_pos = tray_rect.position.to_physical::<f64>(scale);
        let t_size = tray_rect.size.to_physical::<f64>(scale);
        let (x, y) = compute_popover_physical_position(PopoverLayoutInput {
            tray: RectF64 {
                x: t_pos.x,
                y: t_pos.y,
                width: t_size.width,
                height: t_size.height,
            },
            click_x: click_pos.x,
            work_area,
            win_w,
            win_h,
            scale,
        });
        let _ = pop.set_position(PhysicalPosition::new(x, y));
    }

    let _ = pop.show();
    let _ = pop.set_focus();
    let _ = pop.emit("cage://popover-opened", ());
}


pub(crate) fn file_fingerprint(path: &Path) -> Option<(u64, Option<SystemTime>)> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    Some((meta.len(), meta.modified().ok()))
}


pub(crate) fn guard_event_sig(ev: &GuardEvent) -> String {
    format!(
        "{}|{}|{}|{}",
        ev.timestamp.to_rfc3339(),
        ev.tool_name,
        ev.rule_id.as_deref().unwrap_or(""),
        ev.excerpt
    )
}


pub(crate) fn spawn_fast_event_watcher(app: AppHandle) {
    thread::spawn(move || {
        let initial_events = read_attention_events(0);
        let initial_unacked = initial_events.iter().filter(|e| !e.acknowledged).count();
        LAST_UNACKED_ATTENTION.store(initial_unacked, Ordering::Relaxed);
        let mut seen_attention_ids: HashSet<String> =
            initial_events.into_iter().map(|e| e.id).collect();
        LAST_GUARD_EVENT_COUNT.store(count_guard_events(), Ordering::Relaxed);
        let mut last_guard_sig: Option<String> =
            read_guard_events(1).into_iter().next().map(|e| guard_event_sig(&e));

        let attn_path = attention_events_path();
        let guard_path = guard_events_path();
        let trace_path = default_trace_path();
        let mut last_attn_fp = attn_path.as_deref().and_then(file_fingerprint);
        let mut last_guard_fp = guard_path.as_deref().and_then(file_fingerprint);
        let mut last_trace_fp = trace_path.as_deref().and_then(file_fingerprint);
        let mut last_loop_alert_sent: HashMap<String, Instant> = HashMap::new();
        if initial_unacked > 0 {
            request_tray_summary_refresh(app.clone());
        }

        loop {
            thread::sleep(Duration::from_millis(120));

            let cur_attn_fp = attn_path.as_deref().and_then(file_fingerprint);
            if cur_attn_fp != last_attn_fp {
                last_attn_fp = cur_attn_fp;
                let events = read_attention_events(0);
                let unacked = events.iter().filter(|e| !e.acknowledged).count();
                LAST_UNACKED_ATTENTION.store(unacked, Ordering::Relaxed);
                let _ = app.emit("cage://attention-changed", unacked);
                request_tray_summary_refresh(app.clone());

                let mut new_unacked = Vec::new();
                for ev in events.iter().rev() {
                    if seen_attention_ids.insert(ev.id.clone()) && !ev.acknowledged {
                        let _ = app.emit("cage://attention", ev);
                        new_unacked.push(ev.clone());
                    }
                }

                if !new_unacked.is_empty() {
                    let cfg = load_config();
                    let start = new_unacked.len().saturating_sub(3);
                    for ev in new_unacked.into_iter().skip(start) {
                        let is_approval = matches!(ev.event_type, AttentionKind::ApprovalWait);
                        if !should_send_notification(&cfg.notify_filter, is_approval) {
                            continue;
                        }
                        let title = match ev.event_type {
                            AttentionKind::ApprovalWait => format!("{} 等待审批", ev.agent),
                            AttentionKind::TaskCompleted => format!("{} 已完成任务", ev.agent),
                        };
                        enqueue_macos_notification(
                            &title,
                            &ev.project,
                            &ev.message,
                            cfg.notify_sound,
                        );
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
                LAST_GUARD_EVENT_COUNT.store(count_guard_events(), Ordering::Relaxed);
                let recent = read_guard_events(32);
                if let Some(newest_sig) = recent.first().map(guard_event_sig) {
                    if last_guard_sig.as_deref() != Some(newest_sig.as_str()) {
                        let unseen_end = match last_guard_sig.as_deref() {
                            Some(prev_sig) => recent
                                .iter()
                                .position(|ev| guard_event_sig(ev) == prev_sig)
                                .unwrap_or(recent.len()),
                            None => 1.min(recent.len()),
                        };
                        let cfg = load_config();
                        let mut notified = 0usize;
                        for ev in recent[..unseen_end].iter().rev() {
                            let _ = app.emit("cage://guard-event", ev);
                            if notified < 3 && should_notify_guard_event(&cfg, ev) {
                                notified += 1;
                                let rule = ev.rule_id.clone().unwrap_or_else(|| "CAGE".into());
                                let subtitle = format!("[{rule}] {}", ev.tool_name);
                                enqueue_macos_notification_throttled(
                                    "guard",
                                    "Cage 已拦截高危 Agent 操作",
                                    subtitle,
                                    ev.excerpt.clone(),
                                    cfg.notify_sound,
                                    Duration::from_millis(1500),
                                );
                            }
                        }
                        last_guard_sig = Some(newest_sig);
                    }
                }
            }

            let cur_trace_fp = trace_path.as_deref().and_then(file_fingerprint);
            if cur_trace_fp != last_trace_fp {
                last_trace_fp = cur_trace_fp;
                if let Some(ref tp) = trace_path {
                    let recent = read_tool_traces_at(tp, 48);
                    let alerts = detect_loop_alerts(&recent, 300);
                    let _ = app.emit("cage://trace-updated", alerts.len());
                    if !alerts.is_empty() {
                        let now = Instant::now();
                        let dedup_window = Duration::from_secs(300);
                        let cfg = load_config();
                        for alert in alerts.into_iter().take(2) {
                            let key = format!("{}|{}|{}", alert.kind, alert.server, alert.tool);
                            let should_emit = last_loop_alert_sent
                                .get(&key)
                                .is_none_or(|prev| {
                                    now.saturating_duration_since(*prev) >= dedup_window
                                });
                            if should_emit {
                                last_loop_alert_sent.insert(key, now);
                                let _ = app.emit("cage://loop-alert", &alert);
                                if should_send_notification(&cfg.notify_filter, true) {
                                    let subtitle = format!("{} · {}", alert.server, alert.tool);
                                    enqueue_macos_notification(
                                        "Cage 检测到 Agent 异常循环",
                                        &subtitle,
                                        &alert.detail,
                                        cfg.notify_sound,
                                    );
                                }
                            }
                        }
                        if last_loop_alert_sent.len() > 64 {
                            last_loop_alert_sent
                                .retain(|_, ts| now.saturating_duration_since(*ts) < dedup_window);
                        }
                    }
                }
            }
        }
    });
}


pub(crate) fn parse_cost_window(window: &str) -> Result<Option<u32>, String> {
    match window.trim().to_ascii_lowercase().as_str() {
        "today" | "1d" => Ok(Some(1)),
        "7d" => Ok(Some(7)),
        "30d" => Ok(Some(30)),
        "all" => Ok(None),
        other => Err(format!("不支持的统计周期: {other}")),
    }
}


pub(crate) fn build_cost_export_from_report(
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


pub(crate) fn expand_tilde_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed == "~" {
        if let Some(h) = dirs::home_dir() {
            return h;
        }
    }
    if let Some(rest) = trimmed.strip_prefix("~/") {
        if let Some(h) = dirs::home_dir() {
            return h.join(rest);
        }
    }
    PathBuf::from(trimmed)
}

