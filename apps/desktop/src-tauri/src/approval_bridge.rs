use crate::tray::should_send_notification;
use cage_core::approval::{
    bind_approval_listener_at, claimed_cwd_matches_peer, constant_time_eq,
    default_approval_admin_socket_path, default_approval_admin_token_path,
    default_approval_socket_path, peer_pid, peer_process_cwd, read_line_bounded_with_deadline,
    verify_peer_uid, ApprovalDecision, ApprovalDecisionMessage, ApprovalListResponse,
    ApprovalTimeoutSource, ApprovalWireMessage, BoundApprovalListener, PendingApprovalRequest,
    MAX_APPROVAL_LINE_BYTES,
};
use cage_core::config::load_config;
use cage_core::guard::{redact_secrets_in_text, GuardEvent};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter};

pub(crate) static APPROVAL_LISTENER_ONLINE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

pub(crate) static APPROVAL_ADMIN_LISTENER_ONLINE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

pub(crate) static APPROVAL_SHUTDOWN: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

pub(crate) static ACTIVE_HOOK_WORKERS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
pub(crate) static ACTIVE_ADMIN_WORKERS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

pub(crate) const MAX_HOOK_WORKERS: usize = 48;
const MAX_HOOK_CONNS_PER_PID: usize = 12;
pub(crate) const MAX_PENDING_REQUEST_WORKERS: usize = MAX_HOOK_WORKERS - 16;
pub(crate) const MAX_REQUESTS_PER_PEER_PID: usize = 8;
pub(crate) const MAX_ADMIN_WORKERS: usize = 16;
pub(crate) static ACTIVE_REQUEST_WORKERS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
static ACTIVE_HOOK_CONNS_BY_PID: OnceLock<Mutex<HashMap<u32, usize>>> = OnceLock::new();
static ACTIVE_REQUESTS_BY_PID: OnceLock<Mutex<HashMap<u32, usize>>> = OnceLock::new();
const MAX_RELAY_TELEMETRY_BYTES: usize = 4 * 1024;
const MAX_RELAY_EVENTS_PER_WINDOW: usize = 30;
const MAX_GLOBAL_RELAY_EVENTS_PER_WINDOW: usize = 240;
const MAX_RELAY_GUARD_EVENTS_PER_WINDOW: usize = 10;
const MAX_GLOBAL_RELAY_GUARD_EVENTS_PER_WINDOW: usize = 60;
const RELAY_WINDOW: Duration = Duration::from_secs(10);
const MAX_RELAY_TRACKED_BUCKETS: usize = 128;

#[derive(Default)]
pub(crate) struct RelayRateState {
    buckets: HashMap<String, VecDeque<Instant>>,
    global: VecDeque<Instant>,
}

static RELAY_RATE_WINDOW: OnceLock<Mutex<RelayRateState>> = OnceLock::new();
static GUARD_RELAY_RATE_WINDOW: OnceLock<Mutex<RelayRateState>> = OnceLock::new();

fn enqueue_approval_notification(title: String, subtitle: String, body: String, play_sound: bool) {
    crate::tray::enqueue_macos_notification_throttled(
        "approval",
        title,
        subtitle,
        body,
        play_sound,
        Duration::from_millis(1500),
    );
}

fn prune_expired_stamps(q: &mut VecDeque<Instant>, now: Instant) {
    while let Some(&front) = q.front() {
        if now.saturating_duration_since(front) >= RELAY_WINDOW {
            q.pop_front();
        } else {
            break;
        }
    }
}

pub(crate) fn allow_relayed_event_with_limits(
    state: &mut RelayRateState,
    peer_pid_opt: Option<u32>,
    peer_cwd_opt: Option<&Path>,
    now: Instant,
    per_bucket_limit: usize,
    global_limit: usize,
) -> bool {
    prune_expired_stamps(&mut state.global, now);
    if state.global.len() >= global_limit {
        return false;
    }

    if state.buckets.len() >= 64 {
        state.buckets.retain(|_, q| {
            q.back()
                .is_some_and(|&t| now.saturating_duration_since(t) < RELAY_WINDOW)
        });
    }

    let pid_key = format!("pid:{}", peer_pid_opt.unwrap_or(0));
    let cwd_key = peer_cwd_opt
        .filter(|cwd| !cwd.as_os_str().is_empty())
        .map(|cwd| format!("cwd:{}", cwd.to_string_lossy()));

    if let Some(stamps) = state.buckets.get_mut(&pid_key) {
        prune_expired_stamps(stamps, now);
        if stamps.len() >= per_bucket_limit {
            return false;
        }
    }
    if let Some(ref ck) = cwd_key {
        if let Some(stamps) = state.buckets.get_mut(ck) {
            prune_expired_stamps(stamps, now);
            if stamps.len() >= per_bucket_limit {
                return false;
            }
        }
    }

    let evict_if_full = |state: &mut RelayRateState, protect_a: &str, protect_b: Option<&str>| {
        if state.buckets.len() >= MAX_RELAY_TRACKED_BUCKETS {
            if let Some(oldest_key) = state
                .buckets
                .iter()
                .filter(|(k, _)| {
                    k.as_str() != protect_a && protect_b.is_none_or(|b| k.as_str() != b)
                })
                .min_by_key(|(_, q)| q.back().copied())
                .map(|(k, _)| k.clone())
            {
                state.buckets.remove(&oldest_key);
            }
        }
    };

    if !state.buckets.contains_key(&pid_key) {
        evict_if_full(state, &pid_key, cwd_key.as_deref());
    }
    state.buckets.entry(pid_key.clone()).or_default().push_back(now);

    if let Some(ck) = cwd_key {
        if !state.buckets.contains_key(&ck) {
            evict_if_full(state, &pid_key, Some(ck.as_str()));
        }
        state.buckets.entry(ck).or_default().push_back(now);
    }

    state.global.push_back(now);
    true
}

pub(crate) fn allow_relayed_telemetry_event_in(
    state: &mut RelayRateState,
    peer_pid_opt: Option<u32>,
    peer_cwd_opt: Option<&Path>,
    now: Instant,
) -> bool {
    allow_relayed_event_with_limits(
        state,
        peer_pid_opt,
        peer_cwd_opt,
        now,
        MAX_RELAY_EVENTS_PER_WINDOW,
        MAX_GLOBAL_RELAY_EVENTS_PER_WINDOW,
    )
}

pub(crate) fn allow_relayed_telemetry_event(
    peer_pid_opt: Option<u32>,
    peer_cwd_opt: Option<&Path>,
) -> bool {
    let lock = RELAY_RATE_WINDOW.get_or_init(|| Mutex::new(RelayRateState::default()));
    let Ok(mut state) = lock.lock() else {
        return false;
    };
    allow_relayed_telemetry_event_in(&mut state, peer_pid_opt, peer_cwd_opt, Instant::now())
}

pub(crate) fn allow_relayed_guard_event(
    peer_pid_opt: Option<u32>,
    peer_cwd_opt: Option<&Path>,
) -> bool {
    let lock = GUARD_RELAY_RATE_WINDOW.get_or_init(|| Mutex::new(RelayRateState::default()));
    let Ok(mut state) = lock.lock() else {
        return false;
    };
    allow_relayed_event_with_limits(
        &mut state,
        peer_pid_opt,
        peer_cwd_opt,
        Instant::now(),
        MAX_RELAY_GUARD_EVENTS_PER_WINDOW,
        MAX_GLOBAL_RELAY_GUARD_EVENTS_PER_WINDOW,
    )
}

fn clamp_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}


pub(crate) static APPROVAL_LISTENER_ERROR: OnceLock<Mutex<Option<String>>> = OnceLock::new();


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalBridgeHealth {
    pub online: bool,
    pub socket_path: Option<String>,
    pub last_error: Option<String>,
}


pub(crate) fn remove_if_unix_socket(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        if let Ok(meta) = fs::symlink_metadata(path) {
            if !meta.file_type().is_symlink() && meta.file_type().is_socket() {
                let _ = fs::remove_file(path);
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}


pub(crate) fn cleanup_approval_socket_on_exit() {
    APPROVAL_SHUTDOWN.store(true, Ordering::SeqCst);
    if APPROVAL_LISTENER_ONLINE.swap(false, Ordering::SeqCst) {
        if let Some(p) = default_approval_socket_path() {
            remove_if_unix_socket(&p);
        }
    }
    if APPROVAL_ADMIN_LISTENER_ONLINE.swap(false, Ordering::SeqCst) {
        if let Some(p) = default_approval_admin_socket_path() {
            remove_if_unix_socket(&p);
        }
        if let Some(tok_path) = default_approval_admin_token_path() {
            if let Ok(meta) = fs::symlink_metadata(&tok_path) {
                if !meta.file_type().is_symlink() && meta.is_file() {
                    let _ = fs::remove_file(&tok_path);
                }
            }
        }
    }
}


pub(crate) fn is_valid_approval_request_id(id: &str) -> bool {
    let trimmed = id.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 128
        && trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}


#[derive(Debug, Clone, Serialize)]
pub(crate) struct ApprovalResolvedEvent {
    pub(crate) request_id: String,
    pub(crate) decision: ApprovalDecision,
    pub(crate) reason: Option<String>,
}


pub(crate) struct PendingApprovalEntry {
    request: PendingApprovalRequest,
    responder: mpsc::Sender<ApprovalDecisionMessage>,
}


pub(crate) struct ApprovalBroker {
    pending: Mutex<HashMap<String, PendingApprovalEntry>>,
}


impl ApprovalBroker {
    pub(crate) fn new() -> Self {
        Self {
            pending: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn prune_expired_locked(map: &mut HashMap<String, PendingApprovalEntry>) {
        let now = Utc::now();
        let expired: Vec<String> = map
            .iter()
            .filter(|(_, entry)| entry.request.expires_at <= now)
            .map(|(k, _)| k.clone())
            .collect();
        for id in expired {
            if let Some(entry) = map.remove(&id) {
                let _ = entry.responder.send(ApprovalDecisionMessage {
                    request_id: id,
                    decision: ApprovalDecision::Timeout,
                    reason: Some("桌面端审批超时".into()),
                    timeout_source: Some(ApprovalTimeoutSource::ServerExpired),
                });
            }
        }
    }

    pub(crate) fn register(
        &self,
        mut req: PendingApprovalRequest,
    ) -> Result<(PendingApprovalRequest, mpsc::Receiver<ApprovalDecisionMessage>), String> {
        let clean_id = req.request_id.trim().to_string();
        if !is_valid_approval_request_id(&clean_id) {
            return Err("非法的审批编号".into());
        }
        let now = Utc::now();
        if req.expires_at <= now {
            return Err("审批请求已过期".into());
        }
        let max_expires = now + chrono::Duration::seconds(125);
        req.created_at = now;
        if req.expires_at > max_expires {
            req.expires_at = max_expires;
        }
        req.request_id = clean_id;
        req.agent = clamp_chars(&redact_secrets_in_text(&req.agent), 64);
        req.project = clamp_chars(&redact_secrets_in_text(&req.project), 128);
        req.cwd = req
            .cwd
            .map(|c| clamp_chars(&redact_secrets_in_text(&c), 256));
        req.tool_name = clamp_chars(&redact_secrets_in_text(&req.tool_name), 128);
        req.summary = clamp_chars(&redact_secrets_in_text(&req.summary), 512);
        req.rule_verdict = req
            .rule_verdict
            .map(|v| clamp_chars(&redact_secrets_in_text(&v), 128));

        let mut map = self
            .pending
            .lock()
            .map_err(|_| "审批状态锁已损坏".to_string())?;
        Self::prune_expired_locked(&mut map);
        if map.contains_key(&req.request_id) {
            return Err("重复的审批请求".into());
        }
        if map.len() >= 64 {
            return Err("待审批队列已满".into());
        }
        let (tx, rx) = mpsc::channel();
        map.insert(
            req.request_id.clone(),
            PendingApprovalEntry {
                request: req.clone(),
                responder: tx,
            },
        );
        Ok((req, rx))
    }

    pub(crate) fn list_pending(&self) -> Vec<PendingApprovalRequest> {
        let Ok(mut map) = self.pending.lock() else {
            return Vec::new();
        };
        Self::prune_expired_locked(&mut map);
        let mut out: Vec<PendingApprovalRequest> =
            map.values().map(|e| e.request.clone()).collect();
        out.sort_by_key(|a| a.created_at);
        out
    }

    pub(crate) fn resolve(
        &self,
        request_id: &str,
        decision: ApprovalDecision,
        reason: Option<String>,
    ) -> bool {
        let clean_id = request_id.trim();
        if !is_valid_approval_request_id(clean_id) {
            return false;
        }
        let entry = {
            let Ok(mut map) = self.pending.lock() else {
                return false;
            };
            Self::prune_expired_locked(&mut map);
            map.remove(clean_id)
        };
        let Some(entry) = entry else {
            return false;
        };
        entry
            .responder
            .send(ApprovalDecisionMessage {
                request_id: clean_id.to_string(),
                decision,
                reason: reason.map(|r| r.trim().to_string()).filter(|r| !r.is_empty()),
                timeout_source: None,
            })
            .is_ok()
    }

    pub(crate) fn remove_if_present(&self, request_id: &str) -> bool {
        let Ok(mut map) = self.pending.lock() else {
            return false;
        };
        map.remove(request_id.trim()).is_some()
    }
}


pub(crate) fn resolve_approval_stream_message(
    broker: &ApprovalBroker,
    request_id: &str,
    decision: ApprovalDecision,
    reason: Option<String>,
) -> (bool, Option<ApprovalResolvedEvent>) {
    let clean_id = request_id.trim().to_string();
    let ok = is_valid_approval_request_id(&clean_id)
        && broker.resolve(&clean_id, decision, reason.clone());
    let event = if ok {
        Some(ApprovalResolvedEvent {
            request_id: clean_id,
            decision,
            reason,
        })
    } else {
        None
    };
    (ok, event)
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ApprovalSocketRole {
    HookRequestOnly,
    OperatorAdmin,
}


pub(crate) struct ApprovalWorkerGuard {
    role: ApprovalSocketRole,
    hook_pid_bucket: Option<u32>,
}

fn release_pid_slot(map_cell: &OnceLock<Mutex<HashMap<u32, usize>>>, pid_bucket: u32) {
    if let Some(map) = map_cell.get() {
        if let Ok(mut guard) = map.lock() {
            if let Some(c) = guard.get_mut(&pid_bucket) {
                *c = c.saturating_sub(1);
                if *c == 0 {
                    guard.remove(&pid_bucket);
                }
            }
        }
    }
}

impl ApprovalWorkerGuard {
    fn try_acquire(role: ApprovalSocketRole, peer_pid: Option<u32>) -> Option<Self> {
        let (counter, max_workers) = match role {
            ApprovalSocketRole::HookRequestOnly => (&ACTIVE_HOOK_WORKERS, MAX_HOOK_WORKERS),
            ApprovalSocketRole::OperatorAdmin => (&ACTIVE_ADMIN_WORKERS, MAX_ADMIN_WORKERS),
        };
        let prev = counter.fetch_add(1, Ordering::SeqCst);
        if prev >= max_workers {
            counter.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        let hook_pid_bucket = if role == ApprovalSocketRole::HookRequestOnly {
            let pid_bucket = peer_pid.unwrap_or(0);
            let map = ACTIVE_HOOK_CONNS_BY_PID.get_or_init(|| Mutex::new(HashMap::new()));
            let Ok(mut guard) = map.lock() else {
                counter.fetch_sub(1, Ordering::SeqCst);
                return None;
            };
            let count = guard.entry(pid_bucket).or_insert(0);
            if *count >= MAX_HOOK_CONNS_PER_PID {
                counter.fetch_sub(1, Ordering::SeqCst);
                return None;
            }
            *count += 1;
            Some(pid_bucket)
        } else {
            None
        };
        Some(Self {
            role,
            hook_pid_bucket,
        })
    }
}

impl Drop for ApprovalWorkerGuard {
    fn drop(&mut self) {
        if let Some(pid_bucket) = self.hook_pid_bucket {
            release_pid_slot(&ACTIVE_HOOK_CONNS_BY_PID, pid_bucket);
        }
        match self.role {
            ApprovalSocketRole::HookRequestOnly => {
                ACTIVE_HOOK_WORKERS.fetch_sub(1, Ordering::SeqCst);
            }
            ApprovalSocketRole::OperatorAdmin => {
                ACTIVE_ADMIN_WORKERS.fetch_sub(1, Ordering::SeqCst);
            }
        }
    }
}

struct RequestSlotGuard {
    pid_bucket: u32,
}

impl RequestSlotGuard {
    fn try_acquire(peer_pid: Option<u32>) -> Option<Self> {
        let prev = ACTIVE_REQUEST_WORKERS.fetch_add(1, Ordering::SeqCst);
        if prev >= MAX_PENDING_REQUEST_WORKERS {
            ACTIVE_REQUEST_WORKERS.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        let pid_bucket = peer_pid.unwrap_or(0);
        let map = ACTIVE_REQUESTS_BY_PID.get_or_init(|| Mutex::new(HashMap::new()));
        let Ok(mut guard) = map.lock() else {
            ACTIVE_REQUEST_WORKERS.fetch_sub(1, Ordering::SeqCst);
            return None;
        };
        let count = guard.entry(pid_bucket).or_insert(0);
        if *count >= MAX_REQUESTS_PER_PEER_PID {
            ACTIVE_REQUEST_WORKERS.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        *count += 1;
        Some(Self { pid_bucket })
    }
}

impl Drop for RequestSlotGuard {
    fn drop(&mut self) {
        release_pid_slot(&ACTIVE_REQUESTS_BY_PID, self.pid_bucket);
        ACTIVE_REQUEST_WORKERS.fetch_sub(1, Ordering::SeqCst);
    }
}

pub(crate) fn handle_approval_stream(
    mut stream: UnixStream,
    broker: Arc<ApprovalBroker>,
    app: Option<AppHandle>,
    role: ApprovalSocketRole,
    admin_token: Option<Arc<String>>,
) {
    if verify_peer_uid(&stream).is_err() {
        return;
    }
    let conn_peer_pid = peer_pid(&stream);
    let conn_peer_cwd = conn_peer_pid.and_then(peer_process_cwd);
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

    let Ok(line) = read_line_bounded_with_deadline(
        &mut stream,
        MAX_APPROVAL_LINE_BYTES,
        Instant::now() + Duration::from_secs(2),
    ) else {
        return;
    };
    let line_len = line.len();
    if line.trim().is_empty() {
        return;
    }

    let Ok(msg) = serde_json::from_str::<ApprovalWireMessage>(line.trim()) else {
        return;
    };

    match msg {
        ApprovalWireMessage::Request { payload } => {
            if role != ApprovalSocketRole::HookRequestOnly {
                let ack = serde_json::json!({ "ok": false, "error": "request not accepted on admin socket" });
                let _ = stream.write_all(format!("{ack}\n").as_bytes());
                let _ = stream.flush();
                return;
            }
            let Some(_req_slot) = RequestSlotGuard::try_acquire(conn_peer_pid) else {
                let ack = serde_json::json!({ "ok": false, "error": "approval request concurrency limit reached" });
                let _ = stream.write_all(format!("{ack}\n").as_bytes());
                let _ = stream.flush();
                return;
            };
            let wait_ms = (payload.expires_at - Utc::now())
                .num_milliseconds()
                .clamp(250, 125_000) as u64;
            let deadline = Instant::now() + Duration::from_millis(wait_ms);
            let (sanitized_req, rx) = match broker.register(payload) {
                Ok(pair) => pair,
                Err(err) => {
                    let ack = serde_json::json!({ "ok": false, "error": err });
                    let _ = stream.write_all(format!("{ack}\n").as_bytes());
                    let _ = stream.flush();
                    return;
                }
            };
            let req_id = sanitized_req.request_id.clone();

            if let Some(ref handle) = app {
                let _ = handle.emit("cage://approval-request", &sanitized_req);
                let cfg = load_config();
                if should_send_notification(&cfg.notify_filter, true) {
                    let title = format!("{} 请求权限审批", sanitized_req.agent);
                    let subtitle = sanitized_req.project.clone();
                    let body = format!("{} · {}", sanitized_req.tool_name, sanitized_req.summary);
                    enqueue_approval_notification(title, subtitle, body, cfg.notify_sound);
                }
            }

            let mut peer_closed = false;
            let _ = stream.set_nonblocking(true);
            let decision_msg = loop {
                let now = Instant::now();
                if now >= deadline {
                    if broker.remove_if_present(&req_id) {
                        if let Some(ref handle) = app {
                            let _ = handle.emit(
                                "cage://approval-resolved",
                                ApprovalResolvedEvent {
                                    request_id: req_id.clone(),
                                    decision: ApprovalDecision::Timeout,
                                    reason: Some("桌面端审批超时".into()),
                                },
                            );
                        }
                        break ApprovalDecisionMessage {
                            request_id: req_id,
                            decision: ApprovalDecision::Timeout,
                            reason: Some("桌面端审批超时".into()),
                            timeout_source: Some(ApprovalTimeoutSource::ServerExpired),
                        };
                    }
                    match rx.recv_timeout(Duration::from_millis(200)) {
                        Ok(m) => {
                            if m.decision == ApprovalDecision::Timeout {
                                if let Some(ref handle) = app {
                                    let _ = handle.emit(
                                        "cage://approval-resolved",
                                        ApprovalResolvedEvent {
                                            request_id: m.request_id.clone(),
                                            decision: ApprovalDecision::Timeout,
                                            reason: m.reason.clone(),
                                        },
                                    );
                                }
                            }
                            break m;
                        }
                        Err(_) => {
                            break ApprovalDecisionMessage {
                                request_id: req_id,
                                decision: ApprovalDecision::Timeout,
                                reason: Some("桌面端审批超时".into()),
                                timeout_source: Some(ApprovalTimeoutSource::ServerExpired),
                            };
                        }
                    }
                }
                let slice = (deadline - now).min(Duration::from_millis(200));
                match rx.recv_timeout(slice) {
                    Ok(m) => {
                        if m.decision == ApprovalDecision::Timeout {
                            if let Some(ref handle) = app {
                                let _ = handle.emit(
                                    "cage://approval-resolved",
                                    ApprovalResolvedEvent {
                                        request_id: m.request_id.clone(),
                                        decision: ApprovalDecision::Timeout,
                                        reason: m.reason.clone(),
                                    },
                                );
                            }
                        }
                        break m;
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        let mut probe = [0u8; 1];
                        match stream.read(&mut probe) {
                            Ok(0) => {
                                peer_closed = true;
                                if broker.remove_if_present(&req_id) {
                                    if let Some(ref handle) = app {
                                        let _ = handle.emit(
                                            "cage://approval-resolved",
                                            ApprovalResolvedEvent {
                                                request_id: req_id.clone(),
                                                decision: ApprovalDecision::Timeout,
                                                reason: Some("调用方已取消请求".into()),
                                            },
                                        );
                                    }
                                }
                                break ApprovalDecisionMessage {
                                    request_id: req_id,
                                    decision: ApprovalDecision::Timeout,
                                    reason: Some("调用方已取消请求".into()),
                                    timeout_source: Some(ApprovalTimeoutSource::PeerClosed),
                                };
                            }
                            Err(ref e)
                                if matches!(
                                    e.kind(),
                                    std::io::ErrorKind::WouldBlock
                                        | std::io::ErrorKind::Interrupted
                                ) => {}
                            Err(_) => {
                                peer_closed = true;
                                if broker.remove_if_present(&req_id) {
                                    if let Some(ref handle) = app {
                                        let _ = handle.emit(
                                            "cage://approval-resolved",
                                            ApprovalResolvedEvent {
                                                request_id: req_id.clone(),
                                                decision: ApprovalDecision::Timeout,
                                                reason: Some("审批连接已断开".into()),
                                            },
                                        );
                                    }
                                }
                                break ApprovalDecisionMessage {
                                    request_id: req_id,
                                    decision: ApprovalDecision::Timeout,
                                    reason: Some("审批连接已断开".into()),
                                    timeout_source: Some(ApprovalTimeoutSource::PeerClosed),
                                };
                            }
                            Ok(_) => {
                                peer_closed = true;
                                if broker.remove_if_present(&req_id) {
                                    if let Some(ref handle) = app {
                                        let _ = handle.emit(
                                            "cage://approval-resolved",
                                            ApprovalResolvedEvent {
                                                request_id: req_id.clone(),
                                                decision: ApprovalDecision::Timeout,
                                                reason: Some("审批连接协议异常".into()),
                                            },
                                        );
                                    }
                                }
                                break ApprovalDecisionMessage {
                                    request_id: req_id,
                                    decision: ApprovalDecision::Timeout,
                                    reason: Some("审批连接协议异常".into()),
                                    timeout_source: Some(ApprovalTimeoutSource::PeerClosed),
                                };
                            }
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        if broker.remove_if_present(&req_id) {
                            if let Some(ref handle) = app {
                                let _ = handle.emit(
                                    "cage://approval-resolved",
                                    ApprovalResolvedEvent {
                                        request_id: req_id.clone(),
                                        decision: ApprovalDecision::Timeout,
                                        reason: Some("桌面端审批通道已关闭".into()),
                                    },
                                );
                            }
                        }
                        break ApprovalDecisionMessage {
                            request_id: req_id,
                            decision: ApprovalDecision::Timeout,
                            reason: Some("桌面端审批通道已关闭".into()),
                            timeout_source: Some(ApprovalTimeoutSource::ChannelClosed),
                        };
                    }
                }
            };
            let _ = stream.set_nonblocking(false);

            if !peer_closed {
                if let Ok(resp_json) = serde_json::to_string(&decision_msg) {
                    let _ = stream.write_all(format!("{resp_json}\n").as_bytes());
                    let _ = stream.flush();
                }
            }
        }
        ApprovalWireMessage::Resolve {
            request_id,
            decision,
            reason,
            token,
        } => {
            let authorized = role == ApprovalSocketRole::OperatorAdmin
                && admin_token
                    .as_deref()
                    .zip(token.as_deref())
                    .is_some_and(|(expected, got)| constant_time_eq(expected, got));
            if !authorized {
                let ack = serde_json::json!({ "ok": false, "error": "unauthorized" });
                let _ = stream.write_all(format!("{ack}\n").as_bytes());
                let _ = stream.flush();
                return;
            }
            let (ok, resolved_ev) =
                resolve_approval_stream_message(&broker, &request_id, decision, reason);
            let ack = serde_json::json!({ "ok": ok });
            let _ = stream.write_all(format!("{ack}\n").as_bytes());
            let _ = stream.flush();
            if let Some(ev) = resolved_ev {
                if let Some(ref handle) = app {
                    let _ = handle.emit("cage://approval-resolved", ev);
                }
            }
        }
        ApprovalWireMessage::List { token } => {
            let authorized = role == ApprovalSocketRole::OperatorAdmin
                && admin_token
                    .as_deref()
                    .zip(token.as_deref())
                    .is_some_and(|(expected, got)| constant_time_eq(expected, got));
            if !authorized {
                let ack = serde_json::json!({ "ok": false, "error": "unauthorized" });
                let _ = stream.write_all(format!("{ack}\n").as_bytes());
                let _ = stream.flush();
                return;
            }
            let resp = ApprovalListResponse {
                ok: Some(true),
                error: None,
                pending: broker.list_pending(),
            };
            if let Ok(json_line) = serde_json::to_string(&resp) {
                let _ = stream.write_all(format!("{json_line}\n").as_bytes());
                let _ = stream.flush();
            }
        }
        ApprovalWireMessage::RecordGuardEvent { event } => {
            if role != ApprovalSocketRole::HookRequestOnly {
                return;
            }
            let ok = if line_len <= MAX_RELAY_TELEMETRY_BYTES
                && allow_relayed_guard_event(conn_peer_pid, conn_peer_cwd.as_deref())
                && allow_relayed_telemetry_event(conn_peer_pid, conn_peer_cwd.as_deref())
            {
                if let Ok(mut ev) = serde_json::from_value::<GuardEvent>(event) {
                    let now = Utc::now();
                    if ev.timestamp > now + chrono::Duration::seconds(5)
                        || ev.timestamp < now - chrono::Duration::seconds(60)
                    {
                        ev.timestamp = now;
                    }
                    cage_core::guard::append_guard_event_direct(&ev).is_ok()
                } else {
                    false
                }
            } else {
                false
            };
            let ack = serde_json::json!({ "ok": ok });
            let _ = stream.write_all(format!("{ack}\n").as_bytes());
            let _ = stream.flush();
        }
        ApprovalWireMessage::RecordTraceEvent { event } => {
            if role != ApprovalSocketRole::HookRequestOnly {
                return;
            }
            let ok = if line_len <= MAX_RELAY_TELEMETRY_BYTES
                && allow_relayed_telemetry_event(conn_peer_pid, conn_peer_cwd.as_deref())
            {
                if let Ok(mut ev) =
                    serde_json::from_value::<cage_core::trace::ToolTraceEvent>(event)
                {
                    let st_lower = ev.status.trim().to_ascii_lowercase();
                    let fp_ok = !ev.args_fingerprint.trim().is_empty();
                    let cwd_ok = match (&ev.cwd, &conn_peer_cwd) {
                        (Some(claimed), Some(real_cwd)) => {
                            claimed_cwd_matches_peer(claimed, real_cwd)
                        }
                        (None, Some(real_cwd)) => {
                            ev.cwd = Some(real_cwd.to_string_lossy().into_owned());
                            true
                        }
                        #[cfg(unix)]
                        (_, None) => false,
                        #[cfg(not(unix))]
                        (_, None) => true,
                    };
                    if (st_lower != "error" && st_lower != "blocked") || !fp_ok || !cwd_ok {
                        false
                    } else {
                        ev.status = st_lower;
                        ev.source = "hook-relay".to_string();
                        let now = chrono::Utc::now();
                        if ev.timestamp > now + chrono::Duration::seconds(5)
                            || ev.timestamp < now - chrono::Duration::seconds(60)
                        {
                            ev.timestamp = now;
                        }
                        cage_core::trace::append_tool_trace_direct(&ev).is_ok()
                    }
                } else {
                    false
                }
            } else {
                false
            };
            let ack = serde_json::json!({ "ok": ok });
            let _ = stream.write_all(format!("{ack}\n").as_bytes());
            let _ = stream.flush();
        }
    }
}


fn spawn_listener_loop(
    listener: BoundApprovalListener,
    broker: Arc<ApprovalBroker>,
    app: Option<AppHandle>,
    role: ApprovalSocketRole,
    admin_token: Option<Arc<String>>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        for incoming in listener.incoming() {
            match incoming {
                Ok(stream) => {
                    if verify_peer_uid(&stream).is_err() {
                        drop(stream);
                        continue;
                    }
                    let conn_pid = if role == ApprovalSocketRole::HookRequestOnly {
                        peer_pid(&stream)
                    } else {
                        None
                    };
                    let Some(worker_guard) = ApprovalWorkerGuard::try_acquire(role, conn_pid)
                    else {
                        drop(stream);
                        continue;
                    };
                    let b = Arc::clone(&broker);
                    let h = app.clone();
                    let tok = admin_token.clone();
                    let _ = thread::Builder::new().spawn(move || {
                        let _guard = worker_guard;
                        handle_approval_stream(stream, b, h, role, tok);
                    });
                }
                Err(_) => {
                    thread::sleep(Duration::from_millis(25));
                }
            }
        }
    })
}

pub(crate) fn spawn_approval_listener_with_role_at(
    sock_path: PathBuf,
    broker: Arc<ApprovalBroker>,
    app: Option<AppHandle>,
    role: ApprovalSocketRole,
    admin_token: Option<Arc<String>>,
) -> cage_core::Result<thread::JoinHandle<()>> {
    let listener = bind_approval_listener_at(&sock_path)?;
    Ok(spawn_listener_loop(listener, broker, app, role, admin_token))
}


pub(crate) fn spawn_approval_listener_at(
    sock_path: PathBuf,
    broker: Arc<ApprovalBroker>,
    app: Option<AppHandle>,
) -> cage_core::Result<thread::JoinHandle<()>> {
    spawn_approval_listener_with_role_at(
        sock_path,
        broker,
        app,
        ApprovalSocketRole::HookRequestOnly,
        None,
    )
}


pub(crate) fn spawn_approval_admin_listener_with_token_file_at(
    sock_path: PathBuf,
    token_path: &Path,
    broker: Arc<ApprovalBroker>,
    app: Option<AppHandle>,
    admin_token: Arc<String>,
) -> cage_core::Result<thread::JoinHandle<()>> {
    // Bind socket FIRST so a secondary/racing instance NEVER clobbers an active instance's token file.
    let listener = bind_approval_listener_at(&sock_path)?;
    if let Err(err) = cage_core::approval::write_approval_admin_token(token_path, &admin_token) {
        drop(listener);
        remove_if_unix_socket(&sock_path);
        return Err(err);
    }
    Ok(spawn_listener_loop(
        listener,
        broker,
        app,
        ApprovalSocketRole::OperatorAdmin,
        Some(admin_token),
    ))
}

#[cfg(test)]
pub(crate) fn spawn_approval_admin_listener_at(
    sock_path: PathBuf,
    broker: Arc<ApprovalBroker>,
    app: Option<AppHandle>,
    admin_token: Arc<String>,
) -> cage_core::Result<thread::JoinHandle<()>> {
    spawn_approval_listener_with_role_at(
        sock_path,
        broker,
        app,
        ApprovalSocketRole::OperatorAdmin,
        Some(admin_token),
    )
}


pub(crate) fn current_approval_bridge_health() -> ApprovalBridgeHealth {
    ApprovalBridgeHealth {
        online: APPROVAL_LISTENER_ONLINE.load(Ordering::SeqCst),
        socket_path: default_approval_socket_path().map(|p| p.display().to_string()),
        last_error: APPROVAL_LISTENER_ERROR
            .get_or_init(|| Mutex::new(None))
            .lock()
            .ok()
            .and_then(|g| g.clone()),
    }
}

