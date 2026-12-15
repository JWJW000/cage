use super::discovery::{
    bind_discovery_socket, build_signed_beacon, current_os_label, is_probe_packet,
    is_tailscale_ipv4, list_local_lan_ipv4s, merge_discovered_peers, parse_verified_beacon,
    probe_lan_peers_once, probe_tailscale_peers, send_lan_packet, LanPeerCache, LAN_DISCOVERY_PORT,
};
#[cfg(target_os = "macos")]
use super::identity::hex_encode;
use super::identity::{
    derive_account_credentials, format_device_id, hash_access_password, load_or_create_identity,
    normalize_relay_addr, save_identity, PeerIdentityFile, TrustedPeer,
    ACCOUNT_SESSION_KEYCHAIN_ACCOUNT, RELAY_TOKEN_KEYCHAIN_ACCOUNT,
};
use super::protocol::{server_handshake, ApprovalDecision, IncomingApprovalRequest};
use super::relay::{
    relay_accept_peer_stream, relay_github_device_poll, relay_github_device_start,
    relay_list_peers, relay_login_account, relay_logout_account, relay_register_account,
    run_relay_host_session, DiscoveredPeer, GithubDevicePollResult, GithubDeviceStartResult,
    RelayAuth, RelayHostRegistration,
};
#[cfg(target_os = "macos")]
use crate::desktop::stream::{
    find_local_prebuilt_agent, format_stream_session_config, AGENT_INFO_PLIST,
    EMBEDDED_MACOS_AGENT_SWIFT, EXPECTED_AGENT_VERSION, REMOTE_APP_REL, REMOTE_BIN_REL,
};
use crate::keychain;
use crate::{BastionError, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Mutex, RwLock};

pub const DEFAULT_PEER_TCP_PORT: u16 = 21118;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LocalStreamPermissions {
    pub screen_recording: bool,
    pub accessibility: bool,
    pub agent_ready: bool,
    pub supported: bool,
    #[serde(default)]
    pub stable_signer: bool,
    #[serde(default)]
    pub signer_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveIncomingPeerSession {
    pub id: String,
    pub controller_device_id: String,
    pub controller_name: String,
    pub transport: String,
    pub connected_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncomingApprovalEvent {
    pub request_id: String,
    pub controller_device_id: String,
    pub formatted_device_id: String,
    pub controller_name: String,
    pub controller_pubkey_b64: String,
    pub verification_code: String,
    pub transport: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerRuntimeStatus {
    pub device_id: String,
    pub formatted_device_id: String,
    pub device_name: String,
    pub pubkey_b64: String,
    pub fingerprint: String,
    pub host_enabled: bool,
    pub allow_approval: bool,
    pub has_access_password: bool,
    pub relay_addr: Option<String>,
    #[serde(default)]
    pub account_username: Option<String>,
    pub has_relay_token: bool,
    pub relay_connected: bool,
    pub relay_error: Option<String>,
    pub lan_listen_port: Option<u16>,
    pub lan_addrs: Vec<String>,
    pub active_incoming: Vec<ActiveIncomingPeerSession>,
    pub trusted_peers: Vec<TrustedPeer>,
    pub permissions: LocalStreamPermissions,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum PeerGithubPollResponse {
    Pending { interval: u64 },
    Completed { status: Box<PeerRuntimeStatus> },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PeerHostConfigUpdate {
    pub device_name: Option<String>,
    pub host_enabled: Option<bool>,
    pub allow_approval: Option<bool>,
    /// `Some("")` clears the unattended password; `Some(pw)` hashes and sets it; `None` leaves unchanged.
    pub access_password: Option<String>,
    /// `Some("")` clears the relay server; `Some(addr)` sets it; `None` leaves unchanged.
    pub relay_addr: Option<String>,
    /// `Some("")` clears the relay token from Keychain; `Some(tok)` saves it; `None` leaves unchanged.
    pub relay_token: Option<String>,
}

#[derive(Debug, Clone)]
pub enum PeerHostEvent {
    IncomingApproval(IncomingApprovalEvent),
    StatusChanged,
}

pub type PeerEventCallback = Arc<dyn Fn(PeerHostEvent) + Send + Sync>;

struct ActiveSessionHandle {
    info: ActiveIncomingPeerSession,
    abort: tokio::task::AbortHandle,
}

#[derive(Default, Clone)]
struct RelayLiveState {
    connected: bool,
    error: Option<String>,
}

pub struct PeerHostManager {
    identity: Arc<RwLock<PeerIdentityFile>>,
    lan_cache: LanPeerCache,
    lan_listen_port: Arc<RwLock<Option<u16>>>,
    relay_state: Arc<RwLock<RelayLiveState>>,
    pending_approvals: Arc<Mutex<HashMap<String, oneshot::Sender<ApprovalDecision>>>>,
    active_sessions: Arc<Mutex<HashMap<String, ActiveSessionHandle>>>,
    host_tasks: Arc<Mutex<Vec<tokio::task::AbortHandle>>>,
    discovery_started: Arc<Mutex<bool>>,
    event_cb: Arc<RwLock<Option<PeerEventCallback>>>,
}

impl PeerHostManager {
    pub fn new() -> Self {
        let identity = load_or_create_identity().unwrap_or_default();
        Self {
            identity: Arc::new(RwLock::new(identity)),
            lan_cache: LanPeerCache::default(),
            lan_listen_port: Arc::new(RwLock::new(None)),
            relay_state: Arc::new(RwLock::new(RelayLiveState::default())),
            pending_approvals: Arc::new(Mutex::new(HashMap::new())),
            active_sessions: Arc::new(Mutex::new(HashMap::new())),
            host_tasks: Arc::new(Mutex::new(Vec::new())),
            discovery_started: Arc::new(Mutex::new(false)),
            event_cb: Arc::new(RwLock::new(None)),
        }
    }

    pub async fn set_event_callback(&self, cb: PeerEventCallback) {
        *self.event_cb.write().await = Some(cb);
    }

    async fn emit(&self, ev: PeerHostEvent) {
        if let Some(cb) = self.event_cb.read().await.clone() {
            cb(ev);
        }
    }

    pub async fn current_identity(&self) -> PeerIdentityFile {
        self.identity.read().await.clone()
    }

    pub async fn start_background_services(self: &Arc<Self>) {
        self.ensure_lan_discovery_loop().await;
        self.sync_host_runtime().await;
    }

    async fn ensure_lan_discovery_loop(self: &Arc<Self>) {
        let mut started = self.discovery_started.lock().await;
        if *started {
            return;
        }
        *started = true;
        drop(started);

        let mgr = Arc::clone(self);
        std::thread::Builder::new()
            .name("bastion-lan-discovery".into())
            .spawn(move || {
                let Ok(sock) = bind_discovery_socket(LAN_DISCOVERY_PORT) else {
                    return;
                };
                let mut buf = [0u8; 2048];
                let mut last_broadcast = std::time::Instant::now()
                    .checked_sub(Duration::from_secs(10))
                    .unwrap_or_else(std::time::Instant::now);

                loop {
                    let (id_snap, listen_port) = {
                        let id = mgr.identity.blocking_read().clone();
                        let port = *mgr.lan_listen_port.blocking_read();
                        (id, port)
                    };

                    if id_snap.host_enabled && last_broadcast.elapsed() >= Duration::from_secs(3) {
                        if let Some(port) = listen_port {
                            if let Some(pkt) = build_signed_beacon(&id_snap, port) {
                                send_lan_packet(&sock, LAN_DISCOVERY_PORT, &pkt);
                            }
                        }
                        last_broadcast = std::time::Instant::now();
                    }

                    match sock.recv_from(&mut buf) {
                        Ok((n, src)) => {
                            let raw = &buf[..n];
                            if is_probe_packet(raw, &id_snap.device_id) {
                                if id_snap.host_enabled {
                                    if let Some(port) = listen_port {
                                        if let Some(pkt) = build_signed_beacon(&id_snap, port) {
                                            let _ = sock.send_to(&pkt, src);
                                        }
                                    }
                                }
                            } else if let Some(peer) =
                                parse_verified_beacon(raw, src, &id_snap.device_id)
                            {
                                mgr.lan_cache.upsert(peer);
                            }
                        }
                        Err(_) => continue,
                    }
                }
            })
            .ok();
    }

    pub async fn sync_host_runtime(self: &Arc<Self>) {
        // Stop any previously spawned host tasks
        {
            let mut tasks = self.host_tasks.lock().await;
            for abort in tasks.drain(..) {
                abort.abort();
            }
        }
        *self.lan_listen_port.write().await = None;
        {
            let mut rs = self.relay_state.write().await;
            rs.connected = false;
            rs.error = None;
        }

        let id = self.identity.read().await.clone();
        if !id.host_enabled {
            self.emit(PeerHostEvent::StatusChanged).await;
            return;
        }

        // Pre-sync local BastionStream.app in background so first incoming connect is instant
        #[cfg(target_os = "macos")]
        {
            tokio::task::spawn_blocking(|| {
                let _ = ensure_local_macos_stream_app();
            });
        }

        // 1. Bind direct LAN TCP listener
        let listener = match TcpListener::bind(("0.0.0.0", DEFAULT_PEER_TCP_PORT)).await {
            Ok(l) => Ok(l),
            Err(_) => TcpListener::bind(("0.0.0.0", 0)).await,
        };
        let bound_port = match listener {
            Ok(listener) => {
                let port = listener.local_addr().map(|a| a.port()).ok();
                *self.lan_listen_port.write().await = port;

                let mgr = Arc::clone(self);
                let task = tokio::spawn(async move {
                    loop {
                        match listener.accept().await {
                            Ok((stream, peer_addr)) => {
                                let _ = stream.set_nodelay(true);
                                let transport = match peer_addr.ip() {
                                    std::net::IpAddr::V4(v4) if is_tailscale_ipv4(v4) => {
                                        "Tailscale 直连"
                                    }
                                    _ => "局域网直连",
                                };
                                let m = Arc::clone(&mgr);
                                tokio::spawn(async move {
                                    m.handle_incoming_stream(stream, transport).await;
                                });
                            }
                            Err(_) => {
                                tokio::time::sleep(Duration::from_millis(200)).await;
                            }
                        }
                    }
                });
                self.host_tasks.lock().await.push(task.abort_handle());
                port
            }
            Err(_) => None,
        };

        // 2. If relay_addr is configured, maintain persistent auto-reconnecting registration
        if let Some(relay_addr) = id.relay_addr.clone().filter(|s| !s.trim().is_empty()) {
            let mgr = Arc::clone(self);
            let relay_task = tokio::spawn(async move {
                let mut backoff = Duration::from_secs(2);
                loop {
                    let cur_id = mgr.identity.read().await.clone();
                    if !cur_id.host_enabled {
                        break;
                    }
                    let relay_auth = resolve_relay_auth(&cur_id).await;

                    let lan_addrs: Vec<String> = match bound_port {
                        Some(p) => list_local_lan_ipv4s()
                            .into_iter()
                            .map(|ip| format!("{ip}:{p}"))
                            .collect(),
                        None => Vec::new(),
                    };

                    let Ok(pubkey_b64) = cur_id.pubkey_b64() else {
                        break;
                    };
                    let reg = RelayHostRegistration {
                        device_id: cur_id.device_id.clone(),
                        device_name: cur_id.device_name.clone(),
                        pubkey_b64,
                        os: current_os_label().into(),
                        arch: std::env::consts::ARCH.into(),
                        lan_addrs,
                        has_password: cur_id.access_password_hash.is_some(),
                        allow_approval: cur_id.allow_approval,
                        account_tag: cur_id.account_tag(),
                    };

                    let mgr_status = Arc::clone(&mgr);
                    let mgr_incoming = Arc::clone(&mgr);
                    let relay_addr_in = relay_addr.clone();
                    let auth_in = relay_auth.clone();
                    let dev_id_in = cur_id.device_id.clone();

                    let res = run_relay_host_session(
                        &relay_addr,
                        &relay_auth,
                        reg,
                        move |connected, err| {
                            let m = Arc::clone(&mgr_status);
                            tokio::spawn(async move {
                                {
                                    let mut rs = m.relay_state.write().await;
                                    rs.connected = connected;
                                    rs.error = err;
                                }
                                m.emit(PeerHostEvent::StatusChanged).await;
                            });
                        },
                        move |session_token| {
                            let m = Arc::clone(&mgr_incoming);
                            let r_addr = relay_addr_in.clone();
                            let r_auth = auth_in.clone();
                            let d_id = dev_id_in.clone();
                            tokio::spawn(async move {
                                if let Ok(bridged) =
                                    relay_accept_peer_stream(&r_addr, &r_auth, &d_id, &session_token)
                                        .await
                                {
                                    m.handle_incoming_stream(bridged, "公网中继").await;
                                }
                            });
                        },
                    )
                    .await;

                    if res.is_ok() {
                        backoff = Duration::from_secs(2);
                    } else {
                        tokio::time::sleep(backoff).await;
                        backoff = (backoff * 2).min(Duration::from_secs(20));
                    }
                }
            });
            self.host_tasks.lock().await.push(relay_task.abort_handle());
        }

        self.emit(PeerHostEvent::StatusChanged).await;
    }

    async fn handle_incoming_stream(self: &Arc<Self>, mut stream: TcpStream, transport: &'static str) {
        let host_id = self.identity.read().await.clone();
        if !host_id.host_enabled {
            return;
        }

        let mgr = Arc::clone(self);
        let handshake_res = server_handshake(&mut stream, &host_id, move |req: IncomingApprovalRequest| {
            let m = Arc::clone(&mgr);
            async move {
                let request_id = format!("req-{}", uuid::Uuid::new_v4().simple());
                let (tx, rx) = oneshot::channel();
                m.pending_approvals
                    .lock()
                    .await
                    .insert(request_id.clone(), tx);

                m.emit(PeerHostEvent::IncomingApproval(IncomingApprovalEvent {
                    request_id: request_id.clone(),
                    formatted_device_id: format_device_id(&req.controller_device_id),
                    controller_device_id: req.controller_device_id,
                    controller_name: req.controller_name,
                    controller_pubkey_b64: req.controller_pubkey_b64,
                    verification_code: req.verification_code,
                    transport: transport.into(),
                }))
                .await;

                let decision = match tokio::time::timeout(Duration::from_secs(60), rx).await {
                    Ok(Ok(d)) => d,
                    _ => ApprovalDecision::Reject,
                };
                m.pending_approvals.lock().await.remove(&request_id);
                decision
            }
        })
        .await;

        let Ok(Some((approved, responder))) = handshake_res else {
            return;
        };

        if approved.remember_device {
            let mut id_w = self.identity.write().await;
            id_w.trust_peer(
                approved.controller_pubkey_b64.clone(),
                approved.controller_device_id.clone(),
                approved.controller_name.clone(),
            );
            let _ = save_identity(&id_w);
            drop(id_w);
            self.emit(PeerHostEvent::StatusChanged).await;
        }

        // Launch local macOS BastionStream.app with the negotiated E2E AES-256-GCM session_key
        let spawned = spawn_local_macos_stream_for_peer(
            &approved.session_key,
            approved.requested_width,
            approved.requested_height,
            approved.requested_fps,
            approved.requested_bitrate,
            approved.requested_codec.as_deref(),
        )
        .await;

        let (mut local_stream, enc_w, enc_h) = match spawned {
            Ok(v) => v,
            Err(e) => {
                let _ = responder.send_rejected(&mut stream, e.to_string()).await;
                return;
            }
        };

        if responder.send_approved(&mut stream, enc_w, enc_h).await.is_err() {
            return;
        }

        let sid = format!("in-{}", uuid::Uuid::new_v4().simple());
        let info = ActiveIncomingPeerSession {
            id: sid.clone(),
            controller_device_id: approved.controller_device_id,
            controller_name: approved.controller_name,
            transport: transport.into(),
            connected_at: Utc::now(),
        };

        let mgr_done = Arc::clone(self);
        let sid_done = sid.clone();
        let bridge_task = tokio::spawn(async move {
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut local_stream).await;
            mgr_done.active_sessions.lock().await.remove(&sid_done);
            mgr_done.emit(PeerHostEvent::StatusChanged).await;
        });

        self.active_sessions.lock().await.insert(
            sid,
            ActiveSessionHandle {
                info,
                abort: bridge_task.abort_handle(),
            },
        );
        self.emit(PeerHostEvent::StatusChanged).await;
    }

    pub async fn respond_approval(&self, request_id: &str, allow: bool, remember: bool) -> bool {
        let tx = self.pending_approvals.lock().await.remove(request_id);
        let Some(tx) = tx else {
            return false;
        };
        let decision = if allow {
            ApprovalDecision::Allow { remember }
        } else {
            ApprovalDecision::Reject
        };
        tx.send(decision).is_ok()
    }

    pub async fn disconnect_all_incoming(&self) -> usize {
        let drained: Vec<ActiveSessionHandle> = self
            .active_sessions
            .lock()
            .await
            .drain()
            .map(|(_, v)| v)
            .collect();
        let count = drained.len();
        for h in drained {
            h.abort.abort();
        }
        if count > 0 {
            self.emit(PeerHostEvent::StatusChanged).await;
        }
        count
    }

    pub async fn update_config(
        self: &Arc<Self>,
        patch: PeerHostConfigUpdate,
    ) -> Result<PeerRuntimeStatus> {
        {
            let mut id = self.identity.write().await;
            if let Some(name) = patch.device_name {
                let clean = name.trim().to_string();
                if !clean.is_empty() {
                    id.device_name = clean;
                }
            }
            if let Some(enabled) = patch.host_enabled {
                id.host_enabled = enabled;
            }
            if let Some(allow) = patch.allow_approval {
                id.allow_approval = allow;
            }
            if let Some(pw) = patch.access_password {
                if pw.trim().is_empty() {
                    id.access_password_hash = None;
                } else {
                    id.access_password_hash = Some(hash_access_password(&pw)?);
                }
            }
            if let Some(addr) = patch.relay_addr {
                id.relay_addr = normalize_relay_addr(&addr);
            }
            save_identity(&id)?;
        }

        if let Some(tok) = patch.relay_token {
            tokio::task::spawn_blocking(move || {
                if tok.trim().is_empty() {
                    let _ = keychain::delete_host_password(RELAY_TOKEN_KEYCHAIN_ACCOUNT);
                } else {
                    let _ = keychain::save_host_password(RELAY_TOKEN_KEYCHAIN_ACCOUNT, tok.trim());
                }
            })
            .await
            .ok();
        }

        self.sync_host_runtime().await;
        Ok(self.status(false).await)
    }

    pub async fn revoke_trusted_peer(&self, pubkey_b64: &str) -> Result<PeerRuntimeStatus> {
        {
            let mut id = self.identity.write().await;
            id.revoke_trusted_peer(pubkey_b64);
            save_identity(&id)?;
        }
        self.emit(PeerHostEvent::StatusChanged).await;
        Ok(self.status(false).await)
    }

    pub async fn register_account(
        self: &Arc<Self>,
        relay_addr: String,
        username: String,
        password: String,
        invite_code: String,
    ) -> Result<PeerRuntimeStatus> {
        let Some(norm_addr) = normalize_relay_addr(&relay_addr) else {
            return Err(BastionError::InvalidInput("请输入有效的中继服务器地址".into()));
        };
        let (device_id, device_name, pubkey_b64) = {
            let id = self.identity.read().await;
            (id.device_id.clone(), id.device_name.clone(), id.pubkey_b64()?)
        };
        let dev_id_bg = device_id.clone();
        let pub_bg = pubkey_b64.clone();
        let creds = tokio::task::spawn_blocking(move || {
            derive_account_credentials(&username, &password, &dev_id_bg, &pub_bg)
        })
        .await
        .map_err(|_| BastionError::Desktop("派生账号密钥任务失败".into()))??;

        let authed = relay_register_account(
            &norm_addr,
            &creds.username,
            &creds.auth_secret_hex,
            invite_code.trim(),
            &device_id,
            &device_name,
        )
        .await?;

        let sess_tok = authed.session_token.clone();
        tokio::task::spawn_blocking(move || {
            keychain::save_host_password(ACCOUNT_SESSION_KEYCHAIN_ACCOUNT, &sess_tok)
        })
        .await
        .map_err(|_| BastionError::Desktop("保存账号会话失败".into()))??;

        {
            let mut id = self.identity.write().await;
            id.relay_addr = Some(norm_addr);
            id.account_username = Some(authed.username);
            id.account_trust_pub_b64 = Some(creds.trust_pub_b64);
            id.account_device_cert_b64 = Some(creds.device_cert_b64);
            id.host_enabled = true;
            save_identity(&id)?;
        }

        self.sync_host_runtime().await;
        Ok(self.status(false).await)
    }

    pub async fn login_account(
        self: &Arc<Self>,
        relay_addr: String,
        username: String,
        password: String,
    ) -> Result<PeerRuntimeStatus> {
        let Some(norm_addr) = normalize_relay_addr(&relay_addr) else {
            return Err(BastionError::InvalidInput("请输入有效的中继服务器地址".into()));
        };
        let (device_id, device_name, pubkey_b64) = {
            let id = self.identity.read().await;
            (id.device_id.clone(), id.device_name.clone(), id.pubkey_b64()?)
        };
        let dev_id_bg = device_id.clone();
        let pub_bg = pubkey_b64.clone();
        let creds = tokio::task::spawn_blocking(move || {
            derive_account_credentials(&username, &password, &dev_id_bg, &pub_bg)
        })
        .await
        .map_err(|_| BastionError::Desktop("派生账号密钥任务失败".into()))??;

        let authed = relay_login_account(
            &norm_addr,
            &creds.username,
            &creds.auth_secret_hex,
            &device_id,
            &device_name,
        )
        .await?;

        let sess_tok = authed.session_token.clone();
        tokio::task::spawn_blocking(move || {
            keychain::save_host_password(ACCOUNT_SESSION_KEYCHAIN_ACCOUNT, &sess_tok)
        })
        .await
        .map_err(|_| BastionError::Desktop("保存账号会话失败".into()))??;

        {
            let mut id = self.identity.write().await;
            id.relay_addr = Some(norm_addr);
            id.account_username = Some(authed.username);
            id.account_trust_pub_b64 = Some(creds.trust_pub_b64);
            id.account_device_cert_b64 = Some(creds.device_cert_b64);
            id.host_enabled = true;
            save_identity(&id)?;
        }

        self.sync_host_runtime().await;
        Ok(self.status(false).await)
    }

    pub async fn logout_account(self: &Arc<Self>) -> Result<PeerRuntimeStatus> {
        let (relay_addr, acct_user, dev_id) = {
            let id = self.identity.read().await;
            (
                id.relay_addr.clone(),
                id.account_username.clone(),
                id.device_id.clone(),
            )
        };
        if let (Some(addr), Some(user)) = (relay_addr, acct_user) {
            let sess_tok = tokio::task::spawn_blocking(|| {
                keychain::get_host_password(ACCOUNT_SESSION_KEYCHAIN_ACCOUNT).unwrap_or_default()
            })
            .await
            .unwrap_or_default();
            if !sess_tok.is_empty() {
                let _ = tokio::time::timeout(
                    Duration::from_secs(3),
                    relay_logout_account(&addr, &user, &sess_tok, &dev_id),
                )
                .await;
            }
        }
        let _ = tokio::task::spawn_blocking(|| {
            let _ = keychain::delete_host_password(ACCOUNT_SESSION_KEYCHAIN_ACCOUNT);
        })
        .await;

        {
            let mut id = self.identity.write().await;
            id.clear_account();
            save_identity(&id)?;
        }
        self.sync_host_runtime().await;
        Ok(self.status(false).await)
    }

    pub async fn github_device_start(
        &self,
        relay_addr: String,
        invite_code: String,
    ) -> Result<GithubDeviceStartResult> {
        let Some(norm_addr) = normalize_relay_addr(&relay_addr) else {
            return Err(BastionError::InvalidInput("请输入有效的中继服务器地址".into()));
        };
        relay_github_device_start(&norm_addr, invite_code.trim()).await
    }

    pub async fn github_device_poll(
        self: &Arc<Self>,
        relay_addr: String,
        flow_id: String,
    ) -> Result<PeerGithubPollResponse> {
        let Some(norm_addr) = normalize_relay_addr(&relay_addr) else {
            return Err(BastionError::InvalidInput("请输入有效的中继服务器地址".into()));
        };
        let (device_id, device_name, pubkey_b64) = {
            let id = self.identity.read().await;
            (id.device_id.clone(), id.device_name.clone(), id.pubkey_b64()?)
        };

        match relay_github_device_poll(&norm_addr, &flow_id, &device_id, &device_name, &pubkey_b64)
            .await?
        {
            GithubDevicePollResult::Pending { interval } => {
                Ok(PeerGithubPollResponse::Pending { interval })
            }
            GithubDevicePollResult::Completed(authed) => {
                let sess_tok = authed.session_token.clone();
                tokio::task::spawn_blocking(move || {
                    keychain::save_host_password(ACCOUNT_SESSION_KEYCHAIN_ACCOUNT, &sess_tok)
                })
                .await
                .map_err(|_| BastionError::Desktop("保存账号会话失败".into()))??;

                {
                    let mut id = self.identity.write().await;
                    id.relay_addr = Some(norm_addr);
                    id.account_username = Some(authed.username);
                    id.account_trust_pub_b64 = authed.trust_pub_b64;
                    id.account_device_cert_b64 = authed.device_cert_b64;
                    id.host_enabled = true;
                    save_identity(&id)?;
                }

                self.sync_host_runtime().await;
                Ok(PeerGithubPollResponse::Completed {
                    status: Box::new(self.status(false).await),
                })
            }
        }
    }

    pub async fn status(&self, check_perms: bool) -> PeerRuntimeStatus {
        let id = self.identity.read().await.clone();
        let pubkey_b64 = id.pubkey_b64().unwrap_or_default();
        let fingerprint = id.fingerprint();
        let relay = self.relay_state.read().await.clone();
        let lan_listen_port = *self.lan_listen_port.read().await;
        let active_incoming: Vec<ActiveIncomingPeerSession> = self
            .active_sessions
            .lock()
            .await
            .values()
            .map(|h| h.info.clone())
            .collect();

        let (has_relay_token, lan_addrs, permissions) = tokio::task::spawn_blocking(move || {
            let has_tok = keychain::has_host_password(RELAY_TOKEN_KEYCHAIN_ACCOUNT);
            let addrs = list_local_lan_ipv4s();
            let perms = if check_perms {
                check_local_stream_permissions()
            } else {
                let signer = find_macos_signing_identity();
                LocalStreamPermissions {
                    supported: cfg!(target_os = "macos"),
                    stable_signer: signer.is_some(),
                    signer_name: signer.map(|(_, name)| name),
                    ..Default::default()
                }
            };
            (has_tok, addrs, perms)
        })
        .await
        .unwrap_or_else(|_| (false, Vec::new(), LocalStreamPermissions::default()));

        PeerRuntimeStatus {
            formatted_device_id: format_device_id(&id.device_id),
            device_id: id.device_id,
            device_name: id.device_name,
            pubkey_b64,
            fingerprint,
            host_enabled: id.host_enabled,
            allow_approval: id.allow_approval,
            has_access_password: id.access_password_hash.is_some(),
            relay_addr: id.relay_addr,
            account_username: id.account_username,
            has_relay_token,
            relay_connected: relay.connected,
            relay_error: relay.error,
            lan_listen_port,
            lan_addrs,
            active_incoming,
            trusted_peers: id.trusted_peers,
            permissions,
        }
    }

    pub async fn discover_peers(&self) -> Result<Vec<DiscoveredPeer>> {
        let id = self.identity.read().await.clone();
        let my_id = id.device_id.clone();
        let trusted_pubkeys: HashSet<String> = id
            .trusted_peers
            .iter()
            .map(|p| p.pubkey_b64.clone())
            .collect();

        let my_id_lan = my_id.clone();
        let lan_fut = tokio::task::spawn_blocking(move || {
            probe_lan_peers_once(&my_id_lan, Duration::from_millis(320))
        });

        let ts_fut = probe_tailscale_peers(&id, DEFAULT_PEER_TCP_PORT, Duration::from_millis(650));

        let relay_fut = async {
            let Some(relay_addr) = id.relay_addr.clone().filter(|s| !s.trim().is_empty()) else {
                return Vec::new();
            };
            let auth = resolve_relay_auth(&id).await;
            relay_list_peers(&relay_addr, &auth, &my_id)
                .await
                .unwrap_or_default()
        };

        let (probed_lan_res, ts_peers, relay_peers) = tokio::join!(lan_fut, ts_fut, relay_fut);
        let mut lan_peers = self.lan_cache.snapshot();
        if let Ok(probed) = probed_lan_res {
            for p in probed {
                self.lan_cache.upsert(p.clone());
                lan_peers.push(p);
            }
        }

        let my_acct_tag = id.account_tag();
        Ok(merge_discovered_peers(
            lan_peers,
            ts_peers,
            relay_peers,
            &trusted_pubkeys,
            my_acct_tag.as_deref(),
        ))
    }
}

impl Default for PeerHostManager {
    fn default() -> Self {
        Self::new()
    }
}

/// Resolves the active relay credential for this device: prefers a logged-in account's
/// revocable Keychain session token, falling back cleanly to the legacy shared relay token.
pub(crate) async fn resolve_relay_auth(identity: &PeerIdentityFile) -> RelayAuth {
    if let Some(username) = identity
        .account_username
        .clone()
        .filter(|s| !s.trim().is_empty())
    {
        let session_token = tokio::task::spawn_blocking(|| {
            keychain::get_host_password(ACCOUNT_SESSION_KEYCHAIN_ACCOUNT).unwrap_or_default()
        })
        .await
        .unwrap_or_default();
        if !session_token.is_empty() {
            return RelayAuth::Account {
                username,
                session_token,
            };
        }
    }
    let token = tokio::task::spawn_blocking(|| {
        keychain::get_host_password(RELAY_TOKEN_KEYCHAIN_ACCOUNT).unwrap_or_default()
    })
    .await
    .unwrap_or_default();
    RelayAuth::SharedToken(token)
}

pub const LOCAL_SIGNER_CN: &str = "BastionStream Local Signer";

/// Parses `security find-identity -v -p codesigning` stdout and selects the best stable
/// signing identity (preferring Apple Developer ID Application, then our persistent local signer).
pub(crate) fn parse_codesign_identities(stdout: &str) -> Option<(String, String)> {
    let mut local_match: Option<(String, String)> = None;
    for line in stdout.lines() {
        let trimmed = line.trim();
        let Some(after_idx) = trimmed.split_once(')').map(|(_, r)| r.trim()) else {
            continue;
        };
        let Some((hash_part, rest)) = after_idx.split_once(' ') else {
            continue;
        };
        let hash = hash_part.trim();
        if hash.len() != 40 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        let rest = rest.trim();
        let Some(name) = rest.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
            continue;
        };
        if name.starts_with("Developer ID Application:") {
            return Some((hash.to_string(), name.to_string()));
        }
        if name == LOCAL_SIGNER_CN && local_match.is_none() {
            local_match = Some((hash.to_string(), name.to_string()));
        }
    }
    local_match
}

#[cfg(target_os = "macos")]
pub fn find_macos_signing_identity() -> Option<(String, String)> {
    let out = std::process::Command::new("/usr/bin/security")
        .args(["find-identity", "-v", "-p", "codesigning"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_codesign_identities(&String::from_utf8_lossy(&out.stdout))
}

#[cfg(not(target_os = "macos"))]
pub fn find_macos_signing_identity() -> Option<(String, String)> {
    None
}

#[cfg(target_os = "macos")]
fn is_app_signed_with_certificate(app_dir: &std::path::Path) -> bool {
    let Ok(out) = std::process::Command::new("/usr/bin/codesign")
        .args(["-dv", app_dir.to_string_lossy().as_ref()])
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    stderr.lines().any(|line| {
        let t = line.trim();
        t == format!("Authority={LOCAL_SIGNER_CN}")
            || t.starts_with("Authority=Developer ID Application:")
    })
}

#[cfg(target_os = "macos")]
fn resolve_login_keychain_path() -> Result<PathBuf> {
    if let Ok(out) = std::process::Command::new("/usr/bin/security")
        .args(["default-keychain", "-d", "user"])
        .output()
    {
        if out.status.success() {
            let raw = String::from_utf8_lossy(&out.stdout)
                .trim()
                .trim_matches('"')
                .to_string();
            if !raw.is_empty() {
                return Ok(PathBuf::from(raw));
            }
        }
    }
    let home = dirs::home_dir()
        .ok_or_else(|| BastionError::InvalidInput("无法定位用户主目录".into()))?;
    Ok(home.join("Library/Keychains/login.keychain-db"))
}

#[cfg(target_os = "macos")]
struct TempDirGuard(PathBuf);

#[cfg(target_os = "macos")]
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// One-time setup of a persistent self-signed macOS Code Signing certificate in the user's
/// login keychain (`BastionStream Local Signer`), trusted strictly for `codeSign` policy.
/// Once enabled, future `BastionStream` upgrades retain their Designated Requirement so macOS
/// TCC never requires re-granting Screen Recording or Accessibility permissions.
#[cfg(target_os = "macos")]
pub fn setup_local_macos_signer() -> Result<LocalStreamPermissions> {
    use ring::rand::{SecureRandom as _, SystemRandom};
    use std::os::unix::fs::PermissionsExt as _;

    if find_macos_signing_identity().is_none() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "bastion-signer-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&tmp_dir)?;
        let _ = std::fs::set_permissions(&tmp_dir, std::fs::Permissions::from_mode(0o700));
        let _guard = TempDirGuard(tmp_dir.clone());

        let cnf_path = tmp_dir.join("cert.cnf");
        let key_path = tmp_dir.join("key.pem");
        let cert_path = tmp_dir.join("cert.pem");
        let p12_path = tmp_dir.join("signer.p12");

        let openssl_cnf = format!(
            "[req]\n\
             distinguished_name = dn\n\
             x509_extensions = v3_codesign\n\
             prompt = no\n\
             [dn]\n\
             CN = {LOCAL_SIGNER_CN}\n\
             [v3_codesign]\n\
             basicConstraints = critical,CA:FALSE\n\
             keyUsage = critical,digitalSignature\n\
             extendedKeyUsage = critical,codeSigning\n\
             subjectKeyIdentifier = hash\n"
        );
        std::fs::write(&cnf_path, openssl_cnf)?;

        let req_out = std::process::Command::new("/usr/bin/openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                key_path.to_string_lossy().as_ref(),
                "-out",
                cert_path.to_string_lossy().as_ref(),
                "-days",
                "7300",
                "-config",
                cnf_path.to_string_lossy().as_ref(),
            ])
            .output()
            .map_err(|e| BastionError::Desktop(format!("调用 openssl 生成签名证书失败: {e}")))?;
        if !req_out.status.success() {
            return Err(BastionError::Desktop(format!(
                "生成本地签名证书失败: {}",
                String::from_utf8_lossy(&req_out.stderr).trim()
            )));
        }
        let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));

        let mut pass_bytes = [0u8; 20];
        SystemRandom::new()
            .fill(&mut pass_bytes)
            .map_err(|_| BastionError::Desktop("生成临时证书口令失败".into()))?;
        let p12_pass = hex_encode(&pass_bytes);

        let p12_out = std::process::Command::new("/usr/bin/openssl")
            .args([
                "pkcs12",
                "-export",
                "-inkey",
                key_path.to_string_lossy().as_ref(),
                "-in",
                cert_path.to_string_lossy().as_ref(),
                "-out",
                p12_path.to_string_lossy().as_ref(),
                "-passout",
                "env:BASTION_P12_PASS",
            ])
            .env("BASTION_P12_PASS", &p12_pass)
            .output()
            .map_err(|e| BastionError::Desktop(format!("导出签名证书包失败: {e}")))?;
        if !p12_out.status.success() {
            return Err(BastionError::Desktop(format!(
                "导出签名证书包失败: {}",
                String::from_utf8_lossy(&p12_out.stderr).trim()
            )));
        }
        let _ = std::fs::set_permissions(&p12_path, std::fs::Permissions::from_mode(0o600));

        let kc_path = resolve_login_keychain_path()?;
        let kc_str = kc_path.to_string_lossy().to_string();

        let import_out = std::process::Command::new("/usr/bin/security")
            .args([
                "import",
                p12_path.to_string_lossy().as_ref(),
                "-k",
                &kc_str,
                "-f",
                "pkcs12",
                "-P",
                &p12_pass,
                "-T",
                "/usr/bin/codesign",
                "-T",
                "/usr/bin/security",
            ])
            .output()
            .map_err(|e| BastionError::Desktop(format!("导入签名证书到钥匙串失败: {e}")))?;
        if !import_out.status.success() {
            return Err(BastionError::Desktop(format!(
                "导入签名证书到钥匙串失败: {}",
                String::from_utf8_lossy(&import_out.stderr).trim()
            )));
        }

        let trust_out = std::process::Command::new("/usr/bin/security")
            .args([
                "add-trusted-cert",
                "-r",
                "trustRoot",
                "-p",
                "codeSign",
                "-k",
                &kc_str,
                cert_path.to_string_lossy().as_ref(),
            ])
            .output()
            .map_err(|e| BastionError::Desktop(format!("信任代码签名证书失败: {e}")))?;
        if !trust_out.status.success() {
            let err_text = String::from_utf8_lossy(&trust_out.stderr).trim().to_string();
            return Err(BastionError::Desktop(if err_text.contains("canceled") || err_text.contains("User interaction") {
                "已取消信任本地签名证书".into()
            } else {
                format!("信任本地签名证书失败: {err_text}")
            }));
        }
    }

    let Some((sha1, _)) = find_macos_signing_identity() else {
        return Err(BastionError::Desktop(
            "未能在钥匙串中检测到有效的代码签名证书".into(),
        ));
    };

    let app_dir = ensure_local_macos_stream_app()?;
    let was_cert_signed = is_app_signed_with_certificate(&app_dir);
    let sign_out = std::process::Command::new("/usr/bin/codesign")
        .args(["-s", &sha1, "-f", app_dir.to_string_lossy().as_ref()])
        .output()
        .map_err(|e| BastionError::Desktop(format!("使用固定证书签名 BastionStream 失败: {e}")))?;
    if !sign_out.status.success() {
        return Err(BastionError::Desktop(format!(
            "签名 BastionStream 失败: {}",
            String::from_utf8_lossy(&sign_out.stderr).trim()
        )));
    }

    // One final TCC reset when migrating from ad-hoc -> persistent certificate so the user ticks
    // BastionStream once under its permanent Designated Requirement.
    if !was_cert_signed {
        reset_stale_tcc_service("ScreenCapture");
        reset_stale_tcc_service("Accessibility");
    }

    Ok(check_local_stream_permissions())
}

#[cfg(not(target_os = "macos"))]
pub fn setup_local_macos_signer() -> Result<LocalStreamPermissions> {
    Err(BastionError::Desktop("本地代码签名证书仅支持 macOS".into()))
}

#[cfg(target_os = "macos")]
fn local_stream_app_paths() -> Result<(PathBuf, PathBuf, PathBuf)> {
    let home = dirs::home_dir()
        .ok_or_else(|| BastionError::InvalidInput("无法定位用户主目录".into()))?;
    let app_dir = home.join(REMOTE_APP_REL);
    let bin_path = home.join(REMOTE_BIN_REL);
    let plist_path = app_dir.join("Contents/Info.plist");
    Ok((app_dir, bin_path, plist_path))
}

/// Ensures `~/.local/share/bastion/BastionStream.app` exists at `EXPECTED_AGENT_VERSION`.
/// Skips rewriting when version already matches so macOS TCC permissions remain intact.
/// When a persistent signing identity (`BastionStream Local Signer` or Developer ID) is available,
/// signs with it and preserves macOS TCC grants seamlessly across future upgrades.
#[cfg(target_os = "macos")]
pub fn ensure_local_macos_stream_app() -> Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt as _;

    let (app_dir, bin_path, plist_path) = local_stream_app_paths()?;
    let had_existing = bin_path.is_file();
    let was_cert_signed = had_existing && is_app_signed_with_certificate(&app_dir);
    if had_existing && plist_path.is_file() {
        if let Ok(out) = std::process::Command::new(&bin_path).arg("--version").output() {
            if out.status.success()
                && String::from_utf8_lossy(&out.stdout).trim() == EXPECTED_AGENT_VERSION
            {
                return Ok(app_dir);
            }
        }
    }

    let macos_dir = app_dir.join("Contents/MacOS");
    std::fs::create_dir_all(&macos_dir)?;
    std::fs::write(&plist_path, AGENT_INFO_PLIST.as_bytes())?;

    let mut installed = false;
    if let Some(prebuilt) = find_local_prebuilt_agent() {
        if let Ok(bytes) = std::fs::read(&prebuilt) {
            if !bytes.is_empty() {
                std::fs::write(&bin_path, bytes)?;
                installed = true;
            }
        }
    }

    if !installed {
        let swift_tmp = app_dir
            .parent()
            .unwrap_or(&app_dir)
            .join("bastion-stream.swift");
        std::fs::write(&swift_tmp, EMBEDDED_MACOS_AGENT_SWIFT.as_bytes())?;
        let target_triple = if std::env::consts::ARCH == "x86_64" {
            "x86_64-apple-macosx13.0"
        } else {
            "arm64-apple-macosx13.0"
        };
        let status = std::process::Command::new("swiftc")
            .args([
                "-O",
                "-parse-as-library",
                "-target",
                target_triple,
                swift_tmp.to_string_lossy().as_ref(),
                "-framework",
                "ScreenCaptureKit",
                "-framework",
                "VideoToolbox",
                "-framework",
                "CoreMedia",
                "-framework",
                "CoreVideo",
                "-framework",
                "CoreGraphics",
                "-framework",
                "AppKit",
                "-framework",
                "ApplicationServices",
                "-framework",
                "CryptoKit",
                "-framework",
                "IOKit",
                "-o",
                bin_path.to_string_lossy().as_ref(),
            ])
            .status()
            .map_err(|e| BastionError::Desktop(format!("编译本地 BastionStream 失败: {e}")))?;
        if !status.success() {
            return Err(BastionError::Desktop(
                "本地编译 BastionStream 失败，请使用正式发行版或安装 Xcode 命令行工具".into(),
            ));
        }
    }

    let _ = std::fs::set_permissions(&bin_path, std::fs::Permissions::from_mode(0o755));
    let stable_signer = find_macos_signing_identity();
    let sign_target = stable_signer
        .as_ref()
        .map(|(sha1, _)| sha1.as_str())
        .unwrap_or("-");
    let signed_ok = std::process::Command::new("/usr/bin/codesign")
        .args(["-s", sign_target, "-f", app_dir.to_string_lossy().as_ref()])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    let used_stable = stable_signer.is_some() && signed_ok;
    if !signed_ok && sign_target != "-" {
        let _ = std::process::Command::new("/usr/bin/codesign")
            .args(["-s", "-", "-f", app_dir.to_string_lossy().as_ref()])
            .output();
    }

    // Only reset stale TCC rows when upgrading under ad-hoc signing (or transitioning from ad-hoc
    // to a certificate). Certificate-to-certificate upgrades keep the exact same Designated
    // Requirement so macOS TCC preserves existing ScreenCapture & Accessibility grants.
    if had_existing && !(was_cert_signed && used_stable) {
        reset_stale_tcc_service("ScreenCapture");
        reset_stale_tcc_service("Accessibility");
    }

    Ok(app_dir)
}

#[cfg(target_os = "macos")]
fn reset_stale_tcc_service(service: &str) {
    let _ = std::process::Command::new("tccutil")
        .args(["reset", service, "dev.bastionapp.stream"])
        .output();
}

#[cfg(not(target_os = "macos"))]
pub fn ensure_local_macos_stream_app() -> Result<PathBuf> {
    Err(BastionError::Desktop(
        "本机被控视频流托管目前仅支持 macOS".into(),
    ))
}

#[cfg(target_os = "macos")]
fn parse_perm_output(raw: &str) -> (bool, bool) {
    let sr = raw.contains("SCREEN_RECORDING=1");
    let ax = raw.contains("ACCESSIBILITY=1");
    (sr, ax)
}

#[cfg(target_os = "macos")]
fn run_stream_app_perm_flag(flag: &str) -> LocalStreamPermissions {
    let Ok(app_dir) = ensure_local_macos_stream_app() else {
        return LocalStreamPermissions {
            supported: true,
            agent_ready: false,
            ..Default::default()
        };
    };
    let out_file = std::env::temp_dir().join(format!("bastion-perm-{}.txt", uuid::Uuid::new_v4()));
    let _ = std::process::Command::new("open")
        .args([
            "-n",
            "-g",
            "-W",
            app_dir.to_string_lossy().as_ref(),
            "--args",
            flag,
            "--ready-file",
            out_file.to_string_lossy().as_ref(),
        ])
        .output();

    let raw = std::fs::read_to_string(&out_file).unwrap_or_default();
    let _ = std::fs::remove_file(&out_file);
    let (screen_recording, accessibility) = parse_perm_output(&raw);
    let signer = find_macos_signing_identity();
    LocalStreamPermissions {
        screen_recording,
        accessibility,
        agent_ready: true,
        supported: true,
        stable_signer: signer.is_some(),
        signer_name: signer.map(|(_, name)| name),
    }
}

#[cfg(target_os = "macos")]
pub fn check_local_stream_permissions() -> LocalStreamPermissions {
    run_stream_app_perm_flag("--check-permissions")
}

#[cfg(not(target_os = "macos"))]
pub fn check_local_stream_permissions() -> LocalStreamPermissions {
    LocalStreamPermissions::default()
}

#[cfg(target_os = "macos")]
pub fn request_local_stream_permissions() -> LocalStreamPermissions {
    let current = check_local_stream_permissions();
    if !current.screen_recording {
        reset_stale_tcc_service("ScreenCapture");
    }
    if !current.accessibility {
        reset_stale_tcc_service("Accessibility");
    }
    run_stream_app_perm_flag("--request-permissions")
}

#[cfg(not(target_os = "macos"))]
pub fn request_local_stream_permissions() -> LocalStreamPermissions {
    LocalStreamPermissions::default()
}

#[cfg(target_os = "macos")]
async fn spawn_local_macos_stream_for_peer(
    session_key: &[u8; 32],
    max_w: u16,
    max_h: u16,
    fps: u16,
    bitrate: u32,
    codec: Option<&str>,
) -> Result<(TcpStream, u16, u16)> {
    use std::os::unix::fs::PermissionsExt as _;

    let app_dir = tokio::task::spawn_blocking(ensure_local_macos_stream_app)
        .await
        .map_err(|_| BastionError::Desktop("初始化本地 BastionStream 任务失败".into()))??;

    let tag = uuid::Uuid::new_v4().simple().to_string();
    let sess_file = std::env::temp_dir().join(format!("bastion-peer-sess-{tag}"));
    let ready_fifo = std::env::temp_dir().join(format!("bastion-peer-ready-{tag}"));

    let key_hex = hex_encode(session_key);
    let cfg_line = format_stream_session_config(&key_hex, fps, bitrate, max_w, max_h, codec, false);
    tokio::fs::write(&sess_file, cfg_line.as_bytes()).await?;
    let _ = std::fs::set_permissions(&sess_file, std::fs::Permissions::from_mode(0o600));

    // Create a named pipe (FIFO) for zero-latency READY handoff from LaunchServices child
    let fifo_status = tokio::process::Command::new("mkfifo")
        .args(["-m", "600", ready_fifo.to_string_lossy().as_ref()])
        .status()
        .await?;
    if !fifo_status.success() {
        let _ = std::fs::remove_file(&sess_file);
        return Err(BastionError::Desktop("创建视频流就绪通道失败".into()));
    }

    let open_status = tokio::process::Command::new("open")
        .args([
            "-n",
            "-g",
            app_dir.to_string_lossy().as_ref(),
            "--args",
            "--session-file",
            sess_file.to_string_lossy().as_ref(),
            "--ready-file",
            ready_fifo.to_string_lossy().as_ref(),
        ])
        .status()
        .await;

    if open_status.is_err() || !open_status.unwrap().success() {
        let _ = std::fs::remove_file(&sess_file);
        let _ = std::fs::remove_file(&ready_fifo);
        return Err(BastionError::Desktop("启动本地 BastionStream.app 失败".into()));
    }

    let ready_fifo_read = ready_fifo.clone();
    let ready_line = tokio::time::timeout(
        Duration::from_secs(12),
        tokio::task::spawn_blocking(move || std::fs::read_to_string(&ready_fifo_read)),
    )
    .await;
    let _ = std::fs::remove_file(&ready_fifo);
    let _ = std::fs::remove_file(&sess_file);

    let raw = match ready_line {
        Ok(Ok(Ok(s))) => s,
        _ => return Err(BastionError::Desktop("等待被控端视频流就绪超时".into())),
    };
    let line = raw.lines().next().unwrap_or("").trim();
    if line == "ERR_PERMISSION:SCREEN_RECORDING" {
        tokio::task::spawn_blocking(|| {
            reset_stale_tcc_service("ScreenCapture");
            let _ = run_stream_app_perm_flag("--request-permissions");
        });
        return Err(BastionError::Desktop(
            "被控 Mac 尚未授予当前版本 BastionStream 屏幕录制权限：已自动清理旧版本签名缓存，请在被控端重新打开「系统设置 → 隐私与安全性 → 屏幕录制」勾选 BastionStream 后重试".into(),
        ));
    }
    if let Some(err) = line.strip_prefix("ERR_") {
        return Err(BastionError::Desktop(format!(
            "被控端视频流启动失败: {err}"
        )));
    }
    let Some(rest) = line.strip_prefix("READY ") else {
        return Err(BastionError::Desktop(format!(
            "被控端视频流返回未知状态: {line}"
        )));
    };
    let parts: Vec<&str> = rest.split_whitespace().collect();
    if parts.len() < 3 {
        return Err(BastionError::Desktop("被控端视频流就绪参数不完整".into()));
    }
    let port: u16 = parts[0].parse().unwrap_or(0);
    let enc_w: u16 = parts[1].parse().unwrap_or(1920);
    let enc_h: u16 = parts[2].parse().unwrap_or(1080);
    if port == 0 {
        return Err(BastionError::Desktop("被控端视频流监听端口无效".into()));
    }

    let tcp = tokio::time::timeout(
        Duration::from_secs(5),
        TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .map_err(|_| BastionError::Desktop("连接本地视频流端口超时".into()))?
    .map_err(|e| BastionError::Desktop(format!("连接本地视频流端口失败: {e}")))?;
    let _ = tcp.set_nodelay(true);
    Ok((tcp, enc_w, enc_h))
}

#[cfg(not(target_os = "macos"))]
async fn spawn_local_macos_stream_for_peer(
    _session_key: &[u8; 32],
    _max_w: u16,
    _max_h: u16,
    _fps: u16,
    _bitrate: u32,
    _codec: Option<&str>,
) -> Result<(TcpStream, u16, u16)> {
    Err(BastionError::Desktop(
        "本机被控视频流托管目前仅支持 macOS".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_codesign_identities_preferring_developer_id_then_local_signer() {
        let local_only = r#"
  1) 0123456789ABCDEF0123456789ABCDEF01234567 "Apple Development: someone@example.com"
  2) AABBCCDDEEFF00112233445566778899AABBCCDD "BastionStream Local Signer"
     2 valid identities found
"#;
        assert_eq!(
            parse_codesign_identities(local_only),
            Some((
                "AABBCCDDEEFF00112233445566778899AABBCCDD".to_string(),
                "BastionStream Local Signer".to_string()
            ))
        );

        let with_dev_id = r#"
  1) AABBCCDDEEFF00112233445566778899AABBCCDD "BastionStream Local Signer"
  2) 1111222233334444555566667777888899990000 "Developer ID Application: Bastion Labs (ABCDE12345)"
     2 valid identities found
"#;
        assert_eq!(
            parse_codesign_identities(with_dev_id),
            Some((
                "1111222233334444555566667777888899990000".to_string(),
                "Developer ID Application: Bastion Labs (ABCDE12345)".to_string()
            ))
        );

        assert_eq!(parse_codesign_identities("     0 valid identities found\n"), None);
    }
}
