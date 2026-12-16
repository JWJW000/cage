use super::account::resolve_relay_auth;
use super::macos_agent::spawn_local_macos_stream_for_peer;
#[cfg(target_os = "macos")]
use super::macos_agent::ensure_local_macos_stream_app;
use super::{
    ActiveIncomingPeerSession, ActiveSessionHandle, IncomingApprovalEvent, PeerHostEvent,
    PeerHostManager, DEFAULT_PEER_TCP_PORT,
};
use crate::peer::discovery::{
    bind_discovery_socket, build_signed_beacon_from_parts, current_os_label, is_probe_packet,
    is_tailscale_ipv4, list_local_lan_ipv4s, parse_verified_beacon, send_lan_packet,
    BeaconIdentitySnapshot, LAN_DISCOVERY_PORT,
};
use crate::peer::identity::{format_device_id, PeerIdentityFile};
use crate::peer::protocol::{
    server_handshake, ApprovalDecision, IncomingApprovalRequest, PeerServerApprovedSession,
    ServerHandshakeResponder,
};
use crate::peer::relay::{
    relay_accept_peer_stream, run_relay_host_session_managed, RelayHostRegistration,
};
use crate::BastionError;
use base64::Engine as _;
use chrono::Utc;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch, Mutex};

const BEACON_REFRESH_INTERVAL: Duration = Duration::from_secs(2);
const BEACON_BROADCAST_INTERVAL: Duration = Duration::from_secs(3);
const PROBE_REPLY_COOLDOWN: Duration = Duration::from_secs(1);
const MAX_PROBE_REPLY_TRACKED_IPS: usize = 128;
const LAN_ADDR_REFRESH_INTERVAL: Duration = Duration::from_secs(15);

pub(super) fn jitter_reconnect_backoff(base: Duration) -> Duration {
    use ring::rand::{SecureRandom as _, SystemRandom};
    let mut b = [0u8; 4];
    let ratio = if SystemRandom::new().fill(&mut b).is_ok() {
        (u32::from_be_bytes(b) as f64) / (u32::MAX as f64)
    } else {
        0.5
    };
    let factor = 0.75 + ratio * 0.50;
    let ms = ((base.as_millis() as f64) * factor).round().max(250.0) as u64;
    Duration::from_millis(ms)
}

struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct PendingApprovalGuard {
    pending: Arc<Mutex<HashMap<String, oneshot::Sender<ApprovalDecision>>>>,
    pending_pubkeys: Arc<Mutex<HashSet<String>>>,
    request_id: String,
    pubkey_b64: String,
}

impl Drop for PendingApprovalGuard {
    fn drop(&mut self) {
        if let Ok(mut g) = self.pending.try_lock() {
            g.remove(&self.request_id);
        } else if let Ok(h) = tokio::runtime::Handle::try_current() {
            let pending = Arc::clone(&self.pending);
            let req_id = self.request_id.clone();
            h.spawn(async move {
                pending.lock().await.remove(&req_id);
            });
        }
        if let Ok(mut g) = self.pending_pubkeys.try_lock() {
            g.remove(&self.pubkey_b64);
        } else if let Ok(h) = tokio::runtime::Handle::try_current() {
            let pubkeys = Arc::clone(&self.pending_pubkeys);
            let pk = self.pubkey_b64.clone();
            h.spawn(async move {
                pubkeys.lock().await.remove(&pk);
            });
        }
    }
}

#[derive(Default)]
struct CachedDiscoveryIdentity {
    generation: u64,
    pkcs8_b64: String,
    keypair: Option<Ed25519KeyPair>,
    pubkey_b64: Option<String>,
    snap: Option<BeaconIdentitySnapshot>,
    device_id: String,
    host_enabled: bool,
}

impl CachedDiscoveryIdentity {
    fn refresh_if_needed(&mut self, mgr: &PeerHostManager) {
        let cur_gen = mgr.identity_generation.load(Ordering::Acquire);
        if cur_gen == self.generation && self.snap.is_some() {
            return;
        }
        let id = mgr.identity.blocking_read();
        if self.pkcs8_b64 != id.ed25519_pkcs8_b64 || self.keypair.is_none() {
            self.pkcs8_b64 = id.ed25519_pkcs8_b64.clone();
            match id.keypair() {
                Ok(kp) => {
                    let pk = base64::engine::general_purpose::STANDARD
                        .encode(kp.public_key().as_ref());
                    self.keypair = Some(kp);
                    self.pubkey_b64 = Some(pk);
                }
                Err(_) => {
                    self.keypair = None;
                    self.pubkey_b64 = None;
                }
            }
        }
        self.device_id = id.device_id.clone();
        self.host_enabled = id.host_enabled;
        self.snap = self.pubkey_b64.as_ref().map(|pk| BeaconIdentitySnapshot {
            device_id: id.device_id.clone(),
            device_name: id.device_name.clone(),
            pubkey_b64: pk.clone(),
            has_password: id.access_password_hash.is_some(),
            allow_approval: id.allow_approval,
            account_tag: id.account_tag(),
        });
        self.generation = cur_gen;
    }
}

struct CachedSignedBeacon {
    generation: u64,
    tcp_port: u16,
    built_at: Instant,
    packet: Vec<u8>,
}

fn get_or_build_cached_beacon(
    cache: &mut Option<CachedSignedBeacon>,
    id_cache: &CachedDiscoveryIdentity,
    tcp_port: u16,
) -> Option<Vec<u8>> {
    if let Some(ref c) = cache {
        if c.generation == id_cache.generation
            && c.tcp_port == tcp_port
            && c.built_at.elapsed() < BEACON_REFRESH_INTERVAL
        {
            return Some(c.packet.clone());
        }
    }
    let (Some(ref snap), Some(ref kp)) = (&id_cache.snap, &id_cache.keypair) else {
        return None;
    };
    let packet = build_signed_beacon_from_parts(snap, kp, tcp_port)?;
    *cache = Some(CachedSignedBeacon {
        generation: id_cache.generation,
        tcp_port,
        built_at: Instant::now(),
        packet: packet.clone(),
    });
    Some(packet)
}

fn build_relay_host_registration(
    id: &PeerIdentityFile,
    pubkey_b64: &str,
    bound_port: Option<u16>,
    raw_lan_ipv4s: &[String],
) -> RelayHostRegistration {
    let lan_addrs = match bound_port {
        Some(p) => raw_lan_ipv4s.iter().map(|ip| format!("{ip}:{p}")).collect(),
        None => Vec::new(),
    };
    RelayHostRegistration {
        device_id: id.device_id.clone(),
        device_name: id.device_name.clone(),
        pubkey_b64: pubkey_b64.to_string(),
        os: current_os_label().into(),
        arch: std::env::consts::ARCH.into(),
        lan_addrs,
        has_password: id.access_password_hash.is_some(),
        allow_approval: id.allow_approval,
        account_tag: id.account_tag(),
    }
}

impl PeerHostManager {
    pub async fn start_background_services(self: &Arc<Self>) {
        self.ensure_lan_discovery_loop_on_port(LAN_DISCOVERY_PORT)
            .await;
        self.sync_host_runtime().await;
    }

    pub(super) async fn ensure_lan_discovery_loop_on_port(self: &Arc<Self>, discovery_port: u16) {
        if *self.shutdown_tx.borrow() {
            return;
        }
        let mut started = self.discovery_started.lock().await;
        if *started {
            return;
        }
        *started = true;
        drop(started);

        let weak_mgr: Weak<Self> = Arc::downgrade(self);
        let shutdown_rx: watch::Receiver<bool> = self.shutdown_tx.subscribe();
        let thread_handle = std::thread::Builder::new()
            .name("bastion-lan-discovery".into())
            .spawn(move || {
                let Ok(sock) = bind_discovery_socket(discovery_port) else {
                    return;
                };
                let mut buf = [0u8; 2048];
                let mut last_broadcast = Instant::now()
                    .checked_sub(Duration::from_secs(10))
                    .unwrap_or_else(Instant::now);
                let mut id_cache = CachedDiscoveryIdentity::default();
                let mut cached_beacon: Option<CachedSignedBeacon> = None;
                let mut probe_reply_times: HashMap<IpAddr, Instant> = HashMap::new();

                loop {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    let listen_port = {
                        let Some(mgr) = weak_mgr.upgrade() else {
                            break;
                        };
                        id_cache.refresh_if_needed(&mgr);
                        mgr.current_lan_listen_port()
                    };

                    if id_cache.host_enabled
                        && last_broadcast.elapsed() >= BEACON_BROADCAST_INTERVAL
                    {
                        if let Some(port) = listen_port {
                            if let Some(pkt) =
                                get_or_build_cached_beacon(&mut cached_beacon, &id_cache, port)
                            {
                                send_lan_packet(&sock, discovery_port, &pkt);
                            }
                        }
                        last_broadcast = Instant::now();
                    }

                    // Strong Arc is dropped before blocking recv_from so PeerHostManager::Drop fires immediately
                    match sock.recv_from(&mut buf) {
                        Ok((n, src)) => {
                            if *shutdown_rx.borrow() {
                                break;
                            }
                            let Some(mgr) = weak_mgr.upgrade() else {
                                break;
                            };
                            id_cache.refresh_if_needed(&mgr);
                            let listen_port = mgr.current_lan_listen_port();
                            let raw = &buf[..n];
                            if is_probe_packet(raw, &id_cache.device_id) {
                                if id_cache.host_enabled {
                                    if let Some(port) = listen_port {
                                        let now = Instant::now();
                                        let recently_replied = matches!(
                                            probe_reply_times.get(&src.ip()),
                                            Some(prev) if now.duration_since(*prev) < PROBE_REPLY_COOLDOWN
                                        );
                                        if !recently_replied {
                                            if probe_reply_times.len()
                                                >= MAX_PROBE_REPLY_TRACKED_IPS
                                            {
                                                probe_reply_times.retain(|_, t| {
                                                    now.duration_since(*t)
                                                        < Duration::from_secs(5)
                                                });
                                            }
                                            if probe_reply_times.len()
                                                < MAX_PROBE_REPLY_TRACKED_IPS
                                                || probe_reply_times.contains_key(&src.ip())
                                            {
                                                probe_reply_times.insert(src.ip(), now);
                                                if let Some(pkt) = get_or_build_cached_beacon(
                                                    &mut cached_beacon,
                                                    &id_cache,
                                                    port,
                                                ) {
                                                    let _ = sock.send_to(&pkt, src);
                                                }
                                            }
                                        }
                                    }
                                }
                            } else if let Some(peer) =
                                parse_verified_beacon(raw, src, &id_cache.device_id)
                            {
                                mgr.lan_cache.upsert(peer);
                            }
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                            ) =>
                        {
                            continue;
                        }
                        Err(_) => {
                            if *shutdown_rx.borrow() {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(100));
                        }
                    }
                }
            })
            .ok();

        if let Ok(mut slot) = self.discovery_thread.lock() {
            *slot = thread_handle;
        }
    }

    pub async fn sync_host_runtime(self: &Arc<Self>) {
        let _sync_guard = self.sync_lock.lock().await;
        let my_gen = self.runtime_generation.fetch_add(1, Ordering::SeqCst) + 1;

        // Stop any previously spawned host tasks
        {
            let mut tasks = self.host_tasks.lock().await;
            for abort in tasks.drain(..) {
                abort.abort();
            }
        }
        self.set_lan_listen_port(None);
        {
            let mut rs = self.relay_state.write().await;
            rs.connected = false;
            rs.error = None;
        }

        if *self.shutdown_tx.borrow() {
            return;
        }

        let id = self.identity.read().await.clone();
        if !id.host_enabled {
            self.emit(PeerHostEvent::StatusChanged).await;
            return;
        }

        // Pre-sync local BastionStream.app in background so first incoming connect is instant
        #[cfg(target_os = "macos")]
        if self.identity_path.is_none() {
            tokio::task::spawn_blocking(|| {
                let _ = ensure_local_macos_stream_app();
            });
        }

        // 1. Bind direct LAN TCP listener
        let listener = if self.identity_path.is_some() {
            TcpListener::bind(("127.0.0.1", 0)).await
        } else {
            match TcpListener::bind(("0.0.0.0", DEFAULT_PEER_TCP_PORT)).await {
                Ok(l) => Ok(l),
                Err(_) => TcpListener::bind(("0.0.0.0", 0)).await,
            }
        };
        let bound_port = match listener {
            Ok(listener) => {
                let port = listener.local_addr().map(|a| a.port()).ok();
                self.set_lan_listen_port(port);

                let weak_mgr = Arc::downgrade(self);
                let mut shutdown_rx = self.shutdown_tx.subscribe();
                let task = tokio::spawn(async move {
                    loop {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                        let accepted = tokio::select! {
                            changed = shutdown_rx.changed() => {
                                if changed.is_err() || *shutdown_rx.borrow() {
                                    break;
                                }
                                continue;
                            }
                            res = listener.accept() => res,
                        };
                        match accepted {
                            Ok((stream, peer_addr)) => {
                                let Some(mgr) = weak_mgr.upgrade() else {
                                    break;
                                };
                                if mgr.runtime_generation.load(Ordering::SeqCst) != my_gen {
                                    break;
                                }
                                let _ = stream.set_nodelay(true);
                                let transport = match peer_addr.ip() {
                                    IpAddr::V4(v4) if is_tailscale_ipv4(v4) => "Tailscale 直连",
                                    _ => "局域网直连",
                                };
                                tokio::spawn(async move {
                                    mgr.handle_incoming_stream(stream, transport).await;
                                });
                            }
                            Err(_) => {
                                tokio::select! {
                                    _ = shutdown_rx.changed() => {
                                        if *shutdown_rx.borrow() {
                                            break;
                                        }
                                    }
                                    _ = tokio::time::sleep(Duration::from_millis(200)) => {}
                                }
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
        //    with periodic mid-session lan_addrs refresh and Weak/watch clean shutdown.
        if let Some(relay_addr) = id.relay_addr.clone().filter(|s| !s.trim().is_empty()) {
            let weak_mgr = Arc::downgrade(self);
            let mut shutdown_rx = self.shutdown_tx.subscribe();
            let relay_task = tokio::spawn(async move {
                let mut backoff = Duration::from_secs(2);
                loop {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    let Some(mgr) = weak_mgr.upgrade() else {
                        break;
                    };
                    if mgr.runtime_generation.load(Ordering::SeqCst) != my_gen {
                        break;
                    }
                    let cur_id = mgr.identity.read().await.clone();
                    if !cur_id.host_enabled {
                        break;
                    }
                    let relay_auth = resolve_relay_auth(&cur_id).await;

                    let raw_lan_ipv4s: Vec<String> = if bound_port.is_some() {
                        let ips = tokio::task::spawn_blocking(list_local_lan_ipv4s)
                            .await
                            .unwrap_or_default();
                        mgr.update_cached_lan_addrs(ips.clone()).await;
                        ips
                    } else {
                        Vec::new()
                    };

                    let Ok(pubkey_b64) = cur_id.pubkey_b64() else {
                        break;
                    };
                    let reg = build_relay_host_registration(
                        &cur_id,
                        &pubkey_b64,
                        bound_port,
                        &raw_lan_ipv4s,
                    );
                    let dev_id_in = cur_id.device_id.clone();
                    drop(mgr);

                    // Periodic mid-session lan_addrs & metadata refresher for this relay session
                    let (upd_tx, upd_rx) = mpsc::channel::<RelayHostRegistration>(4);
                    let refresher_weak = Weak::clone(&weak_mgr);
                    let mut refresher_shutdown = shutdown_rx.clone();
                    let pubkey_for_refresh = pubkey_b64.clone();
                    let initial_reg_snapshot = reg.clone();
                    let refresher = tokio::spawn(async move {
                        let mut last_sent = initial_reg_snapshot;
                        let mut ticker = tokio::time::interval(LAN_ADDR_REFRESH_INTERVAL);
                        ticker.tick().await;
                        loop {
                            tokio::select! {
                                changed = refresher_shutdown.changed() => {
                                    if changed.is_err() || *refresher_shutdown.borrow() {
                                        break;
                                    }
                                }
                                _ = ticker.tick() => {
                                    let Some(m) = refresher_weak.upgrade() else {
                                        break;
                                    };
                                    if m.runtime_generation.load(Ordering::SeqCst) != my_gen {
                                        break;
                                    }
                                    let latest_ips = if bound_port.is_some() {
                                        let ips = tokio::task::spawn_blocking(list_local_lan_ipv4s)
                                            .await
                                            .unwrap_or_default();
                                        m.update_cached_lan_addrs(ips.clone()).await;
                                        ips
                                    } else {
                                        Vec::new()
                                    };
                                    let latest_id = m.identity.read().await.clone();
                                    let next_reg = build_relay_host_registration(
                                        &latest_id,
                                        &pubkey_for_refresh,
                                        bound_port,
                                        &latest_ips,
                                    );
                                    if next_reg != last_sent {
                                        if upd_tx.send(next_reg.clone()).await.is_err() {
                                            break;
                                        }
                                        last_sent = next_reg;
                                    }
                                }
                            }
                        }
                    });
                    let _refresher_guard = AbortOnDrop(refresher.abort_handle());

                    let connected_this_attempt = Arc::new(AtomicBool::new(false));
                    let connected_flag = Arc::clone(&connected_this_attempt);
                    let status_weak = Weak::clone(&weak_mgr);
                    let incoming_weak = Weak::clone(&weak_mgr);
                    let relay_addr_in = relay_addr.clone();
                    let auth_in = relay_auth.clone();

                    let res = run_relay_host_session_managed(
                        &relay_addr,
                        &relay_auth,
                        reg,
                        upd_rx,
                        shutdown_rx.clone(),
                        move |connected, err| {
                            if connected && err.is_none() {
                                connected_flag.store(true, Ordering::SeqCst);
                            }
                            let Some(m) = status_weak.upgrade() else {
                                return;
                            };
                            tokio::spawn(async move {
                                if m.runtime_generation.load(Ordering::SeqCst) != my_gen {
                                    return;
                                }
                                {
                                    let mut rs = m.relay_state.write().await;
                                    if m.runtime_generation.load(Ordering::SeqCst) != my_gen {
                                        return;
                                    }
                                    rs.connected = connected;
                                    rs.error = err;
                                }
                                m.emit(PeerHostEvent::StatusChanged).await;
                            });
                        },
                        move |session_token| {
                            let Some(m) = incoming_weak.upgrade() else {
                                return;
                            };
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

                    drop(_refresher_guard);

                    if *shutdown_rx.borrow() {
                        break;
                    }
                    let still_current = weak_mgr
                        .upgrade()
                        .is_some_and(|m| m.runtime_generation.load(Ordering::SeqCst) == my_gen);
                    if !still_current {
                        break;
                    }
                    if matches!(res, Err(BastionError::AuthFailed(_))) {
                        // Do not hammer the relay on authentication or MITM pubkey mismatch errors
                        break;
                    }
                    if connected_this_attempt.load(Ordering::SeqCst) || res.is_ok() {
                        backoff = Duration::from_secs(2);
                    }
                    tokio::select! {
                        changed = shutdown_rx.changed() => {
                            if changed.is_err() || *shutdown_rx.borrow() {
                                break;
                            }
                        }
                        _ = tokio::time::sleep(jitter_reconnect_backoff(backoff)) => {}
                    }
                    backoff = (backoff * 2).min(Duration::from_secs(20));
                }
            });
            self.host_tasks.lock().await.push(relay_task.abort_handle());
        }

        self.emit(PeerHostEvent::StatusChanged).await;
    }

    pub(super) async fn negotiate_incoming_handshake<S>(
        self: &Arc<Self>,
        stream: &mut S,
        transport: &'static str,
    ) -> Option<(PeerServerApprovedSession, ServerHandshakeResponder)>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let handshake_permit = Arc::clone(&self.incoming_handshake_sem)
            .try_acquire_owned()
            .ok()?;

        let host_id = self.identity.read().await.clone();
        if !host_id.host_enabled || *self.shutdown_tx.borrow() {
            return None;
        }

        let weak_mgr = Arc::downgrade(self);
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        let handshake_res =
            server_handshake(stream, &host_id, move |req: IncomingApprovalRequest| {
                let weak_m = Weak::clone(&weak_mgr);
                async move {
                    let Some(m) = weak_m.upgrade() else {
                        return ApprovalDecision::Reject;
                    };
                    if *shutdown_rx.borrow() {
                        return ApprovalDecision::Reject;
                    }
                    // Deduplicate concurrent approval popups per controller pubkey
                    {
                        let mut pks = m.pending_approval_pubkeys.lock().await;
                        if !pks.insert(req.controller_pubkey_b64.clone()) {
                            return ApprovalDecision::Reject;
                        }
                    }
                    let request_id = format!("req-{}", uuid::Uuid::new_v4().simple());
                    let (tx, rx) = oneshot::channel();
                    m.pending_approvals
                        .lock()
                        .await
                        .insert(request_id.clone(), tx);

                    let _cleanup = PendingApprovalGuard {
                        pending: Arc::clone(&m.pending_approvals),
                        pending_pubkeys: Arc::clone(&m.pending_approval_pubkeys),
                        request_id: request_id.clone(),
                        pubkey_b64: req.controller_pubkey_b64.clone(),
                    };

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

                    tokio::select! {
                        changed = shutdown_rx.changed() => {
                            let _ = changed;
                            ApprovalDecision::Reject
                        }
                        res = tokio::time::timeout(Duration::from_secs(60), rx) => {
                            match res {
                                Ok(Ok(d)) => d,
                                _ => ApprovalDecision::Reject,
                            }
                        }
                    }
                }
            })
            .await;

        drop(handshake_permit);

        let Ok(Some((approved, responder))) = handshake_res else {
            return None;
        };

        // Re-verify host_enabled after potentially long approval wait
        if !self.identity.read().await.host_enabled || *self.shutdown_tx.borrow() {
            let _ = responder
                .send_rejected(stream, "被控端已关闭远程控制".into())
                .await;
            return None;
        }

        Some((approved, responder))
    }

    async fn handle_incoming_stream(
        self: &Arc<Self>,
        mut stream: TcpStream,
        transport: &'static str,
    ) {
        let Some((approved, responder)) =
            self.negotiate_incoming_handshake(&mut stream, transport).await
        else {
            return;
        };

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

        let (mut local_stream, enc_w, enc_h, agent_guard) = match spawned {
            Ok(v) => v,
            Err(e) => {
                let _ = responder.send_rejected(&mut stream, e.to_string()).await;
                return;
            }
        };

        if !self.identity.read().await.host_enabled || *self.shutdown_tx.borrow() {
            let _ = responder
                .send_rejected(&mut stream, "被控端已关闭远程控制".into())
                .await;
            return;
        }

        if responder.send_approved(&mut stream, enc_w, enc_h).await.is_err() {
            // agent_guard drops here and terminates BastionStream.app; trust_peer is NOT committed
            return;
        }

        // Commit trust_peer strictly AFTER send_approved succeeds
        if approved.remember_device {
            let snapshot = {
                let mut id_w = self.identity.write().await;
                id_w.trust_peer(
                    approved.controller_pubkey_b64.clone(),
                    approved.controller_device_id.clone(),
                    approved.controller_name.clone(),
                );
                self.bump_identity_generation();
                id_w.clone()
            };
            let _ = self.persist_identity_snapshot(snapshot).await;
            self.emit(PeerHostEvent::StatusChanged).await;
        }

        let sid = format!("in-{}", uuid::Uuid::new_v4().simple());
        let info = ActiveIncomingPeerSession {
            id: sid.clone(),
            controller_device_id: approved.controller_device_id,
            controller_name: approved.controller_name,
            transport: transport.into(),
            connected_at: Utc::now(),
        };

        // Insert into active_sessions BEFORE bridge_task cleanup can acquire the lock;
        // bridge_task holds Weak<PeerHostManager> + shutdown watch so it never forms an Arc cycle.
        {
            let mut sessions = self.active_sessions.lock().await;
            let weak_done = Arc::downgrade(self);
            let mut shutdown_rx = self.shutdown_tx.subscribe();
            let sid_done = sid.clone();
            let bridge_task = tokio::spawn(async move {
                let _agent_guard = agent_guard;
                tokio::select! {
                    _ = shutdown_rx.changed() => {}
                    _ = tokio::io::copy_bidirectional_with_sizes(
                        &mut stream,
                        &mut local_stream,
                        64 * 1024,
                        64 * 1024,
                    ) => {}
                }
                if let Some(mgr_done) = weak_done.upgrade() {
                    mgr_done.active_sessions.lock().await.remove(&sid_done);
                    mgr_done.emit(PeerHostEvent::StatusChanged).await;
                }
            });
            sessions.insert(
                sid,
                ActiveSessionHandle {
                    info,
                    abort: bridge_task.abort_handle(),
                },
            );
        }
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
}
