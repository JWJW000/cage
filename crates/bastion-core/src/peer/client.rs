use super::discovery::{
    is_tailscale_endpoint, probe_lan_peers_matching, probe_tailscale_peers_for_target, LanPeerCache,
};
use super::host::{resolve_relay_auth, DEFAULT_PEER_TCP_PORT};
use super::identity::{format_device_id, load_or_create_identity, normalize_device_id};
use super::protocol::client_handshake_for_target;
use super::relay::{relay_list_peers, relay_open_peer_stream_timed, DiscoveredPeer, RelayAuth};
use crate::desktop::stream::run_authenticated_h264_stream;
use crate::desktop::{DesktopFrameSender, DesktopInputEvent};
use crate::ssh::{ConnectHooks, TerminalExitEvent};
use crate::{BastionError, Result};
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

const LAN_DIRECT_TIMEOUT: Duration = Duration::from_millis(250);
const LAN_HAPPY_EYEBALLS_HEADSTART: Duration = Duration::from_millis(40);
const LAN_PROBE_GRACE: Duration = Duration::from_millis(35);
const TAILSCALE_FAST_WIN_THRESHOLD: Duration = Duration::from_millis(110);
const TAILSCALE_DIRECT_RTT_THRESHOLD: Duration = Duration::from_millis(140);
const TAILSCALE_CONNECT_TIMEOUT: Duration = Duration::from_millis(1200);
const RELAY_RACE_WAIT_AFTER_TS: Duration = Duration::from_millis(850);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SelectedTransport {
    LanDirect,
    TailscaleDirect,
    TailscaleHighRtt,
    PublicRelay,
}

fn partition_direct_candidates(addrs: &[String]) -> (Vec<String>, Vec<String>) {
    let mut rfc1918 = Vec::new();
    let mut tailscale = Vec::new();
    for addr in addrs {
        let trimmed = addr.trim();
        if trimmed.is_empty() {
            continue;
        }
        if is_tailscale_endpoint(trimmed) {
            tailscale.push(trimmed.to_string());
        } else {
            rfc1918.push(trimmed.to_string());
        }
    }
    (rfc1918, tailscale)
}

/// Decides whether a measured private relay path should replace a Tailscale path.
/// Direct P2P Tailscale (<= 140ms) keeps a small 20ms hysteresis advantage for direct bandwidth,
/// while high-RTT Tailscale (typically DERP relay) loses whenever the private relay has lower RTT.
fn should_prefer_relay(ts_rtt: Duration, relay_rtt: Duration) -> bool {
    if ts_rtt > TAILSCALE_DIRECT_RTT_THRESHOLD {
        relay_rtt < ts_rtt
    } else {
        relay_rtt.saturating_add(Duration::from_millis(20)) < ts_rtt
    }
}

fn select_transport_profile(
    kind: SelectedTransport,
    is_hevc: bool,
) -> (&'static str, u16, u32, u16, u16) {
    match kind {
        SelectedTransport::LanDirect => ("局域网直连", 60, 12_000_000, 2560, 1600),
        SelectedTransport::TailscaleDirect => ("Tailscale 直连", 60, 10_000_000, 2560, 1600),
        SelectedTransport::TailscaleHighRtt => (
            "Tailscale 中继",
            if is_hevc { 60 } else { 45 },
            if is_hevc { 4_500_000 } else { 3_000_000 },
            1920,
            1200,
        ),
        SelectedTransport::PublicRelay => (
            "公网中继",
            if is_hevc { 60 } else { 45 },
            if is_hevc { 4_500_000 } else { 3_000_000 },
            1920,
            1200,
        ),
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PeerConnectRequest {
    pub target_device_id: String,
    pub target_name: Option<String>,
    pub expected_pubkey_b64: Option<String>,
    pub lan_addrs: Vec<String>,
    pub password: Option<String>,
    pub request_trust: bool,
    pub width: u16,
    pub height: u16,
    /// Optional preferred codec negotiated with the host ("hevc" | "h264")
    pub codec: Option<String>,
}

async fn try_direct_connect_timed(
    addrs: &[String],
    timeout: Duration,
) -> Option<(TcpStream, String, Duration)> {
    if addrs.is_empty() {
        return None;
    }
    let mut set = tokio::task::JoinSet::new();
    for addr in addrs {
        let trimmed = addr.trim();
        if trimmed.is_empty() {
            continue;
        }
        let target = trimmed.to_string();
        set.spawn(async move {
            let start = Instant::now();
            let stream = tokio::time::timeout(timeout, TcpStream::connect(&target))
                .await
                .ok()?
                .ok()?;
            let rtt = start.elapsed();
            let _ = stream.set_nodelay(true);
            Some((stream, target, rtt))
        });
    }
    while let Some(res) = set.join_next().await {
        if let Ok(Some(hit)) = res {
            set.abort_all();
            return Some(hit);
        }
    }
    None
}

struct AbortHandleGuard(tokio::task::AbortHandle);

impl Drop for AbortHandleGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn classify_tailscale_win(
    hooks: &ConnectHooks,
    endpoint: &str,
    ts_rtt: Duration,
) -> SelectedTransport {
    if ts_rtt <= TAILSCALE_DIRECT_RTT_THRESHOLD {
        hooks.emit("handshake", Some(format!("Tailscale 直连 {endpoint}")));
        SelectedTransport::TailscaleDirect
    } else {
        hooks.emit("handshake", Some(format!("Tailscale 中继 {endpoint}")));
        SelectedTransport::TailscaleHighRtt
    }
}

async fn connect_tailscale_or_relay<F, Fut>(
    tailscale_addrs: &[String],
    has_relay: bool,
    open_relay: F,
    target_id: &str,
    hooks: &ConnectHooks,
) -> Result<(TcpStream, SelectedTransport, Duration)>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<(TcpStream, Duration)>>,
{
    match (!tailscale_addrs.is_empty(), has_relay) {
        (true, true) => {
            let ts_start = Instant::now();
            let ts_addrs_owned = tailscale_addrs.to_vec();
            let mut ts_handle = tokio::spawn(async move {
                try_direct_connect_timed(&ts_addrs_owned, TAILSCALE_CONNECT_TIMEOUT).await
            });
            let _ts_abort_guard = AbortHandleGuard(ts_handle.abort_handle());

            // Give direct P2P Tailscale a 110ms head start; if it wins within 110ms, skip relay completely
            match tokio::time::timeout(TAILSCALE_FAST_WIN_THRESHOLD, &mut ts_handle).await {
                Ok(Ok(Some((stream, endpoint, ts_rtt)))) => {
                    hooks.emit("handshake", Some(format!("Tailscale 直连 {endpoint}")));
                    return Ok((stream, SelectedTransport::TailscaleDirect, ts_rtt));
                }
                Ok(_) => {
                    // Tailscale failed fast; go straight to private relay
                    hooks.emit("tcp_connecting", Some("正在通过公网中继建立隧道".into()));
                    let (stream, relay_rtt) = open_relay().await?;
                    hooks.emit("handshake", Some("公网中继加密握手".into()));
                    return Ok((stream, SelectedTransport::PublicRelay, relay_rtt));
                }
                Err(_) => {
                    // Tailscale RTT > 110ms (likely DERP); race private relay in parallel and pick lower RTT
                    hooks.emit("tcp_connecting", Some("优选低延迟通道".into()));
                }
            }

            let mut relay_fut = Box::pin(open_relay());

            tokio::select! {
                ts_res = &mut ts_handle => {
                    match ts_res {
                        Ok(Some((ts_stream, ts_ep, ts_rtt))) => {
                            // Tailscale connected (e.g. 250-330ms DERP). Give relay up to 850ms to finish
                            // its multi-RTT bridge handshake so we compare true steady-state RTTs fairly.
                            if let Ok(Ok((relay_stream, relay_rtt))) =
                                tokio::time::timeout(RELAY_RACE_WAIT_AFTER_TS, relay_fut).await
                            {
                                if should_prefer_relay(ts_rtt, relay_rtt) {
                                    drop(ts_stream);
                                    hooks.emit("handshake", Some("公网中继加密握手".into()));
                                    return Ok((relay_stream, SelectedTransport::PublicRelay, relay_rtt));
                                }
                                drop(relay_stream);
                            }
                            let kind = classify_tailscale_win(hooks, &ts_ep, ts_rtt);
                            Ok((ts_stream, kind, ts_rtt))
                        }
                        _ => {
                            let (relay_stream, relay_rtt) = relay_fut.await?;
                            hooks.emit("handshake", Some("公网中继加密握手".into()));
                            Ok((relay_stream, SelectedTransport::PublicRelay, relay_rtt))
                        }
                    }
                }
                relay_res = &mut relay_fut => {
                    match relay_res {
                        Ok((relay_stream, relay_rtt)) => {
                            let elapsed = ts_start.elapsed();
                            // If Tailscale hasn't finished SYN-ACK yet, its RTT is already >= elapsed.
                            // Only wait briefly if relay_rtt > elapsed and Tailscale could still beat it.
                            if relay_rtt > elapsed {
                                let budget = relay_rtt.saturating_sub(elapsed);
                                if let Ok(Ok(Some((ts_stream, ts_ep, ts_rtt)))) =
                                    tokio::time::timeout(budget, &mut ts_handle).await
                                {
                                    if !should_prefer_relay(ts_rtt, relay_rtt) {
                                        drop(relay_stream);
                                        let kind = classify_tailscale_win(hooks, &ts_ep, ts_rtt);
                                        return Ok((ts_stream, kind, ts_rtt));
                                    }
                                    drop(ts_stream);
                                }
                            }
                            ts_handle.abort();
                            hooks.emit("handshake", Some("公网中继加密握手".into()));
                            Ok((relay_stream, SelectedTransport::PublicRelay, relay_rtt))
                        }
                        Err(relay_err) => {
                            if let Ok(Some((ts_stream, ts_ep, ts_rtt))) = ts_handle.await {
                                let kind = classify_tailscale_win(hooks, &ts_ep, ts_rtt);
                                Ok((ts_stream, kind, ts_rtt))
                            } else {
                                Err(relay_err)
                            }
                        }
                    }
                }
            }
        }
        (true, false) => {
            if let Some((stream, endpoint, ts_rtt)) =
                try_direct_connect_timed(tailscale_addrs, TAILSCALE_CONNECT_TIMEOUT).await
            {
                let kind = classify_tailscale_win(hooks, &endpoint, ts_rtt);
                Ok((stream, kind, ts_rtt))
            } else {
                Err(BastionError::Desktop(format!(
                    "未能在局域网或 Tailscale 连接到设备 {}：请确认对方已开启「允许远程控制」，或在设置中配置公网中继以跨网连接",
                    format_device_id(target_id)
                )))
            }
        }
        (false, true) => {
            hooks.emit("tcp_connecting", Some("正在通过公网中继建立隧道".into()));
            let (stream, relay_rtt) = open_relay().await?;
            hooks.emit("handshake", Some("公网中继加密握手".into()));
            Ok((stream, SelectedTransport::PublicRelay, relay_rtt))
        }
        (false, false) => Err(BastionError::Desktop(format!(
            "未能在局域网或 Tailscale 连接到设备 {}：请确认对方已开启「允许远程控制」，或在设置中配置公网中继以跨网连接",
            format_device_id(target_id)
        ))),
    }
}

/// Happy Eyeballs route selection:
/// - Gives RFC1918 LAN direct candidates a 40ms head-start (same-LAN hits in 1–15ms).
/// - If LAN hasn't answered after 40ms, launches Tailscale/Relay in parallel while keeping LAN in flight,
///   aborting whichever path loses so unreachable RFC1918 IPs never stall cold connects for 250ms.
async fn connect_best_peer_transport_with_opener<F, Fut>(
    lan_candidates: &[String],
    has_relay: bool,
    open_relay: F,
    target_id: &str,
    hooks: &ConnectHooks,
) -> Result<(TcpStream, SelectedTransport, Duration)>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<(TcpStream, Duration)>>,
{
    let (rfc1918_addrs, tailscale_addrs) = partition_direct_candidates(lan_candidates);

    if rfc1918_addrs.is_empty() {
        return connect_tailscale_or_relay(&tailscale_addrs, has_relay, open_relay, target_id, hooks)
            .await;
    }

    let rfc1918_owned = rfc1918_addrs.clone();
    let mut lan_handle =
        tokio::spawn(async move { try_direct_connect_timed(&rfc1918_owned, LAN_DIRECT_TIMEOUT).await });
    let _lan_abort_guard = AbortHandleGuard(lan_handle.abort_handle());

    let has_fallback = !tailscale_addrs.is_empty() || has_relay;
    if !has_fallback {
        if let Ok(Some((stream, endpoint, rtt))) = lan_handle.await {
            hooks.emit("handshake", Some(format!("局域网直连 {endpoint}")));
            return Ok((stream, SelectedTransport::LanDirect, rtt));
        }
        return Err(BastionError::Desktop(format!(
            "未能在局域网或 Tailscale 连接到设备 {}：请确认对方已开启「允许远程控制」，或在设置中配置公网中继以跨网连接",
            format_device_id(target_id)
        )));
    }

    // Happy Eyeballs Phase 1: 40ms RFC1918 LAN head-start
    match tokio::time::timeout(LAN_HAPPY_EYEBALLS_HEADSTART, &mut lan_handle).await {
        Ok(Ok(Some((stream, endpoint, rtt)))) => {
            hooks.emit("handshake", Some(format!("局域网直连 {endpoint}")));
            return Ok((stream, SelectedTransport::LanDirect, rtt));
        }
        Ok(_) => {
            // RFC1918 failed fast (e.g. ECONNREFUSED/ENETUNREACH); launch fallback immediately
            return connect_tailscale_or_relay(
                &tailscale_addrs,
                has_relay,
                open_relay,
                target_id,
                hooks,
            )
            .await;
        }
        Err(_) => {
            // Still in-flight after 40ms; race remaining LAN window in parallel against Tailscale/Relay
        }
    }

    let mut phase2_fut = Box::pin(connect_tailscale_or_relay(
        &tailscale_addrs,
        has_relay,
        open_relay,
        target_id,
        hooks,
    ));

    tokio::select! {
        lan_res = &mut lan_handle => {
            if let Ok(Some((stream, endpoint, rtt))) = lan_res {
                hooks.emit("handshake", Some(format!("局域网直连 {endpoint}")));
                return Ok((stream, SelectedTransport::LanDirect, rtt));
            }
            phase2_fut.await
        }
        p2_res = &mut phase2_fut => {
            match p2_res {
                Ok(winner) => Ok(winner),
                Err(p2_err) => {
                    if let Ok(Some((stream, endpoint, rtt))) = lan_handle.await {
                        hooks.emit("handshake", Some(format!("局域网直连 {endpoint}")));
                        Ok((stream, SelectedTransport::LanDirect, rtt))
                    } else {
                        Err(p2_err)
                    }
                }
            }
        }
    }
}

async fn connect_best_peer_transport(
    lan_candidates: &[String],
    relay_addr: Option<&str>,
    relay_auth: &RelayAuth,
    my_device_id: &str,
    target_id: &str,
    hooks: &ConnectHooks,
) -> Result<(TcpStream, SelectedTransport, Duration)> {
    let has_relay = relay_addr.is_some();
    let r_addr_owned = relay_addr.map(str::to_string);
    let auth_owned = relay_auth.clone();
    let my_id_owned = my_device_id.to_string();
    let target_owned = target_id.to_string();

    connect_best_peer_transport_with_opener(
        lan_candidates,
        has_relay,
        move || async move {
            let r_addr = r_addr_owned
                .as_deref()
                .ok_or_else(|| BastionError::Desktop("未配置公网中继服务器".into()))?;
            relay_open_peer_stream_timed(r_addr, &auth_owned, &my_id_owned, &target_owned).await
        },
        target_id,
        hooks,
    )
    .await
}

fn match_target_peer(
    peers: Vec<DiscoveredPeer>,
    target_id: &str,
    expected_pubkey: Option<&str>,
) -> Option<DiscoveredPeer> {
    let expected = expected_pubkey.map(str::trim).filter(|s| !s.is_empty());
    peers
        .into_iter()
        .find(|p| p.device_id == target_id && expected.is_none_or(|k| p.pubkey_b64 == k))
}

fn merge_discovered_target(
    lan_candidates: &mut Vec<String>,
    resolved_name: &mut Option<String>,
    resolved_pubkey: &mut Option<String>,
    peer: DiscoveredPeer,
) {
    for addr in peer.lan_addrs {
        if !lan_candidates.contains(&addr) {
            lan_candidates.push(addr);
        }
    }
    if resolved_name.is_none() && !peer.device_name.trim().is_empty() {
        *resolved_name = Some(peer.device_name);
    }
    if resolved_pubkey.is_none() && !peer.pubkey_b64.trim().is_empty() {
        *resolved_pubkey = Some(peer.pubkey_b64);
    }
}

/// Resolves target endpoints by consulting `LanPeerCache` first, and on a cold cache miss
/// racing LAN (early-exit), Tailscale (early-exit), and Relay `list_peers` in parallel.
async fn resolve_target_candidates_parallel<FLan, FTs, FRel>(
    cache: &LanPeerCache,
    target_id: &str,
    expected_pubkey: Option<&str>,
    lan_fut: FLan,
    ts_fut: FTs,
    relay_fut: Option<FRel>,
) -> (Vec<String>, Option<String>, Option<String>)
where
    FLan: Future<Output = Vec<DiscoveredPeer>>,
    FTs: Future<Output = Vec<DiscoveredPeer>>,
    FRel: Future<Output = Vec<DiscoveredPeer>>,
{
    let mut lan_candidates = Vec::new();
    let mut resolved_name = None;
    let mut resolved_pubkey = expected_pubkey.map(str::to_string);

    if let Some(cached) = cache.find_target(target_id, expected_pubkey) {
        if !cached.lan_addrs.is_empty() {
            merge_discovered_target(
                &mut lan_candidates,
                &mut resolved_name,
                &mut resolved_pubkey,
                cached,
            );
            return (lan_candidates, resolved_name, resolved_pubkey);
        }
    }

    let start = Instant::now();
    tokio::pin!(lan_fut);
    tokio::pin!(ts_fut);
    let mut relay_pin = relay_fut.map(Box::pin);

    let mut lan_done = false;
    let mut ts_done = false;
    let mut relay_done = relay_pin.is_none();

    while !(lan_done && ts_done && relay_done) {
        tokio::select! {
            peers = &mut lan_fut, if !lan_done => {
                lan_done = true;
                if let Some(p) = match_target_peer(peers, target_id, resolved_pubkey.as_deref()) {
                    merge_discovered_target(&mut lan_candidates, &mut resolved_name, &mut resolved_pubkey, p);
                    // Direct LAN hit beats Tailscale & Relay immediately
                    break;
                }
            }
            peers = &mut ts_fut, if !ts_done => {
                ts_done = true;
                if let Some(p) = match_target_peer(peers, target_id, resolved_pubkey.as_deref()) {
                    merge_discovered_target(&mut lan_candidates, &mut resolved_name, &mut resolved_pubkey, p);
                    if !lan_done {
                        if let Some(rem) = LAN_PROBE_GRACE.checked_sub(start.elapsed()) {
                            if let Ok(lan_peers) = tokio::time::timeout(rem, &mut lan_fut).await {
                                if let Some(lp) = match_target_peer(lan_peers, target_id, resolved_pubkey.as_deref()) {
                                    merge_discovered_target(&mut lan_candidates, &mut resolved_name, &mut resolved_pubkey, lp);
                                }
                            }
                        }
                    }
                    break;
                }
            }
            peers = async {
                match relay_pin.as_mut() {
                    Some(fut) => fut.await,
                    None => std::future::pending().await,
                }
            }, if !relay_done => {
                relay_done = true;
                if let Some(p) = match_target_peer(peers, target_id, resolved_pubkey.as_deref()) {
                    merge_discovered_target(&mut lan_candidates, &mut resolved_name, &mut resolved_pubkey, p);
                    // Give LAN probe a tiny grace window if relay responded ultra-fast, otherwise connect immediately
                    if !lan_done {
                        if let Some(rem) = LAN_PROBE_GRACE.checked_sub(start.elapsed()) {
                            if let Ok(lan_peers) = tokio::time::timeout(rem, &mut lan_fut).await {
                                if let Some(lp) = match_target_peer(lan_peers, target_id, resolved_pubkey.as_deref()) {
                                    merge_discovered_target(&mut lan_candidates, &mut resolved_name, &mut resolved_pubkey, lp);
                                }
                            }
                        }
                    }
                    break;
                }
            }
        }
    }

    // Prioritize RFC1918 LAN addresses ahead of Tailscale endpoints
    lan_candidates.sort_by_key(|a| if is_tailscale_endpoint(a) { 1u8 } else { 0u8 });
    (lan_candidates, resolved_name, resolved_pubkey)
}

/// Connects to another Bastion device (LAN direct first with Happy Eyeballs, automatic private relay fallback),
/// performs E2E X25519+Ed25519 handshake + password/approval auth, and spawns the 60fps H.264 loop.
pub async fn connect_peer_and_spawn(
    session_id: String,
    req: &PeerConnectRequest,
    frame_tx: DesktopFrameSender,
    input_rx: mpsc::UnboundedReceiver<DesktopInputEvent>,
    exit_tx: mpsc::UnboundedSender<TerminalExitEvent>,
    hooks: &ConnectHooks,
) -> Result<(String, String, u16, u16, tokio::task::AbortHandle)> {
    let target_id = normalize_device_id(&req.target_device_id);
    if target_id.len() != 9 {
        return Err(BastionError::InvalidInput(
            "请输入有效的 9 位 Bastion 设备 ID".into(),
        ));
    }

    let my_identity = load_or_create_identity()?;
    if target_id == my_identity.device_id {
        return Err(BastionError::InvalidInput("不能远程控制本机自身".into()));
    }

    let relay_addr = my_identity
        .relay_addr
        .clone()
        .filter(|s| !s.trim().is_empty());
    let relay_auth = if relay_addr.is_some() {
        resolve_relay_auth(&my_identity).await
    } else {
        RelayAuth::SharedToken(String::new())
    };

    let mut lan_candidates = req.lan_addrs.clone();
    let mut resolved_name = req.target_name.clone();
    let mut resolved_pubkey = req.expected_pubkey_b64.clone();

    // If caller only typed a 9-digit Device ID, check LanPeerCache first, then race LAN + Tailscale + Relay in parallel
    if lan_candidates.is_empty() {
        hooks.emit("tcp_connecting", Some("正在查找设备".into()));
        let my_id_lan = my_identity.device_id.clone();
        let target_id_lan = target_id.clone();
        let pub_lan = resolved_pubkey.clone();
        let lan_fut = async move {
            tokio::task::spawn_blocking(move || {
                probe_lan_peers_matching(
                    &my_id_lan,
                    Duration::from_millis(280),
                    Some(&target_id_lan),
                    pub_lan.as_deref(),
                )
            })
            .await
            .unwrap_or_default()
        };
        let ts_fut = probe_tailscale_peers_for_target(
            &my_identity,
            DEFAULT_PEER_TCP_PORT,
            Duration::from_millis(600),
            Some(&target_id),
            resolved_pubkey.as_deref(),
        );
        let relay_fut = relay_addr.clone().map(|r_addr| {
            let auth = relay_auth.clone();
            let my_id = my_identity.device_id.clone();
            async move {
                relay_list_peers(&r_addr, &auth, &my_id)
                    .await
                    .unwrap_or_default()
            }
        });

        let (found_addrs, found_name, found_pub) = resolve_target_candidates_parallel(
            LanPeerCache::shared(),
            &target_id,
            resolved_pubkey.as_deref(),
            lan_fut,
            ts_fut,
            relay_fut,
        )
        .await;
        lan_candidates.extend(found_addrs);
        if resolved_name.is_none() {
            resolved_name = found_name;
        }
        if resolved_pubkey.is_none() {
            resolved_pubkey = found_pub;
        }
    }

    // 1. Smart transport selection: Happy Eyeballs RFC1918 LAN -> direct Tailscale vs private relay RTT race
    let (mut tcp, transport_kind, chosen_rtt) = connect_best_peer_transport(
        &lan_candidates,
        relay_addr.as_deref(),
        &relay_auth,
        &my_identity.device_id,
        &target_id,
        hooks,
    )
    .await?;

    let is_hevc = matches!(
        req.codec
            .as_deref()
            .map(|c| c.trim().to_ascii_lowercase())
            .as_deref(),
        Some("hevc") | Some("h265")
    );
    let (transport_label, target_fps, target_bitrate, max_w_cap, max_h_cap) =
        select_transport_profile(transport_kind, is_hevc);

    let req_w = (req.width.clamp(640, max_w_cap) / 2) * 2;
    let req_h = (req.height.clamp(480, max_h_cap) / 2) * 2;
    let outcome = client_handshake_for_target(
        &mut tcp,
        &my_identity,
        Some(&target_id),
        resolved_pubkey.as_deref(),
        req.password.clone(),
        req.request_trust,
        req_w,
        req_h,
        target_fps,
        target_bitrate,
        req.codec.as_deref(),
        hooks,
    )
    .await?;

    let display_label = resolved_name
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| outcome.host_device_name.clone());

    let abort = run_authenticated_h264_stream(
        session_id,
        tcp,
        outcome.session_key,
        outcome.width,
        outcome.height,
        frame_tx,
        input_rx,
        exit_tx,
        hooks,
        None::<()>,
    )
    .await?;

    let rtt_ms = chosen_rtt.as_millis().max(1);
    Ok((
        display_label,
        format!(
            "{transport_label} · {rtt_ms} ms · {}",
            format_device_id(&outcome.host_device_id)
        ),
        outcome.width,
        outcome.height,
        abort,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use tokio::net::TcpListener;

    #[test]
    fn partitions_rfc1918_and_tailscale_candidates() {
        let addrs = vec![
            "192.168.31.117:21118".to_string(),
            "100.90.247.34:21118".to_string(),
            "10.0.0.5:21118".to_string(),
            "  ".to_string(),
            "100.127.0.1:21118".to_string(),
        ];
        let (lan, ts) = partition_direct_candidates(&addrs);
        assert_eq!(lan, vec!["192.168.31.117:21118", "10.0.0.5:21118"]);
        assert_eq!(ts, vec!["100.90.247.34:21118", "100.127.0.1:21118"]);
    }

    #[test]
    fn rtt_policy_beats_tailscale_derp_with_faster_private_relay() {
        assert!(should_prefer_relay(
            Duration::from_millis(296),
            Duration::from_millis(120)
        ));
        assert!(!should_prefer_relay(
            Duration::from_millis(220),
            Duration::from_millis(260)
        ));
        assert!(!should_prefer_relay(
            Duration::from_millis(125),
            Duration::from_millis(115)
        ));
        assert!(should_prefer_relay(
            Duration::from_millis(125),
            Duration::from_millis(80)
        ));
    }

    #[test]
    fn transport_profiles_unlock_retina_and_hevc_budgets() {
        let (lbl_lan, fps_lan, br_lan, w_lan, h_lan) =
            select_transport_profile(SelectedTransport::LanDirect, true);
        assert_eq!(
            (lbl_lan, fps_lan, br_lan, w_lan, h_lan),
            ("局域网直连", 60, 12_000_000, 2560, 1600)
        );

        let (lbl_rel_hevc, fps_rel_hevc, br_rel_hevc, w_rel, h_rel) =
            select_transport_profile(SelectedTransport::PublicRelay, true);
        assert_eq!(
            (lbl_rel_hevc, fps_rel_hevc, br_rel_hevc, w_rel, h_rel),
            ("公网中继", 60, 4_500_000, 1920, 1200)
        );

        let (_, fps_rel_h264, br_rel_h264, _, _) =
            select_transport_profile(SelectedTransport::PublicRelay, false);
        assert_eq!((fps_rel_h264, br_rel_h264), (45, 3_000_000));
    }

    fn make_peer(device_id: &str, name: &str, addrs: Vec<&str>) -> DiscoveredPeer {
        DiscoveredPeer {
            device_id: device_id.into(),
            device_name: name.into(),
            pubkey_b64: format!("pub-{device_id}"),
            fingerprint: "0011223344556677".into(),
            os: "macOS".into(),
            arch: "aarch64".into(),
            lan_addrs: addrs.into_iter().map(str::to_string).collect(),
            via_lan: true,
            via_tailscale: false,
            via_relay: false,
            has_password: false,
            allow_approval: true,
            is_trusted: false,
            same_account: false,
            account_tag: None,
            last_seen_ms: Utc::now().timestamp_millis(),
        }
    }

    #[tokio::test]
    async fn resolve_target_candidates_uses_cache_and_cancels_slow_probes_on_fast_hit() {
        // 1. Hot LanPeerCache hit returns immediately without running any slow probes
        let cache = LanPeerCache::default();
        cache.upsert(make_peer(
            "123456789",
            "Cached Mac",
            vec!["192.168.1.20:21118"],
        ));
        let slow_ran = Arc::new(AtomicBool::new(false));
        let slow_flag = Arc::clone(&slow_ran);
        let start = Instant::now();
        let (addrs, name, pubkey) = resolve_target_candidates_parallel(
            &cache,
            "123456789",
            None,
            async move {
                slow_flag.store(true, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_secs(5)).await;
                Vec::new()
            },
            async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                Vec::new()
            },
            Some(async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                Vec::new()
            }),
        )
        .await;
        assert_eq!(addrs, vec!["192.168.1.20:21118"]);
        assert_eq!(name.as_deref(), Some("Cached Mac"));
        assert_eq!(pubkey.as_deref(), Some("pub-123456789"));
        assert!(!slow_ran.load(Ordering::SeqCst));
        assert!(start.elapsed() < Duration::from_millis(50));

        // 2. Cold cache: fast LAN hit cancels slow Tailscale & Relay probes immediately
        let empty_cache = LanPeerCache::default();
        let start2 = Instant::now();
        let (addrs2, name2, _) = resolve_target_candidates_parallel(
            &empty_cache,
            "987654321",
            None,
            async {
                tokio::time::sleep(Duration::from_millis(5)).await;
                vec![make_peer(
                    "987654321",
                    "Fast LAN Mac",
                    vec!["192.168.1.50:21118"],
                )]
            },
            async {
                tokio::time::sleep(Duration::from_secs(2)).await;
                Vec::new()
            },
            Some(async {
                tokio::time::sleep(Duration::from_secs(2)).await;
                Vec::new()
            }),
        )
        .await;
        assert_eq!(addrs2, vec!["192.168.1.50:21118"]);
        assert_eq!(name2.as_deref(), Some("Fast LAN Mac"));
        assert!(start2.elapsed() < Duration::from_millis(150));

        // 3. Cold cache: parallel relay hit does not wait for slow 600ms Tailscale probe
        let start3 = Instant::now();
        let (addrs3, name3, _) = resolve_target_candidates_parallel(
            &empty_cache,
            "555666777",
            None,
            async {
                tokio::time::sleep(Duration::from_millis(400)).await;
                Vec::new()
            },
            async {
                tokio::time::sleep(Duration::from_secs(2)).await;
                Vec::new()
            },
            Some(async {
                tokio::time::sleep(Duration::from_millis(15)).await;
                vec![make_peer(
                    "555666777",
                    "Relay Mac",
                    vec!["100.90.1.9:21118", "192.168.8.8:21118"],
                )]
            }),
        )
        .await;
        assert_eq!(addrs3, vec!["192.168.8.8:21118", "100.90.1.9:21118"]);
        assert_eq!(name3.as_deref(), Some("Relay Mac"));
        assert!(start3.elapsed() < Duration::from_millis(180));
    }

    #[tokio::test]
    async fn happy_eyeballs_starts_relay_after_40ms_headstart_and_cancels_loser() {
        // 1. Fast local LAN listener wins within 40ms head-start without invoking relay at all
        let lan_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let lan_addr = lan_listener.local_addr().unwrap().to_string();
        let lan_accept = tokio::spawn(async move {
            let _ = lan_listener.accept().await;
        });
        let relay_invoked = Arc::new(AtomicBool::new(false));
        let relay_flag = Arc::clone(&relay_invoked);
        let (_s, kind, _) = connect_best_peer_transport_with_opener(
            &[lan_addr],
            true,
            move || async move {
                relay_flag.store(true, Ordering::SeqCst);
                Err(BastionError::Desktop("relay should not be called".into()))
            },
            "111222333",
            &ConnectHooks::default(),
        )
        .await
        .unwrap();
        assert_eq!(kind, SelectedTransport::LanDirect);
        assert!(!relay_invoked.load(Ordering::SeqCst));
        let _ = lan_accept.await;

        // 2. Unreachable RFC1918 (TEST-NET blackhole / refused port) falls over to relay far faster than 250ms
        let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_listener.local_addr().unwrap();
        let relay_accept = tokio::spawn(async move {
            let _ = relay_listener.accept().await;
        });

        // Use a non-routable TEST-NET-2 IP (198.51.100.1) to simulate a blackhole remote LAN IP
        let start = Instant::now();
        let (_s2, kind2, _) = connect_best_peer_transport_with_opener(
            &["198.51.100.1:21118".to_string()],
            true,
            move || async move {
                let stream = TcpStream::connect(relay_addr).await?;
                Ok((stream, Duration::from_millis(15)))
            },
            "111222333",
            &ConnectHooks::default(),
        )
        .await
        .unwrap();
        let elapsed = start.elapsed();
        assert_eq!(kind2, SelectedTransport::PublicRelay);
        assert!(
            elapsed < Duration::from_millis(180),
            "Happy Eyeballs must beat 250ms serial LAN stall, took {:?}",
            elapsed
        );
        let _ = relay_accept.await;
    }
}
