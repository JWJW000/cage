use super::discovery::{is_tailscale_endpoint, probe_lan_peers_once, probe_tailscale_peers};
use super::host::{resolve_relay_auth, DEFAULT_PEER_TCP_PORT};
use super::identity::{format_device_id, load_or_create_identity, normalize_device_id};
use super::protocol::client_handshake_for_target;
use super::relay::{relay_list_peers, relay_open_peer_stream_timed, RelayAuth};
use crate::desktop::stream::run_authenticated_h264_stream;
use crate::desktop::{DesktopFrameSender, DesktopInputEvent};
use crate::ssh::{ConnectHooks, TerminalExitEvent};
use crate::{BastionError, Result};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

const LAN_DIRECT_TIMEOUT: Duration = Duration::from_millis(250);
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

async fn connect_best_peer_transport(
    lan_candidates: &[String],
    relay_addr: Option<&str>,
    relay_auth: &RelayAuth,
    my_device_id: &str,
    target_id: &str,
    hooks: &ConnectHooks,
) -> Result<(TcpStream, SelectedTransport, Duration)> {
    let (rfc1918_addrs, tailscale_addrs) = partition_direct_candidates(lan_candidates);

    // Phase 1: True RFC1918 LAN direct first (250ms budget, 1-15ms in same LAN)
    if let Some((stream, endpoint, rtt)) =
        try_direct_connect_timed(&rfc1918_addrs, LAN_DIRECT_TIMEOUT).await
    {
        hooks.emit("handshake", Some(format!("局域网直连 {endpoint}")));
        return Ok((stream, SelectedTransport::LanDirect, rtt));
    }

    // Phase 2: Smart Tailscale vs Private Relay RTT selection
    match (!tailscale_addrs.is_empty(), relay_addr) {
        (true, Some(r_addr)) => {
            let ts_start = Instant::now();
            let ts_addrs_owned = tailscale_addrs.clone();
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
                    let (stream, relay_rtt) =
                        relay_open_peer_stream_timed(r_addr, relay_auth, my_device_id, target_id)
                            .await?;
                    hooks.emit("handshake", Some("公网中继加密握手".into()));
                    return Ok((stream, SelectedTransport::PublicRelay, relay_rtt));
                }
                Err(_) => {
                    // Tailscale RTT > 110ms (likely DERP); race private relay in parallel and pick lower RTT
                    hooks.emit("tcp_connecting", Some("优选低延迟通道".into()));
                }
            }

            let mut relay_fut = Box::pin(relay_open_peer_stream_timed(
                r_addr,
                relay_auth,
                my_device_id,
                target_id,
            ));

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
                            let kind = if ts_rtt <= TAILSCALE_DIRECT_RTT_THRESHOLD {
                                hooks.emit("handshake", Some(format!("Tailscale 直连 {ts_ep}")));
                                SelectedTransport::TailscaleDirect
                            } else {
                                hooks.emit("handshake", Some(format!("Tailscale 中继 {ts_ep}")));
                                SelectedTransport::TailscaleHighRtt
                            };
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
                                        let kind = if ts_rtt <= TAILSCALE_DIRECT_RTT_THRESHOLD {
                                            hooks.emit("handshake", Some(format!("Tailscale 直连 {ts_ep}")));
                                            SelectedTransport::TailscaleDirect
                                        } else {
                                            hooks.emit("handshake", Some(format!("Tailscale 中继 {ts_ep}")));
                                            SelectedTransport::TailscaleHighRtt
                                        };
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
                                let kind = if ts_rtt <= TAILSCALE_DIRECT_RTT_THRESHOLD {
                                    hooks.emit("handshake", Some(format!("Tailscale 直连 {ts_ep}")));
                                    SelectedTransport::TailscaleDirect
                                } else {
                                    hooks.emit("handshake", Some(format!("Tailscale 中继 {ts_ep}")));
                                    SelectedTransport::TailscaleHighRtt
                                };
                                Ok((ts_stream, kind, ts_rtt))
                            } else {
                                Err(relay_err)
                            }
                        }
                    }
                }
            }
        }
        (true, None) => {
            if let Some((stream, endpoint, ts_rtt)) =
                try_direct_connect_timed(&tailscale_addrs, TAILSCALE_CONNECT_TIMEOUT).await
            {
                let kind = if ts_rtt <= TAILSCALE_DIRECT_RTT_THRESHOLD {
                    hooks.emit("handshake", Some(format!("Tailscale 直连 {endpoint}")));
                    SelectedTransport::TailscaleDirect
                } else {
                    hooks.emit("handshake", Some(format!("Tailscale 中继 {endpoint}")));
                    SelectedTransport::TailscaleHighRtt
                };
                Ok((stream, kind, ts_rtt))
            } else {
                Err(BastionError::Desktop(format!(
                    "未能在局域网或 Tailscale 连接到设备 {}：请确认对方已开启「允许远程控制」，或在设置中配置公网中继以跨网连接",
                    format_device_id(target_id)
                )))
            }
        }
        (false, Some(r_addr)) => {
            hooks.emit("tcp_connecting", Some("正在通过公网中继建立隧道".into()));
            let (stream, relay_rtt) =
                relay_open_peer_stream_timed(r_addr, relay_auth, my_device_id, target_id).await?;
            hooks.emit("handshake", Some("公网中继加密握手".into()));
            Ok((stream, SelectedTransport::PublicRelay, relay_rtt))
        }
        (false, None) => Err(BastionError::Desktop(format!(
            "未能在局域网或 Tailscale 连接到设备 {}：请确认对方已开启「允许远程控制」，或在设置中配置公网中继以跨网连接",
            format_device_id(target_id)
        ))),
    }
}

/// Connects to another Bastion device (LAN direct first, automatic private relay fallback),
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

    // If caller only typed a 9-digit Device ID, resolve direct endpoints via LAN UDP + Tailscale + Relay
    if lan_candidates.is_empty() {
        hooks.emit("tcp_connecting", Some("正在查找设备".into()));
        let my_id_probe = my_identity.device_id.clone();
        let lan_fut = tokio::task::spawn_blocking(move || {
            probe_lan_peers_once(&my_id_probe, Duration::from_millis(280))
        });
        let ts_fut = probe_tailscale_peers(
            &my_identity,
            DEFAULT_PEER_TCP_PORT,
            Duration::from_millis(600),
        );
        let (lan_res, ts_found) = tokio::join!(lan_fut, ts_fut);
        let lan_found = lan_res.unwrap_or_default();

        let matches_target = |p: &super::relay::DiscoveredPeer| -> bool {
            p.device_id == target_id
                && resolved_pubkey
                    .as_deref()
                    .filter(|k| !k.is_empty())
                    .is_none_or(|k| p.pubkey_b64 == k)
        };
        if let Some(p) = lan_found.into_iter().chain(ts_found).find(matches_target) {
            lan_candidates.extend(p.lan_addrs);
            if resolved_name.is_none() {
                resolved_name = Some(p.device_name);
            }
            if resolved_pubkey.is_none() {
                resolved_pubkey = Some(p.pubkey_b64);
            }
        } else if let Some(ref r_addr) = relay_addr {
            if let Ok(peers) = relay_list_peers(r_addr, &relay_auth, &my_identity.device_id).await
            {
                if let Some(p) = peers.into_iter().find(matches_target) {
                    lan_candidates.extend(p.lan_addrs);
                    if resolved_name.is_none() {
                        resolved_name = Some(p.device_name);
                    }
                    if resolved_pubkey.is_none() {
                        resolved_pubkey = Some(p.pubkey_b64);
                    }
                }
            }
        }
    }

    // 1. Smart transport selection: RFC1918 LAN -> direct Tailscale vs private relay RTT race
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
        req.codec.as_deref().map(|c| c.trim().to_ascii_lowercase()).as_deref(),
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
        // Tailscale DERP (~296ms) vs HK private relay (~120ms): relay wins
        assert!(should_prefer_relay(
            Duration::from_millis(296),
            Duration::from_millis(120)
        ));
        // Tailscale DERP (~220ms) vs slower relay (~260ms): Tailscale wins
        assert!(!should_prefer_relay(
            Duration::from_millis(220),
            Duration::from_millis(260)
        ));
        // Direct P2P Tailscale (~125ms) keeps 20ms preference over similar relay (~115ms)
        assert!(!should_prefer_relay(
            Duration::from_millis(125),
            Duration::from_millis(115)
        ));
        // Direct P2P Tailscale (~125ms) still yields if relay is substantially faster (~80ms)
        assert!(should_prefer_relay(
            Duration::from_millis(125),
            Duration::from_millis(80)
        ));
    }

    #[test]
    fn transport_profiles_unlock_retina_and_hevc_budgets() {
        let (lbl_lan, fps_lan, br_lan, w_lan, h_lan) =
            select_transport_profile(SelectedTransport::LanDirect, true);
        assert_eq!((lbl_lan, fps_lan, br_lan, w_lan, h_lan), ("局域网直连", 60, 12_000_000, 2560, 1600));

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
}
