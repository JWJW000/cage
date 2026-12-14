use super::discovery::{is_tailscale_endpoint, probe_lan_peers_once, probe_tailscale_peers};
use super::host::DEFAULT_PEER_TCP_PORT;
use super::identity::{
    format_device_id, load_or_create_identity, normalize_device_id, RELAY_TOKEN_KEYCHAIN_ACCOUNT,
};
use super::protocol::client_handshake;
use super::relay::{relay_list_peers, relay_open_peer_stream};
use crate::desktop::stream::run_authenticated_h264_stream;
use crate::desktop::{DesktopFrameSender, DesktopInputEvent};
use crate::keychain;
use crate::ssh::{ConnectHooks, TerminalExitEvent};
use crate::{BastionError, Result};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::mpsc;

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

async fn try_direct_lan_connect(lan_addrs: &[String]) -> Option<(TcpStream, String)> {
    let mut set = tokio::task::JoinSet::new();
    for addr in lan_addrs {
        let trimmed = addr.trim();
        if trimmed.is_empty() {
            continue;
        }
        let target = trimmed.to_string();
        set.spawn(async move {
            let stream =
                tokio::time::timeout(Duration::from_millis(700), TcpStream::connect(&target))
                    .await
                    .ok()?
                    .ok()?;
            let _ = stream.set_nodelay(true);
            Some((stream, target))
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
    let relay_token = if relay_addr.is_some() {
        tokio::task::spawn_blocking(|| {
            keychain::get_host_password(RELAY_TOKEN_KEYCHAIN_ACCOUNT).unwrap_or_default()
        })
        .await
        .unwrap_or_default()
    } else {
        String::new()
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

        if let Some(p) = lan_found
            .into_iter()
            .chain(ts_found)
            .find(|p| p.device_id == target_id)
        {
            lan_candidates.extend(p.lan_addrs);
            if resolved_name.is_none() {
                resolved_name = Some(p.device_name);
            }
            if resolved_pubkey.is_none() {
                resolved_pubkey = Some(p.pubkey_b64);
            }
        } else if let Some(ref r_addr) = relay_addr {
            if let Ok(peers) = relay_list_peers(r_addr, &relay_token, &my_identity.device_id).await
            {
                if let Some(p) = peers.into_iter().find(|p| p.device_id == target_id) {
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

    // 1. Direct-first LAN / Tailscale TCP race
    let (mut tcp, transport_label, target_fps, target_bitrate, max_w_cap, max_h_cap) =
        if let Some((stream, endpoint)) = try_direct_lan_connect(&lan_candidates).await {
            if is_tailscale_endpoint(&endpoint) {
                hooks.emit("handshake", Some(format!("Tailscale 直连 {endpoint}")));
                (stream, "Tailscale 直连", 60u16, 8_000_000u32, 1920u16, 1200u16)
            } else {
                hooks.emit("handshake", Some(format!("局域网直连 {endpoint}")));
                (stream, "局域网直连", 60u16, 10_000_000u32, 1920u16, 1200u16)
            }
        } else if let Some(ref r_addr) = relay_addr {
            // 2. Seamless public relay fallback (zero-trust E2E encrypted, WAN-tuned BDP profile)
            hooks.emit("tcp_connecting", Some("正在通过公网中继建立隧道".into()));
            let stream = relay_open_peer_stream(
                r_addr,
                &relay_token,
                &my_identity.device_id,
                &target_id,
            )
            .await?;
            hooks.emit("handshake", Some("公网中继加密握手".into()));
            (stream, "公网中继", 45u16, 2_400_000u32, 1440u16, 900u16)
        } else {
            return Err(BastionError::Desktop(format!(
                "未能在局域网或 Tailscale 连接到设备 {}：请确认对方已开启「允许远程控制」，或在设置中配置公网中继以跨网连接",
                format_device_id(&target_id)
            )));
        };

    let req_w = (req.width.clamp(640, max_w_cap) / 2) * 2;
    let req_h = (req.height.clamp(480, max_h_cap) / 2) * 2;
    let outcome = client_handshake(
        &mut tcp,
        &my_identity,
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

    Ok((
        display_label,
        format!("{transport_label} · {}", format_device_id(&outcome.host_device_id)),
        outcome.width,
        outcome.height,
        abort,
    ))
}
