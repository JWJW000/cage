pub mod certs;
pub mod keymap;
pub mod rdp;
pub mod stream;
pub mod transport;
pub mod vnc;
pub mod ws_bridge;

use crate::ssh::{ConnectHooks, ConnectedSshSession, HostKeyPolicy, SessionSummary, TerminalExitEvent};
use crate::{BastionError, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::{mpsc, RwLock};

/// Binary frame tags streamed directly from Rust to the frontend `<canvas>` via Tauri binary Channel.
pub const FRAME_TYPE_RESIZE: u8 = 0x01;
pub const FRAME_TYPE_RGBA_RECT: u8 = 0x02;
pub const FRAME_TYPE_COPY_RECT: u8 = 0x03;
pub const FRAME_TYPE_CLIPBOARD: u8 = 0x04;
pub const FRAME_TYPE_STATUS: u8 = 0x05;
pub const FRAME_TYPE_JPEG_RECT: u8 = 0x06;
pub const FRAME_TYPE_H264_CONFIG: u8 = 0x07;
pub const FRAME_TYPE_H264_CHUNK: u8 = 0x08;
pub const FRAME_TYPE_HEVC_CONFIG: u8 = 0x09;
pub const FRAME_TYPE_WS_URL: u8 = 0x0A;

pub fn encode_resize_frame(width: u16, height: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(5);
    out.push(FRAME_TYPE_RESIZE);
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    out
}

pub fn encode_rgba_rect_frame(x: u16, y: u16, width: u16, height: u16, rgba: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(9 + rgba.len());
    out.push(FRAME_TYPE_RGBA_RECT);
    out.extend_from_slice(&x.to_le_bytes());
    out.extend_from_slice(&y.to_le_bytes());
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(rgba);
    out
}

pub fn encode_copy_rect_frame(
    src_x: u16,
    src_y: u16,
    dst_x: u16,
    dst_y: u16,
    width: u16,
    height: u16,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(13);
    out.push(FRAME_TYPE_COPY_RECT);
    out.extend_from_slice(&src_x.to_le_bytes());
    out.extend_from_slice(&src_y.to_le_bytes());
    out.extend_from_slice(&dst_x.to_le_bytes());
    out.extend_from_slice(&dst_y.to_le_bytes());
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    out
}

pub fn encode_jpeg_rect_frame(x: u16, y: u16, width: u16, height: u16, jpeg: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(9 + jpeg.len());
    out.push(FRAME_TYPE_JPEG_RECT);
    out.extend_from_slice(&x.to_le_bytes());
    out.extend_from_slice(&y.to_le_bytes());
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(jpeg);
    out
}

pub fn encode_clipboard_frame(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(1 + bytes.len());
    out.push(FRAME_TYPE_CLIPBOARD);
    out.extend_from_slice(bytes);
    out
}

pub fn encode_status_frame(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(1 + bytes.len());
    out.push(FRAME_TYPE_STATUS);
    out.extend_from_slice(bytes);
    out
}

pub fn encode_h264_config_frame(width: u16, height: u16, avcc: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + avcc.len());
    out.push(FRAME_TYPE_H264_CONFIG);
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(avcc);
    out
}

pub fn encode_hevc_config_frame(width: u16, height: u16, hvcc: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + hvcc.len());
    out.push(FRAME_TYPE_HEVC_CONFIG);
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(hvcc);
    out
}

pub fn encode_h264_chunk_frame(is_keyframe: bool, ts_us: u64, avcc_data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + avcc_data.len());
    out.push(FRAME_TYPE_H264_CHUNK);
    out.push(u8::from(is_keyframe));
    out.extend_from_slice(&ts_us.to_le_bytes());
    out.extend_from_slice(avcc_data);
    out
}

pub fn encode_ws_url_frame(url: &str) -> Vec<u8> {
    let bytes = url.as_bytes();
    let mut out = Vec::with_capacity(1 + bytes.len());
    out.push(FRAME_TYPE_WS_URL);
    out.extend_from_slice(bytes);
    out
}

/// Callback that delivers encoded binary desktop frames to the UI layer.
/// Returning `false` signals that the receiver was dropped and the session should stop.
pub type DesktopFrameSender = Arc<dyn Fn(Vec<u8>) -> bool + Send + Sync>;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DesktopConnectRequest {
    pub host_id: Option<String>,
    pub name: Option<String>,
    /// "rdp" | "vnc"
    pub protocol: String,
    pub hostname: String,
    pub port: u16,
    pub username: String,
    pub domain: Option<String>,
    pub password: Option<String>,
    pub proxy_jump: Option<String>,
    /// Optional live SSH session ID to multiplex `direct-tcpip` over without re-authenticating.
    pub tunnel_session_id: Option<String>,
    pub width: u16,
    pub height: u16,
    /// Optional preferred video codec for `stream` protocol ("hevc" | "h264")
    pub codec: Option<String>,
    pub host_key_policy: HostKeyPolicy,
    pub known_hosts_path: Option<PathBuf>,
    pub known_rdp_certs_path: Option<PathBuf>,
    #[serde(default)]
    pub ssh_config_path: Option<PathBuf>,
}

impl Default for DesktopConnectRequest {
    fn default() -> Self {
        Self {
            host_id: None,
            name: None,
            protocol: "rdp".into(),
            hostname: String::new(),
            port: 3389,
            username: String::new(),
            domain: None,
            password: None,
            proxy_jump: None,
            tunnel_session_id: None,
            width: 1440,
            height: 900,
            codec: None,
            host_key_policy: HostKeyPolicy::Strict,
            known_hosts_path: None,
            known_rdp_certs_path: None,
            ssh_config_path: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DesktopInputEvent {
    MouseMove { x: u16, y: u16 },
    MouseButton { x: u16, y: u16, button: u8, pressed: bool },
    MouseWheel { x: u16, y: u16, delta_x: i16, delta_y: i16 },
    Key { code: String, key: String, pressed: bool },
    UnicodeText { text: String },
    ClipboardText { text: String },
    Resize { width: u16, height: u16 },
    SendCtrlAltDel,
    Refresh,
    Close,
}

pub struct ManagedDesktopEntry {
    pub summary: SessionSummary,
    input_tx: mpsc::UnboundedSender<DesktopInputEvent>,
    task_abort: tokio::task::AbortHandle,
    ws_bridge: Arc<ws_bridge::DesktopWsBridge>,
}

impl ManagedDesktopEntry {
    pub fn send_input(&self, ev: DesktopInputEvent) -> Result<()> {
        self.input_tx
            .send(ev)
            .map_err(|_| BastionError::Desktop("远程桌面会话已关闭".into()))
    }

    pub fn close(&self) {
        let _ = self.input_tx.send(DesktopInputEvent::Close);
        self.ws_bridge.shutdown();
        // Give the session loop a brief grace window to send protocol disconnect PDUs
        // and emit TerminalExitEvent before force-aborting a stuck socket.
        let abort = self.task_abort.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                abort.abort();
            });
        } else {
            abort.abort();
        }
    }
}

struct AckChannelCleanupGuard {
    session_id: String,
}

impl Drop for AckChannelCleanupGuard {
    fn drop(&mut self) {
        ws_bridge::remove_ack_channel(&self.session_id);
    }
}

/// Thread-safe registry of active built-in RDP, VNC, and Stream remote desktop sessions.
#[derive(Default)]
pub struct DesktopSessionRegistry {
    sessions: Arc<RwLock<HashMap<String, Arc<ManagedDesktopEntry>>>>,
}

impl DesktopSessionRegistry {
    pub fn new() -> Self {
        Self {
            sessions: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    fn spawn_exit_cleanup_monitor(
        &self,
        session_id: String,
        ws_bridge: Arc<ws_bridge::DesktopWsBridge>,
        mut inner_exit_rx: mpsc::UnboundedReceiver<TerminalExitEvent>,
        outer_exit_tx: mpsc::UnboundedSender<TerminalExitEvent>,
    ) {
        let sessions = Arc::clone(&self.sessions);
        tokio::spawn(async move {
            if let Some(ev) = inner_exit_rx.recv().await {
                sessions.write().await.remove(&session_id);
                ws_bridge.shutdown();
                let _ = outer_exit_tx.send(ev);
            } else {
                // Background task exited or aborted without sending TerminalExitEvent
                sessions.write().await.remove(&session_id);
                ws_bridge.shutdown();
            }
        });
    }

    pub async fn connect_with_hooks(
        &self,
        req: DesktopConnectRequest,
        frame_tx: DesktopFrameSender,
        exit_tx: mpsc::UnboundedSender<TerminalExitEvent>,
        hooks: ConnectHooks,
    ) -> Result<SessionSummary> {
        self.connect_with_hooks_and_tunnel(req, frame_tx, exit_tx, hooks, None)
            .await
    }

    pub async fn connect_with_hooks_and_tunnel(
        &self,
        mut req: DesktopConnectRequest,
        frame_tx: DesktopFrameSender,
        exit_tx: mpsc::UnboundedSender<TerminalExitEvent>,
        hooks: ConnectHooks,
        existing_tunnel: Option<Arc<ConnectedSshSession>>,
    ) -> Result<SessionSummary> {
        let proto = req.protocol.trim().to_ascii_lowercase();
        let proto = match proto.as_str() {
            "vnc" => "vnc",
            "rdp" => "rdp",
            "stream" => "stream",
            other => {
                return Err(BastionError::InvalidInput(format!(
                    "不支持的远程桌面协议: {other}"
                )));
            }
        };
        if req.port == 0 {
            req.port = match proto {
                "vnc" => 5900,
                "stream" => 22,
                _ => 3389,
            };
        }
        req.protocol = proto.to_string();

        // Clamp requested desktop size to safe even dimensions
        req.width = (req.width.clamp(640, 3840) / 2) * 2;
        req.height = (req.height.clamp(480, 2160) / 2) * 2;

        let session_id = format!("{proto}-{}", uuid::Uuid::new_v4().simple());

        // Resolve lazy Keychain password concurrently or on-demand before authenticating
        if req.password.as_deref().unwrap_or("").is_empty() {
            if let Some(ref resolver) = hooks.resolve_password {
                if let Some(pw) = (resolver)().await.filter(|s| !s.is_empty()) {
                    req.password = Some(pw);
                }
            }
        }

        let (input_tx, input_rx) = mpsc::unbounded_channel::<DesktopInputEvent>();
        let (inner_exit_tx, inner_exit_rx) = mpsc::unbounded_channel::<TerminalExitEvent>();

        let refresh_input_tx = input_tx.clone();
        let on_ws_connected: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            let _ = refresh_input_tx.send(DesktopInputEvent::Refresh);
        });
        let (ws_bridge, bridged_frame_tx, ack_bridge) =
            ws_bridge::DesktopWsBridge::start(frame_tx, Some(on_ws_connected)).await?;
        let ws_bridge = Arc::new(ws_bridge);
        ws_bridge::register_ack_channel(&session_id, ack_bridge);
        let _ack_guard = AckChannelCleanupGuard {
            session_id: session_id.clone(),
        };

        let (actual_w, actual_h, task_abort) = if proto == "stream" {
            stream::connect_and_spawn(
                session_id.clone(),
                &req,
                existing_tunnel,
                Arc::clone(&bridged_frame_tx),
                input_rx,
                inner_exit_tx,
                &hooks,
            )
            .await?
        } else if proto == "vnc" {
            vnc::connect_and_spawn(
                session_id.clone(),
                &req,
                existing_tunnel,
                Arc::clone(&bridged_frame_tx),
                input_rx,
                inner_exit_tx,
                &hooks,
            )
            .await?
        } else {
            rdp::connect_and_spawn(
                session_id.clone(),
                &req,
                existing_tunnel,
                Arc::clone(&bridged_frame_tx),
                input_rx,
                inner_exit_tx,
                &hooks,
            )
            .await?
        };
        ws_bridge.ensure_url_announced();

        let label = req
            .name
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                if req.username.trim().is_empty() {
                    format!("{}:{}", req.hostname, req.port)
                } else {
                    format!("{}@{}", req.username, req.hostname)
                }
            });

        let summary = SessionSummary {
            session_id: session_id.clone(),
            host_id: req.host_id.clone(),
            label,
            hostname: req.hostname.clone(),
            port: req.port,
            username: req.username.clone(),
            connected_at: Utc::now(),
            kind: proto.into(),
            desktop_width: Some(actual_w),
            desktop_height: Some(actual_h),
        };

        if let Some(hid) = req.host_id.clone() {
            tokio::task::spawn_blocking(move || crate::vault::touch_host_connected(&hid));
        }

        let entry = Arc::new(ManagedDesktopEntry {
            summary: summary.clone(),
            input_tx,
            task_abort,
            ws_bridge: Arc::clone(&ws_bridge),
        });
        self.sessions
            .write()
            .await
            .insert(session_id.clone(), entry);
        self.spawn_exit_cleanup_monitor(session_id, ws_bridge, inner_exit_rx, exit_tx);
        Ok(summary)
    }

    pub async fn connect_peer_with_hooks(
        &self,
        req: crate::peer::PeerConnectRequest,
        frame_tx: DesktopFrameSender,
        exit_tx: mpsc::UnboundedSender<TerminalExitEvent>,
        hooks: ConnectHooks,
    ) -> Result<SessionSummary> {
        let session_id = format!("stream-{}", uuid::Uuid::new_v4().simple());
        let (input_tx, input_rx) = mpsc::unbounded_channel::<DesktopInputEvent>();
        let (inner_exit_tx, inner_exit_rx) = mpsc::unbounded_channel::<TerminalExitEvent>();

        let refresh_input_tx = input_tx.clone();
        let on_ws_connected: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            let _ = refresh_input_tx.send(DesktopInputEvent::Refresh);
        });
        let (ws_bridge, bridged_frame_tx, ack_bridge) =
            ws_bridge::DesktopWsBridge::start(frame_tx, Some(on_ws_connected)).await?;
        let ws_bridge = Arc::new(ws_bridge);
        ws_bridge::register_ack_channel(&session_id, ack_bridge);
        let _ack_guard = AckChannelCleanupGuard {
            session_id: session_id.clone(),
        };

        let (label, transport_desc, actual_w, actual_h, task_abort) =
            crate::peer::connect_peer_and_spawn(
                session_id.clone(),
                &req,
                Arc::clone(&bridged_frame_tx),
                input_rx,
                inner_exit_tx,
                &hooks,
            )
            .await?;
        ws_bridge.ensure_url_announced();

        let summary = SessionSummary {
            session_id: session_id.clone(),
            host_id: Some(format!("peer:{}", req.target_device_id)),
            label,
            hostname: transport_desc,
            port: 0,
            username: String::new(),
            connected_at: Utc::now(),
            kind: "stream".into(),
            desktop_width: Some(actual_w),
            desktop_height: Some(actual_h),
        };

        let entry = Arc::new(ManagedDesktopEntry {
            summary: summary.clone(),
            input_tx,
            task_abort,
            ws_bridge: Arc::clone(&ws_bridge),
        });
        self.sessions
            .write()
            .await
            .insert(session_id.clone(), entry);
        self.spawn_exit_cleanup_monitor(session_id, ws_bridge, inner_exit_rx, exit_tx);
        Ok(summary)
    }

    pub async fn has(&self, session_id: &str) -> bool {
        self.sessions.read().await.contains_key(session_id)
    }

    pub async fn list(&self) -> Vec<SessionSummary> {
        self.sessions
            .read()
            .await
            .values()
            .map(|e| e.summary.clone())
            .collect()
    }

    pub async fn send_input(&self, session_id: &str, ev: DesktopInputEvent) -> Result<()> {
        let entry = self
            .sessions
            .read()
            .await
            .get(session_id)
            .cloned()
            .ok_or_else(|| BastionError::NotFound(format!("远程桌面会话不存在: {session_id}")))?;
        entry.send_input(ev)
    }

    pub async fn disconnect(&self, session_id: &str) -> Result<()> {
        if let Some(entry) = self.sessions.write().await.remove(session_id) {
            entry.close();
        }
        Ok(())
    }

    pub async fn disconnect_all(&self) {
        let entries: Vec<Arc<ManagedDesktopEntry>> =
            self.sessions.write().await.drain().map(|(_, v)| v).collect();
        for entry in entries {
            entry.close();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_frame_encoders_produce_expected_layouts() {
        let r = encode_resize_frame(1920, 1080);
        assert_eq!(r, vec![0x01, 0x80, 0x07, 0x38, 0x04]);

        let px = vec![255, 0, 128, 255];
        let rect = encode_rgba_rect_frame(10, 20, 1, 1, &px);
        assert_eq!(rect.len(), 13);
        assert_eq!(rect[0], FRAME_TYPE_RGBA_RECT);
        assert_eq!(u16::from_le_bytes([rect[1], rect[2]]), 10);
        assert_eq!(u16::from_le_bytes([rect[3], rect[4]]), 20);
        assert_eq!(&rect[9..], px.as_slice());

        let cp = encode_copy_rect_frame(1, 2, 3, 4, 50, 60);
        assert_eq!(cp.len(), 13);
        assert_eq!(cp[0], FRAME_TYPE_COPY_RECT);

        let ws = encode_ws_url_frame("ws://127.0.0.1:9999/?token=abc");
        assert_eq!(ws[0], FRAME_TYPE_WS_URL);
        assert_eq!(&ws[1..], b"ws://127.0.0.1:9999/?token=abc");
    }
}
