use super::{
    encode_ws_url_frame, DesktopFrameSender, FRAME_TYPE_CLIPBOARD, FRAME_TYPE_H264_CHUNK,
    FRAME_TYPE_H264_CONFIG, FRAME_TYPE_HEVC_CONFIG, FRAME_TYPE_RESIZE, FRAME_TYPE_STATUS,
    FRAME_TYPE_WS_URL,
};
use crate::{BastionError, Result};
use base64::Engine as _;
use ring::digest::{digest, SHA1_FOR_LEGACY_USE_ONLY};
use ring::rand::{SecureRandom as _, SystemRandom};
use std::collections::{HashMap, VecDeque};
use std::io::IoSlice;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch, Notify};

/// Inbound binary E2E ACK frame tag sent by the frontend Web Worker over the loopback WebSocket:
/// `[0xAC, u64_le ts_us]` (9 bytes) or `[0xAC, u32_le frame_id]` (5 bytes).
pub const WS_CLIENT_ACK_TAG: u8 = 0xAC;
/// Inbound binary visibility/pause control frame sent by the frontend over the loopback WebSocket:
/// `[0xAD, 1]` pauses media/pixel delivery while hidden; `[0xAD, 0]` resumes and triggers keyframe recovery.
pub const WS_CLIENT_PAUSE_TAG: u8 = 0xAD;

const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_HTTP_HEADER_BYTES: usize = 8 * 1024;
const MAX_WS_INBOUND_PAYLOAD: usize = 64 * 1024;
const MAX_WS_VIDEO_QUEUE_FRAMES: usize = 48;
const MAX_WS_PIXEL_QUEUE_FRAMES: usize = 192;
const MAX_WS_QUEUE_BYTES: usize = 16 * 1024 * 1024;

/// Receiver side of post-decode E2E ACKs coming from the authenticated loopback WebSocket client.
pub struct WsAckBridge {
    pub ack_rx: mpsc::UnboundedReceiver<u64>,
    pub ws_connected: Arc<AtomicBool>,
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

static ACK_CHANNELS: OnceLock<StdMutex<HashMap<String, WsAckBridge>>> = OnceLock::new();

fn ack_channel_map() -> &'static StdMutex<HashMap<String, WsAckBridge>> {
    ACK_CHANNELS.get_or_init(|| StdMutex::new(HashMap::new()))
}

pub(crate) fn register_ack_channel(session_id: &str, bridge: WsAckBridge) {
    if let Ok(mut map) = ack_channel_map().lock() {
        map.insert(session_id.to_string(), bridge);
    }
}

pub(crate) fn take_ack_channel(session_id: &str) -> Option<WsAckBridge> {
    ack_channel_map()
        .lock()
        .ok()
        .and_then(|mut map| map.remove(session_id))
}

pub(crate) fn remove_ack_channel(session_id: &str) {
    if let Ok(mut map) = ack_channel_map().lock() {
        map.remove(session_id);
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn is_control_or_config_frame(frame: &[u8]) -> bool {
    matches!(
        frame.first().copied(),
        Some(
            FRAME_TYPE_RESIZE
                | FRAME_TYPE_CLIPBOARD
                | FRAME_TYPE_STATUS
                | FRAME_TYPE_H264_CONFIG
                | FRAME_TYPE_HEVC_CONFIG
                | FRAME_TYPE_WS_URL
        )
    )
}

#[derive(Default)]
struct BridgeState {
    queue: VecDeque<Vec<u8>>,
    queued_bytes: usize,
    dropping_until_keyframe: bool,
    paused: bool,
    resize_updated_while_paused: bool,
    config_updated_while_paused: bool,
    latest_resize: Option<Vec<u8>>,
    latest_status: Option<Vec<u8>>,
    latest_video_config: Option<Vec<u8>>,
    closed: bool,
}

impl BridgeState {
    fn cache_latest_control(&mut self, frame: &[u8]) {
        match frame.first().copied() {
            Some(FRAME_TYPE_RESIZE) => {
                self.latest_resize = Some(frame.to_vec());
                if self.paused {
                    self.resize_updated_while_paused = true;
                }
            }
            Some(FRAME_TYPE_STATUS) => self.latest_status = Some(frame.to_vec()),
            Some(FRAME_TYPE_H264_CONFIG | FRAME_TYPE_HEVC_CONFIG) => {
                self.latest_video_config = Some(frame.to_vec());
                if self.paused {
                    self.config_updated_while_paused = true;
                }
            }
            _ => {}
        }
    }

    fn seed_on_ws_connect(&mut self) {
        self.queue.clear();
        self.queued_bytes = 0;
        self.dropping_until_keyframe = false;
        self.paused = false;
        self.resize_updated_while_paused = false;
        self.config_updated_while_paused = false;
        if let Some(f) = self.latest_resize.clone() {
            self.queued_bytes += f.len();
            self.queue.push_back(f);
        }
        if let Some(f) = self.latest_status.clone() {
            self.queued_bytes += f.len();
            self.queue.push_back(f);
        }
        if let Some(f) = self.latest_video_config.clone() {
            self.queued_bytes += f.len();
            self.queue.push_back(f);
        }
    }

    /// Toggles hidden-tab pause state. Returns `true` when transitioning from paused -> resumed
    /// so the bridge can immediately trigger keyframe / full-framebuffer recovery.
    fn set_paused(&mut self, paused: bool) -> bool {
        if self.closed {
            return false;
        }
        if paused {
            self.paused = true;
            self.dropping_until_keyframe = true;
            // Evict queued video chunks & pixel tiles while preserving control frames (clipboard/status)
            let mut retained = VecDeque::with_capacity(self.queue.len());
            let mut new_bytes = 0usize;
            for item in self.queue.drain(..) {
                if is_control_or_config_frame(&item) {
                    new_bytes += item.len();
                    retained.push_back(item);
                }
            }
            self.queue = retained;
            self.queued_bytes = new_bytes;
            return false;
        }

        let was_paused = self.paused;
        self.paused = false;
        if !was_paused {
            return false;
        }
        // Require a clean keyframe before forwarding delta video chunks again
        self.dropping_until_keyframe = true;
        if self.resize_updated_while_paused {
            self.resize_updated_while_paused = false;
            if let Some(f) = self.latest_resize.clone() {
                self.queued_bytes += f.len();
                self.queue.push_back(f);
            }
        }
        if self.config_updated_while_paused {
            self.config_updated_while_paused = false;
            if let Some(f) = self.latest_video_config.clone() {
                self.queued_bytes += f.len();
                self.queue.push_back(f);
            }
        }
        true
    }

    fn enqueue_ws_frame(&mut self, frame: Vec<u8>) {
        if self.closed {
            return;
        }
        let tag = frame.first().copied().unwrap_or(0);
        if self.paused {
            if matches!(tag, FRAME_TYPE_CLIPBOARD | FRAME_TYPE_STATUS) {
                self.queued_bytes += frame.len();
                self.queue.push_back(frame);
            } else if tag == FRAME_TYPE_H264_CHUNK {
                self.dropping_until_keyframe = true;
            }
            return;
        }
        if is_control_or_config_frame(&frame) {
            self.queued_bytes += frame.len();
            self.queue.push_back(frame);
            return;
        }

        if tag == FRAME_TYPE_H264_CHUNK {
            let is_key = frame.get(1).copied().unwrap_or(0) & 1 != 0;
            if is_key {
                self.dropping_until_keyframe = false;
                // Evict stale queued video chunks so the decoder jumps directly to the newest keyframe
                let mut retained = VecDeque::with_capacity(self.queue.len() + 1);
                let mut new_bytes = 0usize;
                for item in self.queue.drain(..) {
                    if item.first().copied() == Some(FRAME_TYPE_H264_CHUNK) {
                        continue;
                    }
                    new_bytes += item.len();
                    retained.push_back(item);
                }
                self.queue = retained;
                self.queued_bytes = new_bytes;
                self.queued_bytes += frame.len();
                self.queue.push_back(frame);
            } else {
                if self.dropping_until_keyframe {
                    return;
                }
                if self.queue.len() >= MAX_WS_VIDEO_QUEUE_FRAMES
                    || self.queued_bytes + frame.len() > MAX_WS_QUEUE_BYTES
                {
                    self.dropping_until_keyframe = true;
                    return;
                }
                self.queued_bytes += frame.len();
                self.queue.push_back(frame);
            }
            return;
        }

        // Pixel tiles (RGBA / CopyRect / JPEG): bound total queued frames/bytes while preserving control frames
        while self.queue.len() >= MAX_WS_PIXEL_QUEUE_FRAMES
            || self.queued_bytes + frame.len() > MAX_WS_QUEUE_BYTES
        {
            if let Some(idx) = self.queue.iter().position(|f| !is_control_or_config_frame(f)) {
                if let Some(evicted) = self.queue.remove(idx) {
                    self.queued_bytes = self.queued_bytes.saturating_sub(evicted.len());
                }
            } else {
                break;
            }
        }
        self.queued_bytes += frame.len();
        self.queue.push_back(frame);
    }

    fn pop_next(&mut self) -> Option<Vec<u8>> {
        let item = self.queue.pop_front()?;
        self.queued_bytes = self.queued_bytes.saturating_sub(item.len());
        Some(item)
    }
}

/// Authenticated loopback RFC 6455 WebSocket bridge for high-throughput desktop frame streaming.
///
/// Emits a single `FRAME_TYPE_WS_URL (0x0A)` frame via the fallback sender on session start.
/// Before a WS client connects (e.g. integration tests or Demo mode), frames continue flowing
/// through the fallback sender. Once the authenticated WS client completes handshake, 100% of
/// binary frame delivery switches to the loopback WebSocket (zero Tauri `Channel` IPC traffic),
/// and real post-decode E2E ACK frames (`0xAC`) flow back to `stream.rs`.
pub struct DesktopWsBridge {
    ws_url: String,
    url_announced: Arc<AtomicBool>,
    fallback_tx: DesktopFrameSender,
    state: Arc<StdMutex<BridgeState>>,
    notify: Arc<Notify>,
    shutdown_tx: watch::Sender<bool>,
    accept_abort: tokio::task::AbortHandle,
}

impl DesktopWsBridge {
    pub async fn start(
        fallback_tx: DesktopFrameSender,
        on_ws_connected: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Result<(Self, DesktopFrameSender, WsAckBridge)> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| BastionError::Desktop(format!("启动本地桌面 WebSocket 监听失败: {e}")))?;
        let port = listener
            .local_addr()
            .map_err(|e| BastionError::Desktop(format!("获取本地 WebSocket 端口失败: {e}")))?
            .port();

        let mut token_bytes = [0u8; 32];
        SystemRandom::new()
            .fill(&mut token_bytes)
            .map_err(|_| BastionError::Desktop("生成 WebSocket 会话令牌失败".into()))?;
        let token = hex_encode(&token_bytes);
        let ws_url = format!("ws://127.0.0.1:{port}/?token={token}");

        let state = Arc::new(StdMutex::new(BridgeState::default()));
        let notify = Arc::new(Notify::new());
        let ws_connected = Arc::new(AtomicBool::new(false));
        let url_announced = Arc::new(AtomicBool::new(false));
        let (ack_tx, ack_rx) = mpsc::unbounded_channel::<u64>();
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let accept_state = Arc::clone(&state);
        let accept_notify = Arc::clone(&notify);
        let accept_connected = Arc::clone(&ws_connected);
        let expected_token = Arc::new(token);

        let accept_task = tokio::spawn(async move {
            let active_gen = Arc::new(AtomicU64::new(0));
            let mut active_client_abort: Option<tokio::task::AbortHandle> = None;

            loop {
                let incoming = tokio::select! {
                    res = shutdown_rx.changed() => {
                        if res.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    acc = listener.accept() => acc,
                };

                let (mut stream, _peer_addr) = match incoming {
                    Ok(pair) => pair,
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        continue;
                    }
                };
                let _ = stream.set_nodelay(true);

                let hs_res = tokio::time::timeout(
                    Duration::from_secs(5),
                    perform_ws_handshake(&mut stream, &expected_token),
                )
                .await;
                let Ok(Ok(())) = hs_res else {
                    continue;
                };

                // Replace any previous WS connection cleanly
                if let Some(prev) = active_client_abort.take() {
                    prev.abort();
                }

                let my_gen = active_gen.fetch_add(1, Ordering::AcqRel) + 1;
                if let Ok(mut g) = accept_state.lock() {
                    if g.closed {
                        break;
                    }
                    g.seed_on_ws_connect();
                }
                accept_connected.store(true, Ordering::Release);
                accept_notify.notify_one();

                if let Some(ref cb) = on_ws_connected {
                    cb();
                }

                let c_state = Arc::clone(&accept_state);
                let c_notify = Arc::clone(&accept_notify);
                let c_connected = Arc::clone(&accept_connected);
                let c_gen_ref = Arc::clone(&active_gen);
                let c_ack_tx = ack_tx.clone();
                let c_on_resume = on_ws_connected.clone();
                let mut c_shutdown = shutdown_rx.clone();

                let client_task = tokio::spawn(async move {
                    run_ws_connection(
                        stream,
                        c_state,
                        c_notify,
                        c_ack_tx,
                        c_on_resume,
                        &mut c_shutdown,
                    )
                    .await;
                    if c_gen_ref.load(Ordering::Acquire) == my_gen {
                        c_connected.store(false, Ordering::Release);
                    }
                });
                active_client_abort = Some(client_task.abort_handle());
            }

            if let Some(prev) = active_client_abort.take() {
                prev.abort();
            }
            accept_connected.store(false, Ordering::Release);
        });

        let tx_state = Arc::clone(&state);
        let tx_notify = Arc::clone(&notify);
        let tx_connected = Arc::clone(&ws_connected);
        let tx_announced = Arc::clone(&url_announced);
        let tx_url = ws_url.clone();
        let tx_fallback = Arc::clone(&fallback_tx);

        let bridged_tx: DesktopFrameSender = Arc::new(move |frame: Vec<u8>| {
            if !tx_announced.swap(true, Ordering::AcqRel)
                && !(tx_fallback)(encode_ws_url_frame(&tx_url))
            {
                if let Ok(mut g) = tx_state.lock() {
                    g.closed = true;
                }
                return false;
            }

            let is_ws = tx_connected.load(Ordering::Acquire);
            if let Ok(mut g) = tx_state.lock() {
                if g.closed {
                    return false;
                }
                g.cache_latest_control(&frame);
                if is_ws {
                    g.enqueue_ws_frame(frame);
                    drop(g);
                    tx_notify.notify_one();
                    return true;
                }
            }

            // Fallback to Tauri Channel / test callback before WS client connects
            (tx_fallback)(frame)
        });

        let bridge = Self {
            ws_url,
            url_announced,
            fallback_tx,
            state,
            notify,
            shutdown_tx,
            accept_abort: accept_task.abort_handle(),
        };
        let ack_bridge = WsAckBridge {
            ack_rx,
            ws_connected,
        };
        Ok((bridge, bridged_tx, ack_bridge))
    }

    pub fn ws_url(&self) -> &str {
        &self.ws_url
    }

    /// Guarantees the `0x0A` WS bootstrap URL frame has been emitted at least once.
    pub fn ensure_url_announced(&self) {
        if !self.url_announced.swap(true, Ordering::AcqRel) {
            let _ = (self.fallback_tx)(encode_ws_url_frame(&self.ws_url));
        }
    }

    pub fn shutdown(&self) {
        if let Ok(mut g) = self.state.lock() {
            g.closed = true;
            g.queue.clear();
            g.queued_bytes = 0;
        }
        let _ = self.shutdown_tx.send(true);
        self.notify.notify_waiters();
        self.accept_abort.abort();
    }
}

impl Drop for DesktopWsBridge {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn extract_query_param<'a>(target: &'a str, name: &str) -> Option<&'a str> {
    let (_, query) = target.split_once('?')?;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == name {
                return Some(v);
            }
        }
    }
    None
}

fn compute_ws_accept(key: &str) -> String {
    let mut input = Vec::with_capacity(key.len() + WS_GUID.len());
    input.extend_from_slice(key.trim().as_bytes());
    input.extend_from_slice(WS_GUID);
    let sha1 = digest(&SHA1_FOR_LEGACY_USE_ONLY, &input);
    base64::engine::general_purpose::STANDARD.encode(sha1.as_ref())
}

async fn write_http_error(stream: &mut TcpStream, status: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.flush().await;
}

async fn perform_ws_handshake(stream: &mut TcpStream, expected_token: &str) -> Result<()> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 512];
    let header_end = loop {
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| BastionError::Desktop(format!("读取 WebSocket 握手失败: {e}")))?;
        if n == 0 {
            return Err(BastionError::Desktop("WebSocket 客户端提前关闭".into()));
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > MAX_HTTP_HEADER_BYTES {
            write_http_error(stream, "431 Request Header Fields Too Large").await;
            return Err(BastionError::Desktop("WebSocket 请求头过大".into()));
        }
    };

    let header_str = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| BastionError::Desktop("WebSocket 请求头编码无效".into()))?;
    let mut lines = header_str.split("\r\n");
    let Some(request_line) = lines.next() else {
        write_http_error(stream, "400 Bad Request").await;
        return Err(BastionError::Desktop("空 WebSocket 请求行".into()));
    };

    let mut req_parts = request_line.split_whitespace();
    let method = req_parts.next().unwrap_or("");
    let target = req_parts.next().unwrap_or("");
    let version = req_parts.next().unwrap_or("");
    if method != "GET" || !version.starts_with("HTTP/1.1") {
        write_http_error(stream, "400 Bad Request").await;
        return Err(BastionError::Desktop("无效 WebSocket HTTP 请求".into()));
    }

    let provided_token = extract_query_param(target, "token").unwrap_or("");
    let token_valid = ct_eq(provided_token.as_bytes(), expected_token.as_bytes());
    if !token_valid {
        write_http_error(stream, "403 Forbidden").await;
        return Err(BastionError::AuthFailed("WebSocket 令牌校验失败".into()));
    }

    let mut upgrade_ws = false;
    let mut conn_upgrade = false;
    let mut ws_key: Option<&str> = None;
    let mut ws_version_ok = true;

    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let name = k.trim();
            let val = v.trim();
            if name.eq_ignore_ascii_case("upgrade") {
                if val.eq_ignore_ascii_case("websocket") {
                    upgrade_ws = true;
                }
            } else if name.eq_ignore_ascii_case("connection") {
                if val
                    .split(',')
                    .any(|part| part.trim().eq_ignore_ascii_case("upgrade"))
                {
                    conn_upgrade = true;
                }
            } else if name.eq_ignore_ascii_case("sec-websocket-key") {
                if !val.is_empty() {
                    ws_key = Some(val);
                }
            } else if name.eq_ignore_ascii_case("sec-websocket-version") && val != "13" {
                ws_version_ok = false;
            }
        }
    }

    let Some(key) = ws_key else {
        write_http_error(stream, "400 Bad Request").await;
        return Err(BastionError::Desktop("缺少 Sec-WebSocket-Key".into()));
    };
    if !upgrade_ws || !conn_upgrade || !ws_version_ok {
        write_http_error(stream, "400 Bad Request").await;
        return Err(BastionError::Desktop("无效 WebSocket 升级头".into()));
    }

    let accept = compute_ws_accept(key);
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\
         \r\n"
    );
    stream
        .write_all(response.as_bytes())
        .await
        .map_err(|e| BastionError::Desktop(format!("发送 WebSocket 101 响应失败: {e}")))?;
    Ok(())
}

async fn write_ws_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    opcode: u8,
    payload: &[u8],
) -> std::io::Result<()> {
    let mut hdr = [0u8; 10];
    hdr[0] = 0x80 | (opcode & 0x0f);
    let hdr_len = if payload.len() <= 125 {
        hdr[1] = payload.len() as u8;
        2
    } else if payload.len() <= u16::MAX as usize {
        hdr[1] = 126;
        hdr[2..4].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        4
    } else {
        hdr[1] = 127;
        hdr[2..10].copy_from_slice(&(payload.len() as u64).to_be_bytes());
        10
    };

    // Coalesce header + payload in a single vectored syscall with zero extra allocation/copy
    let mut hdr_off = 0usize;
    let mut pay_off = 0usize;
    while hdr_off < hdr_len || pay_off < payload.len() {
        let mut slices = [IoSlice::new(&[]), IoSlice::new(&[])];
        let count = if hdr_off < hdr_len && pay_off < payload.len() {
            slices[0] = IoSlice::new(&hdr[hdr_off..hdr_len]);
            slices[1] = IoSlice::new(&payload[pay_off..]);
            2
        } else if hdr_off < hdr_len {
            slices[0] = IoSlice::new(&hdr[hdr_off..hdr_len]);
            1
        } else {
            slices[0] = IoSlice::new(&payload[pay_off..]);
            1
        };
        let n = writer.write_vectored(&slices[..count]).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "ws write_vectored returned 0",
            ));
        }
        let rem_hdr = hdr_len - hdr_off;
        if n >= rem_hdr {
            hdr_off = hdr_len;
            pay_off += n - rem_hdr;
        } else {
            hdr_off += n;
        }
    }
    Ok(())
}

enum WsInboundFrame {
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong,
    Close,
    Ignore,
}

async fn read_ws_client_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    frag_buf: &mut Vec<u8>,
    frag_active: &mut bool,
) -> std::io::Result<WsInboundFrame> {
    let mut head = [0u8; 2];
    reader.read_exact(&mut head).await?;
    let fin = (head[0] & 0x80) != 0;
    let opcode = head[0] & 0x0f;
    let masked = (head[1] & 0x80) != 0;
    if !masked {
        // RFC 6455 §5.1: client-to-server frames MUST be masked
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "unmasked client websocket frame",
        ));
    }

    let len7 = (head[1] & 0x7f) as u64;
    let payload_len = match len7 {
        0..=125 => len7,
        126 => {
            let mut ext = [0u8; 2];
            reader.read_exact(&mut ext).await?;
            u64::from(u16::from_be_bytes(ext))
        }
        127 => {
            let mut ext = [0u8; 8];
            reader.read_exact(&mut ext).await?;
            u64::from_be_bytes(ext)
        }
        _ => unreachable!(),
    };

    if payload_len > MAX_WS_INBOUND_PAYLOAD as u64 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "inbound websocket frame too large",
        ));
    }

    let mut mask = [0u8; 4];
    reader.read_exact(&mut mask).await?;

    let mut payload = vec![0u8; payload_len as usize];
    if !payload.is_empty() {
        reader.read_exact(&mut payload).await?;
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
    }

    match opcode {
        0x08 => Ok(WsInboundFrame::Close),
        0x09 => Ok(WsInboundFrame::Ping(payload)),
        0x0A => Ok(WsInboundFrame::Pong),
        0x02 => {
            if fin {
                frag_buf.clear();
                *frag_active = false;
                Ok(WsInboundFrame::Binary(payload))
            } else {
                frag_buf.clear();
                frag_buf.extend_from_slice(&payload);
                *frag_active = true;
                Ok(WsInboundFrame::Ignore)
            }
        }
        0x00 if *frag_active => {
            if frag_buf.len() + payload.len() > MAX_WS_INBOUND_PAYLOAD {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "fragmented websocket message too large",
                ));
            }
            frag_buf.extend_from_slice(&payload);
            if fin {
                *frag_active = false;
                let full = std::mem::take(frag_buf);
                Ok(WsInboundFrame::Binary(full))
            } else {
                Ok(WsInboundFrame::Ignore)
            }
        }
        _ => Ok(WsInboundFrame::Ignore),
    }
}

async fn run_ws_connection(
    stream: TcpStream,
    state: Arc<StdMutex<BridgeState>>,
    notify: Arc<Notify>,
    ack_tx: mpsc::UnboundedSender<u64>,
    on_resume: Option<Arc<dyn Fn() + Send + Sync>>,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
    let (mut reader, mut writer) = stream.into_split();
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<(u8, Vec<u8>)>(16);

    let w_state = Arc::clone(&state);
    let w_notify = Arc::clone(&notify);
    let mut w_shutdown = shutdown_rx.clone();
    let r_state = Arc::clone(&state);
    let r_notify = Arc::clone(&notify);

    let mut writer_task = tokio::spawn(async move {
        loop {
            // Drain any pending control frames (Pong / Close) first
            while let Ok((opcode, payload)) = ctrl_rx.try_recv() {
                if write_ws_frame(&mut writer, opcode, &payload).await.is_err() {
                    return;
                }
                if opcode == 0x08 {
                    return;
                }
            }

            // Drain all currently queued binary desktop frames
            let next_frame = w_state.lock().ok().and_then(|mut g| g.pop_next());
            if let Some(frame) = next_frame {
                if write_ws_frame(&mut writer, 0x02, &frame).await.is_err() {
                    return;
                }
                continue;
            }

            tokio::select! {
                biased;
                res = w_shutdown.changed() => {
                    if res.is_err() || *w_shutdown.borrow() {
                        let _ = write_ws_frame(&mut writer, 0x08, &[]).await;
                        return;
                    }
                }
                maybe_ctrl = ctrl_rx.recv() => {
                    match maybe_ctrl {
                        Some((opcode, payload)) => {
                            if write_ws_frame(&mut writer, opcode, &payload).await.is_err() || opcode == 0x08 {
                                return;
                            }
                        }
                        None => return,
                    }
                }
                _ = w_notify.notified() => {}
            }
        }
    });

    let mut reader_task = tokio::spawn(async move {
        let mut frag_buf = Vec::new();
        let mut frag_active = false;
        loop {
            match read_ws_client_frame(&mut reader, &mut frag_buf, &mut frag_active).await {
                Ok(WsInboundFrame::Binary(data)) => {
                    match data.first().copied() {
                        Some(WS_CLIENT_ACK_TAG) => {
                            if data.len() >= 9 {
                                let ts = u64::from_le_bytes([
                                    data[1], data[2], data[3], data[4], data[5], data[6], data[7],
                                    data[8],
                                ]);
                                let _ = ack_tx.send(ts);
                            } else if data.len() >= 5 {
                                let id = u32::from_le_bytes([data[1], data[2], data[3], data[4]]);
                                let _ = ack_tx.send(u64::from(id));
                            }
                        }
                        Some(WS_CLIENT_PAUSE_TAG) if data.len() >= 2 => {
                            let pause = data[1] != 0;
                            let resumed = r_state
                                .lock()
                                .ok()
                                .is_some_and(|mut g| g.set_paused(pause));
                            if resumed {
                                r_notify.notify_one();
                                if let Some(ref cb) = on_resume {
                                    cb();
                                }
                            }
                        }
                        _ => {}
                    }
                }
                Ok(WsInboundFrame::Ping(payload)) => {
                    let _ = ctrl_tx.try_send((0x0A, payload));
                }
                Ok(WsInboundFrame::Pong | WsInboundFrame::Ignore) => {}
                Ok(WsInboundFrame::Close) => {
                    let _ = ctrl_tx.try_send((0x08, Vec::new()));
                    break;
                }
                Err(_) => break,
            }
        }
    });

    tokio::select! {
        _ = &mut writer_task => {
            reader_task.abort();
        }
        _ = &mut reader_task => {
            writer_task.abort();
        }
        _ = shutdown_rx.changed() => {
            writer_task.abort();
            reader_task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desktop::{encode_h264_chunk_frame, encode_h264_config_frame, encode_resize_frame};

    async fn read_server_ws_frame(stream: &mut TcpStream) -> (u8, Vec<u8>) {
        let mut hdr = [0u8; 2];
        stream.read_exact(&mut hdr).await.unwrap();
        let opcode = hdr[0] & 0x0f;
        let masked = (hdr[1] & 0x80) != 0;
        assert!(!masked, "server frames must be unmasked");
        let len7 = hdr[1] & 0x7f;
        let len = match len7 {
            0..=125 => usize::from(len7),
            126 => {
                let mut b = [0u8; 2];
                stream.read_exact(&mut b).await.unwrap();
                usize::from(u16::from_be_bytes(b))
            }
            127 => {
                let mut b = [0u8; 8];
                stream.read_exact(&mut b).await.unwrap();
                u64::from_be_bytes(b) as usize
            }
            _ => unreachable!(),
        };
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).await.unwrap();
        (opcode, payload)
    }

    async fn write_masked_client_ws_frame(stream: &mut TcpStream, opcode: u8, payload: &[u8]) {
        let mask = [0x37u8, 0xfa, 0x21, 0x3d];
        let mut out = Vec::with_capacity(14 + payload.len());
        out.push(0x80 | (opcode & 0x0f));
        if payload.len() <= 125 {
            out.push(0x80 | (payload.len() as u8));
        } else if payload.len() <= u16::MAX as usize {
            out.push(0x80 | 126);
            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            out.push(0x80 | 127);
            out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        out.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            out.push(b ^ mask[i & 3]);
        }
        stream.write_all(&out).await.unwrap();
    }

    #[test]
    fn rfc6455_accept_key_matches_spec_vector() {
        // RFC 6455 §1.3 test vector
        assert_eq!(
            compute_ws_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[tokio::test]
    async fn ws_bridge_rejects_wrong_token_and_delivers_binary_frames_and_e2e_acks() {
        let (fb_tx, mut fb_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let fallback: DesktopFrameSender = Arc::new(move |b| fb_tx.send(b).is_ok());

        let connect_notified = Arc::new(AtomicBool::new(false));
        let connect_flag = Arc::clone(&connect_notified);
        let (bridge, sender, mut ack_bridge) = DesktopWsBridge::start(
            fallback,
            Some(Arc::new(move || {
                connect_flag.store(true, Ordering::SeqCst);
            })),
        )
        .await
        .unwrap();

        // First frame before WS connects announces 0x0A URL and forwards through fallback
        assert!((sender)(encode_resize_frame(1920, 1080)));
        assert!((sender)(encode_h264_config_frame(1920, 1080, &[1, 0x64, 0, 0x28])));

        let f0 = fb_rx.recv().await.unwrap();
        assert_eq!(f0[0], FRAME_TYPE_WS_URL);
        let ws_url = String::from_utf8(f0[1..].to_vec()).unwrap();
        assert!(ws_url.starts_with("ws://127.0.0.1:"));
        assert_eq!(ws_url, bridge.ws_url());

        let f1 = fb_rx.recv().await.unwrap();
        assert_eq!(f1[0], FRAME_TYPE_RESIZE);
        let f2 = fb_rx.recv().await.unwrap();
        assert_eq!(f2[0], FRAME_TYPE_H264_CONFIG);

        // Parse host:port and path?token=...
        let without_scheme = ws_url.strip_prefix("ws://").unwrap();
        let (addr, path_and_query) = without_scheme.split_once('/').unwrap();
        let path_and_query = format!("/{path_and_query}");

        // 1. Wrong token must be rejected with 403 Forbidden
        {
            let mut bad_sock = TcpStream::connect(addr).await.unwrap();
            let bad_req = "GET /?token=0000000000000000000000000000000000000000000000000000000000000000 HTTP/1.1\r\n\
                           Host: 127.0.0.1\r\n\
                           Upgrade: websocket\r\n\
                           Connection: Upgrade\r\n\
                           Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                           Sec-WebSocket-Version: 13\r\n\r\n";
            bad_sock.write_all(bad_req.as_bytes()).await.unwrap();
            let mut resp = vec![0u8; 256];
            let n = bad_sock.read(&mut resp).await.unwrap();
            let resp_str = String::from_utf8_lossy(&resp[..n]);
            assert!(resp_str.starts_with("HTTP/1.1 403"), "{resp_str}");
            assert!(!ack_bridge.ws_connected.load(Ordering::Acquire));
        }

        // 2. Valid RFC 6455 handshake switches 100% of frame traffic to WS
        let mut sock = TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "GET {path_and_query} HTTP/1.1\r\n\
             Host: {addr}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        sock.write_all(req.as_bytes()).await.unwrap();
        let mut resp_buf = Vec::new();
        let mut tmp = [0u8; 1];
        while !resp_buf.ends_with(b"\r\n\r\n") {
            sock.read_exact(&mut tmp).await.unwrap();
            resp_buf.push(tmp[0]);
        }
        let resp_str = String::from_utf8(resp_buf).unwrap();
        assert!(resp_str.starts_with("HTTP/1.1 101"), "{resp_str}");
        assert!(resp_str.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));

        // Seeded resize + config arrive over WS immediately
        let (op1, p1) = read_server_ws_frame(&mut sock).await;
        assert_eq!(op1, 0x02);
        assert_eq!(p1[0], FRAME_TYPE_RESIZE);
        let (op2, p2) = read_server_ws_frame(&mut sock).await;
        assert_eq!(op2, 0x02);
        assert_eq!(p2[0], FRAME_TYPE_H264_CONFIG);
        assert!(connect_notified.load(Ordering::SeqCst));
        assert!(ack_bridge.ws_connected.load(Ordering::Acquire));

        // Subsequent video chunk goes ONLY over WS (zero fallback channel traffic!)
        let chunk = encode_h264_chunk_frame(true, 987_654_321, &[0x00, 0x00, 0x00, 0x02, 0x65, 0x88]);
        assert!((sender)(chunk.clone()));
        assert!(
            fb_rx.try_recv().is_err(),
            "fallback Tauri Channel must receive zero frames once WS is connected"
        );
        let (op3, p3) = read_server_ws_frame(&mut sock).await;
        assert_eq!(op3, 0x02);
        assert_eq!(p3, chunk);

        // Client sends masked binary E2E ACK [0xAC, u64_le ts_us] -> received on ack_rx
        let mut ack_pkt = [0u8; 9];
        ack_pkt[0] = WS_CLIENT_ACK_TAG;
        ack_pkt[1..9].copy_from_slice(&987_654_321u64.to_le_bytes());
        write_masked_client_ws_frame(&mut sock, 0x02, &ack_pkt).await;

        let acked_ts = tokio::time::timeout(Duration::from_secs(2), ack_bridge.ack_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(acked_ts, 987_654_321);

        // Ping -> Pong roundtrip
        write_masked_client_ws_frame(&mut sock, 0x09, b"ping").await;
        let (op_pong, p_pong) = read_server_ws_frame(&mut sock).await;
        assert_eq!(op_pong, 0x0A);
        assert_eq!(p_pong, b"ping");

        bridge.shutdown();
    }

    #[test]
    fn bounded_queue_drops_stale_deltas_while_preserving_control_and_keyframes() {
        let mut st = BridgeState::default();
        st.enqueue_ws_frame(encode_resize_frame(1920, 1080));
        st.enqueue_ws_frame(encode_h264_config_frame(1920, 1080, &[1, 2, 3, 4]));
        for i in 0..100u64 {
            st.enqueue_ws_frame(encode_h264_chunk_frame(false, i, &[0xAA; 1024]));
        }
        assert!(st.dropping_until_keyframe);
        assert!(st.queue.len() <= MAX_WS_VIDEO_QUEUE_FRAMES);

        // New keyframe clears stale queued video chunks while preserving resize & config!
        st.enqueue_ws_frame(encode_h264_chunk_frame(true, 999, &[0x55; 2048]));
        assert!(!st.dropping_until_keyframe);
        assert_eq!(st.queue.len(), 3);
        assert_eq!(st.pop_next().unwrap()[0], FRAME_TYPE_RESIZE);
        assert_eq!(st.pop_next().unwrap()[0], FRAME_TYPE_H264_CONFIG);
        let kf = st.pop_next().unwrap();
        assert_eq!(kf[0], FRAME_TYPE_H264_CHUNK);
        assert_eq!(kf[1], 1);
    }

    #[test]
    fn bridge_state_pause_drops_media_caches_latest_config_and_recovers_on_keyframe() {
        use crate::desktop::{encode_clipboard_frame, encode_rgba_rect_frame};

        let mut st = BridgeState::default();
        st.enqueue_ws_frame(encode_h264_chunk_frame(false, 1, &[0x11; 64]));
        assert!(!st.set_paused(true));
        // Previously queued video chunk was evicted on pause
        assert!(st.queue.is_empty());

        // While paused: chunks & pixel tiles are dropped, config & resize are cached, clipboard still passes
        let new_resize = encode_resize_frame(2560, 1440);
        st.cache_latest_control(&new_resize);
        st.enqueue_ws_frame(new_resize);

        let new_cfg = encode_h264_config_frame(2560, 1440, &[1, 0x64, 0, 0x33]);
        st.cache_latest_control(&new_cfg);
        st.enqueue_ws_frame(new_cfg);

        st.enqueue_ws_frame(encode_h264_chunk_frame(true, 10, &[0x22; 128]));
        st.enqueue_ws_frame(encode_h264_chunk_frame(false, 11, &[0x33; 128]));
        st.enqueue_ws_frame(encode_rgba_rect_frame(0, 0, 2, 2, &[0xFF; 16]));
        st.enqueue_ws_frame(encode_clipboard_frame("copied-while-hidden"));

        // Only clipboard is queued during pause
        assert_eq!(st.queue.len(), 1);
        assert_eq!(st.pop_next().unwrap()[0], FRAME_TYPE_CLIPBOARD);

        // Resuming replays cached updated resize & config, and drops deltas until a fresh keyframe
        assert!(st.set_paused(false));
        assert!(!st.set_paused(false), "duplicate resume must be a no-op");
        assert!(st.dropping_until_keyframe);

        // Delta arriving right after resume must be dropped cleanly
        st.enqueue_ws_frame(encode_h264_chunk_frame(false, 12, &[0x44; 64]));
        // Recovery keyframe unlocks stream
        st.enqueue_ws_frame(encode_h264_chunk_frame(true, 13, &[0x55; 64]));
        assert!(!st.dropping_until_keyframe);

        let f1 = st.pop_next().unwrap();
        assert_eq!(f1[0], FRAME_TYPE_RESIZE);
        assert_eq!(u16::from_le_bytes([f1[1], f1[2]]), 2560);
        let f2 = st.pop_next().unwrap();
        assert_eq!(f2[0], FRAME_TYPE_H264_CONFIG);
        let f3 = st.pop_next().unwrap();
        assert_eq!(f3[0], FRAME_TYPE_H264_CHUNK);
        assert_eq!(f3[1], 1);
        assert_eq!(u64::from_le_bytes(f3[2..10].try_into().unwrap()), 13);
        assert!(st.pop_next().is_none());
    }

    #[tokio::test]
    async fn ws_bridge_pause_and_resume_frames_trigger_keyframe_recovery_callback() {
        use crate::desktop::encode_clipboard_frame;
        use std::sync::atomic::AtomicUsize;

        let (fb_tx, mut fb_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let fallback: DesktopFrameSender = Arc::new(move |b| fb_tx.send(b).is_ok());
        let refresh_count = Arc::new(AtomicUsize::new(0));
        let refresh_cb_count = Arc::clone(&refresh_count);

        let (bridge, sender, _ack_bridge) = DesktopWsBridge::start(
            fallback,
            Some(Arc::new(move || {
                refresh_cb_count.fetch_add(1, Ordering::SeqCst);
            })),
        )
        .await
        .unwrap();

        assert!((sender)(encode_resize_frame(1920, 1080)));
        let f0 = fb_rx.recv().await.unwrap();
        assert_eq!(f0[0], FRAME_TYPE_WS_URL);
        let ws_url = String::from_utf8(f0[1..].to_vec()).unwrap();
        let without_scheme = ws_url.strip_prefix("ws://").unwrap();
        let (addr, path_and_query) = without_scheme.split_once('/').unwrap();

        let mut sock = TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "GET /{path_and_query} HTTP/1.1\r\n\
             Host: {addr}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        sock.write_all(req.as_bytes()).await.unwrap();
        let mut resp_buf = Vec::new();
        let mut tmp = [0u8; 1];
        while !resp_buf.ends_with(b"\r\n\r\n") {
            sock.read_exact(&mut tmp).await.unwrap();
            resp_buf.push(tmp[0]);
        }

        // Consume initial seeded resize frame
        let (_op, p_init) = read_server_ws_frame(&mut sock).await;
        assert_eq!(p_init[0], FRAME_TYPE_RESIZE);
        assert_eq!(refresh_count.load(Ordering::SeqCst), 1);

        // Client hides tab -> sends [WS_CLIENT_PAUSE_TAG, 1]
        write_masked_client_ws_frame(&mut sock, 0x02, &[WS_CLIENT_PAUSE_TAG, 1]).await;
        // Wait briefly for server reader task to process pause frame
        tokio::time::sleep(Duration::from_millis(30)).await;

        // While paused: chunks drop, updated config is cached, clipboard still arrives
        assert!((sender)(encode_h264_chunk_frame(false, 100, &[0xAA; 128])));
        assert!((sender)(encode_h264_config_frame(2560, 1440, &[1, 0x64, 0, 0x33])));
        assert!((sender)(encode_clipboard_frame("tab-hidden-clip")));

        let (_op, p_clip) = tokio::time::timeout(Duration::from_secs(2), read_server_ws_frame(&mut sock))
            .await
            .unwrap();
        assert_eq!(p_clip[0], FRAME_TYPE_CLIPBOARD);
        assert_eq!(&p_clip[1..], b"tab-hidden-clip");

        // Client returns to tab -> sends [WS_CLIENT_PAUSE_TAG, 0]
        write_masked_client_ws_frame(&mut sock, 0x02, &[WS_CLIENT_PAUSE_TAG, 0]).await;

        // Updated config replayed immediately and keyframe recovery callback fires (count -> 2)
        let (_op, p_cfg) = tokio::time::timeout(Duration::from_secs(2), read_server_ws_frame(&mut sock))
            .await
            .unwrap();
        assert_eq!(p_cfg[0], FRAME_TYPE_H264_CONFIG);
        assert_eq!(u16::from_le_bytes([p_cfg[1], p_cfg[2]]), 2560);
        assert_eq!(refresh_count.load(Ordering::SeqCst), 2);

        // Pre-keyframe delta dropped, recovery keyframe delivered
        assert!((sender)(encode_h264_chunk_frame(false, 101, &[0xBB; 64])));
        assert!((sender)(encode_h264_chunk_frame(true, 102, &[0xCC; 64])));
        let (_op, p_kf) = tokio::time::timeout(Duration::from_secs(2), read_server_ws_frame(&mut sock))
            .await
            .unwrap();
        assert_eq!(p_kf[0], FRAME_TYPE_H264_CHUNK);
        assert_eq!(p_kf[1], 1);
        assert_eq!(u64::from_le_bytes(p_kf[2..10].try_into().unwrap()), 102);

        bridge.shutdown();
    }
}
