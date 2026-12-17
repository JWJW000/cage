use super::certs::{
    default_known_rdp_certs_path, trust_rdp_cert_at_scoped, verify_rdp_cert_at_scoped,
};
use super::keymap::dom_code_to_scancode;
use super::transport::connect_desktop_transport;
use super::{
    encode_clipboard_frame, encode_resize_frame, DesktopConnectRequest, DesktopFrameSender,
    DesktopInputEvent, FRAME_TYPE_RGBA_RECT,
};
use crate::known_hosts::HostKeyCheckResult;
use crate::ssh::{ConnectHooks, ConnectedSshSession, HostKeyPolicy, TerminalExitEvent};
use crate::{BastionError, Result};
use ironrdp::cliprdr::backend::CliprdrBackend;
use ironrdp::cliprdr::pdu::{
    ClipboardFormat, ClipboardFormatId, ClipboardGeneralCapabilityFlags, FileContentsRequest,
    FileContentsResponse, FormatDataRequest, FormatDataResponse, LockDataId,
    OwnedFormatDataResponse,
};
use ironrdp::cliprdr::CliprdrClient;
use ironrdp::connector::{
    self, BitmapConfig, ClientConnector, Credentials, DesktopSize, ServerName,
};
use ironrdp::core::{AsAny, WriteBuf};
use ironrdp::displaycontrol::client::DisplayControlClient;
use ironrdp::dvc::DrdynvcClient;
use ironrdp::graphics::image_processing::PixelFormat;
use ironrdp::input::{Database as InputDatabase, MouseButton, MousePosition, Operation, WheelRotations};
use ironrdp::pdu::gcc::KeyboardType;
use ironrdp::pdu::geometry::InclusiveRectangle;
use ironrdp::pdu::rdp::capability_sets::{client_codecs_capabilities, MajorPlatformType};
use ironrdp::pdu::rdp::client_info::{PerformanceFlags, TimezoneInfo};
use ironrdp::session::image::DecodedImage;
use ironrdp::session::{ActiveStage, ActiveStageOutput};
use ironrdp_tokio::{
    connect_begin, connect_finalize, mark_as_upgraded, single_sequence_step_read, FramedWrite as _,
    TokioFramed,
};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

const RDP_FRAME_PACING: Duration = Duration::from_millis(16);
const MAX_CLIPBOARD_BYTES: usize = 1024 * 1024;
const MAX_DIRTY_RECTS: usize = 16;
const DIRTY_MERGE_PAD: u16 = 8;
const DIRTY_MAX_WASTE_PIXELS: u64 = 4096;
const DEACTIVATE_ALL_TIMEOUT: Duration = Duration::from_secs(15);
const CLIPBOARD_PASTE_WAIT_TIMEOUT: Duration = Duration::from_millis(600);

/// Computes a DPR-aware MS-RDPBCGR `desktopScaleFactor` (100/125/150/200) from requested
/// desktop dimensions so HiDPI/Retina monitors render crisp Windows UI instead of tiny 100%.
pub(crate) fn compute_rdp_desktop_scale_factor(width: u16, height: u16) -> u32 {
    if width >= 3200 || height >= 1800 {
        200
    } else if width >= 2560 || height >= 1440 {
        150
    } else if width >= 2048 || height >= 1280 {
        125
    } else {
        100
    }
}

/// Tracks a pending WAN clipboard paste (`Ctrl+V`) waiting for remote `RequestFormatData`
/// completion so paste does not fire prematurely before `FormatList` + `FormatDataResponse`
/// settle over high-RTT WAN links (with a bounded 600ms fallback for delayed-rendering hosts).
#[derive(Debug, Default)]
struct PendingClipboardPaste {
    deadline: Option<tokio::time::Instant>,
}

impl PendingClipboardPaste {
    fn arm(&mut self, now: tokio::time::Instant) {
        self.deadline = Some(now + CLIPBOARD_PASTE_WAIT_TIMEOUT);
    }

    fn is_armed(&self) -> bool {
        self.deadline.is_some()
    }

    fn deadline(&self) -> Option<tokio::time::Instant> {
        self.deadline
    }

    fn on_format_data_served(&mut self) -> bool {
        self.deadline.take().is_some()
    }

    fn on_timeout(&mut self, now: tokio::time::Instant) -> bool {
        if let Some(dl) = self.deadline {
            if now >= dl {
                self.deadline = None;
                return true;
            }
        }
        false
    }

    fn clear(&mut self) {
        self.deadline = None;
    }
}

#[derive(Debug)]
enum CliprdrEvent {
    Ready,
    RequestFormatList,
    RemoteFormats(Vec<ClipboardFormatId>),
    RequestFormatData(ClipboardFormatId),
    RemoteText(String),
}

#[derive(Debug)]
struct BastionCliprdrBackend {
    tx: mpsc::UnboundedSender<CliprdrEvent>,
    pending_remote_format: Option<ClipboardFormatId>,
}

impl BastionCliprdrBackend {
    fn new(tx: mpsc::UnboundedSender<CliprdrEvent>) -> Self {
        Self {
            tx,
            pending_remote_format: None,
        }
    }
}

impl AsAny for BastionCliprdrBackend {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
        self
    }
}

impl CliprdrBackend for BastionCliprdrBackend {
    fn temporary_directory(&self) -> &str {
        ".bastion-clip"
    }

    fn client_capabilities(&self) -> ClipboardGeneralCapabilityFlags {
        ClipboardGeneralCapabilityFlags::empty()
    }

    fn on_ready(&mut self) {
        let _ = self.tx.send(CliprdrEvent::Ready);
    }

    fn on_request_format_list(&mut self) {
        let _ = self.tx.send(CliprdrEvent::RequestFormatList);
    }

    fn on_process_negotiated_capabilities(
        &mut self,
        _capabilities: ClipboardGeneralCapabilityFlags,
    ) {
    }

    fn on_remote_copy(&mut self, available_formats: &[ClipboardFormat]) {
        let ids: Vec<ClipboardFormatId> = available_formats.iter().map(|f| f.id).collect();
        if ids.contains(&ClipboardFormatId::CF_UNICODETEXT) {
            self.pending_remote_format = Some(ClipboardFormatId::CF_UNICODETEXT);
        } else if ids.contains(&ClipboardFormatId::CF_TEXT) {
            self.pending_remote_format = Some(ClipboardFormatId::CF_TEXT);
        } else {
            self.pending_remote_format = None;
        }
        let _ = self.tx.send(CliprdrEvent::RemoteFormats(ids));
    }

    fn on_format_data_request(&mut self, request: FormatDataRequest) {
        let _ = self.tx.send(CliprdrEvent::RequestFormatData(request.format));
    }

    fn on_format_data_response(&mut self, response: FormatDataResponse<'_>) {
        if response.is_error() {
            return;
        }
        let data = response.data();
        if data.is_empty() || data.len() > MAX_CLIPBOARD_BYTES {
            return;
        }
        let text = match self.pending_remote_format {
            Some(fmt) if fmt == ClipboardFormatId::CF_TEXT => decode_ansi_clipboard(data),
            _ => decode_utf16le_clipboard(data),
        };
        if !text.is_empty() {
            let _ = self.tx.send(CliprdrEvent::RemoteText(text));
        }
    }

    fn on_file_contents_request(&mut self, _request: FileContentsRequest) {}
    fn on_file_contents_response(&mut self, _response: FileContentsResponse<'_>) {}
    fn on_lock(&mut self, _data_id: LockDataId) {}
    fn on_unlock(&mut self, _data_id: LockDataId) {}
}

fn encode_utf16le_clipboard(text: &str) -> Vec<u8> {
    // Normalize bare LF to CRLF for native Windows Notepad/editor paste compatibility
    let normalized = text.replace("\r\n", "\n").replace('\n', "\r\n");
    let mut out = Vec::with_capacity((normalized.len() + 1) * 2);
    for unit in normalized.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn decode_utf16le_clipboard(bytes: &[u8]) -> String {
    let mut units = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        let u = u16::from_le_bytes(*chunk);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    String::from_utf16_lossy(&units).replace("\r\n", "\n")
}

fn decode_ansi_clipboard(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).replace("\r\n", "\n")
}

fn rect_area(r: &InclusiveRectangle) -> u64 {
    if r.right < r.left || r.bottom < r.top {
        return 0;
    }
    (u64::from(r.right - r.left) + 1) * (u64::from(r.bottom - r.top) + 1)
}

fn rect_union(a: &InclusiveRectangle, b: &InclusiveRectangle) -> InclusiveRectangle {
    InclusiveRectangle {
        left: a.left.min(b.left),
        top: a.top.min(b.top),
        right: a.right.max(b.right),
        bottom: a.bottom.max(b.bottom),
    }
}

fn rects_overlap_or_near(a: &InclusiveRectangle, b: &InclusiveRectangle, pad: u16) -> bool {
    a.left <= b.right.saturating_add(pad)
        && b.left <= a.right.saturating_add(pad)
        && a.top <= b.bottom.saturating_add(pad)
        && b.top <= a.bottom.saturating_add(pad)
}

fn rect_merge_waste(a: &InclusiveRectangle, b: &InclusiveRectangle) -> u64 {
    let u = rect_union(a, b);
    let union_area = rect_area(&u);
    let sum_area = rect_area(a) + rect_area(b);
    union_area.saturating_sub(sum_area)
}

/// Bounded collection of disjoint dirty rectangles.
/// Prevents opposite-corner updates (e.g. cursor + taskbar clock) from collapsing into a single
/// full-screen AABB (~13 MB uncompressed RGBA), merging only overlapping/low-waste rects.
#[derive(Debug, Default)]
struct DirtyRectTracker {
    rects: Vec<InclusiveRectangle>,
}

impl DirtyRectTracker {
    fn is_empty(&self) -> bool {
        self.rects.is_empty()
    }

    fn clear(&mut self) {
        self.rects.clear();
    }

    fn drain(&mut self) -> std::vec::Drain<'_, InclusiveRectangle> {
        self.rects.drain(..)
    }

    fn push(&mut self, mut next: InclusiveRectangle) {
        if next.right < next.left || next.bottom < next.top {
            return;
        }
        // Iteratively merge `next` with any overlapping, adjacent, or minimal-waste rect
        loop {
            let mut merged_idx = None;
            for (idx, existing) in self.rects.iter().enumerate() {
                if rects_overlap_or_near(existing, &next, DIRTY_MERGE_PAD)
                    || rect_merge_waste(existing, &next) <= DIRTY_MAX_WASTE_PIXELS
                {
                    merged_idx = Some(idx);
                    break;
                }
            }
            if let Some(idx) = merged_idx {
                let existing = self.rects.swap_remove(idx);
                next = rect_union(&existing, &next);
            } else {
                break;
            }
        }

        self.rects.push(next);

        // Enforce hard cap by merging only the minimum-waste pair
        while self.rects.len() > MAX_DIRTY_RECTS {
            let mut best_pair = (0usize, 1usize);
            let mut best_waste = u64::MAX;
            for i in 0..self.rects.len() {
                for j in (i + 1)..self.rects.len() {
                    let waste = rect_merge_waste(&self.rects[i], &self.rects[j]);
                    if waste < best_waste {
                        best_waste = waste;
                        best_pair = (i, j);
                    }
                }
            }
            let (i, j) = best_pair;
            let b = self.rects.swap_remove(j);
            self.rects[i] = rect_union(&self.rects[i], &b);
        }
    }
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn resolve_rdp_cert_scope(req: &DesktopConnectRequest, has_existing_tunnel: bool) -> Option<String> {
    if let Some(jump) = req.proxy_jump.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        return Some(format!("jump:{jump}"));
    }
    let host_trim = req.hostname.trim();
    let is_loopback = host_trim == "127.0.0.1"
        || host_trim == "::1"
        || host_trim.eq_ignore_ascii_case("localhost");
    if has_existing_tunnel || req.tunnel_session_id.is_some() || is_loopback {
        if let Some(hid) = req.host_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            return Some(format!("host:{hid}"));
        }
        if let Some(name) = req.name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            return Some(format!("tunnel:{name}"));
        }
        if let Some(tid) = req
            .tunnel_session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(format!("tunnel:{tid}"));
        }
    }
    None
}

static RUSTLS_PROVIDER_INIT: OnceLock<()> = OnceLock::new();

#[allow(deprecated)]
fn ensure_rustls_ring_provider() {
    RUSTLS_PROVIDER_INIT.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

fn extract_rgba_rect_frame(image: &DecodedImage, rect: &InclusiveRectangle) -> Option<Vec<u8>> {
    let img_w = image.width();
    let img_h = image.height();
    if img_w == 0 || img_h == 0 {
        return None;
    }
    let left = rect.left.min(img_w.saturating_sub(1));
    let top = rect.top.min(img_h.saturating_sub(1));
    let right = rect.right.min(img_w.saturating_sub(1));
    let bottom = rect.bottom.min(img_h.saturating_sub(1));
    if right < left || bottom < top {
        return None;
    }
    let w = right - left + 1;
    let h = bottom - top + 1;
    let bpp = image.bytes_per_pixel();
    let stride = image.stride();
    let data = image.data();
    let row_len = usize::from(w) * bpp;
    // Write the 9-byte FRAME_TYPE_RGBA_RECT header directly to eliminate a second full-frame copy
    let mut out = Vec::with_capacity(9 + row_len * usize::from(h));
    out.push(FRAME_TYPE_RGBA_RECT);
    out.extend_from_slice(&left.to_le_bytes());
    out.extend_from_slice(&top.to_le_bytes());
    out.extend_from_slice(&w.to_le_bytes());
    out.extend_from_slice(&h.to_le_bytes());
    for row in top..=bottom {
        let row_start = usize::from(row) * stride + usize::from(left) * bpp;
        let row_end = row_start + row_len;
        if row_end <= data.len() {
            out.extend_from_slice(&data[row_start..row_end]);
        }
    }
    Some(out)
}

fn build_rdp_config(req: &DesktopConnectRequest) -> connector::Config {
    let codecs = client_codecs_capabilities(&["remotefx"])
        .unwrap_or_else(|_| client_codecs_capabilities(&[]).expect("empty bitmap codecs"));
    connector::Config {
        credentials: Credentials::UsernamePassword {
            username: req.username.trim().to_string(),
            password: req.password.clone().unwrap_or_default(),
        },
        domain: req
            .domain
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        enable_tls: true,
        enable_credssp: true,
        keyboard_type: KeyboardType::IbmEnhanced,
        keyboard_subtype: 0,
        keyboard_functional_keys_count: 12,
        keyboard_layout: 0x0000_0409, // US English base layout
        ime_file_name: String::new(),
        dig_product_id: String::new(),
        desktop_size: DesktopSize {
            width: req.width,
            height: req.height,
        },
        desktop_scale_factor: compute_rdp_desktop_scale_factor(req.width, req.height),
        bitmap: Some(BitmapConfig {
            lossy_compression: true,
            color_depth: 32,
            codecs,
        }),
        client_build: 0,
        client_name: "Bastion".into(),
        client_dir: "C:\\Windows\\System32\\mstscax.dll".into(),
        platform: MajorPlatformType::MACINTOSH,
        hardware_id: None,
        request_data: None,
        autologon: !req.password.as_deref().unwrap_or("").is_empty(),
        enable_audio_playback: false,
        performance_flags: PerformanceFlags::DISABLE_WALLPAPER
            | PerformanceFlags::DISABLE_FULLWINDOWDRAG
            | PerformanceFlags::DISABLE_MENUANIMATIONS
            | PerformanceFlags::ENABLE_FONT_SMOOTHING,
        license_cache: None,
        timezone_info: TimezoneInfo::default(),
        enable_server_pointer: true,
        pointer_software_rendering: true,
    }
}

fn map_connector_error(err: connector::ConnectorError) -> BastionError {
    let msg = format!("{err:?}");
    let low = msg.to_ascii_lowercase();
    if low.contains("credssp")
        || low.contains("logon_failure")
        || low.contains("logonfailure")
        || low.contains("access_denied")
        || low.contains("invalid_credentials")
        || low.contains("wrong_password")
        || low.contains("authentication")
        || low.contains("status_logon_failure")
    {
        return BastionError::AuthFailed(format!("RDP 身份验证失败: {err}"));
    }
    BastionError::Desktop(format!("RDP 连接失败: {err}"))
}

pub async fn connect_and_spawn(
    session_id: String,
    req: &DesktopConnectRequest,
    existing_tunnel: Option<Arc<ConnectedSshSession>>,
    frame_tx: DesktopFrameSender,
    mut input_rx: mpsc::UnboundedReceiver<DesktopInputEvent>,
    exit_tx: mpsc::UnboundedSender<TerminalExitEvent>,
    hooks: &ConnectHooks,
) -> Result<(u16, u16, tokio::task::AbortHandle)> {
    ensure_rustls_ring_provider();

    let default_ssh_user = std::env::var("USER").unwrap_or_else(|_| "root".into());
    let has_existing_tunnel = existing_tunnel.is_some();
    let (stream, local_addr) = connect_desktop_transport(
        &req.hostname,
        req.port,
        req.proxy_jump.as_deref(),
        existing_tunnel,
        &default_ssh_user,
        req.host_key_policy,
        req.known_hosts_path.clone(),
        req.ssh_config_path.as_deref(),
        hooks,
    )
    .await?;

    hooks.emit("handshake", Some(format!("{}:{}", req.hostname, req.port)));

    let (clip_tx, mut clip_rx) = mpsc::unbounded_channel::<CliprdrEvent>();
    let config = build_rdp_config(req);
    let mut connector = ClientConnector::new(config, local_addr)
        .with_static_channel(
            DrdynvcClient::new()
                .with_dynamic_channel(DisplayControlClient::new(|_| Ok(Vec::new()))),
        )
        .with_static_channel(CliprdrClient::new(Box::new(BastionCliprdrBackend::new(
            clip_tx,
        ))));

    let mut framed = TokioFramed::new(stream);
    let should_upgrade = tokio::time::timeout(
        Duration::from_secs(15),
        connect_begin(&mut framed, &mut connector),
    )
    .await
    .map_err(|_| BastionError::Desktop("RDP 协议协商超时".into()))?
    .map_err(map_connector_error)?;

    let initial_stream = framed.into_inner_no_leftover();

    // Strict TOFU TLS certificate verification (matching Bastion's SSH known_hosts security model)
    let cert_error: Arc<StdMutex<Option<BastionError>>> = Arc::new(StdMutex::new(None));
    let cert_error_cb = Arc::clone(&cert_error);
    let certs_path = req
        .known_rdp_certs_path
        .clone()
        .or_else(default_known_rdp_certs_path);
    let host_for_cb = req.hostname.trim().to_string();
    let port_for_cb = req.port;
    let cert_scope = resolve_rdp_cert_scope(req, has_existing_tunnel);
    let policy = req.host_key_policy;

    let validation_cb: ironrdp_tls::CertificateValidationCallback = Arc::new(
        move |cert_der: &[u8], _endpoint: &str, _err_desc: &str| {
            let check = match certs_path.as_deref() {
                Some(p) => verify_rdp_cert_at_scoped(
                    p,
                    cert_scope.as_deref(),
                    &host_for_cb,
                    port_for_cb,
                    cert_der,
                ),
                None => Ok(HostKeyCheckResult::Unknown {
                    key_type: "TLS-X509".into(),
                    fingerprint: super::certs::cert_fingerprint_sha256(cert_der),
                }),
            };
            match check {
                Ok(HostKeyCheckResult::Verified { .. }) => true,
                Ok(HostKeyCheckResult::Mismatch {
                    key_type,
                    expected_fingerprint,
                    actual_fingerprint,
                }) => {
                    if let Ok(mut slot) = cert_error_cb.lock() {
                        *slot = Some(BastionError::HostKeyMismatch {
                            host: host_for_cb.clone(),
                            port: port_for_cb,
                            key_type,
                            expected_fingerprint,
                            actual_fingerprint,
                        });
                    }
                    false
                }
                Ok(HostKeyCheckResult::Unknown {
                    key_type,
                    fingerprint,
                }) => match policy {
                    HostKeyPolicy::AcceptOnce => true,
                    HostKeyPolicy::TrustAndSave => {
                        if let Some(ref p) = certs_path {
                            if let Err(err) = trust_rdp_cert_at_scoped(
                                p,
                                cert_scope.as_deref(),
                                &host_for_cb,
                                port_for_cb,
                                cert_der,
                            ) {
                                if let Ok(mut slot) = cert_error_cb.lock() {
                                    *slot = Some(err);
                                }
                                return false;
                            }
                        }
                        true
                    }
                    HostKeyPolicy::Strict => {
                        if let Ok(mut slot) = cert_error_cb.lock() {
                            *slot = Some(BastionError::HostKeyUnknown {
                                host: host_for_cb.clone(),
                                port: port_for_cb,
                                key_type,
                                fingerprint,
                            });
                        }
                        false
                    }
                },
                #[allow(unreachable_patterns)]
                Ok(other) => {
                    if let Ok(mut slot) = cert_error_cb.lock() {
                        *slot = Some(BastionError::SafetyBlocked(format!(
                            "校验 RDP 证书状态异常: {other:?}"
                        )));
                    }
                    false
                }
                Err(err) => {
                    if let Ok(mut slot) = cert_error_cb.lock() {
                        *slot = Some(err);
                    }
                    false
                }
            }
        },
    );

    let tls_res = tokio::time::timeout(
        Duration::from_secs(15),
        ironrdp_tls::upgrade_with_certificate_validation_callback_for_endpoint(
            initial_stream,
            req.hostname.trim(),
            &format!("{}:{}", req.hostname.trim(), req.port),
            validation_cb,
        ),
    )
    .await
    .map_err(|_| BastionError::Desktop("RDP TLS 握手超时".into()))?;

    let (upgraded_stream, tls_cert) = match tls_res {
        Ok(pair) => pair,
        Err(e) => {
            if let Ok(mut slot) = cert_error.lock() {
                if let Some(hk_err) = slot.take() {
                    return Err(hk_err);
                }
            }
            return Err(BastionError::Desktop(format!("RDP TLS 握手失败: {e}")));
        }
    };

    let server_public_key = ironrdp_tls::extract_tls_server_public_key(&tls_cert)
        .ok_or_else(|| BastionError::Desktop("无法提取远端 RDP 服务器公钥".into()))?
        .to_vec();

    let upgraded = mark_as_upgraded(should_upgrade, &mut connector);
    let tls_framed = TokioFramed::new(upgraded_stream);

    hooks.emit("authenticating", None);
    let server_name = ServerName::new(req.hostname.trim());
    // `ironrdp_async::connect_finalize` takes an optional `&mut dyn AsyncNetworkClient`
    // whose boxed future is `!Send`, even when `None`. Run it via `Handle::block_on`
    // directly inside `spawn_blocking` (NO `LocalSet`, which disallows `block_in_place`
    // and causes `sspi` CredSSP/NLA authentication to panic on Tokio) while preserving
    // cancellation when the caller task is aborted.
    let rt_handle = tokio::runtime::Handle::current();
    let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
    let finalize_res = tokio::task::spawn_blocking(move || {
        rt_handle.block_on(async move {
            let mut tls_framed = tls_framed;
            let res = tokio::select! {
                _ = cancel_rx => Err(BastionError::Desktop("已取消连接".into())),
                out = tokio::time::timeout(
                    Duration::from_secs(20),
                    connect_finalize(
                        upgraded,
                        &mut tls_framed,
                        connector,
                        server_name,
                        server_public_key,
                        None,
                        None,
                    ),
                ) => match out {
                    Ok(Ok(conn_result)) => Ok(conn_result),
                    Ok(Err(e)) => Err(map_connector_error(e)),
                    Err(_) => Err(BastionError::Desktop("RDP 认证超时".into())),
                }
            };
            (tls_framed, res)
        })
    })
    .await
    .map_err(|e| BastionError::Desktop(format!("RDP 认证线程异常: {e}")))?;

    let (mut tls_framed, conn_result_res) = finalize_res;
    let conn_result = conn_result_res?;

    hooks.emit("opening_shell", None);

    let desktop_w = conn_result.desktop_size.width;
    let desktop_h = conn_result.desktop_size.height;

    let task = tokio::spawn(async move {
        let mut image = DecodedImage::new(PixelFormat::RgbA32, desktop_w, desktop_h);
        let mut active_stage = ActiveStage::new(conn_result);
        let mut input_db = InputDatabase::new();
        let mut reason = "远程桌面连接已关闭".to_string();
        let mut cliprdr_ready = false;
        let mut local_clipboard = String::new();
        let mut pending_paste = PendingClipboardPaste::default();
        let mut pending_dirty = DirtyRectTracker::default();
        let mut last_frame_flush = Instant::now() - RDP_FRAME_PACING;
        let mut frame_ticker = tokio::time::interval(RDP_FRAME_PACING);
        frame_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        if !(frame_tx)(encode_resize_frame(desktop_w, desktop_h)) {
            return;
        }

        'session: loop {
            tokio::select! {
                biased;
                maybe_clip = clip_rx.recv() => {
                    if let Some(ev) = maybe_clip {
                        match ev {
                            CliprdrEvent::RequestFormatList => {
                                let formats = if local_clipboard.is_empty() {
                                    Vec::new()
                                } else {
                                    vec![ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT)]
                                };
                                if let Some(msgs) = active_stage
                                    .get_svc_processor::<CliprdrClient>()
                                    .and_then(|c| c.initiate_copy(&formats).ok())
                                {
                                    if let Ok(frame) = active_stage.process_svc_processor_messages(msgs) {
                                        if !frame.is_empty() && tls_framed.write_all(&frame).await.is_err() {
                                            reason = "发送 RDP 剪贴板初始化失败".into();
                                            break 'session;
                                        }
                                    }
                                }
                            }
                            CliprdrEvent::Ready => {
                                cliprdr_ready = true;
                            }
                            CliprdrEvent::RemoteFormats(ids) => {
                                let wanted = if ids.contains(&ClipboardFormatId::CF_UNICODETEXT) {
                                    Some(ClipboardFormatId::CF_UNICODETEXT)
                                } else if ids.contains(&ClipboardFormatId::CF_TEXT) {
                                    Some(ClipboardFormatId::CF_TEXT)
                                } else {
                                    None
                                };
                                if let Some(fmt) = wanted {
                                    if let Some(msgs) = active_stage
                                        .get_svc_processor::<CliprdrClient>()
                                        .and_then(|c| c.initiate_paste(fmt).ok())
                                    {
                                        if let Ok(frame) = active_stage.process_svc_processor_messages(msgs) {
                                            if !frame.is_empty() && tls_framed.write_all(&frame).await.is_err() {
                                                reason = "请求远端剪贴板失败".into();
                                                break 'session;
                                            }
                                        }
                                    }
                                }
                            }
                            CliprdrEvent::RequestFormatData(fmt) => {
                                let (resp, served_text) = if fmt == ClipboardFormatId::CF_UNICODETEXT && !local_clipboard.is_empty() {
                                    (
                                        OwnedFormatDataResponse::new_data(encode_utf16le_clipboard(&local_clipboard)),
                                        true,
                                    )
                                } else if fmt == ClipboardFormatId::CF_TEXT && !local_clipboard.is_empty() {
                                    let mut bytes = local_clipboard.replace("\r\n", "\n").replace('\n', "\r\n").into_bytes();
                                    bytes.push(0);
                                    (OwnedFormatDataResponse::new_data(bytes), true)
                                } else {
                                    (OwnedFormatDataResponse::new_error(), false)
                                };
                                if let Some(msgs) = active_stage
                                    .get_svc_processor::<CliprdrClient>()
                                    .and_then(|c| c.submit_format_data(resp).ok())
                                {
                                    if let Ok(frame) = active_stage.process_svc_processor_messages(msgs) {
                                        if !frame.is_empty() && tls_framed.write_all(&frame).await.is_err() {
                                            reason = "发送本地剪贴板数据失败".into();
                                            break 'session;
                                        }
                                    }
                                }
                                if served_text && pending_paste.on_format_data_served()
                                    && !send_rdp_ctrl_v(
                                        &mut input_db,
                                        &mut active_stage,
                                        &mut image,
                                        &mut tls_framed,
                                        &mut pending_dirty,
                                    )
                                    .await
                                {
                                    reason = "发送 RDP 粘贴快捷键失败".into();
                                    break 'session;
                                }
                            }
                            CliprdrEvent::RemoteText(text) => {
                                if !(frame_tx)(encode_clipboard_frame(&text)) {
                                    reason = "用户主动断开".into();
                                    break 'session;
                                }
                            }
                        }
                    }
                }
                maybe_in = input_rx.recv() => {
                    let Some(first_ev) = maybe_in else {
                        reason = "用户主动断开".into();
                        if let Ok(outs) = active_stage.graceful_shutdown() {
                            for out in outs {
                                if let ActiveStageOutput::ResponseFrame(frame) = out {
                                    let _ = tls_framed.write_all(&frame).await;
                                }
                            }
                        }
                        break 'session;
                    };
                    // Coalesce bursts of consecutive MouseMove events to the latest coordinate
                    let mut events = Vec::with_capacity(4);
                    if let DesktopInputEvent::MouseMove { mut x, mut y } = first_ev {
                        let mut trailing: Option<DesktopInputEvent> = None;
                        while let Ok(next_ev) = input_rx.try_recv() {
                            match next_ev {
                                DesktopInputEvent::MouseMove { x: nx, y: ny } => {
                                    x = nx;
                                    y = ny;
                                }
                                other => {
                                    trailing = Some(other);
                                    break;
                                }
                            }
                        }
                        events.push(DesktopInputEvent::MouseMove { x, y });
                        if let Some(other) = trailing {
                            events.push(other);
                        }
                    } else {
                        events.push(first_ev);
                    }

                    for ev in events {
                        match ev {
                            DesktopInputEvent::Close => {
                                reason = "用户主动断开".into();
                                if let Ok(outs) = active_stage.graceful_shutdown() {
                                    for out in outs {
                                        if let ActiveStageOutput::ResponseFrame(frame) = out {
                                            let _ = tls_framed.write_all(&frame).await;
                                        }
                                    }
                                }
                                break 'session;
                            }
                            DesktopInputEvent::Resize { width, height } => {
                                let clamped_w = (width.clamp(640, 3840) / 2) * 2;
                                let clamped_h = (height.clamp(480, 2160) / 2) * 2;
                                let scale = compute_rdp_desktop_scale_factor(clamped_w, clamped_h);
                                if let Some(Ok(frame)) = active_stage.encode_resize(
                                    u32::from(clamped_w),
                                    u32::from(clamped_h),
                                    Some(scale),
                                    None,
                                ) {
                                    if tls_framed.write_all(&frame).await.is_err() {
                                        reason = "写入 RDP 调整尺寸请求失败".into();
                                        break 'session;
                                    }
                                }
                            }
                            DesktopInputEvent::Refresh => {
                                pending_dirty.clear();
                                let full = InclusiveRectangle {
                                    left: 0,
                                    top: 0,
                                    right: image.width().saturating_sub(1),
                                    bottom: image.height().saturating_sub(1),
                                };
                                if let Some(frame) = extract_rgba_rect_frame(&image, &full) {
                                    if !(frame_tx)(frame) {
                                        reason = "用户主动断开".into();
                                        break 'session;
                                    }
                                    last_frame_flush = Instant::now();
                                }
                            }
                            DesktopInputEvent::ClipboardText { text } => {
                                let capped = truncate_utf8_bytes(&text, MAX_CLIPBOARD_BYTES).to_string();
                                if cliprdr_ready {
                                    local_clipboard = capped;
                                    let formats = vec![ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT)];
                                    if let Some(msgs) = active_stage
                                        .get_svc_processor::<CliprdrClient>()
                                        .and_then(|c| c.initiate_copy(&formats).ok())
                                    {
                                        if let Ok(frame) = active_stage.process_svc_processor_messages(msgs) {
                                            if !frame.is_empty() && tls_framed.write_all(&frame).await.is_err() {
                                                reason = "同步 RDP 剪贴板失败".into();
                                                break 'session;
                                            }
                                        }
                                    }
                                    // Wait for remote RequestFormatData completion (bounded ~600ms)
                                    // before firing Ctrl+V so WAN RTT > 10ms never pastes stale data.
                                    pending_paste.arm(tokio::time::Instant::now());
                                } else {
                                    // Fallback: type clipboard text as RDP Unicode events when CLIPRDR is inactive
                                    let mut ops = Vec::with_capacity(capped.chars().count().min(2048) * 2);
                                    for ch in capped.chars().take(2048) {
                                        ops.push(Operation::UnicodeKeyPressed(ch));
                                        ops.push(Operation::UnicodeKeyReleased(ch));
                                    }
                                    let fastpath = input_db.apply(ops);
                                    if let Ok(outputs) = active_stage.process_fastpath_input(&mut image, &fastpath) {
                                        if !handle_active_outputs(
                                            outputs,
                                            &mut tls_framed,
                                            &mut pending_dirty,
                                        )
                                        .await
                                        {
                                            break 'session;
                                        }
                                    }
                                }
                            }
                            other => {
                                let ops = translate_rdp_input(other);
                                if !ops.is_empty() {
                                    let fastpath = input_db.apply(ops);
                                    if let Ok(outputs) = active_stage.process_fastpath_input(&mut image, &fastpath) {
                                        if !handle_active_outputs(
                                            outputs,
                                            &mut tls_framed,
                                            &mut pending_dirty,
                                        )
                                        .await
                                        {
                                            break 'session;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                _ = async {
                    if let Some(dl) = pending_paste.deadline() {
                        tokio::time::sleep_until(dl).await;
                    }
                }, if pending_paste.is_armed() => {
                    if pending_paste.on_timeout(tokio::time::Instant::now())
                        && !send_rdp_ctrl_v(
                            &mut input_db,
                            &mut active_stage,
                            &mut image,
                            &mut tls_framed,
                            &mut pending_dirty,
                        )
                        .await
                    {
                        reason = "发送 RDP 粘贴快捷键失败".into();
                        break 'session;
                    }
                }
                _ = frame_ticker.tick(), if !pending_dirty.is_empty() => {
                    for rect in pending_dirty.drain() {
                        if let Some(frame) = extract_rgba_rect_frame(&image, &rect) {
                            if !(frame_tx)(frame) {
                                reason = "用户主动断开".into();
                                break 'session;
                            }
                        }
                    }
                    last_frame_flush = Instant::now();
                }
                pdu_res = tls_framed.read_pdu() => {
                    let (action, payload) = match pdu_res {
                        Ok(pair) => pair,
                        Err(e) => {
                            reason = format!("RDP 连接中断: {e}");
                            break 'session;
                        }
                    };
                    let outputs = match active_stage.process(&mut image, action, &payload) {
                        Ok(outs) => outs,
                        Err(e) => {
                            reason = format!("RDP 会话异常: {e}");
                            break 'session;
                        }
                    };
                    for out in outputs {
                        match out {
                            ActiveStageOutput::ResponseFrame(frame) => {
                                if !frame.is_empty() && tls_framed.write_all(&frame).await.is_err() {
                                    reason = "发送 RDP 响应失败".into();
                                    break 'session;
                                }
                            }
                            ActiveStageOutput::GraphicsUpdate(rect) => {
                                pending_dirty.push(rect);
                            }
                            ActiveStageOutput::Terminate(graceful) => {
                                reason = format!("远端断开连接 ({})", graceful.description());
                                break 'session;
                            }
                            ActiveStageOutput::DeactivateAll(mut cas) => {
                                pending_dirty.clear();
                                pending_paste.clear();
                                // Handle Windows / xrdp resolution change & reactivation sequence
                                // with a 15s hard deadline and cancellation support on `input_rx`.
                                let mut buf = WriteBuf::new();
                                let deadline = tokio::time::Instant::now() + DEACTIVATE_ALL_TIMEOUT;
                                loop {
                                    let step_res = tokio::select! {
                                        biased;
                                        _ = tokio::time::sleep_until(deadline) => {
                                            reason = "RDP 重协商超时".into();
                                            break 'session;
                                        }
                                        maybe_in = input_rx.recv() => {
                                            match maybe_in {
                                                None | Some(DesktopInputEvent::Close) => {
                                                    reason = "用户主动断开".into();
                                                    break 'session;
                                                }
                                                Some(_) => continue,
                                            }
                                        }
                                        res = single_sequence_step_read(
                                            &mut tls_framed,
                                            &mut *cas,
                                            &mut buf,
                                        ) => res,
                                    };
                                    let written = match step_res {
                                        Ok(w) => w,
                                        Err(e) => {
                                            reason = format!("RDP 重协商失败: {e}");
                                            break 'session;
                                        }
                                    };
                                    if written.size().is_some()
                                        && tls_framed.write_all(buf.filled()).await.is_err()
                                    {
                                        reason = "RDP 重协商写入失败".into();
                                        break 'session;
                                    }
                                    if let connector::connection_activation::ConnectionActivationState::Finalized {
                                        io_channel_id,
                                        user_channel_id,
                                        desktop_size,
                                        enable_server_pointer,
                                        pointer_software_rendering,
                                    } = cas.state
                                    {
                                        image = DecodedImage::new(
                                            PixelFormat::RgbA32,
                                            desktop_size.width,
                                            desktop_size.height,
                                        );
                                        active_stage.set_fastpath_processor(
                                            ironrdp::session::fast_path::ProcessorBuilder {
                                                io_channel_id,
                                                user_channel_id,
                                                enable_server_pointer,
                                                pointer_software_rendering,
                                            }
                                            .build(),
                                        );
                                        active_stage.set_enable_server_pointer(enable_server_pointer);
                                        if !(frame_tx)(encode_resize_frame(
                                            desktop_size.width,
                                            desktop_size.height,
                                        )) {
                                            reason = "用户主动断开".into();
                                            break 'session;
                                        }
                                        break;
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    // Zero-latency flush for first interactive update after idle
                    if !pending_dirty.is_empty() && last_frame_flush.elapsed() >= RDP_FRAME_PACING {
                        for rect in pending_dirty.drain() {
                            if let Some(frame) = extract_rgba_rect_frame(&image, &rect) {
                                if !(frame_tx)(frame) {
                                    reason = "用户主动断开".into();
                                    break 'session;
                                }
                            }
                        }
                        last_frame_flush = Instant::now();
                    }
                }
            }
        }

        let _ = exit_tx.send(TerminalExitEvent { session_id, reason });
    });

    Ok((desktop_w, desktop_h, task.abort_handle()))
}

async fn send_rdp_ctrl_v<S>(
    input_db: &mut InputDatabase,
    active_stage: &mut ActiveStage,
    image: &mut DecodedImage,
    framed: &mut TokioFramed<S>,
    pending_dirty: &mut DirtyRectTracker,
) -> bool
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Sync,
{
    if let (Some(ctrl), Some(v)) = (
        dom_code_to_scancode("ControlLeft"),
        dom_code_to_scancode("KeyV"),
    ) {
        let fastpath = input_db.apply(vec![
            Operation::KeyPressed(ctrl),
            Operation::KeyPressed(v),
            Operation::KeyReleased(v),
            Operation::KeyReleased(ctrl),
        ]);
        if let Ok(outputs) = active_stage.process_fastpath_input(image, &fastpath) {
            return handle_active_outputs(outputs, framed, pending_dirty).await;
        }
    }
    true
}

async fn handle_active_outputs<S>(
    outputs: Vec<ActiveStageOutput>,
    framed: &mut TokioFramed<S>,
    pending_dirty: &mut DirtyRectTracker,
) -> bool
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Sync,
{
    for out in outputs {
        match out {
            ActiveStageOutput::ResponseFrame(frame) => {
                if !frame.is_empty() && framed.write_all(&frame).await.is_err() {
                    return false;
                }
            }
            ActiveStageOutput::GraphicsUpdate(rect) => {
                pending_dirty.push(rect);
            }
            _ => {}
        }
    }
    true
}

fn translate_rdp_input(ev: DesktopInputEvent) -> Vec<Operation> {
    match ev {
        DesktopInputEvent::MouseMove { x, y } => vec![Operation::MouseMove(MousePosition { x, y })],
        DesktopInputEvent::MouseButton {
            x,
            y,
            button,
            pressed,
        } => {
            let mut ops = vec![Operation::MouseMove(MousePosition { x, y })];
            if let Some(btn) = MouseButton::from_web_button(button) {
                ops.push(if pressed {
                    Operation::MouseButtonPressed(btn)
                } else {
                    Operation::MouseButtonReleased(btn)
                });
            }
            ops
        }
        DesktopInputEvent::MouseWheel {
            x,
            y,
            delta_x,
            delta_y,
        } => {
            let mut ops = vec![Operation::MouseMove(MousePosition { x, y })];
            if delta_y != 0 {
                // Convert normalized scroll units (1 notch ~ 40px) to smooth RDP wheel rotation
                let units = ((-delta_y) / 40).clamp(-6, 6);
                let effective = if units == 0 {
                    if delta_y < 0 { 1 } else { -1 }
                } else {
                    units
                };
                ops.push(Operation::WheelRotations(WheelRotations {
                    is_vertical: true,
                    rotation_units: effective,
                }));
            }
            if delta_x != 0 {
                let units = (delta_x / 40).clamp(-6, 6);
                let effective = if units == 0 {
                    if delta_x > 0 { 1 } else { -1 }
                } else {
                    units
                };
                ops.push(Operation::WheelRotations(WheelRotations {
                    is_vertical: false,
                    rotation_units: effective,
                }));
            }
            ops
        }
        DesktopInputEvent::Key { code, key, pressed } => {
            if let Some(sc) = dom_code_to_scancode(&code) {
                vec![if pressed {
                    Operation::KeyPressed(sc)
                } else {
                    Operation::KeyReleased(sc)
                }]
            } else {
                let mut chars = key.chars();
                if let (Some(ch), None) = (chars.next(), chars.next()) {
                    vec![if pressed {
                        Operation::UnicodeKeyPressed(ch)
                    } else {
                        Operation::UnicodeKeyReleased(ch)
                    }]
                } else {
                    Vec::new()
                }
            }
        }
        DesktopInputEvent::UnicodeText { text } => {
            let mut ops = Vec::with_capacity(text.chars().count() * 2);
            for ch in text.chars() {
                ops.push(Operation::UnicodeKeyPressed(ch));
                ops.push(Operation::UnicodeKeyReleased(ch));
            }
            ops
        }
        DesktopInputEvent::SendCtrlAltDel => {
            let ctrl = dom_code_to_scancode("ControlLeft").unwrap();
            let alt = dom_code_to_scancode("AltLeft").unwrap();
            let del = dom_code_to_scancode("Delete").unwrap();
            vec![
                Operation::KeyPressed(ctrl),
                Operation::KeyPressed(alt),
                Operation::KeyPressed(del),
                Operation::KeyReleased(del),
                Operation::KeyReleased(alt),
                Operation::KeyReleased(ctrl),
            ]
        }
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf16le_clipboard_roundtrips_unicode_and_newlines() {
        let sample = "你好 Bastion\n第二行 123";
        let encoded = encode_utf16le_clipboard(sample);
        assert!(encoded.ends_with(&[0, 0]));
        let decoded = decode_utf16le_clipboard(&encoded);
        assert_eq!(decoded, sample);
    }

    #[test]
    fn dirty_rect_tracker_keeps_opposite_corners_disjoint_and_merges_overlaps() {
        let mut tracker = DirtyRectTracker::default();
        // Top-left cursor update (32x32) + bottom-right taskbar clock (100x30)
        tracker.push(InclusiveRectangle {
            left: 10,
            top: 10,
            right: 41,
            bottom: 41,
        });
        tracker.push(InclusiveRectangle {
            left: 2400,
            top: 1360,
            right: 2499,
            bottom: 1389,
        });
        assert_eq!(
            tracker.rects.len(),
            2,
            "opposite-corner updates must NOT collapse into full-screen AABB"
        );
        let total_px: u64 = tracker.rects.iter().map(rect_area).sum();
        assert_eq!(total_px, 32 * 32 + 100 * 30);

        // Overlapping rect near top-left merges cleanly with the top-left rect only
        tracker.push(InclusiveRectangle {
            left: 35,
            top: 20,
            right: 80,
            bottom: 60,
        });
        assert_eq!(tracker.rects.len(), 2);
        let top_left = tracker.rects.iter().find(|r| r.left == 10).unwrap();
        assert_eq!((top_left.left, top_left.top, top_left.right, top_left.bottom), (10, 10, 80, 60));
    }

    #[test]
    fn dirty_rect_tracker_respects_hard_cap() {
        let mut tracker = DirtyRectTracker::default();
        for i in 0..30u16 {
            let x = i * 100;
            let y = (i % 5) * 200;
            tracker.push(InclusiveRectangle {
                left: x,
                top: y,
                right: x + 20,
                bottom: y + 20,
            });
        }
        assert!(tracker.rects.len() <= MAX_DIRTY_RECTS);
        assert!(!tracker.is_empty());
    }

    #[test]
    fn computes_dpr_aware_rdp_desktop_scale_factor() {
        assert_eq!(compute_rdp_desktop_scale_factor(1280, 720), 100);
        assert_eq!(compute_rdp_desktop_scale_factor(1440, 900), 100);
        assert_eq!(compute_rdp_desktop_scale_factor(1920, 1080), 100);
        assert_eq!(compute_rdp_desktop_scale_factor(1920, 1200), 100);
        assert_eq!(compute_rdp_desktop_scale_factor(2048, 1280), 125);
        assert_eq!(compute_rdp_desktop_scale_factor(2560, 1440), 150);
        assert_eq!(compute_rdp_desktop_scale_factor(2560, 1600), 150);
        assert_eq!(compute_rdp_desktop_scale_factor(2880, 1800), 200);
        assert_eq!(compute_rdp_desktop_scale_factor(3840, 2160), 200);

        let req = DesktopConnectRequest {
            width: 2560,
            height: 1440,
            ..Default::default()
        };
        let cfg = build_rdp_config(&req);
        assert_eq!(cfg.desktop_scale_factor, 150);
        assert!((100..=500).contains(&cfg.desktop_scale_factor));
    }

    #[test]
    fn pending_clipboard_paste_waits_for_format_data_or_bounded_timeout() {
        let mut paste = PendingClipboardPaste::default();
        let t0 = tokio::time::Instant::now();

        assert!(!paste.is_armed());
        assert!(!paste.on_format_data_served());
        assert!(!paste.on_timeout(t0));

        // Arming sets a bounded 600ms wait window
        paste.arm(t0);
        assert!(paste.is_armed());
        assert_eq!(paste.deadline(), Some(t0 + CLIPBOARD_PASTE_WAIT_TIMEOUT));
        assert!(!paste.on_timeout(t0 + Duration::from_millis(100)));
        assert!(paste.is_armed());

        // Remote RequestFormatData completes before timeout -> fires Ctrl+V once and disarms
        assert!(paste.on_format_data_served());
        assert!(!paste.is_armed());
        assert!(!paste.on_format_data_served());
        assert!(!paste.on_timeout(t0 + Duration::from_secs(2)));

        // Delayed-rendering remote host never requests before timeout -> bounded fallback fires once
        let t1 = t0 + Duration::from_secs(5);
        paste.arm(t1);
        assert!(paste.on_timeout(t1 + CLIPBOARD_PASTE_WAIT_TIMEOUT));
        assert!(!paste.is_armed());
        assert!(!paste.on_format_data_served());

        // Clear cancels pending paste cleanly (e.g. on DeactivateAll reactivation)
        paste.arm(t1);
        paste.clear();
        assert!(!paste.is_armed());
        assert!(!paste.on_timeout(t1 + Duration::from_secs(5)));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn finalize_blocking_bridge_allows_non_send_future_and_block_in_place() {
        // Regression test for RDP CredSSP/NLA panic: on macOS `sspi::dns` detects
        // `RuntimeFlavor::MultiThread` and executes
        // `tokio::task::block_in_place(|| handle.block_on(fut))` inside `!Send`
        // `connect_finalize`. Wrapping `Handle::block_on` in a `LocalSet` flips
        // `allow_block_in_place` to `false` and panics; calling `Handle::block_on`
        // directly inside `spawn_blocking` supports both `!Send` futures and nested
        // `block_in_place(|| handle.block_on(...))`.
        let rt_handle = tokio::runtime::Handle::current();
        let val = tokio::task::spawn_blocking(move || {
            rt_handle.block_on(async move {
                let non_send = std::rc::Rc::new(42usize);
                tokio::task::yield_now().await;
                let inner_handle = tokio::runtime::Handle::current();
                let base = *non_send;
                let computed = tokio::task::block_in_place(move || {
                    inner_handle.block_on(async move {
                        tokio::task::yield_now().await;
                        base + 1
                    })
                });
                tokio::task::yield_now().await;
                computed
            })
        })
        .await
        .expect("spawn_blocking + Handle::block_on must allow sspi block_in_place");
        assert_eq!(val, 43);
    }

    #[tokio::test]
    async fn finalize_blocking_bridge_also_works_from_current_thread_runtime() {
        let rt_handle = tokio::runtime::Handle::current();
        let val = tokio::task::spawn_blocking(move || {
            rt_handle.block_on(async move {
                let non_send = std::rc::Rc::new(7usize);
                tokio::task::yield_now().await;
                let inner_handle = tokio::runtime::Handle::current();
                let base = *non_send;
                tokio::task::block_in_place(move || {
                    inner_handle.block_on(async move {
                        tokio::task::yield_now().await;
                        base * 6
                    })
                })
            })
        })
        .await
        .expect("spawn_blocking + Handle::block_on must not panic from current_thread runtime");
        assert_eq!(val, 42);
    }
}
