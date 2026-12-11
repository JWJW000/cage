use super::certs::{default_known_rdp_certs_path, trust_rdp_cert_at, verify_rdp_cert_at};
use super::keymap::dom_code_to_scancode;
use super::transport::connect_desktop_transport;
use super::{
    encode_resize_frame, encode_rgba_rect_frame, DesktopConnectRequest, DesktopFrameSender,
    DesktopInputEvent,
};
use crate::known_hosts::HostKeyCheckResult;
use crate::ssh::{ConnectHooks, ConnectedSshSession, HostKeyPolicy, TerminalExitEvent};
use crate::{BastionError, Result};
use ironrdp::connector::{
    self, BitmapConfig, ClientConnector, Credentials, DesktopSize, ServerName,
};
use ironrdp::core::WriteBuf;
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
use std::time::Duration;
use tokio::sync::mpsc;

static RUSTLS_PROVIDER_INIT: OnceLock<()> = OnceLock::new();

#[allow(deprecated)]
fn ensure_rustls_ring_provider() {
    RUSTLS_PROVIDER_INIT.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

fn extract_packed_rgba_rect(image: &DecodedImage, rect: &InclusiveRectangle) -> Option<(u16, u16, u16, u16, Vec<u8>)> {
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
    let mut packed = Vec::with_capacity(row_len * usize::from(h));
    for row in top..=bottom {
        let row_start = usize::from(row) * stride + usize::from(left) * bpp;
        let row_end = row_start + row_len;
        if row_end <= data.len() {
            packed.extend_from_slice(&data[row_start..row_end]);
        }
    }
    Some((left, top, w, h, packed))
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
        desktop_scale_factor: 100,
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
        performance_flags: PerformanceFlags::default(),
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
    let (stream, local_addr) = connect_desktop_transport(
        &req.hostname,
        req.port,
        req.proxy_jump.as_deref(),
        existing_tunnel,
        &default_ssh_user,
        req.host_key_policy,
        req.known_hosts_path.clone(),
        hooks,
    )
    .await?;

    hooks.emit("handshake", Some(format!("{}:{}", req.hostname, req.port)));

    let config = build_rdp_config(req);
    let mut connector = ClientConnector::new(config, local_addr).with_static_channel(
        DrdynvcClient::new().with_dynamic_channel(DisplayControlClient::new(|_| Ok(Vec::new()))),
    );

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
    let policy = req.host_key_policy;

    let validation_cb: ironrdp_tls::CertificateValidationCallback = Arc::new(
        move |cert_der: &[u8], _endpoint: &str, _err_desc: &str| {
            let check = match certs_path.as_deref() {
                Some(p) => verify_rdp_cert_at(p, &host_for_cb, port_for_cb, cert_der),
                None => HostKeyCheckResult::Unknown {
                    key_type: "TLS-X509".into(),
                    fingerprint: super::certs::cert_fingerprint_sha256(cert_der),
                },
            };
            match check {
                HostKeyCheckResult::Verified { .. } => true,
                HostKeyCheckResult::Mismatch {
                    key_type,
                    expected_fingerprint,
                    actual_fingerprint,
                } => {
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
                HostKeyCheckResult::Unknown {
                    key_type,
                    fingerprint,
                } => match policy {
                    HostKeyPolicy::AcceptOnce => true,
                    HostKeyPolicy::TrustAndSave => {
                        if let Some(ref p) = certs_path {
                            let _ = trust_rdp_cert_at(p, &host_for_cb, port_for_cb, cert_der);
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
    // whose boxed future is `!Send`, even when `None`. Run it on a single-threaded `LocalSet`
    // inside `spawn_blocking` while preserving cancellation when the caller task is aborted.
    let rt_handle = tokio::runtime::Handle::current();
    let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
    let finalize_res = tokio::task::spawn_blocking(move || {
        let local = tokio::task::LocalSet::new();
        rt_handle.block_on(local.run_until(async move {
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
        }))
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

        if !(frame_tx)(encode_resize_frame(desktop_w, desktop_h)) {
            return;
        }

        'session: loop {
            tokio::select! {
                biased;
                maybe_in = input_rx.recv() => {
                    let Some(ev) = maybe_in else {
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
                            let w = u32::from((width.clamp(640, 3840) / 2) * 2);
                            let h = u32::from((height.clamp(480, 2160) / 2) * 2);
                            if let Some(Ok(frame)) = active_stage.encode_resize(w, h, None, None) {
                                if tls_framed.write_all(&frame).await.is_err() {
                                    reason = "写入 RDP 调整尺寸请求失败".into();
                                    break 'session;
                                }
                            }
                        }
                        DesktopInputEvent::Refresh => {
                            let full = InclusiveRectangle {
                                left: 0,
                                top: 0,
                                right: image.width().saturating_sub(1),
                                bottom: image.height().saturating_sub(1),
                            };
                            if let Some((x, y, w, h, rgba)) = extract_packed_rgba_rect(&image, &full) {
                                if !(frame_tx)(encode_rgba_rect_frame(x, y, w, h, &rgba)) {
                                    reason = "用户主动断开".into();
                                    break 'session;
                                }
                            }
                        }
                        DesktopInputEvent::ClipboardText { text } => {
                            // Type clipboard text cleanly as RDP Unicode input events when cliprdr is inactive
                            let mut ops = Vec::with_capacity(text.chars().count() * 2);
                            for ch in text.chars().take(2048) {
                                ops.push(Operation::UnicodeKeyPressed(ch));
                                ops.push(Operation::UnicodeKeyReleased(ch));
                            }
                            let fastpath = input_db.apply(ops);
                            if let Ok(outputs) = active_stage.process_fastpath_input(&mut image, &fastpath) {
                                if !handle_active_outputs(outputs, &mut tls_framed, &image, &frame_tx).await {
                                    break 'session;
                                }
                            }
                        }
                        other => {
                            let ops = translate_rdp_input(other);
                            if !ops.is_empty() {
                                let fastpath = input_db.apply(ops);
                                if let Ok(outputs) = active_stage.process_fastpath_input(&mut image, &fastpath) {
                                    if !handle_active_outputs(outputs, &mut tls_framed, &image, &frame_tx).await {
                                        break 'session;
                                    }
                                }
                            }
                        }
                    }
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
                                if let Some((x, y, w, h, rgba)) = extract_packed_rgba_rect(&image, &rect) {
                                    if !(frame_tx)(encode_rgba_rect_frame(x, y, w, h, &rgba)) {
                                        reason = "用户主动断开".into();
                                        break 'session;
                                    }
                                }
                            }
                            ActiveStageOutput::Terminate(graceful) => {
                                reason = format!("远端断开连接 ({})", graceful.description());
                                break 'session;
                            }
                            ActiveStageOutput::DeactivateAll(mut cas) => {
                                // Handle Windows / xrdp resolution change & reactivation sequence
                                let mut buf = WriteBuf::new();
                                loop {
                                    let written = match single_sequence_step_read(
                                        &mut tls_framed,
                                        &mut *cas,
                                        &mut buf,
                                    )
                                    .await
                                    {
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
                }
            }
        }

        let _ = exit_tx.send(TerminalExitEvent { session_id, reason });
    });

    Ok((desktop_w, desktop_h, task.abort_handle()))
}

async fn handle_active_outputs<S>(
    outputs: Vec<ActiveStageOutput>,
    framed: &mut TokioFramed<S>,
    image: &DecodedImage,
    frame_tx: &DesktopFrameSender,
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
                if let Some((x, y, w, h, rgba)) = extract_packed_rgba_rect(image, &rect) {
                    if !(frame_tx)(encode_rgba_rect_frame(x, y, w, h, &rgba)) {
                        return false;
                    }
                }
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
                // RDP positive rotation = wheel up (opposite of browser wheel deltaY)
                let units = (-delta_y).clamp(-12, 12);
                ops.push(Operation::WheelRotations(WheelRotations {
                    is_vertical: true,
                    rotation_units: units,
                }));
            }
            if delta_x != 0 {
                let units = delta_x.clamp(-12, 12);
                ops.push(Operation::WheelRotations(WheelRotations {
                    is_vertical: false,
                    rotation_units: units,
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
