use super::keymap::{char_to_x11_keysym, dom_key_to_x11_keysym};
use super::transport::connect_desktop_transport;
use super::{
    encode_clipboard_frame, encode_copy_rect_frame, encode_jpeg_rect_frame, encode_resize_frame,
    encode_rgba_rect_frame, DesktopConnectRequest, DesktopFrameSender, DesktopInputEvent,
};
use crate::ssh::{ConnectHooks, ConnectedSshSession, TerminalExitEvent};
use crate::{BastionError, Result};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use vnc::{
    ClientKeyEvent, ClientMouseEvent, PixelFormat, VncConnector, VncEncoding, VncError, VncEvent,
    VncVersion, X11Event,
};

fn vnc_button_bit(button: u8) -> u8 {
    // Browser MouseEvent.button: 0=left, 1=middle, 2=right -> RFB bitmask: bit0=left, bit1=middle, bit2=right
    match button {
        0 => 1 << 0,
        1 => 1 << 1,
        2 => 1 << 2,
        _ => 0,
    }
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
    let default_user = std::env::var("USER").unwrap_or_else(|_| "root".into());
    let (stream, _local_addr) = connect_desktop_transport(
        &req.hostname,
        req.port,
        req.proxy_jump.as_deref(),
        existing_tunnel,
        &default_user,
        req.host_key_policy,
        req.known_hosts_path.clone(),
        hooks,
    )
    .await?;

    hooks.emit("handshake", Some(format!("{}:{}", req.hostname, req.port)));

    let password_opt = req.password.clone();
    let username = req.username.trim().to_string();

    let mut connector = VncConnector::new(stream)
        .set_version(VncVersion::RFB38)
        .set_pixel_format(PixelFormat::rgba())
        .allow_shared(true)
        .add_encoding(VncEncoding::Tight)
        .add_encoding(VncEncoding::Zrle)
        .add_encoding(VncEncoding::CopyRect)
        .add_encoding(VncEncoding::Raw)
        .add_encoding(VncEncoding::DesktopSizePseudo)
        .add_encoding(VncEncoding::ExtendedDesktopSizePseudo)
        .add_encoding(VncEncoding::LastRectPseudo)
        .set_auth_method(async move {
            match password_opt {
                Some(pw) if !pw.is_empty() => Ok(pw),
                _ => Err(VncError::NoPassword),
            }
        });

    if !username.is_empty() {
        if let Some(ref pw) = req.password {
            if !pw.is_empty() {
                connector = connector.set_ard_credentials(username, pw.clone());
            }
        }
    }

    hooks.emit("authenticating", None);
    let state = connector
        .build()
        .map_err(|e| BastionError::Desktop(format!("初始化 VNC 客户端失败: {e}")))?;

    let started = tokio::time::timeout(Duration::from_secs(15), state.try_start())
        .await
        .map_err(|_| BastionError::Desktop("VNC 握手认证超时".into()))?
        .map_err(map_vnc_error)?;

    let client = started.finish().map_err(map_vnc_error)?;

    hooks.emit("opening_shell", None);

    // Wait briefly for initial resolution event emitted immediately after ServerInit
    let mut width = req.width.max(640);
    let mut height = req.height.max(480);
    let mut initial_events: Vec<VncEvent> = Vec::new();
    let init_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < init_deadline {
        match tokio::time::timeout(Duration::from_millis(300), client.recv_event()).await {
            Ok(Ok(VncEvent::SetResolution(screen))) => {
                if screen.width > 0 && screen.height > 0 {
                    width = screen.width;
                    height = screen.height;
                }
                break;
            }
            Ok(Ok(VncEvent::DesktopUpdate(update))) => {
                if let Some(layout) = update.layout {
                    if layout.width > 0 && layout.height > 0 {
                        width = layout.width;
                        height = layout.height;
                    }
                    break;
                }
            }
            Ok(Ok(other)) => {
                initial_events.push(other);
            }
            Ok(Err(e)) => return Err(map_vnc_error(e)),
            Err(_) => break,
        }
    }

    // Request initial full framebuffer immediately
    let _ = client.input(X11Event::FullRefresh).await;

    let task = tokio::spawn(async move {
        let mut reason = "远程桌面连接已关闭".to_string();
        let mut button_mask: u8 = 0;

        if !(frame_tx)(encode_resize_frame(width, height)) {
            let _ = client.close().await;
            return;
        }

        for ev in initial_events {
            if !forward_vnc_event(ev, &frame_tx) {
                let _ = client.close().await;
                return;
            }
        }

        let mut refresh_ticker = tokio::time::interval(Duration::from_millis(33));
        refresh_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                biased;
                maybe_in = input_rx.recv() => {
                    let Some(ev) = maybe_in else {
                        reason = "用户主动断开".into();
                        break;
                    };
                    match ev {
                        DesktopInputEvent::Close => {
                            reason = "用户主动断开".into();
                            break;
                        }
                        DesktopInputEvent::MouseMove { x, y } => {
                            let _ = client
                                .input(X11Event::PointerEvent(ClientMouseEvent {
                                    position_x: x,
                                    position_y: y,
                                    bottons: button_mask,
                                }))
                                .await;
                        }
                        DesktopInputEvent::MouseButton { x, y, button, pressed } => {
                            let bit = vnc_button_bit(button);
                            if pressed {
                                button_mask |= bit;
                            } else {
                                button_mask &= !bit;
                            }
                            let _ = client
                                .input(X11Event::PointerEvent(ClientMouseEvent {
                                    position_x: x,
                                    position_y: y,
                                    bottons: button_mask,
                                }))
                                .await;
                        }
                        DesktopInputEvent::MouseWheel { x, y, delta_x, delta_y } => {
                            let wheel_bit = if delta_y < 0 {
                                1u8 << 3 // RFB button 4: scroll up
                            } else if delta_y > 0 {
                                1u8 << 4 // RFB button 5: scroll down
                            } else if delta_x < 0 {
                                1u8 << 5 // RFB button 6: scroll left
                            } else if delta_x > 0 {
                                1u8 << 6 // RFB button 7: scroll right
                            } else {
                                0
                            };
                            if wheel_bit != 0 {
                                let _ = client
                                    .input(X11Event::PointerEvent(ClientMouseEvent {
                                        position_x: x,
                                        position_y: y,
                                        bottons: button_mask | wheel_bit,
                                    }))
                                    .await;
                                let _ = client
                                    .input(X11Event::PointerEvent(ClientMouseEvent {
                                        position_x: x,
                                        position_y: y,
                                        bottons: button_mask,
                                    }))
                                    .await;
                            }
                        }
                        DesktopInputEvent::Key { code, key, pressed } => {
                            if let Some(ks) = dom_key_to_x11_keysym(&code, &key) {
                                let _ = client
                                    .input(X11Event::KeyEvent(ClientKeyEvent {
                                        keycode: ks,
                                        down: pressed,
                                    }))
                                    .await;
                            }
                        }
                        DesktopInputEvent::UnicodeText { text } => {
                            for ch in text.chars() {
                                if let Some(ks) = char_to_x11_keysym(ch) {
                                    let _ = client
                                        .input(X11Event::KeyEvent(ClientKeyEvent {
                                            keycode: ks,
                                            down: true,
                                        }))
                                        .await;
                                    let _ = client
                                        .input(X11Event::KeyEvent(ClientKeyEvent {
                                            keycode: ks,
                                            down: false,
                                        }))
                                        .await;
                                }
                            }
                        }
                        DesktopInputEvent::ClipboardText { text } => {
                            let _ = client.input(X11Event::CopyText(text)).await;
                        }
                        DesktopInputEvent::Resize { width: w, height: h } => {
                            let w = (w.clamp(640, 3840) / 2) * 2;
                            let h = (h.clamp(480, 2160) / 2) * 2;
                            let _ = client.resize_desktop(w, h).await;
                        }
                        DesktopInputEvent::SendCtrlAltDel => {
                            for ks in [0xFFE3u32, 0xFFE9, 0xFFFF] {
                                let _ = client
                                    .input(X11Event::KeyEvent(ClientKeyEvent {
                                        keycode: ks,
                                        down: true,
                                    }))
                                    .await;
                            }
                            for ks in [0xFFFFu32, 0xFFE9, 0xFFE3] {
                                let _ = client
                                    .input(X11Event::KeyEvent(ClientKeyEvent {
                                        keycode: ks,
                                        down: false,
                                    }))
                                    .await;
                            }
                        }
                        DesktopInputEvent::Refresh => {
                            let _ = client.input(X11Event::FullRefresh).await;
                        }
                    }
                }
                ev_res = client.recv_event() => {
                    match ev_res {
                        Ok(VncEvent::Error(msg)) => {
                            reason = format!("VNC 错误: {msg}");
                            break;
                        }
                        Ok(ev) => {
                            if !forward_vnc_event(ev, &frame_tx) {
                                reason = "用户主动断开".into();
                                break;
                            }
                        }
                        Err(VncError::ClientNotRunning) => break,
                        Err(e) => {
                            reason = format!("VNC 连接中断: {e}");
                            break;
                        }
                    }
                }
                _ = refresh_ticker.tick() => {
                    let _ = client.input(X11Event::Refresh).await;
                }
            }
        }

        let _ = client.close().await;
        let _ = exit_tx.send(TerminalExitEvent { session_id, reason });
    });

    Ok((width, height, task.abort_handle()))
}

fn forward_vnc_event(ev: VncEvent, frame_tx: &DesktopFrameSender) -> bool {
    match ev {
        VncEvent::SetResolution(screen) if screen.width > 0 && screen.height > 0 => {
            (frame_tx)(encode_resize_frame(screen.width, screen.height))
        }
        VncEvent::DesktopUpdate(update) => {
            if let Some(layout) = update.layout {
                if layout.width > 0 && layout.height > 0 {
                    return (frame_tx)(encode_resize_frame(layout.width, layout.height));
                }
            }
            true
        }
        VncEvent::RawImage(rect, pixels) if rect.width > 0 && rect.height > 0 => {
            let expected = usize::from(rect.width) * usize::from(rect.height) * 4;
            if pixels.len() >= expected {
                (frame_tx)(encode_rgba_rect_frame(
                    rect.x,
                    rect.y,
                    rect.width,
                    rect.height,
                    &pixels[..expected],
                ))
            } else {
                true
            }
        }
        VncEvent::JpegImage(rect, jpeg) if rect.width > 0 && rect.height > 0 && !jpeg.is_empty() => {
            (frame_tx)(encode_jpeg_rect_frame(
                rect.x,
                rect.y,
                rect.width,
                rect.height,
                &jpeg,
            ))
        }
        VncEvent::Copy(dst, src) if dst.width > 0 && dst.height > 0 => (frame_tx)(
            encode_copy_rect_frame(src.x, src.y, dst.x, dst.y, dst.width, dst.height),
        ),
        VncEvent::Text(text) if !text.is_empty() => (frame_tx)(encode_clipboard_frame(&text)),
        _ => true,
    }
}

fn map_vnc_error(err: VncError) -> BastionError {
    match err {
        VncError::NoPassword => BastionError::AuthFailed("需要 VNC 密码".into()),
        VncError::WrongPassword => BastionError::AuthFailed("VNC 密码错误".into()),
        VncError::ArdAuthFailed(msg) => BastionError::AuthFailed(format!("ARD 认证失败: {msg}")),
        other => BastionError::Desktop(format!("VNC 连接失败: {other}")),
    }
}
