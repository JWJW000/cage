use super::keymap::{char_to_x11_keysym, dom_key_to_x11_keysym};
use super::transport::connect_desktop_transport;
use super::{
    encode_clipboard_frame, encode_copy_rect_frame, encode_jpeg_rect_frame, encode_resize_frame,
    encode_rgba_rect_frame, DesktopConnectRequest, DesktopFrameSender, DesktopInputEvent,
};
use crate::ssh::{ConnectHooks, ConnectedSshSession, TerminalExitEvent};
use crate::{BastionError, Result};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use vnc::{
    ClientKeyEvent, ClientMouseEvent, PixelFormat, VncConnector, VncEncoding, VncError, VncEvent,
    VncVersion, X11Event,
};

const APPLE_RFB_BANNER: &[u8; 12] = b"RFB 003.889\n";

struct PrefixedStream<S> {
    prefix: [u8; 12],
    pos: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    fn new(prefix: [u8; 12], inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.pos < this.prefix.len() {
            let remaining = &this.prefix[this.pos..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            this.pos += to_copy;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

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
    let (mut stream, _local_addr) = connect_desktop_transport(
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
    let has_password = password_opt.as_deref().is_some_and(|pw| !pw.is_empty());
    let username = req.username.trim().to_string();

    let mut banner = [0u8; 12];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut banner))
        .await
        .map_err(|_| BastionError::Desktop("读取 VNC 服务端握手版本超时".into()))?
        .map_err(|e| BastionError::Desktop(format!("读取 VNC 服务端握手失败: {e}")))?;

    let is_apple_ard = &banner == APPLE_RFB_BANNER;
    if is_apple_ard && !has_password {
        return Err(BastionError::AuthFailed(
            "macOS 屏幕共享需要系统用户名与密码".into(),
        ));
    }

    let prefixed = PrefixedStream::new(banner, stream);

    let mut connector = VncConnector::new(prefixed)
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
        .map_err(|e| map_vnc_error(e, is_apple_ard))?;

    let client = started.finish().map_err(|e| map_vnc_error(e, is_apple_ard))?;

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
            Ok(Err(e)) => return Err(map_vnc_error(e, is_apple_ard)),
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

fn map_vnc_error(err: VncError, is_apple_ard: bool) -> BastionError {
    match err {
        VncError::NoPassword => BastionError::AuthFailed("需要 VNC 密码".into()),
        VncError::WrongPassword => BastionError::AuthFailed("VNC 密码错误".into()),
        VncError::ArdAuthFailed(msg) => {
            BastionError::AuthFailed(format!("macOS 屏幕共享认证失败: {msg}"))
        }
        VncError::General(ref msg) => {
            let lower = msg.to_ascii_lowercase();
            if is_apple_ard
                && (lower.contains("security type")
                    || lower.contains("authentication")
                    || lower.contains("auth"))
            {
                return BastionError::AuthFailed("macOS 屏幕共享需要系统用户名与密码".into());
            }
            if lower.contains("authentication")
                || lower.contains("wrong password")
                || lower.contains("invalid password")
                || lower.contains("too many authentication")
            {
                return BastionError::AuthFailed(format!("VNC 认证失败: {msg}"));
            }
            BastionError::Desktop(format!("VNC 连接失败: {msg}"))
        }
        VncError::ConnectError if is_apple_ard => {
            BastionError::AuthFailed("macOS 屏幕共享需要系统用户名与密码".into())
        }
        other => BastionError::Desktop(format!("VNC 连接失败: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn prefixed_stream_replays_banner_before_inner_bytes() {
        let (mut server, client) = tokio::io::duplex(64);
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt as _;
            let _ = server.write_all(b"RFB 003.008\nEXTRA").await;
        });
        let mut client = client;
        let mut banner = [0u8; 12];
        client.read_exact(&mut banner).await.unwrap();
        let mut prefixed = PrefixedStream::new(banner, client);
        let mut all = [0u8; 17];
        prefixed.read_exact(&mut all).await.unwrap();
        assert_eq!(&all, b"RFB 003.008\nEXTRA");
    }

    #[test]
    fn maps_rfb38_and_apple_ard_auth_errors_to_auth_failed() {
        assert!(matches!(
            map_vnc_error(VncError::General("Authentication failed".into()), false),
            BastionError::AuthFailed(_)
        ));
        assert!(matches!(
            map_vnc_error(
                VncError::General(
                    "Security type apart from Vnc Auth has not been implemented".into()
                ),
                true
            ),
            BastionError::AuthFailed(_)
        ));
        assert!(matches!(
            map_vnc_error(VncError::ConnectError, true),
            BastionError::AuthFailed(_)
        ));
        assert!(matches!(
            map_vnc_error(VncError::ConnectError, false),
            BastionError::Desktop(_)
        ));
    }
}
