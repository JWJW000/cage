use super::keymap::dom_code_to_mac_keycode;
use super::transport::{open_tunneled_stream, resolve_desktop_jump_spec, DesktopStream};
use super::ws_bridge;
use super::{
    encode_clipboard_frame, encode_resize_frame, encode_status_frame, DesktopConnectRequest,
    DesktopFrameSender, DesktopInputEvent, FRAME_TYPE_H264_CHUNK, FRAME_TYPE_H264_CONFIG,
    FRAME_TYPE_HEVC_CONFIG,
};
use crate::ssh::client::{connect_tcp_fast, lazy_keychain_resolver};
use crate::ssh::{ConnectHooks, ConnectRequest, ConnectedSshSession, TerminalExitEvent};
use crate::{BastionError, Result};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::rand::{SecureRandom as _, SystemRandom};
use russh::ChannelMsg;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::mpsc;

pub(crate) const EMBEDDED_MACOS_AGENT_SWIFT: &str =
    include_str!("../../../../agents/bastion-stream-macos/main.swift");
pub(crate) const EXPECTED_AGENT_VERSION: &str = "bastion-stream 1.4.0";
pub(crate) const REMOTE_APP_REL: &str = ".local/share/bastion/BastionStream.app";
pub(crate) const REMOTE_BIN_REL: &str =
    ".local/share/bastion/BastionStream.app/Contents/MacOS/bastion-stream";

const TAG_HELLO: u8 = 0x00;
const TAG_VIDEO_CONFIG: u8 = 0x01;
const TAG_VIDEO_CHUNK: u8 = 0x02;
const TAG_CLIPBOARD: u8 = 0x03;
const TAG_STATUS: u8 = 0x04;
const TAG_VIDEO_CONFIG_HEVC: u8 = 0x05;

const TAG_MOUSE_MOVE: u8 = 0x10;
const TAG_MOUSE_BUTTON: u8 = 0x11;
const TAG_MOUSE_WHEEL: u8 = 0x12;
const TAG_KEY: u8 = 0x13;
const TAG_UNICODE_TEXT: u8 = 0x14;
const TAG_CLIPBOARD_SET: u8 = 0x15;
const TAG_REQUEST_KEYFRAME: u8 = 0x16;
const TAG_FRAME_ACK: u8 = 0x17;
const TAG_RESIZE: u8 = 0x18;

const STREAM_DIRECT_HEAD_START: Duration = Duration::from_millis(150);
const STREAM_DIRECT_DIAL_TIMEOUT: Duration = Duration::from_millis(1800);

const DIR_CLIENT_TO_SERVER: u8 = 0x01;
const DIR_SERVER_TO_CLIENT: u8 = 0x02;
const MAX_STREAM_FRAME_BYTES: usize = 16 * 1024 * 1024;
const MAX_OUTBOUND_CLIPBOARD_BYTES: usize = 1024 * 1024;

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

pub(crate) const AGENT_INFO_PLIST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key>
  <string>bastion-stream</string>
  <key>CFBundleIdentifier</key>
  <string>dev.bastionapp.stream</string>
  <key>CFBundleName</key>
  <string>BastionStream</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>1.4.0</string>
  <key>LSUIElement</key>
  <true/>
</dict>
</plist>
"#;

fn make_nonce(direction: u8, seq: u64) -> Nonce {
    let mut bytes = [0u8; 12];
    bytes[0] = direction;
    bytes[4..12].copy_from_slice(&seq.to_be_bytes());
    Nonce::assume_unique_for_key(bytes)
}

fn build_aead_key(raw: &[u8; 32]) -> Result<LessSafeKey> {
    let unbound = UnboundKey::new(&AES_256_GCM, raw)
        .map_err(|_| BastionError::Desktop("初始化 AES-256-GCM 密钥失败".into()))?;
    Ok(LessSafeKey::new(unbound))
}

async fn write_encrypted_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    key: &LessSafeKey,
    seq: &mut u64,
    plaintext: &[u8],
) -> Result<()> {
    let mut packet = Vec::with_capacity(4 + plaintext.len() + AES_256_GCM.tag_len());
    packet.extend_from_slice(&[0u8; 4]);
    packet.extend_from_slice(plaintext);
    let nonce = make_nonce(DIR_CLIENT_TO_SERVER, *seq);
    *seq = seq.wrapping_add(1);
    let tag = key
        .seal_in_place_separate_tag(nonce, Aad::empty(), &mut packet[4..])
        .map_err(|_| BastionError::Desktop("加密视频流控制帧失败".into()))?;
    packet.extend_from_slice(tag.as_ref());
    let body_len = u32::try_from(packet.len() - 4)
        .map_err(|_| BastionError::Desktop("控制帧超出长度限制".into()))?;
    packet[0..4].copy_from_slice(&body_len.to_be_bytes());
    writer
        .write_all(&packet)
        .await
        .map_err(|e| BastionError::Desktop(format!("写入串流帧数据失败: {e}")))?;
    Ok(())
}

async fn read_encrypted_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    key: &LessSafeKey,
    seq: &mut u64,
) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| BastionError::Desktop(format!("串流连接中断: {e}")))?;
    let body_len = u32::from_be_bytes(len_buf) as usize;
    if !(16..=MAX_STREAM_FRAME_BYTES).contains(&body_len) {
        return Err(BastionError::Desktop(format!(
            "串流帧长度异常: {body_len} 字节"
        )));
    }
    let mut buf = vec![0u8; body_len];
    reader
        .read_exact(&mut buf)
        .await
        .map_err(|e| BastionError::Desktop(format!("读取串流帧失败: {e}")))?;
    let nonce = make_nonce(DIR_SERVER_TO_CLIENT, *seq);
    *seq = seq.wrapping_add(1);
    let plain_len = key
        .open_in_place(nonce, Aad::empty(), &mut buf)
        .map_err(|_| BastionError::Desktop("串流加密帧校验失败（密钥或数据异常）".into()))?
        .len();
    buf.truncate(plain_len);
    Ok(buf)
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

pub(crate) fn format_stream_session_config(
    key_hex: &str,
    fps: u16,
    bitrate: u32,
    max_w: u16,
    max_h: u16,
    codec: Option<&str>,
    show_cursor: bool,
) -> String {
    let fps = fps.clamp(15, 60);
    let bitrate = bitrate.clamp(500_000, 40_000_000);
    let w = max_w.clamp(640, 3840);
    let h = max_h.clamp(480, 2160);
    let codec_token = match codec.map(|c| c.trim().to_ascii_uppercase()).as_deref() {
        Some("HEVC") | Some("H265") => "HEVC",
        _ => "H264",
    };
    let cursor_flag = u8::from(show_cursor);
    format!(
        "KEY={key_hex} FPS={fps} BITRATE={bitrate} WIDTH={w} HEIGHT={h} CODEC={codec_token} CURSOR={cursor_flag}\n"
    )
}

pub(crate) fn find_local_prebuilt_agent() -> Option<std::path::PathBuf> {
    if let Ok(env_path) = std::env::var("BASTION_STREAM_BIN") {
        let p = std::path::PathBuf::from(env_path);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = dir.join("bastion-stream");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

async fn ensure_remote_macos_agent(ssh: &ConnectedSshSession, hooks: &ConnectHooks) -> Result<()> {
    let check_cmd = format!(r#""$HOME/{REMOTE_BIN_REL}" --version 2>/dev/null || true"#);
    let (_, ver_out, _) = ssh.exec_command(&check_cmd, 6).await?;
    if ver_out.trim() == EXPECTED_AGENT_VERSION {
        return Ok(());
    }

    hooks.emit("handshake", Some("部署远端 60fps 视频流组件".into()));

    let (_, sys_out, _) = ssh.exec_command("uname -s && uname -m", 6).await?;
    let mut lines = sys_out.lines().map(str::trim);
    let os_name = lines.next().unwrap_or("");
    let remote_arch = lines.next().unwrap_or("");
    if os_name != "Darwin" {
        return Err(BastionError::Desktop(
            "60fps 硬件视频流模式目前支持 macOS 主机，Windows/Linux 请使用 RDP 或 VNC".into(),
        ));
    }

    let was_upgrade = !ver_out.trim().is_empty();
    let was_cert_signed = if was_upgrade {
        let cert_check_cmd = format!(
            r#"codesign -dv "$HOME/{REMOTE_APP_REL}" 2>&1 | grep -qE '^Authority=(BastionStream Local Signer|Developer ID Application:)' && echo 1 || echo 0"#
        );
        let (_, cert_out, _) = ssh.exec_command(&cert_check_cmd, 6).await.unwrap_or_default();
        cert_out.trim() == "1"
    } else {
        false
    };

    let prep_cmd = format!(
        r#"mkdir -p "$HOME/{REMOTE_APP_REL}/Contents/MacOS" "$HOME/.local/share/bastion""#
    );
    let (code, _, stderr) = ssh.exec_command(&prep_cmd, 8).await?;
    if code != 0 {
        return Err(BastionError::Desktop(format!(
            "创建远端组件目录失败: {}",
            stderr.trim()
        )));
    }

    let (_, home_out, _) = ssh.exec_command("printf '%s' \"$HOME\"", 5).await?;
    let remote_home = home_out.trim().trim_end_matches('/');
    if remote_home.is_empty() {
        return Err(BastionError::Desktop("无法定位远端 Mac 用户目录".into()));
    }

    let sftp = ssh.get_or_open_sftp().await?;
    let plist_path = format!("{remote_home}/{REMOTE_APP_REL}/Contents/Info.plist");
    sftp.write(&plist_path, AGENT_INFO_PLIST.as_bytes())
        .await
        .map_err(|e| BastionError::Desktop(format!("写入远端 Info.plist 失败: {e}")))?;

    let remote_bin_path = format!("{remote_home}/{REMOTE_BIN_REL}");
    let local_arch = std::env::consts::ARCH;
    let can_upload_prebuilt = cfg!(target_os = "macos")
        && ((local_arch == "aarch64" && remote_arch == "arm64")
            || (local_arch == "x86_64" && remote_arch == "x86_64"));

    let mut deployed_prebuilt = false;
    if can_upload_prebuilt {
        if let Some(prebuilt) = find_local_prebuilt_agent() {
            if let Ok(bytes) = tokio::fs::read(&prebuilt).await {
                if !bytes.is_empty() {
                    sftp.write(&remote_bin_path, &bytes).await.map_err(|e| {
                        BastionError::Desktop(format!("上传远端视频流组件失败: {e}"))
                    })?;
                    deployed_prebuilt = true;
                }
            }
        }
    }

    if !deployed_prebuilt {
        let swift_path = format!("{remote_home}/.local/share/bastion/bastion-stream.swift");
        sftp.write(&swift_path, EMBEDDED_MACOS_AGENT_SWIFT.as_bytes())
            .await
            .map_err(|e| BastionError::Desktop(format!("上传远端视频流源码失败: {e}")))?;

        let target_triple = if remote_arch == "x86_64" {
            "x86_64-apple-macosx13.0"
        } else {
            "arm64-apple-macosx13.0"
        };
        let compile_cmd = format!(
            r#"swiftc -O -parse-as-library -target {target_triple} "{swift_path}" \
  -framework ScreenCaptureKit -framework VideoToolbox -framework CoreMedia \
  -framework CoreVideo -framework CoreGraphics -framework AppKit \
  -framework ApplicationServices -framework CryptoKit -framework IOKit \
  -o "{remote_bin_path}""#
        );
        let (ccode, _, cstderr) = ssh.exec_command(&compile_cmd, 45).await?;
        if ccode != 0 {
            return Err(BastionError::Desktop(format!(
                "远端编译 BastionStream 失败（请确认已安装 Xcode 命令行工具或使用正式发行版）: {}",
                cstderr.trim()
            )));
        }
    }

    let sign_cmd = format!(
        r#"chmod 755 "{remote_bin_path}"
SIGN_ID=$(security find-identity -v -p codesigning 2>/dev/null | awk '/"Developer ID Application:/ {{print $2; exit}}')
if [ -z "$SIGN_ID" ]; then SIGN_ID=$(security find-identity -v -p codesigning 2>/dev/null | awk '/"BastionStream Local Signer"/ {{print $2; exit}}'); fi
USED_STABLE=0
if [ -n "$SIGN_ID" ] && codesign -s "$SIGN_ID" -f "$HOME/{REMOTE_APP_REL}" >/dev/null 2>&1; then
  USED_STABLE=1
else
  codesign -s - -f "$HOME/{REMOTE_APP_REL}" >/dev/null 2>&1 || true
fi
if [ "{was_upgrade_flag}" = "1" ] && ( [ "{was_cert_flag}" != "1" ] || [ "$USED_STABLE" != "1" ] ); then
  tccutil reset ScreenCapture dev.bastionapp.stream >/dev/null 2>&1 || true
  tccutil reset Accessibility dev.bastionapp.stream >/dev/null 2>&1 || true
fi"#,
        was_upgrade_flag = if was_upgrade { "1" } else { "0" },
        was_cert_flag = if was_cert_signed { "1" } else { "0" },
    );
    let _ = ssh.exec_command(&sign_cmd, 15).await;

    let (_, verify_out, _) = ssh.exec_command(&check_cmd, 6).await?;
    if verify_out.trim() != EXPECTED_AGENT_VERSION {
        return Err(BastionError::Desktop(format!(
            "远端视频流组件校验失败: {}",
            verify_out.trim()
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StreamDialStrategy {
    TunnelOnly,
    RaceDirectWithHeadStart { head_start: Duration },
}

fn is_tailscale_cgnat_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 100 && (o[1] & 0b1100_0000) == 64
}

fn is_lan_or_tailscale_v4(ip: Ipv4Addr) -> bool {
    ip.is_private() || is_tailscale_cgnat_v4(ip) || ip.is_link_local()
}

fn is_lan_v6(ip: Ipv6Addr) -> bool {
    let seg0 = ip.segments()[0];
    // Unique local (fc00::/7) or link-local (fe80::/10)
    (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
}

pub(crate) fn classify_stream_dial_strategy(host: Option<&str>) -> StreamDialStrategy {
    let Some(raw) = host.map(str::trim).filter(|s| !s.is_empty()) else {
        return StreamDialStrategy::TunnelOnly;
    };
    let clean = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw);
    if clean.eq_ignore_ascii_case("localhost") {
        return StreamDialStrategy::TunnelOnly;
    }
    if let Ok(ip) = clean.parse::<IpAddr>() {
        let direct_ok = match ip {
            IpAddr::V4(v4) => is_lan_or_tailscale_v4(v4),
            IpAddr::V6(v6) => is_lan_v6(v6),
        };
        return if direct_ok {
            StreamDialStrategy::RaceDirectWithHeadStart {
                head_start: STREAM_DIRECT_HEAD_START,
            }
        } else {
            StreamDialStrategy::TunnelOnly
        };
    }

    let trimmed_dot = clean.trim_end_matches('.');
    let lower = trimmed_dot.to_ascii_lowercase();
    let is_local_lan_name = [".local", ".lan", ".home.arpa"]
        .iter()
        .any(|suffix| lower.len() > suffix.len() && lower.ends_with(suffix));
    if is_local_lan_name {
        StreamDialStrategy::RaceDirectWithHeadStart {
            head_start: STREAM_DIRECT_HEAD_START,
        }
    } else {
        // Bare SSH aliases (e.g. "yan-mac") or public FQDNs go straight over SSH direct-tcpip
        // without stalling 1,800ms on DNS or firewalled ephemeral ports.
        StreamDialStrategy::TunnelOnly
    }
}

async fn race_direct_and_tunnel<FD, FT, FutT>(
    direct_fut: FD,
    start_tunnel: FT,
    head_start: Duration,
) -> Result<DesktopStream>
where
    FD: std::future::Future<Output = Result<DesktopStream>>,
    FT: FnOnce() -> FutT,
    FutT: std::future::Future<Output = Result<DesktopStream>>,
{
    tokio::pin!(direct_fut);
    let head_sleep = tokio::time::sleep(head_start);
    tokio::pin!(head_sleep);

    let direct_failed = tokio::select! {
        biased;
        res = &mut direct_fut => match res {
            Ok(stream) => return Ok(stream),
            Err(_) => true,
        },
        _ = &mut head_sleep => false,
    };

    if direct_failed {
        return start_tunnel().await;
    }

    let tunnel_fut = start_tunnel();
    tokio::pin!(tunnel_fut);

    tokio::select! {
        biased;
        res = &mut tunnel_fut => match res {
            Ok(stream) => Ok(stream),
            Err(tunnel_err) => match direct_fut.await {
                Ok(stream) => Ok(stream),
                Err(_) => Err(tunnel_err),
            },
        },
        res = &mut direct_fut => match res {
            Ok(stream) => Ok(stream),
            Err(_) => tunnel_fut.await,
        },
    }
}

async fn resolve_ssh_control_session(
    req: &DesktopConnectRequest,
    existing_tunnel: Option<Arc<ConnectedSshSession>>,
    hooks: &ConnectHooks,
) -> Result<(Arc<ConnectedSshSession>, Option<String>)> {
    let default_user = std::env::var("USER").unwrap_or_else(|_| "root".into());

    if let Some(ssh) = existing_tunnel {
        let host_trim = req.hostname.trim();
        let direct_host = if !host_trim.is_empty()
            && host_trim != "127.0.0.1"
            && !host_trim.eq_ignore_ascii_case("localhost")
        {
            if matches!(
                classify_stream_dial_strategy(Some(host_trim)),
                StreamDialStrategy::RaceDirectWithHeadStart { .. }
            ) {
                Some(host_trim.to_string())
            } else if !host_trim.contains('.') && !host_trim.contains(':') {
                // Attempt to resolve bare ~/.ssh/config alias (e.g. "yan-mac" -> "192.168.31.42")
                let resolved = resolve_desktop_jump_spec(
                    host_trim,
                    &default_user,
                    req.ssh_config_path.as_deref(),
                )
                .await;
                if resolved.nested_proxy_jump.is_none()
                    && matches!(
                        classify_stream_dial_strategy(Some(&resolved.hostname)),
                        StreamDialStrategy::RaceDirectWithHeadStart { .. }
                    )
                {
                    Some(resolved.hostname)
                } else {
                    None
                }
            } else {
                None
            }
        } else if let Some(jump) = req.proxy_jump.as_deref().map(str::trim).filter(|s| !s.is_empty())
        {
            let resolved =
                resolve_desktop_jump_spec(jump, &default_user, req.ssh_config_path.as_deref())
                    .await;
            if resolved.nested_proxy_jump.is_none()
                && matches!(
                    classify_stream_dial_strategy(Some(&resolved.hostname)),
                    StreamDialStrategy::RaceDirectWithHeadStart { .. }
                )
            {
                Some(resolved.hostname)
            } else {
                None
            }
        } else {
            None
        };
        return Ok((ssh, direct_host));
    }

    let target_spec = req
        .proxy_jump
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(req.hostname.trim());
    if target_spec.is_empty() {
        return Err(BastionError::InvalidInput("主机地址不能为空".into()));
    }

    hooks.emit("proxy_jump", Some(target_spec.to_string()));
    let resolved =
        resolve_desktop_jump_spec(target_spec, &default_user, req.ssh_config_path.as_deref()).await;
    let effective_user = if !req.username.trim().is_empty() && req.proxy_jump.is_none() {
        req.username.trim().to_string()
    } else {
        resolved.username
    };
    let effective_port = if req.proxy_jump.is_none() && req.port != 0 && req.port != 3389 && req.port != 5900 {
        req.port
    } else {
        resolved.port
    };
    let direct_host = if resolved.nested_proxy_jump.is_none()
        && matches!(
            classify_stream_dial_strategy(Some(&resolved.hostname)),
            StreamDialStrategy::RaceDirectWithHeadStart { .. }
        )
    {
        Some(resolved.hostname.clone())
    } else {
        None
    };

    let ssh_req = ConnectRequest {
        hostname: resolved.hostname,
        port: effective_port,
        username: effective_user,
        auth_kind: "auto".into(),
        password: req.password.clone(),
        identity_file: resolved.identity_file,
        identity_files: resolved.identity_files,
        identities_only: resolved.identities_only,
        proxy_jump: resolved.nested_proxy_jump,
        keepalive_secs: 20,
        host_key_policy: req.host_key_policy,
        known_hosts_path: req.known_hosts_path.clone(),
        ..Default::default()
    };

    let mut ssh_hooks = hooks.for_jump();
    ssh_hooks.resolve_password = lazy_keychain_resolver(resolved.keychain_account);
    let session = Arc::new(ConnectedSshSession::connect_with_hooks(&ssh_req, ssh_hooks).await?);
    Ok((session, direct_host))
}

pub async fn connect_and_spawn(
    session_id: String,
    req: &DesktopConnectRequest,
    existing_tunnel: Option<Arc<ConnectedSshSession>>,
    frame_tx: DesktopFrameSender,
    input_rx: mpsc::UnboundedReceiver<DesktopInputEvent>,
    exit_tx: mpsc::UnboundedSender<TerminalExitEvent>,
    hooks: &ConnectHooks,
) -> Result<(u16, u16, tokio::task::AbortHandle)> {
    let (ssh_session, direct_host) =
        resolve_ssh_control_session(req, existing_tunnel, hooks).await?;

    ensure_remote_macos_agent(&ssh_session, hooks).await?;

    hooks.emit("handshake", Some("启动 60fps 硬件视频流".into()));

    let mut raw_key = [0u8; 32];
    SystemRandom::new()
        .fill(&mut raw_key)
        .map_err(|_| BastionError::Desktop("生成会话加密密钥失败".into()))?;
    let key_hex = hex_encode(&raw_key);

    let mut ctrl_channel = tokio::time::timeout(
        Duration::from_secs(10),
        ssh_session.handle.channel_open_session(),
    )
    .await
    .map_err(|_| BastionError::Desktop("打开 SSH 控制通道超时".into()))?
    .map_err(|e| BastionError::Desktop(format!("打开 SSH 控制通道失败: {e}")))?;

    let dial_strategy = classify_stream_dial_strategy(direct_host.as_deref());
    // Bind loopback only when SSH-tunneled; allow 0.0.0.0 only when racing direct LAN/Tailscale TCP.
    let bind_addr = match dial_strategy {
        StreamDialStrategy::RaceDirectWithHeadStart { .. } => "0.0.0.0",
        StreamDialStrategy::TunnelOnly => "127.0.0.1",
    };

    // Launch BastionStream.app via LaunchServices (`open -n -g`) so macOS runs it inside the
    // user's Aqua GUI session with its own `dev.bastionapp.stream` TCC attribution (not sshd).
    // The ephemeral session key is written to a 0600 file inside a 0700 dir and immediately
    // unlinked by BastionStream upon reading.
    let launch_cmd = format!(
        r#"sh -c '
umask 077
DIR=$(mktemp -d /tmp/bastion-stream.XXXXXX) || exit 1
AGENT_PID=""
cleanup() {{
  if [ -n "$AGENT_PID" ]; then kill "$AGENT_PID" 2>/dev/null || true; fi
  rm -rf "$DIR"
}}
trap cleanup EXIT INT TERM HUP
IFS= read -r CFG_LINE || exit 2
printf "%s\n" "$CFG_LINE" > "$DIR/cfg"
mkfifo "$DIR/ready" || exit 3
open -n -g --env "BASTION_STREAM_BIND={bind_addr}" "$HOME/{REMOTE_APP_REL}" --args --session-file "$DIR/cfg" --ready-file "$DIR/ready" --bind "{bind_addr}" >/dev/null 2>&1 || exit 4
IFS= read -r READY_LINE < "$DIR/ready" || exit 5
printf "%s\n" "$READY_LINE"
case "$READY_LINE" in
  READY\ *)
    set -- $READY_LINE
    AGENT_PID="$7"
    cat >/dev/null
    ;;
esac
'"#
    );
    ctrl_channel
        .exec(true, launch_cmd)
        .await
        .map_err(|e| BastionError::Desktop(format!("启动远端视频流服务失败: {e}")))?;

    let max_w = req.width.clamp(1280, 3840);
    let max_h = req.height.clamp(720, 2160);
    let cfg_line = format_stream_session_config(
        &key_hex,
        60,
        14_000_000,
        max_w,
        max_h,
        req.codec.as_deref(),
        false,
    );
    ctrl_channel
        .data(cfg_line.as_bytes())
        .await
        .map_err(|e| BastionError::Desktop(format!("发送会话密钥失败: {e}")))?;

    // Wait for `READY <port> <encW> <encH> ...` from agent stdout
    let mut stdout_buf = String::new();
    let mut stderr_buf = String::new();
    let ready_info = tokio::time::timeout(Duration::from_secs(15), async {
        while let Some(msg) = ctrl_channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => {
                    stdout_buf.push_str(&String::from_utf8_lossy(data.as_ref()));
                    while let Some(pos) = stdout_buf.find('\n') {
                        let line = stdout_buf[..pos].trim().to_string();
                        stdout_buf.drain(..=pos);
                        if let Some(rest) = line.strip_prefix("READY ") {
                            let parts: Vec<&str> = rest.split_whitespace().collect();
                            if parts.len() >= 3 {
                                let port: u16 = parts[0].parse().unwrap_or(0);
                                let w: u16 = parts[1].parse().unwrap_or(1920);
                                let h: u16 = parts[2].parse().unwrap_or(1080);
                                if port > 0 {
                                    return Ok((port, w, h));
                                }
                            }
                        } else if line == "ERR_PERMISSION:SCREEN_RECORDING" {
                            // Clear any stale ad-hoc CDHash TCC row so System Settings shows a fresh entry
                            let reset_cmd = format!(
                                r#"tccutil reset ScreenCapture dev.bastionapp.stream >/dev/null 2>&1 || true; open -n -g "$HOME/{REMOTE_APP_REL}" --args --request-permissions >/dev/null 2>&1 || true"#
                            );
                            let _ = ssh_session.exec_command(&reset_cmd, 6).await;
                            return Err(BastionError::Desktop(
                                "远端 Mac 尚未授予当前版本 BastionStream 屏幕录制权限：已自动清理旧版本签名缓存，请在远端重新打开「系统设置 → 隐私与安全性 → 屏幕录制」勾选 BastionStream 后重试"
                                    .into(),
                            ));
                        } else if let Some(err) = line.strip_prefix("ERR_") {
                            return Err(BastionError::Desktop(format!(
                                "远端视频流启动失败: {err}"
                            )));
                        }
                    }
                }
                ChannelMsg::ExtendedData { data, ext: 1 } => {
                    stderr_buf.push_str(&String::from_utf8_lossy(data.as_ref()));
                }
                ChannelMsg::Eof | ChannelMsg::Close => break,
                _ => {}
            }
        }
        Err(BastionError::Desktop(if stderr_buf.trim().is_empty() {
            "远端视频流服务意外退出".into()
        } else {
            format!("远端视频流服务退出: {}", stderr_buf.trim())
        }))
    })
    .await
    .map_err(|_| BastionError::Desktop("等待远端视频流就绪超时".into()))??;

    let (stream_port, enc_w, enc_h) = ready_info;

    // Race LAN/Tailscale direct TCP (150ms head-start, zero SSH double-encryption) against SSH
    // direct-tcpip; skip direct dial entirely for unresolved SSH aliases or non-LAN/WAN targets.
    hooks.emit("tcp_connecting", Some(format!("视频流 :{stream_port}")));
    let stream = match (dial_strategy, direct_host.as_deref()) {
        (StreamDialStrategy::RaceDirectWithHeadStart { head_start }, Some(host)) => {
            let direct_host_owned = host.to_string();
            let ssh_for_tunnel = Arc::clone(&ssh_session);
            race_direct_and_tunnel(
                async move {
                    let silent = ConnectHooks::default();
                    let tcp = connect_tcp_fast(
                        &direct_host_owned,
                        stream_port,
                        STREAM_DIRECT_DIAL_TIMEOUT,
                        &silent,
                    )
                    .await?;
                    Ok(DesktopStream::Tcp(tcp))
                },
                move || async move {
                    let silent = ConnectHooks::default();
                    open_tunneled_stream(ssh_for_tunnel, "127.0.0.1", stream_port, &silent)
                        .await
                        .map(|(s, _)| s)
                },
                head_start,
            )
            .await?
        }
        _ => {
            open_tunneled_stream(Arc::clone(&ssh_session), "127.0.0.1", stream_port, hooks)
                .await?
                .0
        }
    };

    hooks.emit("authenticating", None);
    let abort = run_authenticated_h264_stream(
        session_id,
        stream,
        raw_key,
        enc_w,
        enc_h,
        frame_tx,
        input_rx,
        exit_tx,
        hooks,
        Some((ssh_session, ctrl_channel)),
    )
    .await?;

    Ok((enc_w, enc_h, abort))
}

struct AbortOnDrop(Vec<tokio::task::AbortHandle>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        for h in &self.0 {
            h.abort();
        }
    }
}

/// Runs the encrypted 60fps H.264 stream + input + clipboard loop over any already-connected
/// stream (SSH direct/tunneled OR Peer-to-Peer LAN/Relay) using the shared AES-256-GCM key.
///
/// Uses independent reader, writer, and input tasks so incoming `read_exact` frames are NEVER
/// cancelled mid-packet by concurrent mouse/keyboard/resize events in a `tokio::select!`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_authenticated_h264_stream<S, G>(
    session_id: String,
    stream: S,
    raw_key: [u8; 32],
    enc_w: u16,
    enc_h: u16,
    frame_tx: DesktopFrameSender,
    mut input_rx: mpsc::UnboundedReceiver<DesktopInputEvent>,
    exit_tx: mpsc::UnboundedSender<TerminalExitEvent>,
    hooks: &ConnectHooks,
    keep_alive_guard: Option<G>,
) -> Result<tokio::task::AbortHandle>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    G: Send + 'static,
{
    let tx_key = build_aead_key(&raw_key)?;
    let rx_key = build_aead_key(&raw_key)?;

    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut tx_seq = 0u64;
    let mut rx_seq = 0u64;
    write_encrypted_frame(&mut writer, &tx_key, &mut tx_seq, &[TAG_HELLO]).await?;

    hooks.emit("opening_shell", None);

    let ws_ack_bridge = ws_bridge::take_ack_channel(&session_id);

    let task = tokio::spawn(async move {
        let _keep_guard = keep_alive_guard;

        if !(frame_tx)(encode_resize_frame(enc_w, enc_h)) {
            return;
        }

        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let ack_out_tx = out_tx.clone();
        let (fallback_ack_tx, mut fallback_ack_rx) = mpsc::unbounded_channel::<(u64, bool)>();
        let ws_connected_flag = ws_ack_bridge
            .as_ref()
            .map(|b| Arc::clone(&b.ws_connected));

        // Dedicated E2E ACK task: forwards real post-decode WS ACKs (`0xAC`) to `TAG_FRAME_ACK`
        // once WS is connected; before WS connects (or in tests), batches fallback ACKs with a
        // 25ms trailing flush timer so idle tail frames never remain un-ACKed.
        let ack_task = tokio::spawn(async move {
            let mut ws_ack_rx = ws_ack_bridge.map(|b| b.ack_rx);
            let mut frames_since_ack: u32 = 0;
            let mut last_ack_at = std::time::Instant::now();
            let mut pending_trailing_ts: Option<u64> = None;
            let flush_timer = tokio::time::sleep(Duration::from_secs(3600));
            tokio::pin!(flush_timer);

            let send_ack = |ts_us: u64| -> bool {
                let mut ack = [0u8; 9];
                ack[0] = TAG_FRAME_ACK;
                ack[1..9].copy_from_slice(&ts_us.to_le_bytes());
                ack_out_tx.send(ack.to_vec()).is_ok()
            };

            loop {
                tokio::select! {
                    biased;
                    maybe_ws_ts = async {
                        match ws_ack_rx.as_mut() {
                            Some(rx) => rx.recv().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        match maybe_ws_ts {
                            Some(ts_us) => {
                                pending_trailing_ts = None;
                                frames_since_ack = 0;
                                last_ack_at = std::time::Instant::now();
                                if !send_ack(ts_us) {
                                    break;
                                }
                            }
                            None => {
                                ws_ack_rx = None;
                            }
                        }
                    }
                    maybe_fb = fallback_ack_rx.recv() => {
                        let Some((ts_us, is_key)) = maybe_fb else {
                            break;
                        };
                        frames_since_ack = frames_since_ack.saturating_add(1);
                        if is_key
                            || frames_since_ack >= 2
                            || last_ack_at.elapsed() >= Duration::from_millis(40)
                        {
                            frames_since_ack = 0;
                            pending_trailing_ts = None;
                            last_ack_at = std::time::Instant::now();
                            if !send_ack(ts_us) {
                                break;
                            }
                        } else {
                            pending_trailing_ts = Some(ts_us);
                            flush_timer
                                .as_mut()
                                .reset(tokio::time::Instant::now() + Duration::from_millis(25));
                        }
                    }
                    _ = &mut flush_timer, if pending_trailing_ts.is_some() => {
                        if let Some(ts_us) = pending_trailing_ts.take() {
                            frames_since_ack = 0;
                            last_ack_at = std::time::Instant::now();
                            if !send_ack(ts_us) {
                                break;
                            }
                        }
                    }
                }
            }
        });

        // Dedicated encrypted writer task: serializes both input events and TAG_FRAME_ACK frames.
        let mut writer_task = tokio::spawn(async move {
            while let Some(payload) = out_rx.recv().await {
                if write_encrypted_frame(&mut writer, &tx_key, &mut tx_seq, &payload)
                    .await
                    .is_err()
                {
                    return "写入视频流控制指令失败".to_string();
                }
            }
            "用户主动断开".to_string()
        });

        // Dedicated input pump: coalesces MouseMove bursts without ever touching the TCP reader.
        let mut input_task = tokio::spawn(async move {
            while let Some(first_ev) = input_rx.recv().await {
                let mut events = Vec::with_capacity(4);
                if let DesktopInputEvent::MouseMove { mut x, mut y } = first_ev {
                    let mut trailing = None;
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
                        DesktopInputEvent::Close => return "用户主动断开".to_string(),
                        other => {
                            if let Some(payload) = encode_stream_input(other) {
                                if out_tx.send(payload).is_err() {
                                    return "写入视频流控制指令失败".to_string();
                                }
                            }
                        }
                    }
                }
            }
            "用户主动断开".to_string()
        });

        // Dedicated encrypted reader task: runs `read_encrypted_frame` uninterrupted end-to-end
        // and mutates decrypted frame headers in place for zero-copy video forwarding.
        let mut reader_task = tokio::spawn(async move {
            let mut current_dims = (enc_w, enc_h);
            loop {
                let mut payload = match read_encrypted_frame(&mut reader, &rx_key, &mut rx_seq).await
                {
                    Ok(p) => p,
                    Err(e) => return e.to_string(),
                };
                let Some(&tag) = payload.first() else { continue };
                let keep_going = match tag {
                    TAG_VIDEO_CONFIG if payload.len() > 5 => {
                        let new_w = u16::from_le_bytes([payload[1], payload[2]]);
                        let new_h = u16::from_le_bytes([payload[3], payload[4]]);
                        if new_w > 0 && new_h > 0 && (new_w, new_h) != current_dims {
                            current_dims = (new_w, new_h);
                            if !(frame_tx)(encode_resize_frame(new_w, new_h)) {
                                return "用户主动断开".to_string();
                            }
                        }
                        payload[0] = FRAME_TYPE_H264_CONFIG;
                        (frame_tx)(payload)
                    }
                    TAG_VIDEO_CONFIG_HEVC if payload.len() > 5 => {
                        let new_w = u16::from_le_bytes([payload[1], payload[2]]);
                        let new_h = u16::from_le_bytes([payload[3], payload[4]]);
                        if new_w > 0 && new_h > 0 && (new_w, new_h) != current_dims {
                            current_dims = (new_w, new_h);
                            if !(frame_tx)(encode_resize_frame(new_w, new_h)) {
                                return "用户主动断开".to_string();
                            }
                        }
                        payload[0] = FRAME_TYPE_HEVC_CONFIG;
                        (frame_tx)(payload)
                    }
                    TAG_VIDEO_CHUNK if payload.len() > 10 => {
                        let is_key = (payload[1] & 1) != 0;
                        let ts_us = u64::from_le_bytes([
                            payload[2], payload[3], payload[4], payload[5],
                            payload[6], payload[7], payload[8], payload[9],
                        ]);
                        // Wire TAG_VIDEO_CHUNK matches FRAME_TYPE_H264_CHUNK layout in place (zero copy)
                        payload[0] = FRAME_TYPE_H264_CHUNK;
                        payload[1] = u8::from(is_key);
                        let ok = (frame_tx)(payload);
                        let ws_active = ws_connected_flag
                            .as_ref()
                            .is_some_and(|f| f.load(Ordering::Acquire));
                        if ok && !ws_active {
                            let _ = fallback_ack_tx.send((ts_us, is_key));
                        }
                        ok
                    }
                    TAG_CLIPBOARD if payload.len() > 1 => {
                        let text = String::from_utf8_lossy(&payload[1..]);
                        (frame_tx)(encode_clipboard_frame(&text))
                    }
                    TAG_STATUS => {
                        let text = String::from_utf8_lossy(&payload[1..]);
                        (frame_tx)(encode_status_frame(&text))
                    }
                    _ => true,
                };
                if !keep_going {
                    return "用户主动断开".to_string();
                }
            }
        });

        let _abort_children = AbortOnDrop(vec![
            reader_task.abort_handle(),
            writer_task.abort_handle(),
            input_task.abort_handle(),
            ack_task.abort_handle(),
        ]);

        let reason = tokio::select! {
            r = &mut reader_task => r.unwrap_or_else(|_| "视频流读取任务异常退出".into()),
            r = &mut writer_task => r.unwrap_or_else(|_| "视频流写入任务异常退出".into()),
            r = &mut input_task => r.unwrap_or_else(|_| "用户主动断开".into()),
        };

        let _ = exit_tx.send(TerminalExitEvent { session_id, reason });
    });

    Ok(task.abort_handle())
}

fn encode_stream_input(ev: DesktopInputEvent) -> Option<Vec<u8>> {
    match ev {
        DesktopInputEvent::MouseMove { x, y } => {
            let mut out = Vec::with_capacity(5);
            out.push(TAG_MOUSE_MOVE);
            out.extend_from_slice(&x.to_le_bytes());
            out.extend_from_slice(&y.to_le_bytes());
            Some(out)
        }
        DesktopInputEvent::MouseButton {
            x,
            y,
            button,
            pressed,
        } => {
            let mut out = Vec::with_capacity(7);
            out.push(TAG_MOUSE_BUTTON);
            out.extend_from_slice(&x.to_le_bytes());
            out.extend_from_slice(&y.to_le_bytes());
            out.push(button);
            out.push(u8::from(pressed));
            Some(out)
        }
        DesktopInputEvent::MouseWheel {
            x,
            y,
            delta_x,
            delta_y,
        } => {
            let mut out = Vec::with_capacity(9);
            out.push(TAG_MOUSE_WHEEL);
            out.extend_from_slice(&x.to_le_bytes());
            out.extend_from_slice(&y.to_le_bytes());
            out.extend_from_slice(&delta_x.to_le_bytes());
            out.extend_from_slice(&delta_y.to_le_bytes());
            Some(out)
        }
        DesktopInputEvent::Key { code, key, pressed } => {
            if let Some(kc) = dom_code_to_mac_keycode(&code) {
                let mut out = Vec::with_capacity(4);
                out.push(TAG_KEY);
                out.extend_from_slice(&kc.to_le_bytes());
                out.push(u8::from(pressed));
                Some(out)
            } else if pressed && key.chars().count() == 1 {
                let mut out = Vec::with_capacity(1 + key.len());
                out.push(TAG_UNICODE_TEXT);
                out.extend_from_slice(key.as_bytes());
                Some(out)
            } else {
                None
            }
        }
        DesktopInputEvent::UnicodeText { text } if !text.is_empty() => {
            let mut out = Vec::with_capacity(1 + text.len());
            out.push(TAG_UNICODE_TEXT);
            out.extend_from_slice(text.as_bytes());
            Some(out)
        }
        DesktopInputEvent::ClipboardText { text } if !text.is_empty() => {
            let capped = truncate_utf8_bytes(&text, MAX_OUTBOUND_CLIPBOARD_BYTES);
            let mut out = Vec::with_capacity(1 + capped.len());
            out.push(TAG_CLIPBOARD_SET);
            out.extend_from_slice(capped.as_bytes());
            Some(out)
        }
        DesktopInputEvent::Resize { width, height } => {
            let w = (width.clamp(640, 3840) / 2) * 2;
            let h = (height.clamp(480, 2160) / 2) * 2;
            let mut out = Vec::with_capacity(5);
            out.push(TAG_RESIZE);
            out.extend_from_slice(&w.to_le_bytes());
            out.extend_from_slice(&h.to_le_bytes());
            Some(out)
        }
        DesktopInputEvent::Refresh => Some(vec![TAG_REQUEST_KEYFRAME]),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desktop::{
        encode_h264_chunk_frame, encode_h264_config_frame, encode_hevc_config_frame,
    };

    #[tokio::test]
    async fn aes_gcm_stream_frame_roundtrip_and_tamper_rejection() {
        let raw_key = [0x42u8; 32];
        let tx_key = build_aead_key(&raw_key).unwrap();
        let rx_key = build_aead_key(&raw_key).unwrap();

        let (mut a, mut b) = tokio::io::duplex(256);
        let mut tx_seq = 0u64;
        // Simulate server->client direction for read_encrypted_frame test
        let mut msg = b"hello-h264".to_vec();
        tx_key
            .seal_in_place_append_tag(make_nonce(DIR_SERVER_TO_CLIENT, 0), Aad::empty(), &mut msg)
            .unwrap();
        a.write_all(&(msg.len() as u32).to_be_bytes()).await.unwrap();
        a.write_all(&msg).await.unwrap();

        let mut rx_seq = 0u64;
        let plain = read_encrypted_frame(&mut b, &rx_key, &mut rx_seq)
            .await
            .unwrap();
        assert_eq!(plain, b"hello-h264");
        assert_eq!(rx_seq, 1);

        // Tampered ciphertext must be rejected
        let mut tampered = b"hello-h264".to_vec();
        tx_key
            .seal_in_place_append_tag(make_nonce(DIR_SERVER_TO_CLIENT, 1), Aad::empty(), &mut tampered)
            .unwrap();
        tampered[0] ^= 0xff;
        a.write_all(&(tampered.len() as u32).to_be_bytes())
            .await
            .unwrap();
        a.write_all(&tampered).await.unwrap();
        assert!(read_encrypted_frame(&mut b, &rx_key, &mut rx_seq).await.is_err());

        // Client->server write_encrypted_frame produces valid single-packet length-prefixed ciphertext+tag
        write_encrypted_frame(&mut a, &tx_key, &mut tx_seq, &[TAG_HELLO])
            .await
            .unwrap();
        assert_eq!(tx_seq, 1);
        let mut len_buf = [0u8; 4];
        b.read_exact(&mut len_buf).await.unwrap();
        let c2s_len = u32::from_be_bytes(len_buf) as usize;
        assert_eq!(c2s_len, 1 + AES_256_GCM.tag_len());
        let mut c2s_body = vec![0u8; c2s_len];
        b.read_exact(&mut c2s_body).await.unwrap();
        let opened = rx_key
            .open_in_place(make_nonce(DIR_CLIENT_TO_SERVER, 0), Aad::empty(), &mut c2s_body)
            .unwrap();
        assert_eq!(opened, &[TAG_HELLO]);
    }

    #[test]
    fn encodes_h264_config_and_chunk_wire_frames() {
        let cfg = encode_h264_config_frame(1920, 1080, &[1, 0x64, 0x00, 0x28]);
        assert_eq!(cfg[0], super::super::FRAME_TYPE_H264_CONFIG);
        assert_eq!(u16::from_le_bytes([cfg[1], cfg[2]]), 1920);
        assert_eq!(u16::from_le_bytes([cfg[3], cfg[4]]), 1080);
        assert_eq!(&cfg[5..], &[1, 0x64, 0x00, 0x28]);

        let hevc = encode_hevc_config_frame(2560, 1440, &[1, 0x01, 0x60, 0x00]);
        assert_eq!(hevc[0], super::super::FRAME_TYPE_HEVC_CONFIG);
        assert_eq!(u16::from_le_bytes([hevc[1], hevc[2]]), 2560);
        assert_eq!(u16::from_le_bytes([hevc[3], hevc[4]]), 1440);
        assert_eq!(&hevc[5..], &[1, 0x01, 0x60, 0x00]);

        let chunk = encode_h264_chunk_frame(true, 123_456, &[0, 0, 0, 2, 0x65, 0x88]);
        assert_eq!(chunk[0], super::super::FRAME_TYPE_H264_CHUNK);
        assert_eq!(chunk[1], 1);
        assert_eq!(
            u64::from_le_bytes(chunk[2..10].try_into().unwrap()),
            123_456
        );
        assert_eq!(&chunk[10..], &[0, 0, 0, 2, 0x65, 0x88]);
    }

    #[test]
    fn formats_stream_session_config_with_key_value_tokens() {
        let key_hex = "a".repeat(64);
        let line = format_stream_session_config(&key_hex, 60, 12_000_000, 1920, 1080, None, false);
        assert_eq!(
            line,
            format!("KEY={key_hex} FPS=60 BITRATE=12000000 WIDTH=1920 HEIGHT=1080 CODEC=H264 CURSOR=0\n")
        );
        let hevc_line =
            format_stream_session_config(&key_hex, 60, 12_000_000, 1920, 1080, Some("hevc"), true);
        assert_eq!(
            hevc_line,
            format!("KEY={key_hex} FPS=60 BITRATE=12000000 WIDTH=1920 HEIGHT=1080 CODEC=HEVC CURSOR=1\n")
        );
    }

    #[tokio::test]
    async fn stream_reader_survives_concurrent_input_flood_over_chunked_tcp() {
        let raw_key = [0x7au8; 32];
        let srv_tx_key = build_aead_key(&raw_key).unwrap();
        let srv_rx_key = build_aead_key(&raw_key).unwrap();
        let (client_stream, server_stream) = tokio::io::duplex(256 * 1024);

        let (input_tx, input_rx) = mpsc::unbounded_channel::<DesktopInputEvent>();
        let (exit_tx, mut exit_rx) = mpsc::unbounded_channel::<TerminalExitEvent>();
        let received = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
        let received_cb = Arc::clone(&received);
        let frame_tx: DesktopFrameSender = Arc::new(move |bytes| {
            received_cb.lock().unwrap().push(bytes);
            true
        });

        let hooks = ConnectHooks::default();
        let abort = run_authenticated_h264_stream(
            "stream-cancel-safety".into(),
            client_stream,
            raw_key,
            1280,
            720,
            frame_tx,
            input_rx,
            exit_tx,
            &hooks,
            None::<()>,
        )
        .await
        .unwrap();

        // Drain server-side incoming frames (TAG_HELLO + flooded MouseMove + TAG_FRAME_ACK)
        let (mut srv_read, mut srv_write) = tokio::io::split(server_stream);
        let srv_reader = tokio::spawn(async move {
            let mut seq = 0u64;
            let mut got_hello = false;
            let mut got_ack = false;
            loop {
                let mut len_buf = [0u8; 4];
                if srv_read.read_exact(&mut len_buf).await.is_err() {
                    break;
                }
                let len = u32::from_be_bytes(len_buf) as usize;
                let mut buf = vec![0u8; len];
                if srv_read.read_exact(&mut buf).await.is_err() {
                    break;
                }
                let plain = srv_rx_key
                    .open_in_place(make_nonce(DIR_CLIENT_TO_SERVER, seq), Aad::empty(), &mut buf)
                    .unwrap();
                seq += 1;
                if plain.first() == Some(&TAG_HELLO) {
                    got_hello = true;
                } else if plain.first() == Some(&TAG_FRAME_ACK) {
                    got_ack = true;
                }
            }
            (got_hello, got_ack)
        });

        // Simultaneously flood input_rx with MouseMove/Resize/Refresh while sending a 32KB keyframe
        // dripped in 512-byte chunks across yields (would instantly corrupt non-cancel-safe select!).
        let flood_tx = input_tx.clone();
        let flooder = tokio::spawn(async move {
            for i in 0..160u16 {
                let _ = flood_tx.send(DesktopInputEvent::MouseMove { x: i * 4, y: i * 2 });
                if i % 10 == 0 {
                    let _ = flood_tx.send(DesktopInputEvent::Resize {
                        width: 1280,
                        height: 720,
                    });
                }
                tokio::task::yield_now().await;
            }
        });

        let mut srv_seq = 0u64;
        // Frame 0: TAG_VIDEO_CONFIG
        let mut cfg = vec![TAG_VIDEO_CONFIG, 0x00, 0x05, 0xd0, 0x02, 1, 0x64, 0, 0x20];
        srv_tx_key
            .seal_in_place_append_tag(make_nonce(DIR_SERVER_TO_CLIENT, srv_seq), Aad::empty(), &mut cfg)
            .unwrap();
        srv_seq += 1;
        srv_write.write_all(&(cfg.len() as u32).to_be_bytes()).await.unwrap();
        srv_write.write_all(&cfg).await.unwrap();

        // Frame 1..=6: 32KB keyframe + delta chunks split into small 512-byte pieces with yields
        for idx in 0..6u64 {
            let mut plain = vec![TAG_VIDEO_CHUNK, if idx == 0 { 1 } else { 0 }];
            plain.extend_from_slice(&((idx + 1) * 16_666).to_le_bytes());
            let body_len = if idx == 0 { 32 * 1024 } else { 4 * 1024 };
            plain.extend(std::iter::repeat_n((idx as u8).wrapping_add(0x33), body_len));
            srv_tx_key
                .seal_in_place_append_tag(
                    make_nonce(DIR_SERVER_TO_CLIENT, srv_seq),
                    Aad::empty(),
                    &mut plain,
                )
                .unwrap();
            srv_seq += 1;
            let mut wire = Vec::with_capacity(4 + plain.len());
            wire.extend_from_slice(&(plain.len() as u32).to_be_bytes());
            wire.extend_from_slice(&plain);
            for chunk in wire.chunks(512) {
                srv_write.write_all(chunk).await.unwrap();
                tokio::task::yield_now().await;
            }
        }

        flooder.await.unwrap();
        // Wait briefly for all 1 resize + 1 config + 6 chunks = 8 frames to arrive
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while received.lock().unwrap().len() < 8 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(received.lock().unwrap().len(), 8);
        assert!(exit_rx.try_recv().is_err(), "stream must not exit prematurely");

        let _ = input_tx.send(DesktopInputEvent::Close);
        let exit = tokio::time::timeout(Duration::from_secs(2), exit_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(exit.reason, "用户主动断开");

        drop(srv_write);
        let (got_hello, got_ack) = srv_reader.await.unwrap();
        assert!(got_hello);
        assert!(got_ack);
        abort.abort();
    }

    #[test]
    fn outbound_clipboard_is_capped_at_1mb_on_utf8_boundary() {
        // Multi-byte UTF-8 characters (3 bytes each) exceeding 1 MiB
        let big = "中".repeat(400_000);
        let pkt = encode_stream_input(DesktopInputEvent::ClipboardText { text: big }).unwrap();
        assert_eq!(pkt[0], TAG_CLIPBOARD_SET);
        assert!(pkt.len() - 1 <= MAX_OUTBOUND_CLIPBOARD_BYTES);
        assert!(std::str::from_utf8(&pkt[1..]).is_ok());
    }

    #[test]
    fn encodes_tag_resize_wire_frame_with_even_bounds_and_no_tag_collision() {
        let all_c2s_tags = [
            TAG_MOUSE_MOVE,
            TAG_MOUSE_BUTTON,
            TAG_MOUSE_WHEEL,
            TAG_KEY,
            TAG_UNICODE_TEXT,
            TAG_CLIPBOARD_SET,
            TAG_REQUEST_KEYFRAME,
            TAG_FRAME_ACK,
            TAG_RESIZE,
        ];
        let unique: std::collections::HashSet<u8> = all_c2s_tags.into_iter().collect();
        assert_eq!(unique.len(), all_c2s_tags.len(), "wire tags must not collide");
        assert_eq!(TAG_RESIZE, 0x18);

        let pkt = encode_stream_input(DesktopInputEvent::Resize {
            width: 2560,
            height: 1440,
        })
        .unwrap();
        assert_eq!(pkt, vec![TAG_RESIZE, 0x00, 0x0A, 0xA0, 0x05]);

        // Odd & out-of-range dimensions clamp to safe even bounds
        let small = encode_stream_input(DesktopInputEvent::Resize {
            width: 100,
            height: 100,
        })
        .unwrap();
        assert_eq!(u16::from_le_bytes([small[1], small[2]]), 640);
        assert_eq!(u16::from_le_bytes([small[3], small[4]]), 480);

        let huge_odd = encode_stream_input(DesktopInputEvent::Resize {
            width: 4001,
            height: 2999,
        })
        .unwrap();
        assert_eq!(u16::from_le_bytes([huge_odd[1], huge_odd[2]]), 3840);
        assert_eq!(u16::from_le_bytes([huge_odd[3], huge_odd[4]]), 2160);

        let odd = encode_stream_input(DesktopInputEvent::Resize {
            width: 1921,
            height: 1081,
        })
        .unwrap();
        assert_eq!(u16::from_le_bytes([odd[1], odd[2]]), 1920);
        assert_eq!(u16::from_le_bytes([odd[3], odd[4]]), 1080);
    }

    #[test]
    fn classifies_lan_tailscale_vs_wan_and_ssh_alias_dial_strategies() {
        let lan = StreamDialStrategy::RaceDirectWithHeadStart {
            head_start: STREAM_DIRECT_HEAD_START,
        };
        for host in [
            "192.168.31.42",
            "10.0.0.5",
            "172.16.10.2",
            "100.90.247.34",
            "100.127.0.1",
            "169.254.10.5",
            "fd12::1",
            "[fe80::1]",
            "mac-mini.local",
            "studio.lan.",
        ] {
            assert_eq!(
                classify_stream_dial_strategy(Some(host)),
                lan,
                "expected LAN/Tailscale race strategy for {host}"
            );
        }

        for host in [
            None,
            Some(""),
            Some("   "),
            Some("localhost"),
            Some("127.0.0.1"),
            Some("::1"),
            Some("0.0.0.0"),
            Some("43.165.64.253"),
            Some("117.161.16.45"),
            Some("8.8.8.8"),
            Some("2606:4700::1"),
            Some("yan-mac"),
            Some("prod-mac.example.com"),
        ] {
            assert_eq!(
                classify_stream_dial_strategy(host),
                StreamDialStrategy::TunnelOnly,
                "expected TunnelOnly strategy for {host:?}"
            );
        }
    }

    #[tokio::test]
    async fn direct_vs_tunnel_race_prefers_fast_direct_and_recovers_fast_on_stall_or_error() {
        use std::sync::atomic::AtomicBool;

        // Bind a tiny loopback listener so we can construct real TcpStream winners
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move {
            while let Ok((_s, _)) = listener.accept().await {}
        });

        let make_mock_tunnel = || async {
            let s = tokio::net::TcpStream::connect(addr).await.unwrap();
            Ok(DesktopStream::Tcp(s))
        };

        // 1. Fast direct TCP wins before head-start expires -> tunnel must never start
        let tunnel_started = Arc::new(AtomicBool::new(false));
        let ts_clone = Arc::clone(&tunnel_started);
        let winner = race_direct_and_tunnel(
            async {
                let s = tokio::net::TcpStream::connect(addr).await.unwrap();
                Ok(DesktopStream::Tcp(s))
            },
            move || {
                ts_clone.store(true, Ordering::SeqCst);
                make_mock_tunnel()
            },
            Duration::from_millis(150),
        )
        .await
        .unwrap();
        assert!(matches!(winner, DesktopStream::Tcp(_)));
        assert!(
            !tunnel_started.load(Ordering::SeqCst),
            "fast direct LAN TCP must not start SSH tunnel"
        );

        // 2. Direct fails immediately -> tunnel launches immediately without sleeping full 150ms
        let tunnel_started_err = Arc::new(AtomicBool::new(false));
        let tse_clone = Arc::clone(&tunnel_started_err);
        let t0 = std::time::Instant::now();
        let _winner2 = race_direct_and_tunnel(
            async { Err(BastionError::Desktop("connection refused".into())) },
            move || {
                tse_clone.store(true, Ordering::SeqCst);
                make_mock_tunnel()
            },
            Duration::from_millis(500),
        )
        .await
        .unwrap();
        assert!(tunnel_started_err.load(Ordering::SeqCst));
        assert!(
            t0.elapsed() < Duration::from_millis(250),
            "fast direct failure must not stall for the head-start duration: {:?}",
            t0.elapsed()
        );

        // 3. Direct stalls indefinitely (firewalled) -> tunnel starts at ~150ms head-start and wins
        let tunnel_started_stall = Arc::new(AtomicBool::new(false));
        let tss_clone = Arc::clone(&tunnel_started_stall);
        let t1 = std::time::Instant::now();
        let _winner3 = race_direct_and_tunnel(
            std::future::pending::<Result<DesktopStream>>(),
            move || {
                tss_clone.store(true, Ordering::SeqCst);
                make_mock_tunnel()
            },
            Duration::from_millis(60),
        )
        .await
        .unwrap();
        assert!(tunnel_started_stall.load(Ordering::SeqCst));
        assert!(
            t1.elapsed() >= Duration::from_millis(50) && t1.elapsed() < Duration::from_millis(400),
            "stalled direct must fail over to tunnel right after head-start: {:?}",
            t1.elapsed()
        );

        accept_task.abort();
    }

    #[tokio::test]
    async fn stream_dynamic_resize_sends_tag_resize_and_forwards_updated_config_resolution() {
        let raw_key = [0x55u8; 32];
        let srv_tx_key = build_aead_key(&raw_key).unwrap();
        let srv_rx_key = build_aead_key(&raw_key).unwrap();
        let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);

        let (input_tx, input_rx) = mpsc::unbounded_channel::<DesktopInputEvent>();
        let (exit_tx, _exit_rx) = mpsc::unbounded_channel::<TerminalExitEvent>();
        let (frames_tx, mut frames_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let frame_tx: DesktopFrameSender = Arc::new(move |b| frames_tx.send(b).is_ok());

        let hooks = ConnectHooks::default();
        let abort = run_authenticated_h264_stream(
            "stream-dynamic-resize".into(),
            client_stream,
            raw_key,
            1280,
            720,
            frame_tx,
            input_rx,
            exit_tx,
            &hooks,
            None::<()>,
        )
        .await
        .unwrap();

        let (mut srv_read, mut srv_write) = tokio::io::split(server_stream);

        // Client triggers dynamic resize to 2560x1440
        input_tx
            .send(DesktopInputEvent::Resize {
                width: 2560,
                height: 1440,
            })
            .unwrap();

        // Server reads TAG_HELLO (seq 0) and TAG_RESIZE (seq 1)
        let mut got_resize = None;
        for srv_rx_seq in 0..2u64 {
            let mut len_buf = [0u8; 4];
            srv_read.read_exact(&mut len_buf).await.unwrap();
            let len = u32::from_be_bytes(len_buf) as usize;
            let mut buf = vec![0u8; len];
            srv_read.read_exact(&mut buf).await.unwrap();
            let plain = srv_rx_key
                .open_in_place(make_nonce(DIR_CLIENT_TO_SERVER, srv_rx_seq), Aad::empty(), &mut buf)
                .unwrap()
                .to_vec();
            if plain[0] == TAG_RESIZE {
                got_resize = Some((
                    u16::from_le_bytes([plain[1], plain[2]]),
                    u16::from_le_bytes([plain[3], plain[4]]),
                ));
            }
        }
        assert_eq!(got_resize, Some((2560, 1440)));

        // Server responds with new TAG_VIDEO_CONFIG at 2560x1440
        let mut cfg = vec![TAG_VIDEO_CONFIG, 0x00, 0x0A, 0xA0, 0x05, 1, 0x64, 0, 0x33];
        srv_tx_key
            .seal_in_place_append_tag(make_nonce(DIR_SERVER_TO_CLIENT, 0), Aad::empty(), &mut cfg)
            .unwrap();
        srv_write.write_all(&(cfg.len() as u32).to_be_bytes()).await.unwrap();
        srv_write.write_all(&cfg).await.unwrap();

        // Client receives initial 1280x720 resize, then dynamic 2560x1440 resize, then H264_CONFIG
        let f0 = tokio::time::timeout(Duration::from_secs(2), frames_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(f0[0], super::super::FRAME_TYPE_RESIZE);
        assert_eq!(u16::from_le_bytes([f0[1], f0[2]]), 1280);
        assert_eq!(u16::from_le_bytes([f0[3], f0[4]]), 720);

        let f1 = tokio::time::timeout(Duration::from_secs(2), frames_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(f1[0], super::super::FRAME_TYPE_RESIZE);
        assert_eq!(u16::from_le_bytes([f1[1], f1[2]]), 2560);
        assert_eq!(u16::from_le_bytes([f1[3], f1[4]]), 1440);

        let f2 = tokio::time::timeout(Duration::from_secs(2), frames_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(f2[0], FRAME_TYPE_H264_CONFIG);
        assert_eq!(u16::from_le_bytes([f2[1], f2[2]]), 2560);
        assert_eq!(u16::from_le_bytes([f2[3], f2[4]]), 1440);

        let _ = input_tx.send(DesktopInputEvent::Close);
        abort.abort();
    }
}
