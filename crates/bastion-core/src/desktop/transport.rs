use crate::ssh::client::{connect_tcp_fast, lazy_keychain_resolver, resolve_jump_spec};
use crate::ssh::{ConnectHooks, ConnectRequest, ConnectedSshSession, HostKeyPolicy};
use crate::{BastionError, Result};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio::net::TcpStream;

pub(crate) struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Unified `Send + Sync + Unpin` async transport for RDP and VNC:
/// supports both direct TCP (with RFC 8305 Happy Eyeballs & `TCP_NODELAY`) and
/// zero-exposure SSH `direct-tcpip` tunneling through any Bastion SSH / `~/.ssh/config` jump host.
pub(crate) enum DesktopStream {
    Tcp(TcpStream),
    Tunneled {
        stream: DuplexStream,
        _pump: AbortOnDrop,
        _ssh: Arc<ConnectedSshSession>,
    },
}

impl AsyncRead for DesktopStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            DesktopStream::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            DesktopStream::Tunneled { stream, .. } => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for DesktopStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            DesktopStream::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            DesktopStream::Tunneled { stream, .. } => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            DesktopStream::Tcp(s) => Pin::new(s).poll_flush(cx),
            DesktopStream::Tunneled { stream, .. } => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            DesktopStream::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            DesktopStream::Tunneled { stream, .. } => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

fn format_tunnel_open_error(clean_host: &str, port: u16, err: russh::Error) -> BastionError {
    match err {
        russh::Error::ChannelOpenFailure(russh::ChannelOpenFailure::ConnectFailed) => {
            let hint = match port {
                3389 => format!(
                    "远端未监听 {clean_host}:3389 (RDP)，macOS 屏幕共享请改用 VNC 5900，Linux 请先启用 xrdp"
                ),
                5900..=5902 => format!(
                    "远端未监听 {clean_host}:{port} (VNC)，请确认已开启屏幕共享或 VNC 服务，Windows 请改用 RDP 3389"
                ),
                _ => format!("远端未监听 {clean_host}:{port} 或拒绝连接 (ConnectFailed)"),
            };
            BastionError::Desktop(hint)
        }
        russh::Error::ChannelOpenFailure(russh::ChannelOpenFailure::AdministrativelyProhibited) => {
            BastionError::Desktop(format!(
                "远端 SSH 服务端禁止转发至 {clean_host}:{port}，请在 sshd_config 中启用 AllowTcpForwarding yes"
            ))
        }
        other => BastionError::Desktop(format!("通过 SSH 隧道连接 {clean_host}:{port} 失败: {other}")),
    }
}

pub(crate) async fn open_tunneled_stream(
    ssh_session: Arc<ConnectedSshSession>,
    clean_host: &str,
    port: u16,
    hooks: &ConnectHooks,
) -> Result<(DesktopStream, SocketAddr)> {
    hooks.emit("tcp_connecting", Some(format!("{clean_host}:{port}")));
    let tcpip_ch = tokio::time::timeout(
        Duration::from_secs(15),
        ssh_session
            .handle
            .channel_open_direct_tcpip(clean_host, u32::from(port), "127.0.0.1", 0),
    )
    .await
    .map_err(|_| BastionError::Desktop("SSH 隧道转发通道超时".into()))?
    .map_err(|e| format_tunnel_open_error(clean_host, port, e))?;

    let (client_end, mut bridge_end) = tokio::io::duplex(256 * 1024);
    let mut ssh_stream = tcpip_ch.into_stream();
    let pump_task = tokio::spawn(async move {
        let _ = tokio::io::copy_bidirectional(&mut bridge_end, &mut ssh_stream).await;
    });

    let local_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    Ok((
        DesktopStream::Tunneled {
            stream: client_end,
            _pump: AbortOnDrop(pump_task.abort_handle()),
            _ssh: ssh_session,
        },
        local_addr,
    ))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn connect_desktop_transport(
    host: &str,
    port: u16,
    proxy_jump: Option<&str>,
    existing_tunnel: Option<Arc<ConnectedSshSession>>,
    default_ssh_user: &str,
    host_key_policy: HostKeyPolicy,
    known_hosts_path: Option<PathBuf>,
    hooks: &ConnectHooks,
) -> Result<(DesktopStream, SocketAddr)> {
    let clean_host = host.trim();
    if clean_host.is_empty() {
        return Err(BastionError::InvalidInput("主机地址不能为空".into()));
    }

    if let Some(ssh_session) = existing_tunnel {
        return open_tunneled_stream(ssh_session, clean_host, port, hooks).await;
    }

    if let Some(jump_spec) = proxy_jump.map(str::trim).filter(|s| !s.is_empty()) {
        let hops: Vec<&str> = jump_spec
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        let (immediate_hop, remaining_jumps) = match hops.split_last() {
            Some((last, rest)) => (
                *last,
                if rest.is_empty() {
                    None
                } else {
                    Some(rest.join(","))
                },
            ),
            None => (jump_spec, None),
        };

        hooks.emit("proxy_jump", Some(immediate_hop.to_string()));
        let resolved = resolve_jump_spec(immediate_hop, default_ssh_user).await;
        let effective_jump = remaining_jumps.or(resolved.nested_proxy_jump);
        let jump_req = ConnectRequest {
            hostname: resolved.hostname,
            port: resolved.port,
            username: resolved.username,
            auth_kind: if resolved.identity_file.is_some() {
                "key".into()
            } else {
                "auto".into()
            },
            identity_file: resolved.identity_file,
            proxy_jump: effective_jump,
            keepalive_secs: 20,
            host_key_policy,
            known_hosts_path,
            ..Default::default()
        };

        let mut jump_hooks = hooks.for_jump();
        jump_hooks.resolve_password = lazy_keychain_resolver(resolved.keychain_account);
        let jump_session = Arc::new(
            ConnectedSshSession::connect_with_hooks(&jump_req, jump_hooks).await?,
        );

        return open_tunneled_stream(jump_session, clean_host, port, hooks).await;
    }

    let tcp = connect_tcp_fast(clean_host, port, Duration::from_secs(12), hooks).await?;
    let local_addr = tcp
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
    Ok((DesktopStream::Tcp(tcp), local_addr))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_tunnel_connect_failed_with_protocol_hint() {
        let rdp = format_tunnel_open_error(
            "127.0.0.1",
            3389,
            russh::Error::ChannelOpenFailure(russh::ChannelOpenFailure::ConnectFailed),
        )
        .to_string();
        assert!(rdp.contains("VNC 5900") && rdp.contains("3389"), "{rdp}");

        let vnc = format_tunnel_open_error(
            "127.0.0.1",
            5900,
            russh::Error::ChannelOpenFailure(russh::ChannelOpenFailure::ConnectFailed),
        )
        .to_string();
        assert!(vnc.contains("RDP 3389") && vnc.contains("5900"), "{vnc}");

        let denied = format_tunnel_open_error(
            "127.0.0.1",
            3389,
            russh::Error::ChannelOpenFailure(russh::ChannelOpenFailure::AdministrativelyProhibited),
        )
        .to_string();
        assert!(denied.contains("AllowTcpForwarding"), "{denied}");
    }
}
