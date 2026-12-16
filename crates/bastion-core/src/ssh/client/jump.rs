use crate::ssh::{parse_host_port, ConnectHooks, LazyPasswordResolver};
use crate::ssh_config::parse_default_ssh_config;
use crate::vault::load_vault;
use crate::{BastionError, Result};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;

#[cfg(target_os = "macos")]
fn is_private_lan_addr(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_link_local()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            (v6.segments()[0] & 0xfe00) == 0xfc00 || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

fn format_tcp_connect_error(
    host: &str,
    port: u16,
    addr: Option<SocketAddr>,
    err: std::io::Error,
) -> BastionError {
    #[cfg(target_os = "macos")]
    {
        let is_ehostunreach = err.raw_os_error() == Some(65);
        let is_lan = addr.is_some_and(|a| is_private_lan_addr(a.ip()))
            || host.parse::<IpAddr>().is_ok_and(is_private_lan_addr)
            || host.to_ascii_lowercase().ends_with(".local");
        if is_ehostunreach && is_lan {
            return BastionError::Ssh(format!(
                "连接 {host}:{port} 被 macOS 本地网络权限拦截 (os error 65)，请在「系统设置 → 隐私与安全性 → 本地网络」允许 Bastion 后重启应用"
            ));
        }
    }
    let _ = addr;
    BastionError::Ssh(format!("连接 {host}:{port} 失败: {err}"))
}

/// True RFC 8305 Happy-Eyeballs TCP dialer with explicit TCP_NODELAY:
/// - Skips DNS completely for IP literals.
/// - Orders IPv4 ahead of IPv6 on mixed LANs where AAAA often blackholes.
/// - Launches the next candidate immediately when an earlier address fails early (e.g. ECONNREFUSED)
///   OR after 100ms stagger, avoiding unnecessary dead stalls.
pub(crate) async fn connect_tcp_fast(
    host: &str,
    port: u16,
    timeout_dur: Duration,
    hooks: &ConnectHooks,
) -> Result<TcpStream> {
    let clean_host = host
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or_else(|| host.trim());
    let ordered: Vec<SocketAddr> = if let Ok(ip) = clean_host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        hooks.emit("resolving", Some(clean_host.to_string()));
        let addrs: Vec<SocketAddr> = tokio::time::timeout(
            timeout_dur,
            tokio::net::lookup_host((clean_host, port)),
        )
        .await
        .map_err(|_| BastionError::Ssh(format!("解析主机 {clean_host} 超时")))?
        .map_err(|e| BastionError::Ssh(format!("无法解析主机 {clean_host}: {e}")))?
        .collect();

        if addrs.is_empty() {
            return Err(BastionError::Ssh(format!("无法解析主机 {host}")));
        }

        let mut ordered = Vec::with_capacity(addrs.len());
        for a in &addrs {
            if a.is_ipv4() {
                ordered.push(*a);
            }
        }
        for a in &addrs {
            if a.is_ipv6() {
                ordered.push(*a);
            }
        }
        ordered
    };

    hooks.emit("tcp_connecting", Some(format!("{host}:{port}")));

    if ordered.len() == 1 {
        let stream = tokio::time::timeout(timeout_dur, TcpStream::connect(ordered[0]))
            .await
            .map_err(|_| BastionError::Ssh(format!("连接 {host}:{port} 超时")))?
            .map_err(|e| format_tcp_connect_error(host, port, Some(ordered[0]), e))?;
        let _ = stream.set_nodelay(true);
        return Ok(stream);
    }

    let candidates: Vec<SocketAddr> = ordered.into_iter().take(6).collect();
    let deadline = tokio::time::Instant::now() + timeout_dur;
    let mut join_set = tokio::task::JoinSet::new();
    let mut last_err: Option<std::io::Error> = None;

    join_set.spawn(TcpStream::connect(candidates[0]));
    let mut next_idx = 1usize;

    loop {
        if next_idx < candidates.len() {
            let stagger = tokio::time::sleep(Duration::from_millis(100));
            tokio::pin!(stagger);

            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => {
                    join_set.abort_all();
                    break;
                }
                _ = &mut stagger => {
                    join_set.spawn(TcpStream::connect(candidates[next_idx]));
                    next_idx += 1;
                }
                maybe_res = join_set.join_next() => {
                    match maybe_res {
                        Some(Ok(Ok(stream))) => {
                            let _ = stream.set_nodelay(true);
                            join_set.abort_all();
                            return Ok(stream);
                        }
                        Some(Ok(Err(e))) => {
                            last_err = Some(e);
                            join_set.spawn(TcpStream::connect(candidates[next_idx]));
                            next_idx += 1;
                        }
                        Some(Err(_)) | None => {
                            join_set.spawn(TcpStream::connect(candidates[next_idx]));
                            next_idx += 1;
                        }
                    }
                }
            }
        } else {
            match tokio::time::timeout_at(deadline, join_set.join_next()).await {
                Ok(Some(Ok(Ok(stream)))) => {
                    let _ = stream.set_nodelay(true);
                    join_set.abort_all();
                    return Ok(stream);
                }
                Ok(Some(Ok(Err(e)))) => last_err = Some(e),
                Ok(Some(Err(_))) => {}
                Ok(None) | Err(_) => {
                    join_set.abort_all();
                    break;
                }
            }
        }
    }

    match last_err {
        Some(e) => Err(format_tcp_connect_error(host, port, candidates.first().copied(), e)),
        None => Err(BastionError::Ssh(format!("连接 {host}:{port} 超时"))),
    }
}

pub(crate) struct ResolvedJumpTarget {
    pub hostname: String,
    pub port: u16,
    pub username: String,
    pub identity_file: Option<String>,
    pub identity_files: Vec<String>,
    pub identities_only: bool,
    pub nested_proxy_jump: Option<String>,
    pub keychain_account: Option<String>,
}

pub(crate) async fn resolve_jump_spec(spec: &str, default_user: &str) -> ResolvedJumpTarget {
    let trimmed = spec.trim().to_string();
    let fallback_user = default_user.to_string();
    tokio::task::spawn_blocking(move || {
        // Check Bastion vault hosts first, then ~/.ssh/config aliases
        for h in load_vault().hosts {
            if h.name.eq_ignore_ascii_case(&trimmed) {
                let acct = crate::keychain::host_account_key(&h);
                return ResolvedJumpTarget {
                    hostname: h.hostname,
                    port: h.port,
                    username: h.username,
                    identity_file: h.identity_file,
                    identity_files: h.identity_files,
                    identities_only: h.identities_only,
                    nested_proxy_jump: h.proxy_jump,
                    keychain_account: Some(acct),
                };
            }
        }
        for h in parse_default_ssh_config() {
            if h.name.eq_ignore_ascii_case(&trimmed) {
                let acct = crate::keychain::host_account_key(&h);
                return ResolvedJumpTarget {
                    hostname: h.hostname,
                    port: h.port,
                    username: h.username,
                    identity_file: h.identity_file,
                    identity_files: h.identity_files,
                    identities_only: h.identities_only,
                    nested_proxy_jump: h.proxy_jump,
                    keychain_account: Some(acct),
                };
            }
        }
        let (user, rest) = match trimmed.split_once('@') {
            Some((u, r)) => (u.trim().to_string(), r.trim()),
            None => (fallback_user, trimmed.as_str()),
        };
        let (host, port) = parse_host_port(rest, 22);
        ResolvedJumpTarget {
            hostname: host,
            port,
            username: user,
            identity_file: None,
            identity_files: Vec::new(),
            identities_only: false,
            nested_proxy_jump: None,
            keychain_account: None,
        }
    })
    .await
    .unwrap_or_else(|_| ResolvedJumpTarget {
        hostname: spec.trim().to_string(),
        port: 22,
        username: default_user.to_string(),
        identity_file: None,
        identity_files: Vec::new(),
        identities_only: false,
        nested_proxy_jump: None,
        keychain_account: None,
    })
}

pub(crate) fn lazy_keychain_resolver(account: Option<String>) -> Option<LazyPasswordResolver> {
    account.map(|acct| {
        Arc::new(move || {
            let a = acct.clone();
            Box::pin(async move {
                tokio::task::spawn_blocking(move || crate::keychain::get_host_password(&a))
                    .await
                    .ok()
                    .flatten()
            })
                as std::pin::Pin<Box<dyn std::future::Future<Output = Option<String>> + Send>>
        }) as LazyPasswordResolver
    })
}

#[cfg(all(test, target_os = "macos"))]
mod macos_lan_error_tests {
    use super::*;

    #[test]
    fn detects_private_and_cgnat_lan_ips() {
        assert!(is_private_lan_addr("192.168.31.117".parse().unwrap()));
        assert!(is_private_lan_addr("10.0.0.1".parse().unwrap()));
        assert!(is_private_lan_addr("172.16.5.2".parse().unwrap()));
        assert!(is_private_lan_addr("100.64.0.1".parse().unwrap()));
        assert!(is_private_lan_addr("169.254.1.2".parse().unwrap()));
        assert!(is_private_lan_addr("fe80::1".parse().unwrap()));
        assert!(is_private_lan_addr("fd00::1".parse().unwrap()));
        assert!(!is_private_lan_addr("8.8.8.8".parse().unwrap()));
        assert!(!is_private_lan_addr("43.165.64.253".parse().unwrap()));
    }

    #[test]
    fn formats_macos_ehostunreach_on_lan_with_actionable_hint() {
        let addr: SocketAddr = "192.168.31.117:22".parse().unwrap();
        let err = std::io::Error::from_raw_os_error(65);
        let msg = format_tcp_connect_error("192.168.31.117", 22, Some(addr), err).to_string();
        assert!(msg.contains("本地网络权限"), "unexpected msg: {msg}");

        let pub_addr: SocketAddr = "43.165.64.253:22".parse().unwrap();
        let pub_err = std::io::Error::from_raw_os_error(65);
        let pub_msg =
            format_tcp_connect_error("43.165.64.253", 22, Some(pub_addr), pub_err).to_string();
        assert!(
            !pub_msg.contains("本地网络权限"),
            "unexpected pub msg: {pub_msg}"
        );

        let refused = std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "refused");
        let refused_msg =
            format_tcp_connect_error("192.168.31.117", 22, Some(addr), refused).to_string();
        assert!(
            !refused_msg.contains("本地网络权限"),
            "unexpected refused msg: {refused_msg}"
        );
    }
}
