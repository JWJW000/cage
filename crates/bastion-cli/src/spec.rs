use bastion_core::keychain;
use bastion_core::ssh::{
    parse_host_port, ConnectHooks, ConnectRequest, HostKeyPolicy, LazyPasswordResolver,
};
use bastion_core::ssh_config::parse_default_ssh_config;
use bastion_core::vault::{self, HostProfile, TunnelSpec};
use bastion_core::{BastionError, Result};
use std::sync::Arc;

fn connect_request_from_profile_without_keychain(
    h: &HostProfile,
    cols: u32,
    rows: u32,
) -> ConnectRequest {
    ConnectRequest {
        host_id: Some(h.id.clone()),
        name: Some(h.name.clone()),
        hostname: h.hostname.clone(),
        port: h.port,
        username: h.username.clone(),
        auth_kind: h.auth_kind.clone(),
        password: None,
        identity_file: h.identity_file.clone(),
        identity_files: h.identity_files.clone(),
        identities_only: h.identities_only,
        passphrase: None,
        proxy_jump: h.proxy_jump.clone(),
        keepalive_secs: h.keepalive_secs,
        forward_agent: h.forward_agent,
        cols,
        rows,
        startup_command: h.startup_command.clone(),
        host_key_policy: HostKeyPolicy::Strict,
        expected_host_key_fingerprint: None,
        expected_host_key_host: None,
        expected_host_key_port: None,
        known_hosts_path: None,
    }
}

fn build_lazy_password_resolver(
    account_key: Option<String>,
    auth_kind: &str,
    has_inline_password: bool,
) -> Option<LazyPasswordResolver> {
    if has_inline_password {
        return None;
    }
    let kid = account_key?;
    let auth_lower = auth_kind.trim().to_ascii_lowercase();
    if auth_lower == "password" {
        let prefetch = tokio::task::spawn_blocking(move || keychain::get_host_password(&kid));
        let slot = Arc::new(tokio::sync::Mutex::new(Some(prefetch)));
        Some(Arc::new(move || {
            let slot = Arc::clone(&slot);
            Box::pin(async move {
                let handle = slot.lock().await.take();
                match handle {
                    Some(h) => h.await.ok().flatten(),
                    None => None,
                }
            })
        }))
    } else if !matches!(auth_lower.as_str(), "key" | "agent") {
        Some(Arc::new(move || {
            let kid = kid.clone();
            Box::pin(async move {
                tokio::task::spawn_blocking(move || keychain::get_host_password(&kid))
                    .await
                    .ok()
                    .flatten()
            })
        }))
    } else {
        None
    }
}

pub(crate) fn resolve_connect_request_with_hooks(
    target: &str,
    port_override: Option<u16>,
    key_override: Option<String>,
    jump_override: Option<String>,
    trust: bool,
) -> Result<(ConnectRequest, ConnectHooks)> {
    let v = vault::load_vault();
    let matched_vault = v
        .hosts
        .iter()
        .find(|h| h.name == target || h.id == target)
        .cloned();
    let matched_host = match matched_vault {
        Some(h) => Some(h),
        None => parse_default_ssh_config()
            .into_iter()
            .find(|h| h.name == target),
    };

    let (mut req, account_key) = if let Some(ref h) = matched_host {
        (
            connect_request_from_profile_without_keychain(h, 120, 32),
            Some(keychain::host_account_key(h)),
        )
    } else {
        let (user, host, port) = parse_target_spec(target)?;
        (
            ConnectRequest {
                hostname: host,
                port,
                username: user,
                ..Default::default()
            },
            None,
        )
    };

    if let Some(p) = port_override {
        req.port = p;
    }
    if let Some(k) = key_override {
        req.identity_file = Some(k);
        req.auth_kind = "auto".into();
    }
    if let Some(j) = jump_override {
        req.proxy_jump = Some(j);
    }
    if let Ok(pw) = std::env::var("BASTION_PASSWORD") {
        if !pw.is_empty() {
            req.password = Some(pw);
        }
    }
    if trust {
        req.host_key_policy = HostKeyPolicy::TrustAndSave;
    }

    let has_inline_pw = !req.password.as_deref().unwrap_or("").is_empty();
    let resolve_password = build_lazy_password_resolver(account_key, &req.auth_kind, has_inline_pw);
    let hooks = ConnectHooks {
        on_phase: None,
        resolve_password,
    };
    Ok((req, hooks))
}

pub(crate) fn parse_target_spec(spec: &str) -> Result<(String, String, u16)> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(BastionError::InvalidInput("目标地址不能为空".into()));
    }
    let default_user = std::env::var("USER").unwrap_or_else(|_| "root".into());
    let (user, host_port) = match trimmed.split_once('@') {
        Some((u, rest)) if !u.trim().is_empty() => (u.trim().to_string(), rest.trim()),
        _ => (default_user, trimmed),
    };
    let (host, port) = parse_host_port(host_port, 22);
    if host.is_empty() {
        return Err(BastionError::InvalidInput(format!("无效主机地址: {spec}")));
    }
    Ok((user, host, port))
}

/// Splits a colon-delimited OpenSSH `-L`/`-R` spec while keeping bracketed IPv6 literals
/// like `[::1]` intact as a single token.
pub(crate) fn split_forward_tokens(raw: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_brackets = false;
    for ch in raw.trim().chars() {
        match ch {
            '[' if !in_brackets && cur.is_empty() => {
                in_brackets = true;
            }
            ']' if in_brackets => {
                in_brackets = false;
            }
            ':' if !in_brackets => {
                tokens.push(std::mem::take(&mut cur));
            }
            _ => cur.push(ch),
        }
    }
    tokens.push(cur);
    tokens
}

pub(crate) fn parse_forward_spec(raw: &str, kind: &str) -> Result<TunnelSpec> {
    let parts = split_forward_tokens(raw);
    let slices: Vec<&str> = parts.iter().map(String::as_str).collect();
    let (bind_host, bind_port, target_host, target_port) = match slices.as_slice() {
        [bp, th, tp] => (
            "127.0.0.1".to_string(),
            bp.parse::<u16>()
                .map_err(|_| BastionError::InvalidInput(format!("无效端口: {bp}")))?,
            (*th).to_string(),
            tp.parse::<u16>()
                .map_err(|_| BastionError::InvalidInput(format!("无效目标端口: {tp}")))?,
        ),
        [bh, bp, th, tp] => (
            if bh.trim().is_empty() {
                "127.0.0.1".to_string()
            } else {
                (*bh).to_string()
            },
            bp.parse::<u16>()
                .map_err(|_| BastionError::InvalidInput(format!("无效端口: {bp}")))?,
            (*th).to_string(),
            tp.parse::<u16>()
                .map_err(|_| BastionError::InvalidInput(format!("无效目标端口: {tp}")))?,
        ),
        _ => {
            return Err(BastionError::InvalidInput(format!(
                "转发规则格式应为 [bind_host:]bind_port:target_host:target_port，收到: {raw}"
            )));
        }
    };
    Ok(TunnelSpec {
        id: format!("cli-tun-{}", uuid::Uuid::new_v4().simple()),
        name: raw.to_string(),
        host_id: String::new(),
        kind: kind.to_string(),
        bind_host,
        bind_port,
        target_host,
        target_port,
        auto_start: false,
    })
}

pub(crate) fn parse_dynamic_spec(raw: &str) -> Result<TunnelSpec> {
    let trimmed = raw.trim();
    let (bind_host, bind_port) = if let Ok(port_only) = trimmed.parse::<u16>() {
        ("127.0.0.1".to_string(), port_only)
    } else {
        let tokens = split_forward_tokens(trimmed);
        match tokens.as_slice() {
            [h, p] => (
                if h.trim().is_empty() {
                    "127.0.0.1".to_string()
                } else {
                    h.clone()
                },
                p.parse::<u16>()
                    .map_err(|_| BastionError::InvalidInput(format!("无效端口: {p}")))?,
            ),
            _ => {
                return Err(BastionError::InvalidInput(format!(
                    "无效 SOCKS5 监听地址: {raw}"
                )));
            }
        }
    };
    Ok(TunnelSpec {
        id: format!("cli-socks-{}", uuid::Uuid::new_v4().simple()),
        name: format!("SOCKS5 :{bind_port}"),
        host_id: String::new(),
        kind: "dynamic".into(),
        bind_host,
        bind_port,
        target_host: String::new(),
        target_port: 0,
        auto_start: false,
    })
}

pub(crate) fn parse_octal_mode(raw: &str) -> Result<u32> {
    let clean = raw
        .trim()
        .strip_prefix("0o")
        .or_else(|| raw.trim().strip_prefix("0O"))
        .unwrap_or_else(|| raw.trim());
    if clean.is_empty() || clean.len() > 4 || !clean.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return Err(BastionError::InvalidInput(format!(
            "无效八进制权限模式: {raw}（例如 644 或 0755）"
        )));
    }
    let val = u32::from_str_radix(clean, 8)
        .map_err(|_| BastionError::InvalidInput(format!("无效八进制权限模式: {raw}")))?;
    if val > 0o7777 {
        return Err(BastionError::InvalidInput(format!(
            "权限模式超出范围: {raw}"
        )));
    }
    Ok(val)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv6_targets_and_forward_specs() {
        let (u1, h1, p1) = parse_target_spec("ops@[::1]:2222").unwrap();
        assert_eq!((u1.as_str(), h1.as_str(), p1), ("ops", "::1", 2222));

        let (u2, h2, p2) = parse_target_spec("ops@2001:db8::1").unwrap();
        assert_eq!((u2.as_str(), h2.as_str(), p2), ("ops", "2001:db8::1", 22));

        let fwd = parse_forward_spec("[::1]:8080:[2001:db8::2]:443", "local").unwrap();
        assert_eq!(fwd.bind_host, "::1");
        assert_eq!(fwd.bind_port, 8080);
        assert_eq!(fwd.target_host, "2001:db8::2");
        assert_eq!(fwd.target_port, 443);

        let dyn_v6 = parse_dynamic_spec("[::1]:1080").unwrap();
        assert_eq!(dyn_v6.bind_host, "::1");
        assert_eq!(dyn_v6.bind_port, 1080);
    }

    #[test]
    fn parses_octal_chmod_modes_and_rejects_invalid() {
        assert_eq!(parse_octal_mode("644").unwrap(), 0o644);
        assert_eq!(parse_octal_mode("0755").unwrap(), 0o755);
        assert_eq!(parse_octal_mode("0o600").unwrap(), 0o600);
        assert!(parse_octal_mode("888").is_err());
        assert!(parse_octal_mode("rwxr-xr-x").is_err());
        assert!(parse_octal_mode("").is_err());
    }

    #[test]
    fn profile_connect_request_defers_keychain_lookup() {
        let profile = HostProfile {
            id: "sshcfg:prod-edge".into(),
            name: "prod-edge".into(),
            hostname: "10.0.0.8".into(),
            port: 2222,
            username: "deploy".into(),
            auth_kind: "key".into(),
            identity_file: Some("~/.ssh/id_ed25519".into()),
            source: "ssh_config".into(),
            ..Default::default()
        };
        let req = connect_request_from_profile_without_keychain(&profile, 120, 32);
        assert!(req.password.is_none());
        assert_eq!(req.hostname, "10.0.0.8");
        assert_eq!(req.port, 2222);

        // Key / agent / inline-password modes attach zero Keychain resolver
        assert!(
            build_lazy_password_resolver(Some("ssh-config::prod-edge".into()), "key", false)
                .is_none()
        );
        assert!(
            build_lazy_password_resolver(Some("ssh-config::prod-edge".into()), "agent", false)
                .is_none()
        );
        assert!(
            build_lazy_password_resolver(Some("ssh-config::prod-edge".into()), "auto", true)
                .is_none()
        );
        // Auto mode attaches lazy resolver without invoking Keychain eagerly
        assert!(
            build_lazy_password_resolver(Some("ssh-config::prod-edge".into()), "auto", false)
                .is_some()
        );
    }
}
