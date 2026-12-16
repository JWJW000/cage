use bastion_core::ssh::{parse_host_port, ConnectRequest, HostKeyPolicy};
use bastion_core::ssh_config::parse_default_ssh_config;
use bastion_core::vault::{self, TunnelSpec};
use bastion_core::{BastionError, Result};

pub(crate) fn resolve_connect_request(
    target: &str,
    port_override: Option<u16>,
    key_override: Option<String>,
    jump_override: Option<String>,
    trust: bool,
) -> Result<ConnectRequest> {
    let v = vault::load_vault();
    let ssh_cfg = parse_default_ssh_config();

    let mut req = if let Some(h) = v
        .hosts
        .iter()
        .find(|h| h.name == target || h.id == target)
        .or_else(|| ssh_cfg.iter().find(|h| h.name == target))
    {
        ConnectRequest::from_host_profile(h, 120, 32)
    } else {
        let (user, host, port) = parse_target_spec(target)?;
        ConnectRequest {
            hostname: host,
            port,
            username: user,
            ..Default::default()
        }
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
    Ok(req)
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
}
