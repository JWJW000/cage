use super::crypto::{
    compute_auth_proof, derive_account_auth_keys, open_relay_json, relay_challenge_sig_input,
    seal_relay_json,
};
use super::wire::{
    read_line_exact, write_json_line, AccountAuthPayload, BoundedLineReader, DiscoveredPeer,
    GithubDevicePollResult, GithubDeviceStartResult, RelayAccountLoginResult, RelayAuth,
    RelayClientMsg, RelayHostRegistration, RelayServerMsg,
};
use super::{
    ACCT_AUTH_DIR_C2S, ACCT_AUTH_DIR_S2C, AUTH_TIMEOUT, HOST_HEARTBEAT_INTERVAL, HOST_IDLE_TIMEOUT,
    MAX_LINE_BYTES, PENDING_BRIDGE_TIMEOUT, RELAY_PROTOCOL_VERSION,
};
use crate::peer::identity::{
    normalize_device_id, pubkey_fingerprint, verify_account_device_cert, verify_ed25519_sig,
    verify_or_pin_relay_pubkey, verify_or_pin_relay_pubkey_at,
};
use crate::{BastionError, Result};
use base64::Engine as _;
use chrono::Utc;
use ring::agreement::{EphemeralPrivateKey, X25519};
use ring::rand::SystemRandom;
use serde::Deserialize;
use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};

#[allow(dead_code)]
pub(super) struct VerifiedChallenge {
    pub(super) nonce: String,
    pub(super) version: u16,
    pub(super) min_version: Option<u16>,
    pub(super) max_version: Option<u16>,
    pub(super) capabilities: Vec<String>,
    pub(super) x25519_pub_b64: String,
    pub(super) relay_pubkey_b64: String,
}

pub(super) async fn connect_relay_tcp(relay_addr: &str) -> Result<TcpStream> {
    let stream = tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(relay_addr))
        .await
        .map_err(|_| BastionError::Desktop(format!("连接中继服务器 {relay_addr} 超时")))?
        .map_err(|e| BastionError::Desktop(format!("连接中继服务器 {relay_addr} 失败: {e}")))?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

async fn connect_relay_resolved(relay_addr: &str, addrs: &[SocketAddr]) -> Result<TcpStream> {
    let stream = tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(addrs))
        .await
        .map_err(|_| BastionError::Desktop(format!("连接中继服务器 {relay_addr} 超时")))?
        .map_err(|e| BastionError::Desktop(format!("连接中继服务器 {relay_addr} 失败: {e}")))?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

pub(super) async fn read_challenge_verified(
    stream: &mut TcpStream,
    relay_addr: &str,
    pin_path: Option<&Path>,
) -> Result<VerifiedChallenge> {
    let line = tokio::time::timeout(AUTH_TIMEOUT, read_line_exact(stream))
        .await
        .map_err(|_| BastionError::Desktop("等待中继握手超时".into()))??;
    match serde_json::from_str::<RelayServerMsg>(&line)? {
        RelayServerMsg::Challenge {
            nonce,
            version,
            min_version,
            max_version,
            capabilities,
            x25519_pub_b64,
            relay_pubkey_b64,
            challenge_sig_b64,
        } => {
            if version < RELAY_PROTOCOL_VERSION {
                return Err(BastionError::AuthFailed(format!(
                    "中继服务器协议版本过旧 (v{version})，缺少身份签名认证（请先升级服务端 bastion relay）"
                )));
            }
            let (Some(x25519_pub_b64), Some(relay_pubkey_b64), Some(challenge_sig_b64)) =
                (x25519_pub_b64, relay_pubkey_b64, challenge_sig_b64)
            else {
                return Err(BastionError::AuthFailed(
                    "中继服务器握手缺少身份公钥或签名，连接已拒绝".into(),
                ));
            };
            let sig_input = relay_challenge_sig_input(version, &nonce, &x25519_pub_b64);
            verify_ed25519_sig(&relay_pubkey_b64, &sig_input, &challenge_sig_b64).map_err(|_| {
                BastionError::AuthFailed("中继服务器握手签名校验失败，疑似中间人攻击".into())
            })?;

            let addr_owned = relay_addr.to_string();
            let pub_owned = relay_pubkey_b64.clone();
            let pin_owned = pin_path.map(Path::to_path_buf);
            tokio::task::spawn_blocking(move || match pin_owned {
                Some(ref p) => verify_or_pin_relay_pubkey_at(p, &addr_owned, &pub_owned),
                None => verify_or_pin_relay_pubkey(&addr_owned, &pub_owned),
            })
            .await
            .map_err(|_| BastionError::Desktop("校验中继服务器公钥任务失败".into()))??;

            Ok(VerifiedChallenge {
                nonce,
                version,
                min_version,
                max_version,
                capabilities,
                x25519_pub_b64,
                relay_pubkey_b64,
            })
        }
        RelayServerMsg::Error { message } => Err(BastionError::AuthFailed(message)),
        _ => Err(BastionError::Desktop("中继服务器响应异常".into())),
    }
}

async fn send_encrypted_account_auth_with_pin<T: for<'de> Deserialize<'de>>(
    relay_addr: &str,
    payload: AccountAuthPayload,
    pin_path: Option<&Path>,
) -> Result<(T, String)> {
    let mut stream = connect_relay_tcp(relay_addr).await?;
    let challenge = read_challenge_verified(&mut stream, relay_addr, pin_path).await?;

    let rng = SystemRandom::new();
    let eph_priv = EphemeralPrivateKey::generate(&X25519, &rng)
        .map_err(|_| BastionError::Desktop("生成客户端临时密钥失败".into()))?;
    let eph_pub = eph_priv
        .compute_public_key()
        .map_err(|_| BastionError::Desktop("计算客户端临时公钥失败".into()))?;
    let client_x25519_pub_b64 = base64::engine::general_purpose::STANDARD.encode(eph_pub.as_ref());
    let (c2s_key, s2c_key, transcript) = derive_account_auth_keys(
        eph_priv,
        &challenge.x25519_pub_b64,
        &client_x25519_pub_b64,
        &challenge.x25519_pub_b64,
        &challenge.nonce,
        &challenge.relay_pubkey_b64,
    )?;
    let ciphertext_b64 = seal_relay_json(&c2s_key, &transcript, ACCT_AUTH_DIR_C2S, &payload)?;

    write_json_line(
        &mut stream,
        &RelayClientMsg::AccountAuth {
            client_x25519_pub_b64,
            ciphertext_b64,
        },
    )
    .await?;

    let reply_line = tokio::time::timeout(Duration::from_secs(15), read_line_exact(&mut stream))
        .await
        .map_err(|_| BastionError::Desktop("等待账号服务器响应超时".into()))??;
    match serde_json::from_str::<RelayServerMsg>(&reply_line)? {
        RelayServerMsg::AccountAuthed { ciphertext_b64 } => {
            let value = open_relay_json::<T>(
                &s2c_key,
                &transcript,
                ACCT_AUTH_DIR_S2C,
                &ciphertext_b64,
            )?;
            Ok((value, challenge.relay_pubkey_b64))
        }
        RelayServerMsg::Error { message } => Err(BastionError::AuthFailed(message)),
        _ => Err(BastionError::Desktop("账号服务器返回异常".into())),
    }
}

/// Starts a GitHub OAuth Device Flow via the self-hosted relay server.
pub async fn relay_github_device_start(
    relay_addr: &str,
    invite_code: &str,
) -> Result<GithubDeviceStartResult> {
    let (res, _) = send_encrypted_account_auth_with_pin(
        relay_addr,
        AccountAuthPayload::GithubStart {
            invite_code: invite_code.to_string(),
        },
        None,
    )
    .await?;
    Ok(res)
}

/// Polls an active GitHub OAuth Device Flow and verifies any returned device attestation
/// against the relay's verified TOFU-pinned Ed25519 public key.
pub(crate) async fn relay_github_device_poll_verified(
    relay_addr: &str,
    flow_id: &str,
    device_id: &str,
    device_name: &str,
    device_pubkey_b64: &str,
    pin_path: Option<&Path>,
) -> Result<(GithubDevicePollResult, String)> {
    let norm_dev = normalize_device_id(device_id);
    let clean_pub = device_pubkey_b64.trim().to_string();
    let (polled, relay_pubkey_b64): (GithubDevicePollResult, String) =
        send_encrypted_account_auth_with_pin(
            relay_addr,
            AccountAuthPayload::GithubPoll {
                flow_id: flow_id.to_string(),
                device_id: norm_dev.clone(),
                device_name: device_name.to_string(),
                device_pubkey_b64: clean_pub.clone(),
            },
            pin_path,
        )
        .await?;

    if let GithubDevicePollResult::Completed(ref authed) = polled {
        let Some(trust_pub) = authed.trust_pub_b64.as_deref() else {
            return Err(BastionError::AuthFailed(
                "中继服务器未返回账号信任公钥".into(),
            ));
        };
        if trust_pub.trim() != relay_pubkey_b64 {
            return Err(BastionError::AuthFailed(
                "中继返回的账号信任公钥与已固定的中继公钥不一致，已拒绝".into(),
            ));
        }
        let Some(cert_b64) = authed.device_cert_b64.as_deref() else {
            return Err(BastionError::AuthFailed(
                "中继服务器未返回设备签名证明".into(),
            ));
        };
        let cert_subject = authed
            .account_id
            .as_deref()
            .unwrap_or(authed.username.as_str());
        if !verify_account_device_cert(trust_pub, cert_subject, &norm_dev, &clean_pub, cert_b64) {
            return Err(BastionError::AuthFailed(
                "中继返回的设备签名证明校验失败，已拒绝".into(),
            ));
        }
    }

    Ok((polled, relay_pubkey_b64))
}

/// Polls an active GitHub OAuth Device Flow via the self-hosted relay server.
pub async fn relay_github_device_poll(
    relay_addr: &str,
    flow_id: &str,
    device_id: &str,
    device_name: &str,
    device_pubkey_b64: &str,
) -> Result<GithubDevicePollResult> {
    relay_github_device_poll_verified(
        relay_addr,
        flow_id,
        device_id,
        device_name,
        device_pubkey_b64,
        None,
    )
    .await
    .map(|(res, _)| res)
}

/// Registers a new account on the self-hosted relay server over an authenticated X25519 encrypted channel.
pub async fn relay_register_account(
    relay_addr: &str,
    username: &str,
    auth_secret_hex: &str,
    invite_code: &str,
    device_id: &str,
    device_name: &str,
) -> Result<RelayAccountLoginResult> {
    let (res, _) = send_encrypted_account_auth_with_pin(
        relay_addr,
        AccountAuthPayload::Register {
            username: username.to_string(),
            auth_secret_hex: auth_secret_hex.to_string(),
            invite_code: invite_code.to_string(),
            device_id: normalize_device_id(device_id),
            device_name: device_name.to_string(),
        },
        None,
    )
    .await?;
    Ok(res)
}

/// Logs an existing account in on the self-hosted relay server over an authenticated X25519 encrypted channel.
pub async fn relay_login_account(
    relay_addr: &str,
    username: &str,
    auth_secret_hex: &str,
    device_id: &str,
    device_name: &str,
) -> Result<RelayAccountLoginResult> {
    let (res, _) = send_encrypted_account_auth_with_pin(
        relay_addr,
        AccountAuthPayload::Login {
            username: username.to_string(),
            auth_secret_hex: auth_secret_hex.to_string(),
            device_id: normalize_device_id(device_id),
            device_name: device_name.to_string(),
        },
        None,
    )
    .await?;
    Ok(res)
}

pub(super) async fn relay_logout_account_with_pin(
    relay_addr: &str,
    username: &str,
    session_token: &str,
    device_id: &str,
    pin_path: Option<&Path>,
) -> Result<()> {
    let mut stream = connect_relay_tcp(relay_addr).await?;
    let challenge = read_challenge_verified(&mut stream, relay_addr, pin_path).await?;
    let norm_id = normalize_device_id(device_id);
    let proof = compute_auth_proof(session_token, &challenge.nonce, "logout", &norm_id);
    write_json_line(
        &mut stream,
        &RelayClientMsg::LogoutAccount {
            account: username.to_string(),
            device_id: norm_id,
            proof,
        },
    )
    .await?;
    let reply_line = tokio::time::timeout(Duration::from_secs(6), read_line_exact(&mut stream))
        .await
        .map_err(|_| BastionError::Desktop("退出登录超时".into()))??;
    match serde_json::from_str::<RelayServerMsg>(&reply_line)? {
        RelayServerMsg::LoggedOut => Ok(()),
        RelayServerMsg::Error { message } => Err(BastionError::AuthFailed(message)),
        other => Err(BastionError::Desktop(format!(
            "退出登录返回异常响应 ({other:?})"
        ))),
    }
}

/// Revokes this device's account session token on the self-hosted relay server.
pub async fn relay_logout_account(
    relay_addr: &str,
    username: &str,
    session_token: &str,
    device_id: &str,
) -> Result<()> {
    relay_logout_account_with_pin(relay_addr, username, session_token, device_id, None).await
}

pub(super) async fn relay_list_peers_with_pin(
    relay_addr: &str,
    auth: &RelayAuth,
    my_device_id: &str,
    pin_path: Option<&Path>,
) -> Result<Vec<DiscoveredPeer>> {
    let mut stream = connect_relay_tcp(relay_addr).await?;
    let challenge = read_challenge_verified(&mut stream, relay_addr, pin_path).await?;
    let norm_id = normalize_device_id(my_device_id);
    let proof = compute_auth_proof(auth.secret(), &challenge.nonce, "list_peers", &norm_id);
    let is_acct = auth.is_account();
    write_json_line(
        &mut stream,
        &RelayClientMsg::ListPeers {
            proof,
            account: auth.account_name(),
            device_id: norm_id,
        },
    )
    .await?;

    let reply_line = tokio::time::timeout(Duration::from_secs(6), read_line_exact(&mut stream))
        .await
        .map_err(|_| BastionError::Desktop("拉取中继在线设备超时".into()))??;
    match serde_json::from_str::<RelayServerMsg>(&reply_line)? {
        RelayServerMsg::Peers { peers } => {
            let now = Utc::now().timestamp_millis();
            Ok(peers
                .into_iter()
                .map(|p| {
                    let fp = pubkey_fingerprint(&p.pubkey_b64);
                    DiscoveredPeer {
                        device_id: p.device_id,
                        device_name: p.device_name,
                        pubkey_b64: p.pubkey_b64,
                        fingerprint: fp,
                        os: p.os,
                        arch: p.arch,
                        lan_addrs: p.lan_addrs,
                        via_lan: false,
                        via_tailscale: false,
                        via_relay: true,
                        has_password: p.has_password,
                        allow_approval: p.allow_approval,
                        is_trusted: is_acct,
                        same_account: is_acct,
                        account_tag: p.account_tag,
                        last_seen_ms: now,
                    }
                })
                .collect())
        }
        RelayServerMsg::Error { message } => Err(BastionError::AuthFailed(message)),
        _ => Err(BastionError::Desktop("中继返回了无法识别的设备列表".into())),
    }
}

/// Queries online peer hosts registered with the private relay.
pub async fn relay_list_peers(
    relay_addr: &str,
    auth: &RelayAuth,
    my_device_id: &str,
) -> Result<Vec<DiscoveredPeer>> {
    relay_list_peers_with_pin(relay_addr, auth, my_device_id, None).await
}

/// Estimates steady-state Controller <-> Relay <-> Host RTT from:
/// - `rtt_cr`: Controller <-> Relay TCP SYN-ACK time (~1 * RTT_CR, excluding DNS lookup)
/// - `bridge_elapsed`: `Connect` -> `Bridged` (~1 * RTT_CR + 3.0 * RTT_HR:
///   0.5 Incoming + 1.0 Host TCP SYN-ACK + 1.0 Challenge/Accept + 0.5 Relay->Host/Controller)
pub(crate) fn estimate_relay_steady_rtt(rtt_cr: Duration, bridge_elapsed: Duration) -> Duration {
    let host_setup = bridge_elapsed.saturating_sub(rtt_cr);
    let est_rtt_hr = host_setup.mul_f64(1.0 / 3.0);
    rtt_cr.saturating_add(est_rtt_hr)
}

/// Controller opens a bridged TCP stream to `target_device_id` via the private relay,
/// returning both the raw bridged stream and the estimated steady-state end-to-end RTT.
pub async fn relay_open_peer_stream_timed(
    relay_addr: &str,
    auth: &RelayAuth,
    my_device_id: &str,
    target_device_id: &str,
) -> Result<(TcpStream, Duration)> {
    // Resolve DNS before starting RTT timer so hostname resolution never inflates rtt_cr
    let resolved_addrs: Vec<SocketAddr> =
        tokio::time::timeout(Duration::from_secs(4), tokio::net::lookup_host(relay_addr))
            .await
            .map_err(|_| BastionError::Desktop(format!("解析中继服务器地址 {relay_addr} 超时")))?
            .map_err(|e| BastionError::Desktop(format!("解析中继服务器地址 {relay_addr} 失败: {e}")))?
            .collect();
    if resolved_addrs.is_empty() {
        return Err(BastionError::Desktop(format!(
            "无法解析中继服务器地址 {relay_addr}"
        )));
    }

    let tcp_start = Instant::now();
    let mut stream = connect_relay_resolved(relay_addr, &resolved_addrs).await?;
    let rtt_cr = tcp_start.elapsed();
    let challenge = read_challenge_verified(&mut stream, relay_addr, None).await?;
    let from_id = normalize_device_id(my_device_id);
    let target_id = normalize_device_id(target_device_id);
    let proof = compute_auth_proof(auth.secret(), &challenge.nonce, "connect", &from_id);
    let bridge_start = Instant::now();
    write_json_line(
        &mut stream,
        &RelayClientMsg::Connect {
            proof,
            account: auth.account_name(),
            from_device_id: from_id,
            target_device_id: target_id,
        },
    )
    .await?;

    let reply_line = tokio::time::timeout(PENDING_BRIDGE_TIMEOUT, read_line_exact(&mut stream))
        .await
        .map_err(|_| BastionError::Desktop("等待中继桥接超时".into()))??;
    let bridge_elapsed = bridge_start.elapsed();
    match serde_json::from_str::<RelayServerMsg>(&reply_line)? {
        RelayServerMsg::Bridged => Ok((stream, estimate_relay_steady_rtt(rtt_cr, bridge_elapsed))),
        RelayServerMsg::Error { message } => Err(BastionError::Desktop(message)),
        _ => Err(BastionError::Desktop("中继桥接响应异常".into())),
    }
}

/// Controller opens a bridged TCP stream to `target_device_id` via the private relay.
pub async fn relay_open_peer_stream(
    relay_addr: &str,
    auth: &RelayAuth,
    my_device_id: &str,
    target_device_id: &str,
) -> Result<TcpStream> {
    relay_open_peer_stream_timed(relay_addr, auth, my_device_id, target_device_id)
        .await
        .map(|(stream, _)| stream)
}

/// Host accepts an incoming relay bridge request and returns the raw bridged TCP stream.
pub async fn relay_accept_peer_stream(
    relay_addr: &str,
    auth: &RelayAuth,
    my_device_id: &str,
    session_token: &str,
) -> Result<TcpStream> {
    let mut stream = connect_relay_tcp(relay_addr).await?;
    let challenge = read_challenge_verified(&mut stream, relay_addr, None).await?;
    let dev_id = normalize_device_id(my_device_id);
    let proof = compute_auth_proof(auth.secret(), &challenge.nonce, "accept", &dev_id);
    write_json_line(
        &mut stream,
        &RelayClientMsg::Accept {
            proof,
            account: auth.account_name(),
            device_id: dev_id,
            session_token: session_token.to_string(),
        },
    )
    .await?;

    let reply_line = tokio::time::timeout(PENDING_BRIDGE_TIMEOUT, read_line_exact(&mut stream))
        .await
        .map_err(|_| BastionError::Desktop("等待中继桥接确认超时".into()))??;
    match serde_json::from_str::<RelayServerMsg>(&reply_line)? {
        RelayServerMsg::Bridged => Ok(stream),
        RelayServerMsg::Error { message } => Err(BastionError::Desktop(message)),
        _ => Err(BastionError::Desktop("中继应答桥接异常".into())),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_relay_host_session_with_timeouts<F, S>(
    relay_addr: &str,
    auth: &RelayAuth,
    registration: RelayHostRegistration,
    heartbeat_interval: Duration,
    idle_timeout: Duration,
    pin_path: Option<&Path>,
    mut reg_update_rx: Option<mpsc::Receiver<RelayHostRegistration>>,
    mut shutdown_rx: Option<watch::Receiver<bool>>,
    on_status: S,
    on_incoming: F,
) -> Result<()>
where
    S: Fn(bool, Option<String>) + Send + Sync,
    F: Fn(String) + Send + Sync,
{
    if shutdown_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
        return Ok(());
    }

    let mut stream = match connect_relay_tcp(relay_addr).await {
        Ok(s) => s,
        Err(e) => {
            on_status(false, Some(e.to_string()));
            return Err(e);
        }
    };
    let challenge = match read_challenge_verified(&mut stream, relay_addr, pin_path).await {
        Ok(c) => c,
        Err(e) => {
            on_status(false, Some(e.to_string()));
            return Err(e);
        }
    };
    let proof = compute_auth_proof(
        auth.secret(),
        &challenge.nonce,
        "register_host",
        &registration.device_id,
    );
    write_json_line(
        &mut stream,
        &RelayClientMsg::RegisterHost {
            proof,
            account: auth.account_name(),
            host: registration,
        },
    )
    .await?;

    let reply_line = tokio::time::timeout(Duration::from_secs(8), read_line_exact(&mut stream))
        .await
        .map_err(|_| BastionError::Desktop("中继注册超时".into()))??;
    match serde_json::from_str::<RelayServerMsg>(&reply_line)? {
        RelayServerMsg::Registered { .. } => {
            on_status(true, None);
        }
        RelayServerMsg::Error { message } => {
            on_status(false, Some(message.clone()));
            return Err(BastionError::AuthFailed(message));
        }
        _ => {
            on_status(false, Some("中继注册返回异常".into()));
            return Err(BastionError::Desktop("中继注册返回异常".into()));
        }
    }

    let (read_half, mut write_half) = stream.into_split();
    let mut line_reader = BoundedLineReader::new(read_half, MAX_LINE_BYTES);
    let mut ping_ticker = tokio::time::interval(heartbeat_interval);
    ping_ticker.tick().await;
    let idle_sleep = tokio::time::sleep(idle_timeout);
    tokio::pin!(idle_sleep);

    loop {
        if shutdown_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
            on_status(false, None);
            return Ok(());
        }

        tokio::select! {
            changed = async {
                match shutdown_rx.as_mut() {
                    Some(rx) => rx.changed().await,
                    None => std::future::pending().await,
                }
            } => {
                if changed.is_err() || shutdown_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                    on_status(false, None);
                    return Ok(());
                }
            }
            maybe_update = async {
                match reg_update_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                match maybe_update {
                    Some(updated) => {
                        if let Err(e) = write_json_line(
                            &mut write_half,
                            &RelayClientMsg::RegisterHost {
                                proof: String::new(),
                                account: None,
                                host: updated,
                            },
                        )
                        .await
                        {
                            on_status(false, Some(e.to_string()));
                            return Err(e);
                        }
                    }
                    None => {
                        reg_update_rx = None;
                    }
                }
            }
            _ = &mut idle_sleep => {
                on_status(false, Some("中继心跳超时".into()));
                return Err(BastionError::Desktop("中继心跳超时".into()));
            }
            _ = ping_ticker.tick() => {
                if let Err(e) = write_json_line(&mut write_half, &RelayClientMsg::Ping).await {
                    on_status(false, Some(e.to_string()));
                    return Err(e);
                }
            }
            line_res = line_reader.next_line() => {
                match line_res {
                    Ok(line) => {
                        match serde_json::from_str::<RelayServerMsg>(&line) {
                            Ok(RelayServerMsg::Incoming { session_token, .. }) => {
                                idle_sleep.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                                on_incoming(session_token);
                            }
                            Ok(RelayServerMsg::Pong) => {
                                idle_sleep.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                            }
                            Ok(RelayServerMsg::Error { message }) => {
                                on_status(false, Some(message.clone()));
                                return Err(BastionError::Desktop(message));
                            }
                            _ => {}
                        }
                    }
                    Err(e) => {
                        on_status(false, Some(e.to_string()));
                        return Err(e);
                    }
                }
            }
        }
    }
}

/// Managed Host -> Relay control session supporting mid-session `RegisterHost` updates
/// (e.g., refreshed `lan_addrs`) and graceful `watch::Receiver<bool>` shutdown.
#[cfg(any(feature = "desktop", test))]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_relay_host_session_managed<F, S>(
    relay_addr: &str,
    auth: &RelayAuth,
    registration: RelayHostRegistration,
    reg_update_rx: mpsc::Receiver<RelayHostRegistration>,
    shutdown_rx: watch::Receiver<bool>,
    on_status: S,
    on_incoming: F,
) -> Result<()>
where
    S: Fn(bool, Option<String>) + Send + Sync,
    F: Fn(String) + Send + Sync,
{
    run_relay_host_session_with_timeouts(
        relay_addr,
        auth,
        registration,
        HOST_HEARTBEAT_INTERVAL,
        HOST_IDLE_TIMEOUT,
        None,
        Some(reg_update_rx),
        Some(shutdown_rx),
        on_status,
        on_incoming,
    )
    .await
}

/// Single connection attempt of Host -> Relay control registration; calls `on_incoming(session_token)`
/// whenever a controller wants to connect through the relay.
pub async fn run_relay_host_session<F, S>(
    relay_addr: &str,
    auth: &RelayAuth,
    registration: RelayHostRegistration,
    on_status: S,
    on_incoming: F,
) -> Result<()>
where
    S: Fn(bool, Option<String>) + Send + Sync,
    F: Fn(String) + Send + Sync,
{
    run_relay_host_session_with_timeouts(
        relay_addr,
        auth,
        registration,
        HOST_HEARTBEAT_INTERVAL,
        HOST_IDLE_TIMEOUT,
        None,
        None,
        None,
        on_status,
        on_incoming,
    )
    .await
}
