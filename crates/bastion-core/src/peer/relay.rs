use super::identity::{hex_decode, hex_encode, normalize_device_id, pubkey_fingerprint};
use crate::{BastionError, Result};
use chrono::Utc;
use ring::hmac::{self, HMAC_SHA256};
use ring::rand::{SecureRandom as _, SystemRandom};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt as _;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, Mutex, RwLock};

pub const DEFAULT_RELAY_PORT: u16 = 24433;
const MAX_LINE_BYTES: usize = 16 * 1024;
const AUTH_TIMEOUT: Duration = Duration::from_secs(8);
const PENDING_BRIDGE_TIMEOUT: Duration = Duration::from_secs(15);
const HOST_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(25);
const HOST_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const MAX_PENDING_BRIDGES: usize = 256;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredPeer {
    pub device_id: String,
    pub device_name: String,
    pub pubkey_b64: String,
    pub fingerprint: String,
    pub os: String,
    pub arch: String,
    pub lan_addrs: Vec<String>,
    pub via_lan: bool,
    #[serde(default)]
    pub via_tailscale: bool,
    pub via_relay: bool,
    pub has_password: bool,
    pub allow_approval: bool,
    pub is_trusted: bool,
    pub last_seen_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayHostRegistration {
    pub device_id: String,
    pub device_name: String,
    pub pubkey_b64: String,
    pub os: String,
    pub arch: String,
    pub lan_addrs: Vec<String>,
    pub has_password: bool,
    pub allow_approval: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum RelayServerMsg {
    Challenge {
        nonce: String,
        version: u16,
    },
    Registered {
        device_id: String,
    },
    Pong,
    Peers {
        peers: Vec<RelayHostRegistration>,
    },
    Incoming {
        session_token: String,
        from_device_id: String,
    },
    Bridged,
    Error {
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum RelayClientMsg {
    RegisterHost {
        proof: String,
        host: RelayHostRegistration,
    },
    Ping,
    ListPeers {
        proof: String,
        device_id: String,
    },
    Connect {
        proof: String,
        from_device_id: String,
        target_device_id: String,
    },
    Accept {
        proof: String,
        device_id: String,
        session_token: String,
    },
}

struct RegisteredHostEntry {
    info: RelayHostRegistration,
    notify_tx: mpsc::UnboundedSender<RelayServerMsg>,
    conn_id: u64,
}

struct PendingBridge {
    controller_tx: oneshot::Sender<TcpStream>,
    created_at: Instant,
}

#[derive(Default)]
struct RelayState {
    hosts: RwLock<HashMap<String, RegisteredHostEntry>>,
    pending: Mutex<HashMap<String, PendingBridge>>,
    next_conn_id: std::sync::atomic::AtomicU64,
}

fn compute_auth_proof(token: &str, nonce: &str, role: &str, device_id: &str) -> String {
    if token.is_empty() {
        return String::new();
    }
    let key = hmac::Key::new(HMAC_SHA256, token.as_bytes());
    let msg = format!("{nonce}|{role}|{device_id}");
    let tag = hmac::sign(&key, msg.as_bytes());
    hex_encode(tag.as_ref())
}

fn verify_auth_proof(token: &str, nonce: &str, role: &str, device_id: &str, proof_hex: &str) -> bool {
    if token.is_empty() {
        return true;
    }
    let Some(provided) = hex_decode(proof_hex) else {
        return false;
    };
    let key = hmac::Key::new(HMAC_SHA256, token.as_bytes());
    let msg = format!("{nonce}|{role}|{device_id}");
    hmac::verify(&key, msg.as_bytes(), &provided).is_ok()
}

fn random_hex(len: usize) -> Result<String> {
    let rng = SystemRandom::new();
    let mut buf = vec![0u8; len];
    rng.fill(&mut buf)
        .map_err(|_| BastionError::Desktop("生成随机挑战值失败".into()))?;
    Ok(hex_encode(&buf))
}

/// Reads exactly one `\n`-terminated UTF-8 line without ever over-reading past `\n`,
/// so raw binary protocol bytes immediately following the newline stay intact in the socket.
async fn read_line_exact(stream: &mut TcpStream) -> Result<String> {
    use tokio::io::AsyncReadExt as _;
    let mut line = Vec::with_capacity(256);
    let mut peek_buf = [0u8; 512];
    loop {
        let n = stream
            .peek(&mut peek_buf)
            .await
            .map_err(|e| BastionError::Desktop(format!("读取中继控制帧失败: {e}")))?;
        if n == 0 {
            return Err(BastionError::Desktop("中继连接已关闭".into()));
        }
        if let Some(pos) = peek_buf[..n].iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if line.len() + take > MAX_LINE_BYTES {
                return Err(BastionError::Desktop("中继控制帧超过长度上限".into()));
            }
            let mut exact = vec![0u8; take];
            stream
                .read_exact(&mut exact)
                .await
                .map_err(|e| BastionError::Desktop(format!("读取中继控制帧失败: {e}")))?;
            line.extend_from_slice(&exact[..pos]);
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return String::from_utf8(line)
                .map_err(|_| BastionError::Desktop("中继控制帧非有效 UTF-8".into()));
        }
        if line.len() + n > MAX_LINE_BYTES {
            return Err(BastionError::Desktop("中继控制帧超过长度上限".into()));
        }
        let mut chunk = vec![0u8; n];
        stream
            .read_exact(&mut chunk)
            .await
            .map_err(|e| BastionError::Desktop(format!("读取中继控制帧失败: {e}")))?;
        line.extend_from_slice(&chunk);
    }
}

async fn write_json_line<T: Serialize>(stream: &mut TcpStream, msg: &T) -> Result<()> {
    let mut bytes = serde_json::to_vec(msg)?;
    bytes.push(b'\n');
    stream
        .write_all(&bytes)
        .await
        .map_err(|e| BastionError::Desktop(format!("写入中继消息失败: {e}")))?;
    stream
        .flush()
        .await
        .map_err(|e| BastionError::Desktop(format!("刷新中继缓冲失败: {e}")))?;
    Ok(())
}

/// Starts the self-hosted Bastion Relay server on `bind_addr`.
pub async fn run_relay_server(
    bind_addr: &str,
    relay_token: String,
    ready_tx: Option<oneshot::Sender<SocketAddr>>,
) -> Result<()> {
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    if let Some(tx) = ready_tx {
        let _ = tx.send(local_addr);
    }

    let state = Arc::new(RelayState::default());
    let token = Arc::new(relay_token);

    // Background janitor for expired pending bridges
    let janitor_state = Arc::clone(&state);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(10));
        loop {
            ticker.tick().await;
            let mut guard = janitor_state.pending.lock().await;
            guard.retain(|_, v| v.created_at.elapsed() < PENDING_BRIDGE_TIMEOUT);
        }
    });

    loop {
        let (stream, _peer) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let st = Arc::clone(&state);
        let tok = Arc::clone(&token);
        tokio::spawn(async move {
            let _ = handle_relay_connection(stream, st, tok).await;
        });
    }
}

async fn handle_relay_connection(
    mut stream: TcpStream,
    state: Arc<RelayState>,
    token: Arc<String>,
) -> Result<()> {
    let nonce = random_hex(24)?;
    write_json_line(
        &mut stream,
        &RelayServerMsg::Challenge {
            nonce: nonce.clone(),
            version: 1,
        },
    )
    .await?;

    let first_line = tokio::time::timeout(AUTH_TIMEOUT, read_line_exact(&mut stream))
        .await
        .map_err(|_| BastionError::AuthFailed("中继认证超时".into()))??;
    let first_msg: RelayClientMsg = serde_json::from_str(&first_line)?;

    match first_msg {
        RelayClientMsg::RegisterHost { proof, mut host } => {
            host.device_id = normalize_device_id(&host.device_id);
            if host.device_id.len() != 9
                || !verify_auth_proof(&token, &nonce, "register_host", &host.device_id, &proof)
            {
                let _ = write_json_line(
                    &mut stream,
                    &RelayServerMsg::Error {
                        message: "中继访问令牌校验失败".into(),
                    },
                )
                .await;
                return Ok(());
            }

            let device_id = host.device_id.clone();
            let conn_id = state
                .next_conn_id
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                + 1;
            let (notify_tx, mut notify_rx) = mpsc::unbounded_channel();
            {
                let mut hosts = state.hosts.write().await;
                hosts.insert(
                    device_id.clone(),
                    RegisteredHostEntry {
                        info: host,
                        notify_tx,
                        conn_id,
                    },
                );
            }

            write_json_line(
                &mut stream,
                &RelayServerMsg::Registered {
                    device_id: device_id.clone(),
                },
            )
            .await?;

            // Keepalive & incoming bridge notification loop
            loop {
                tokio::select! {
                    maybe_notify = notify_rx.recv() => {
                        let Some(msg) = maybe_notify else { break; };
                        if write_json_line(&mut stream, &msg).await.is_err() {
                            break;
                        }
                    }
                    line_res = tokio::time::timeout(HOST_IDLE_TIMEOUT, read_line_exact(&mut stream)) => {
                        match line_res {
                            Ok(Ok(line)) => {
                                if let Ok(RelayClientMsg::Ping) = serde_json::from_str::<RelayClientMsg>(&line) {
                                    if write_json_line(&mut stream, &RelayServerMsg::Pong).await.is_err() {
                                        break;
                                    }
                                } else if let Ok(RelayClientMsg::RegisterHost { host: updated, .. }) = serde_json::from_str::<RelayClientMsg>(&line) {
                                    let mut hosts = state.hosts.write().await;
                                    if let Some(entry) = hosts.get_mut(&device_id) {
                                        if entry.conn_id == conn_id {
                                            entry.info = updated;
                                        }
                                    }
                                }
                            }
                            _ => break,
                        }
                    }
                }
            }

            let mut hosts = state.hosts.write().await;
            if let Some(entry) = hosts.get(&device_id) {
                if entry.conn_id == conn_id {
                    hosts.remove(&device_id);
                }
            }
            Ok(())
        }
        RelayClientMsg::ListPeers { proof, device_id } => {
            let caller_id = normalize_device_id(&device_id);
            if !verify_auth_proof(&token, &nonce, "list_peers", &caller_id, &proof) {
                let _ = write_json_line(
                    &mut stream,
                    &RelayServerMsg::Error {
                        message: "中继访问令牌校验失败".into(),
                    },
                )
                .await;
                return Ok(());
            }
            let peers: Vec<RelayHostRegistration> = {
                let hosts = state.hosts.read().await;
                hosts
                    .values()
                    .filter(|e| e.info.device_id != caller_id)
                    .map(|e| e.info.clone())
                    .collect()
            };
            write_json_line(&mut stream, &RelayServerMsg::Peers { peers }).await?;
            Ok(())
        }
        RelayClientMsg::Connect {
            proof,
            from_device_id,
            target_device_id,
        } => {
            let from_id = normalize_device_id(&from_device_id);
            let target_id = normalize_device_id(&target_device_id);
            if !verify_auth_proof(&token, &nonce, "connect", &from_id, &proof) {
                let _ = write_json_line(
                    &mut stream,
                    &RelayServerMsg::Error {
                        message: "中继访问令牌校验失败".into(),
                    },
                )
                .await;
                return Ok(());
            }

            let target_tx = {
                let hosts = state.hosts.read().await;
                hosts.get(&target_id).map(|e| e.notify_tx.clone())
            };
            let Some(notify_tx) = target_tx else {
                let _ = write_json_line(
                    &mut stream,
                    &RelayServerMsg::Error {
                        message: "目标设备当前不在线或未连接中继".into(),
                    },
                )
                .await;
                return Ok(());
            };

            let session_token = random_hex(24)?;
            let (tx, rx) = oneshot::channel::<TcpStream>();
            {
                let mut pending = state.pending.lock().await;
                if pending.len() >= MAX_PENDING_BRIDGES {
                    let _ = write_json_line(
                        &mut stream,
                        &RelayServerMsg::Error {
                            message: "中继并发会话数已达上限".into(),
                        },
                    )
                    .await;
                    return Ok(());
                }
                pending.insert(
                    session_token.clone(),
                    PendingBridge {
                        controller_tx: tx,
                        created_at: Instant::now(),
                    },
                );
            }

            if notify_tx
                .send(RelayServerMsg::Incoming {
                    session_token: session_token.clone(),
                    from_device_id: from_id,
                })
                .is_err()
            {
                state.pending.lock().await.remove(&session_token);
                let _ = write_json_line(
                    &mut stream,
                    &RelayServerMsg::Error {
                        message: "目标设备控制通道已断开".into(),
                    },
                )
                .await;
                return Ok(());
            }

            let host_stream = match tokio::time::timeout(PENDING_BRIDGE_TIMEOUT, rx).await {
                Ok(Ok(s)) => s,
                _ => {
                    state.pending.lock().await.remove(&session_token);
                    let _ = write_json_line(
                        &mut stream,
                        &RelayServerMsg::Error {
                            message: "等待目标设备建立中继隧道超时".into(),
                        },
                    )
                    .await;
                    return Ok(());
                }
            };

            let mut host_stream = host_stream;
            if write_json_line(&mut stream, &RelayServerMsg::Bridged)
                .await
                .is_err()
                || write_json_line(&mut host_stream, &RelayServerMsg::Bridged)
                    .await
                    .is_err()
            {
                return Ok(());
            }

            // Raw bidirectional splice — zero decryption, zero re-framing
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut host_stream).await;
            Ok(())
        }
        RelayClientMsg::Accept {
            proof,
            device_id,
            session_token,
        } => {
            let dev_id = normalize_device_id(&device_id);
            if !verify_auth_proof(&token, &nonce, "accept", &dev_id, &proof) {
                let _ = write_json_line(
                    &mut stream,
                    &RelayServerMsg::Error {
                        message: "中继访问令牌校验失败".into(),
                    },
                )
                .await;
                return Ok(());
            }
            let pending_entry = state.pending.lock().await.remove(&session_token);
            let Some(bridge) = pending_entry else {
                let _ = write_json_line(
                    &mut stream,
                    &RelayServerMsg::Error {
                        message: "中继会话已过期或不存在".into(),
                    },
                )
                .await;
                return Ok(());
            };
            let _ = bridge.controller_tx.send(stream);
            Ok(())
        }
        RelayClientMsg::Ping => Ok(()),
    }
}

async fn connect_relay_tcp(relay_addr: &str) -> Result<TcpStream> {
    let stream = tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(relay_addr))
        .await
        .map_err(|_| BastionError::Desktop(format!("连接中继服务器 {relay_addr} 超时")))?
        .map_err(|e| BastionError::Desktop(format!("连接中继服务器 {relay_addr} 失败: {e}")))?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

async fn read_challenge(stream: &mut TcpStream) -> Result<String> {
    let line = tokio::time::timeout(AUTH_TIMEOUT, read_line_exact(stream))
        .await
        .map_err(|_| BastionError::Desktop("等待中继握手超时".into()))??;
    match serde_json::from_str::<RelayServerMsg>(&line)? {
        RelayServerMsg::Challenge { nonce, .. } => Ok(nonce),
        RelayServerMsg::Error { message } => Err(BastionError::AuthFailed(message)),
        _ => Err(BastionError::Desktop("中继服务器响应异常".into())),
    }
}

/// Queries online peer hosts registered with the private relay.
pub async fn relay_list_peers(
    relay_addr: &str,
    relay_token: &str,
    my_device_id: &str,
) -> Result<Vec<DiscoveredPeer>> {
    let mut stream = connect_relay_tcp(relay_addr).await?;
    let nonce = read_challenge(&mut stream).await?;
    let norm_id = normalize_device_id(my_device_id);
    let proof = compute_auth_proof(relay_token, &nonce, "list_peers", &norm_id);
    write_json_line(
        &mut stream,
        &RelayClientMsg::ListPeers {
            proof,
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
                        is_trusted: false,
                        last_seen_ms: now,
                    }
                })
                .collect())
        }
        RelayServerMsg::Error { message } => Err(BastionError::AuthFailed(message)),
        _ => Err(BastionError::Desktop("中继返回了无法识别的设备列表".into())),
    }
}

/// Controller opens a bridged TCP stream to `target_device_id` via the private relay.
pub async fn relay_open_peer_stream(
    relay_addr: &str,
    relay_token: &str,
    my_device_id: &str,
    target_device_id: &str,
) -> Result<TcpStream> {
    let mut stream = connect_relay_tcp(relay_addr).await?;
    let nonce = read_challenge(&mut stream).await?;
    let from_id = normalize_device_id(my_device_id);
    let target_id = normalize_device_id(target_device_id);
    let proof = compute_auth_proof(relay_token, &nonce, "connect", &from_id, );
    write_json_line(
        &mut stream,
        &RelayClientMsg::Connect {
            proof,
            from_device_id: from_id,
            target_device_id: target_id,
        },
    )
    .await?;

    let reply_line = tokio::time::timeout(PENDING_BRIDGE_TIMEOUT, read_line_exact(&mut stream))
        .await
        .map_err(|_| BastionError::Desktop("等待中继桥接超时".into()))??;
    match serde_json::from_str::<RelayServerMsg>(&reply_line)? {
        RelayServerMsg::Bridged => Ok(stream),
        RelayServerMsg::Error { message } => Err(BastionError::Desktop(message)),
        _ => Err(BastionError::Desktop("中继桥接响应异常".into())),
    }
}

/// Host accepts an incoming relay bridge request and returns the raw bridged TCP stream.
pub async fn relay_accept_peer_stream(
    relay_addr: &str,
    relay_token: &str,
    my_device_id: &str,
    session_token: &str,
) -> Result<TcpStream> {
    let mut stream = connect_relay_tcp(relay_addr).await?;
    let nonce = read_challenge(&mut stream).await?;
    let dev_id = normalize_device_id(my_device_id);
    let proof = compute_auth_proof(relay_token, &nonce, "accept", &dev_id);
    write_json_line(
        &mut stream,
        &RelayClientMsg::Accept {
            proof,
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

/// Single connection attempt of Host -> Relay control registration; calls `on_incoming(session_token)`
/// whenever a controller wants to connect through the relay.
pub async fn run_relay_host_session<F, S>(
    relay_addr: &str,
    relay_token: &str,
    registration: RelayHostRegistration,
    on_status: S,
    on_incoming: F,
) -> Result<()>
where
    S: Fn(bool, Option<String>) + Send + Sync,
    F: Fn(String) + Send + Sync,
{
    let mut stream = connect_relay_tcp(relay_addr).await?;
    let nonce = read_challenge(&mut stream).await?;
    let proof = compute_auth_proof(
        relay_token,
        &nonce,
        "register_host",
        &registration.device_id,
    );
    write_json_line(
        &mut stream,
        &RelayClientMsg::RegisterHost {
            proof,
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

    let mut ping_ticker = tokio::time::interval(HOST_HEARTBEAT_INTERVAL);
    ping_ticker.tick().await;
    loop {
        tokio::select! {
            _ = ping_ticker.tick() => {
                if let Err(e) = write_json_line(&mut stream, &RelayClientMsg::Ping).await {
                    on_status(false, Some(e.to_string()));
                    return Err(e);
                }
            }
            line_res = tokio::time::timeout(HOST_IDLE_TIMEOUT, read_line_exact(&mut stream)) => {
                match line_res {
                    Ok(Ok(line)) => {
                        match serde_json::from_str::<RelayServerMsg>(&line) {
                            Ok(RelayServerMsg::Incoming { session_token, .. }) => {
                                on_incoming(session_token);
                            }
                            Ok(RelayServerMsg::Pong) => {}
                            Ok(RelayServerMsg::Error { message }) => {
                                on_status(false, Some(message.clone()));
                                return Err(BastionError::Desktop(message));
                            }
                            _ => {}
                        }
                    }
                    Ok(Err(e)) => {
                        on_status(false, Some(e.to_string()));
                        return Err(e);
                    }
                    Err(_) => {
                        on_status(false, Some("中继心跳超时".into()));
                        return Err(BastionError::Desktop("中继心跳超时".into()));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt as _;

    #[tokio::test]
    async fn relay_authenticates_lists_and_bridges_e2e_streams() {
        let token = "test-secret-relay-token-2026".to_string();
        let (ready_tx, ready_rx) = oneshot::channel();
        let tok_srv = token.clone();
        let srv = tokio::spawn(async move {
            let _ = run_relay_server("127.0.0.1:0", tok_srv, Some(ready_tx)).await;
        });
        let addr = ready_rx.await.unwrap().to_string();

        // Wrong token must be rejected
        assert!(relay_list_peers(&addr, "bad-token", "111222333").await.is_err());

        // Register a host
        let host_reg = RelayHostRegistration {
            device_id: "999888777".into(),
            device_name: "Mac mini".into(),
            pubkey_b64: "dGVzdC1wdWJrZXk=".into(),
            os: "macOS".into(),
            arch: "arm64".into(),
            lan_addrs: vec!["192.168.31.117:21118".into()],
            has_password: true,
            allow_approval: true,
        };
        let (reg_tx, reg_rx) = oneshot::channel::<()>();
        let reg_tx = Arc::new(Mutex::new(Some(reg_tx)));
        let (in_tx, mut in_rx) = mpsc::unbounded_channel::<String>();

        let addr_h = addr.clone();
        let tok_h = token.clone();
        let host_task = tokio::spawn(async move {
            let _ = run_relay_host_session(
                &addr_h,
                &tok_h,
                host_reg,
                move |ok, _| {
                    if ok {
                        if let Ok(mut g) = reg_tx.try_lock() {
                            if let Some(tx) = g.take() {
                                let _ = tx.send(());
                            }
                        }
                    }
                },
                move |st| {
                    let _ = in_tx.send(st);
                },
            )
            .await;
        });
        reg_rx.await.unwrap();

        // Controller sees registered host in peer list
        let peers = relay_list_peers(&addr, &token, "111222333").await.unwrap();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].device_id, "999888777");
        assert_eq!(peers[0].lan_addrs, vec!["192.168.31.117:21118"]);

        // Controller opens bridged stream; Host accepts incoming token
        let addr_c = addr.clone();
        let tok_c = token.clone();
        let ctrl_fut = tokio::spawn(async move {
            let mut s = relay_open_peer_stream(&addr_c, &tok_c, "111222333", "999888777")
                .await
                .unwrap();
            s.write_all(b"ping-from-controller").await.unwrap();
            let mut buf = [0u8; 14];
            s.read_exact(&mut buf).await.unwrap();
            buf
        });

        let session_token = in_rx.recv().await.unwrap();
        let mut host_bridge =
            relay_accept_peer_stream(&addr, &token, "999888777", &session_token)
                .await
                .unwrap();
        let mut got = [0u8; 20];
        host_bridge.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ping-from-controller");
        host_bridge.write_all(b"pong-from-host").await.unwrap();

        let ctrl_got = ctrl_fut.await.unwrap();
        assert_eq!(&ctrl_got, b"pong-from-host");

        host_task.abort();
        srv.abort();
    }
}
