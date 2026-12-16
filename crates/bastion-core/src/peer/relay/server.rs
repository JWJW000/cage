use super::crypto::{
    constant_time_str_eq, derive_account_auth_keys, open_relay_json, random_hex,
    relay_challenge_sig_input, seal_relay_json,
};
use super::github::{handle_github_device_poll, handle_github_device_start};
use super::store::{
    PendingBridge, RegisteredHostEntry, RelayAccountUser, RelayDeviceSession, RelayState,
};
use super::wire::{
    read_line_exact, write_json_line, AccountAuthPayload, BoundedLineReader,
    RelayAccountLoginResult, RelayClientMsg, RelayHostRegistration, RelayOpError,
    RelayServerConfig, RelayServerMsg,
};
use super::{
    ACCT_AUTH_DIR_C2S, ACCT_AUTH_DIR_S2C, AUTH_TIMEOUT, DUMMY_PBKDF2_HASH,
    GITHUB_START_RATE_WINDOW, HOST_IDLE_TIMEOUT, MAX_CONCURRENT_CONNECTIONS, MAX_LINE_BYTES,
    MAX_PENDING_BRIDGES, MIN_SUPPORTED_RELAY_PROTOCOL_VERSION, NOTIFY_CHANNEL_CAPACITY,
    PENDING_BRIDGE_TIMEOUT, RELAY_CAPABILITIES, RELAY_PROTOCOL_VERSION,
};
use crate::peer::identity::{
    hash_access_password, hex_decode, normalize_account_username, normalize_device_id,
    verify_access_password,
};
use crate::{BastionError, Result};
use base64::Engine as _;
use chrono::Utc;
use ring::agreement::{EphemeralPrivateKey, X25519};
use ring::rand::SystemRandom;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch, Semaphore};

/// Managed handle for a running Bastion Relay server with clean `shutdown()` and `Drop` support.
pub struct RelayServer {
    local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    join_handle: Option<tokio::task::JoinHandle<Result<()>>>,
}

impl RelayServer {
    pub async fn start(bind_addr: &str, config: RelayServerConfig) -> Result<Self> {
        Self::start_with_limits(
            bind_addr,
            config,
            MAX_CONCURRENT_CONNECTIONS,
            MAX_PENDING_BRIDGES,
        )
        .await
    }

    pub(super) async fn start_with_limits(
        bind_addr: &str,
        config: RelayServerConfig,
        max_connections: usize,
        max_pending_bridges: usize,
    ) -> Result<Self> {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = oneshot::channel();
        let bind_owned = bind_addr.to_string();
        let join_handle = tokio::spawn(async move {
            run_relay_server_with_limits(
                &bind_owned,
                config,
                max_connections,
                max_pending_bridges,
                Some(ready_tx),
                shutdown_rx,
            )
            .await
        });

        match ready_rx.await {
            Ok(local_addr) => Ok(Self {
                local_addr,
                shutdown_tx,
                join_handle: Some(join_handle),
            }),
            Err(_) => {
                let res = join_handle
                    .await
                    .map_err(|e| BastionError::Desktop(format!("中继服务启动异常: {e}")))?;
                Err(res.err().unwrap_or_else(|| {
                    BastionError::Desktop("中继服务在就绪前退出".into())
                }))
            }
        }
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn trigger_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    pub async fn shutdown(mut self) -> Result<()> {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.join_handle.take() {
            handle
                .await
                .map_err(|e| BastionError::Desktop(format!("中继服务退出异常: {e}")))?
        } else {
            Ok(())
        }
    }
}

impl Drop for RelayServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

struct AbortTaskOnDrop(tokio::task::AbortHandle);

impl Drop for AbortTaskOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Starts the self-hosted Bastion Relay server on `bind_addr` (in-memory account store).
pub async fn run_relay_server(
    bind_addr: &str,
    relay_token: String,
    ready_tx: Option<oneshot::Sender<SocketAddr>>,
) -> Result<()> {
    run_relay_server_with_store(bind_addr, relay_token, None, ready_tx).await
}

/// Starts the self-hosted Bastion Relay server on `bind_addr` with persistent account storage in `data_dir`.
pub async fn run_relay_server_with_store(
    bind_addr: &str,
    relay_token: String,
    data_dir: Option<PathBuf>,
    ready_tx: Option<oneshot::Sender<SocketAddr>>,
) -> Result<()> {
    let cfg = RelayServerConfig {
        relay_token,
        data_dir,
        ..Default::default()
    };
    run_relay_server_with_config(bind_addr, cfg, ready_tx).await
}

/// Starts the self-hosted Bastion Relay server with full configuration (accounts, GitHub OAuth Device Flow, allowlist).
pub async fn run_relay_server_with_config(
    bind_addr: &str,
    config: RelayServerConfig,
    ready_tx: Option<oneshot::Sender<SocketAddr>>,
) -> Result<()> {
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    run_relay_server_with_shutdown(bind_addr, config, ready_tx, shutdown_rx).await
}

/// Starts the self-hosted Bastion Relay server with an explicit `watch::Receiver<bool>` shutdown signal.
pub async fn run_relay_server_with_shutdown(
    bind_addr: &str,
    config: RelayServerConfig,
    ready_tx: Option<oneshot::Sender<SocketAddr>>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    run_relay_server_with_limits(
        bind_addr,
        config,
        MAX_CONCURRENT_CONNECTIONS,
        MAX_PENDING_BRIDGES,
        ready_tx,
        shutdown_rx,
    )
    .await
}

pub(super) async fn run_relay_server_with_limits(
    bind_addr: &str,
    config: RelayServerConfig,
    max_connections: usize,
    max_pending_bridges: usize,
    ready_tx: Option<oneshot::Sender<SocketAddr>>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let max_conns = max_connections.max(1);
    let token = Arc::new(config.relay_token.clone());
    let state = Arc::new(RelayState::new(config, max_pending_bridges)?);
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    if let Some(tx) = ready_tx {
        let _ = tx.send(local_addr);
    }

    // Background janitor holds Weak<RelayState> + shutdown watch so it never keeps RelayState alive
    let janitor_state: Weak<RelayState> = Arc::downgrade(&state);
    let mut janitor_shutdown = shutdown_rx.clone();
    let janitor = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(10));
        loop {
            tokio::select! {
                changed = janitor_shutdown.changed() => {
                    if changed.is_err() || *janitor_shutdown.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    let Some(st) = janitor_state.upgrade() else {
                        break;
                    };
                    {
                        let mut guard = st.pending.lock().await;
                        guard.retain(|_, v| v.created_at.elapsed() < PENDING_BRIDGE_TIMEOUT);
                    }
                    {
                        let now = Instant::now();
                        let mut flows = st.github_flows.lock().await;
                        flows.retain(|_, v| v.expires_at > now);
                    }
                    {
                        let now = Instant::now();
                        let mut rates = st.github_start_rates.lock().await;
                        rates.retain(|_, times| {
                            while let Some(&front) = times.front() {
                                if now.duration_since(front) > GITHUB_START_RATE_WINDOW {
                                    times.pop_front();
                                } else {
                                    break;
                                }
                            }
                            !times.is_empty()
                        });
                    }
                }
            }
        }
    });
    let janitor_guard = AbortTaskOnDrop(janitor.abort_handle());

    let conn_sem = Arc::new(Semaphore::new(max_conns));
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let permit = tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            res = Arc::clone(&conn_sem).acquire_owned() => match res {
                Ok(p) => p,
                Err(_) => break,
            },
        };
        let accepted = tokio::select! {
            changed = shutdown_rx.changed() => {
                drop(permit);
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            res = listener.accept() => res,
        };
        let (stream, peer) = match accepted {
            Ok(pair) => pair,
            Err(_) => {
                drop(permit);
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_millis(100)) => {}
                }
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let st = Arc::clone(&state);
        let tok = Arc::clone(&token);
        let conn_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = handle_relay_connection(stream, peer.ip(), st, tok, conn_shutdown).await;
        });
    }

    drop(listener);
    drop(janitor_guard);
    let _ = tokio::time::timeout(Duration::from_secs(2), janitor).await;
    if let Ok(permits) = u32::try_from(max_conns) {
        let _ = tokio::time::timeout(Duration::from_secs(2), conn_sem.acquire_many(permits)).await;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_account_register(
    state: &RelayState,
    token: &str,
    nonce: &str,
    username: String,
    auth_secret_hex: String,
    invite_code: String,
    device_id: String,
    device_name: String,
) -> std::result::Result<RelayAccountLoginResult, RelayOpError> {
    let norm_dev = normalize_device_id(&device_id);
    if norm_dev.len() != 9 {
        return Err("无效的 9 位设备 ID".into());
    }
    if !token.is_empty() && !constant_time_str_eq(invite_code.trim(), token, nonce) {
        tokio::time::sleep(Duration::from_millis(500)).await;
        return Err("服务器邀请码错误".into());
    }
    if auth_secret_hex.len() != 64 || hex_decode(&auth_secret_hex).is_none() {
        return Err("账号认证凭证格式无效".into());
    }
    let norm_user =
        normalize_account_username(&username).map_err(|e| RelayOpError::Client(e.to_string()))?;
    if norm_user.starts_with('@') {
        return Err("以 @ 开头的账号保留给 GitHub 登录使用".into());
    }
    {
        let store = state.accounts.read().await;
        if store.data.users.contains_key(&norm_user) {
            return Err("该账号已注册，请直接登录".into());
        }
    }

    let secret_for_hash = auth_secret_hex.clone();
    let secret_hash = tokio::task::spawn_blocking(move || hash_access_password(&secret_for_hash))
        .await
        .map_err(|_| RelayOpError::Client("服务端生成账号凭证失败".into()))?
        .map_err(|_| RelayOpError::Client("服务端生成账号凭证失败".into()))?;
    let session_token =
        random_hex(32).map_err(|_| RelayOpError::Client("服务端生成账号凭证失败".into()))?;

    let now = Utc::now().timestamp_millis();
    let dev_name_clean = device_name.trim().to_string();
    let norm_user_commit = norm_user.clone();
    let session_token_commit = session_token.clone();
    state
        .mutate_accounts_transactional(|data| {
            if data.users.contains_key(&norm_user_commit) {
                return Err("该账号已注册，请直接登录".into());
            }
            let mut user = RelayAccountUser {
                username: norm_user_commit.clone(),
                auth_secret_hash: secret_hash,
                github_id: None,
                legacy_trust_pkcs8_b64: None,
                created_at_ms: now,
                sessions: HashMap::new(),
                devices: HashMap::new(),
            };
            user.upsert_session(
                norm_dev,
                RelayDeviceSession {
                    token: session_token_commit,
                    device_name: dev_name_clean,
                    updated_at_ms: now,
                },
                now,
            );
            data.users.insert(norm_user_commit, user);
            Ok(())
        })
        .await
        .map_err(RelayOpError::Client)?;

    Ok(RelayAccountLoginResult {
        username: norm_user,
        account_id: None,
        session_token,
        trust_pub_b64: None,
        device_cert_b64: None,
    })
}

async fn handle_account_login(
    state: &RelayState,
    username: String,
    auth_secret_hex: String,
    device_id: String,
    device_name: String,
) -> std::result::Result<RelayAccountLoginResult, RelayOpError> {
    let norm_dev = normalize_device_id(&device_id);
    if norm_dev.len() != 9 {
        return Err("无效的 9 位设备 ID".into());
    }
    let norm_user_opt = normalize_account_username(&username).ok();
    let stored_hash_opt = match norm_user_opt.as_deref() {
        Some(norm_user) => {
            let store = state.accounts.read().await;
            store.data.users.get(norm_user).and_then(|u| {
                if u.github_id.is_none() && !u.auth_secret_hash.is_empty() {
                    Some(u.auth_secret_hash.clone())
                } else {
                    None
                }
            })
        }
        None => None,
    };

    let auth_secret_bg = auth_secret_hex.clone();
    let verified = tokio::task::spawn_blocking(move || match stored_hash_opt {
        Some(hash) => verify_access_password(&auth_secret_bg, &hash),
        None => {
            // Constant-time dummy PBKDF2 to prevent username-enumeration timing oracle
            let _ = verify_access_password(&auth_secret_bg, DUMMY_PBKDF2_HASH);
            false
        }
    })
    .await
    .unwrap_or(false);

    if !verified {
        tokio::time::sleep(Duration::from_millis(500)).await;
        return Err("账号或密码错误".into());
    }
    let Some(norm_user) = norm_user_opt else {
        return Err("账号或密码错误".into());
    };

    let session_token =
        random_hex(32).map_err(|_| RelayOpError::Client("生成登录会话失败".into()))?;
    let now = Utc::now().timestamp_millis();
    let dev_name_clean = device_name.trim().to_string();
    let norm_user_commit = norm_user.clone();
    let session_token_commit = session_token.clone();
    state
        .mutate_accounts_transactional(|data| {
            let Some(u) = data.users.get_mut(&norm_user_commit) else {
                return Err("账号或密码错误".into());
            };
            u.upsert_session(
                norm_dev,
                RelayDeviceSession {
                    token: session_token_commit,
                    device_name: dev_name_clean,
                    updated_at_ms: now,
                },
                now,
            );
            Ok(())
        })
        .await
        .map_err(RelayOpError::Client)?;

    Ok(RelayAccountLoginResult {
        username: norm_user,
        account_id: None,
        session_token,
        trust_pub_b64: None,
        device_cert_b64: None,
    })
}

#[allow(clippy::too_many_arguments)]
async fn handle_account_auth(
    stream: &mut TcpStream,
    peer_ip: IpAddr,
    state: &RelayState,
    token: &str,
    nonce: &str,
    eph_priv: EphemeralPrivateKey,
    eph_pub_b64: &str,
    client_x25519_pub_b64: &str,
    ciphertext_b64: &str,
) -> std::result::Result<(), RelayOpError> {
    let (c2s_key, s2c_key, transcript) = derive_account_auth_keys(
        eph_priv,
        client_x25519_pub_b64,
        client_x25519_pub_b64,
        eph_pub_b64,
        nonce,
        &state.relay_pubkey_b64,
    )
    .map_err(|_| RelayOpError::Client("账号加密握手失败".into()))?;

    let payload = open_relay_json::<AccountAuthPayload>(
        &c2s_key,
        &transcript,
        ACCT_AUTH_DIR_C2S,
        ciphertext_b64,
    )
    .map_err(|_| RelayOpError::Client("账号认证数据包校验失败".into()))?;

    let encoded = match payload {
        AccountAuthPayload::Register {
            username,
            auth_secret_hex,
            invite_code,
            device_id,
            device_name,
        } => {
            let res = handle_account_register(
                state,
                token,
                nonce,
                username,
                auth_secret_hex,
                invite_code,
                device_id,
                device_name,
            )
            .await?;
            seal_relay_json(&s2c_key, &transcript, ACCT_AUTH_DIR_S2C, &res)
                .map_err(|e| RelayOpError::Client(e.to_string()))?
        }
        AccountAuthPayload::Login {
            username,
            auth_secret_hex,
            device_id,
            device_name,
        } => {
            let res =
                handle_account_login(state, username, auth_secret_hex, device_id, device_name)
                    .await?;
            seal_relay_json(&s2c_key, &transcript, ACCT_AUTH_DIR_S2C, &res)
                .map_err(|e| RelayOpError::Client(e.to_string()))?
        }
        AccountAuthPayload::GithubStart { invite_code } => {
            let started = handle_github_device_start(state, peer_ip, nonce, invite_code).await?;
            seal_relay_json(&s2c_key, &transcript, ACCT_AUTH_DIR_S2C, &started)
                .map_err(|e| RelayOpError::Client(e.to_string()))?
        }
        AccountAuthPayload::GithubPoll {
            flow_id,
            device_id,
            device_name,
            device_pubkey_b64,
        } => {
            let polled = handle_github_device_poll(
                state,
                nonce,
                flow_id,
                device_id,
                device_name,
                device_pubkey_b64,
            )
            .await?;
            seal_relay_json(&s2c_key, &transcript, ACCT_AUTH_DIR_S2C, &polled)
                .map_err(|e| RelayOpError::Client(e.to_string()))?
        }
    };

    write_json_line(
        stream,
        &RelayServerMsg::AccountAuthed {
            ciphertext_b64: encoded,
        },
    )
    .await?;
    Ok(())
}

async fn handle_logout_account(
    stream: &mut TcpStream,
    state: &RelayState,
    token: &str,
    nonce: &str,
    account: String,
    device_id: String,
    proof: String,
) -> std::result::Result<(), RelayOpError> {
    let dev_id = normalize_device_id(&device_id);
    let namespace = state
        .resolve_caller_namespace(token, nonce, "logout", &dev_id, Some(&account), &proof)
        .await?;
    let acct_ref = account.clone();
    let dev_for_rm = dev_id.clone();
    let _ = state
        .mutate_accounts_transactional(|data| {
            if let Some(user_key) = data.find_user_key(&acct_ref) {
                if let Some(u) = data.users.get_mut(&user_key) {
                    u.sessions.remove(&dev_for_rm);
                }
            }
            Ok(())
        })
        .await;
    state.hosts.write().await.remove(&(namespace, dev_id));
    write_json_line(stream, &RelayServerMsg::LoggedOut).await?;
    Ok(())
}

struct PreparedHostRegistration {
    host_key: (String, String),
    device_id: String,
    initial_pubkey_b64: String,
    conn_id: u64,
    notify_rx: mpsc::Receiver<RelayServerMsg>,
}

async fn prepare_register_host(
    stream: &mut TcpStream,
    state: &RelayState,
    token: &str,
    nonce: &str,
    proof: String,
    account: Option<String>,
    mut host: RelayHostRegistration,
) -> std::result::Result<PreparedHostRegistration, RelayOpError> {
    host.device_id = normalize_device_id(&host.device_id);
    if host.device_id.len() != 9 {
        return Err("无效的 9 位设备 ID".into());
    }
    let namespace = state
        .resolve_caller_namespace(
            token,
            nonce,
            "register_host",
            &host.device_id,
            account.as_deref(),
            &proof,
        )
        .await?;

    let device_id = host.device_id.clone();
    let initial_pubkey_b64 = host.pubkey_b64.clone();
    let host_key = (namespace, device_id.clone());
    let conn_id = state
        .next_conn_id
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        + 1;
    let (notify_tx, notify_rx) = mpsc::channel(NOTIFY_CHANNEL_CAPACITY);
    {
        let mut hosts = state.hosts.write().await;
        hosts.insert(
            host_key.clone(),
            RegisteredHostEntry {
                info: host,
                notify_tx,
                conn_id,
            },
        );
    }

    if let Err(e) = write_json_line(
        stream,
        &RelayServerMsg::Registered {
            device_id: device_id.clone(),
        },
    )
    .await
    {
        let mut hosts = state.hosts.write().await;
        if let Some(entry) = hosts.get(&host_key) {
            if entry.conn_id == conn_id {
                hosts.remove(&host_key);
            }
        }
        return Err(e.into());
    }

    Ok(PreparedHostRegistration {
        host_key,
        device_id,
        initial_pubkey_b64,
        conn_id,
        notify_rx,
    })
}

async fn run_registered_host_loop(
    stream: TcpStream,
    prepared: PreparedHostRegistration,
    state: &RelayState,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let PreparedHostRegistration {
        host_key,
        device_id,
        initial_pubkey_b64,
        conn_id,
        mut notify_rx,
    } = prepared;

    // Cancel-safe keepalive & incoming bridge notification loop with real idle deadline
    let (read_half, mut write_half) = stream.into_split();
    let mut line_reader = BoundedLineReader::new(read_half, MAX_LINE_BYTES);
    let idle_sleep = tokio::time::sleep(HOST_IDLE_TIMEOUT);
    tokio::pin!(idle_sleep);

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = &mut idle_sleep => {
                break;
            }
            maybe_notify = notify_rx.recv() => {
                let Some(msg) = maybe_notify else { break; };
                if write_json_line(&mut write_half, &msg).await.is_err() {
                    break;
                }
            }
            line_res = line_reader.next_line() => {
                match line_res {
                    Ok(line) => {
                        match serde_json::from_str::<RelayClientMsg>(&line) {
                            Ok(RelayClientMsg::Ping) => {
                                idle_sleep.as_mut().reset(tokio::time::Instant::now() + HOST_IDLE_TIMEOUT);
                                if write_json_line(&mut write_half, &RelayServerMsg::Pong).await.is_err() {
                                    break;
                                }
                            }
                            Ok(RelayClientMsg::RegisterHost { host: mut updated, .. }) => {
                                idle_sleep.as_mut().reset(tokio::time::Instant::now() + HOST_IDLE_TIMEOUT);
                                // Prevent mid-session device_id or pubkey spoofing
                                updated.device_id = device_id.clone();
                                updated.pubkey_b64 = initial_pubkey_b64.clone();
                                let mut hosts = state.hosts.write().await;
                                if let Some(entry) = hosts.get_mut(&host_key) {
                                    if entry.conn_id == conn_id {
                                        entry.info = updated;
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    }

    let mut hosts = state.hosts.write().await;
    if let Some(entry) = hosts.get(&host_key) {
        if entry.conn_id == conn_id {
            hosts.remove(&host_key);
        }
    }
}

async fn handle_list_peers(
    stream: &mut TcpStream,
    state: &RelayState,
    token: &str,
    nonce: &str,
    proof: String,
    account: Option<String>,
    device_id: String,
) -> std::result::Result<(), RelayOpError> {
    let caller_id = normalize_device_id(&device_id);
    let namespace = state
        .resolve_caller_namespace(
            token,
            nonce,
            "list_peers",
            &caller_id,
            account.as_deref(),
            &proof,
        )
        .await?;
    let peers: Vec<RelayHostRegistration> = {
        let hosts = state.hosts.read().await;
        hosts
            .iter()
            .filter(|((ns, dev_id), _)| ns == &namespace && dev_id != &caller_id)
            .map(|(_, e)| e.info.clone())
            .collect()
    };
    write_json_line(stream, &RelayServerMsg::Peers { peers }).await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_connect(
    stream: &mut TcpStream,
    state: &RelayState,
    token: &str,
    nonce: &str,
    proof: String,
    account: Option<String>,
    from_device_id: String,
    target_device_id: String,
    mut shutdown_rx: watch::Receiver<bool>,
) -> std::result::Result<(), RelayOpError> {
    let from_id = normalize_device_id(&from_device_id);
    let target_id = normalize_device_id(&target_device_id);
    let namespace = state
        .resolve_caller_namespace(
            token,
            nonce,
            "connect",
            &from_id,
            account.as_deref(),
            &proof,
        )
        .await?;

    let target_tx = {
        let hosts = state.hosts.read().await;
        hosts
            .get(&(namespace.clone(), target_id.clone()))
            .map(|e| e.notify_tx.clone())
    };
    let Some(notify_tx) = target_tx else {
        return Err("目标设备当前不在线或未连接中继".into());
    };

    let session_token = random_hex(24)?;
    let (tx, rx) = oneshot::channel::<TcpStream>();
    {
        let mut pending = state.pending.lock().await;
        if pending.len() >= state.max_pending_bridges {
            return Err("中继并发会话数已达上限".into());
        }
        pending.insert(
            session_token.clone(),
            PendingBridge {
                controller_tx: tx,
                namespace,
                target_device_id: target_id,
                created_at: Instant::now(),
            },
        );
    }

    if notify_tx
        .try_send(RelayServerMsg::Incoming {
            session_token: session_token.clone(),
            from_device_id: from_id,
        })
        .is_err()
    {
        state.pending.lock().await.remove(&session_token);
        return Err("目标设备控制通道已断开或繁忙".into());
    }

    let mut host_stream = tokio::select! {
        changed = shutdown_rx.changed() => {
            state.pending.lock().await.remove(&session_token);
            if changed.is_err() || *shutdown_rx.borrow() {
                return Ok(());
            }
            return Err("等待目标设备建立中继隧道超时".into());
        }
        res = tokio::time::timeout(PENDING_BRIDGE_TIMEOUT, rx) => match res {
            Ok(Ok(s)) => s,
            _ => {
                state.pending.lock().await.remove(&session_token);
                return Err("等待目标设备建立中继隧道超时".into());
            }
        }
    };

    if write_json_line(stream, &RelayServerMsg::Bridged)
        .await
        .is_err()
        || write_json_line(&mut host_stream, &RelayServerMsg::Bridged)
            .await
            .is_err()
    {
        return Ok(());
    }

    // Raw bidirectional splice with 64 KB buffers — zero decryption, zero re-framing
    tokio::select! {
        _ = shutdown_rx.changed() => {}
        _ = tokio::io::copy_bidirectional_with_sizes(
            stream,
            &mut host_stream,
            64 * 1024,
            64 * 1024,
        ) => {}
    }
    Ok(())
}

async fn prepare_accept(
    state: &RelayState,
    token: &str,
    nonce: &str,
    proof: String,
    account: Option<String>,
    device_id: String,
    session_token: String,
) -> std::result::Result<PendingBridge, RelayOpError> {
    let dev_id = normalize_device_id(&device_id);
    let namespace = state
        .resolve_caller_namespace(token, nonce, "accept", &dev_id, account.as_deref(), &proof)
        .await?;
    // Validate (namespace, target_device_id) BEFORE removing session_token so probes cannot destroy valid bridges
    let mut pending = state.pending.lock().await;
    match pending.get(&session_token) {
        None => Err("中继会话已过期或不存在".into()),
        Some(b) if b.namespace != namespace => Err("中继会话命名空间不匹配".into()),
        Some(b) if b.target_device_id != dev_id => Err("中继会话目标设备不匹配".into()),
        Some(_) => Ok(pending
            .remove(&session_token)
            .expect("pending bridge checked present")),
    }
}

async fn handle_relay_connection(
    mut stream: TcpStream,
    peer_ip: IpAddr,
    state: Arc<RelayState>,
    token: Arc<String>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let nonce = random_hex(24)?;
    let rng = SystemRandom::new();
    let eph_priv = EphemeralPrivateKey::generate(&X25519, &rng)
        .map_err(|_| BastionError::Desktop("生成中继临时密钥失败".into()))?;
    let eph_pub = eph_priv
        .compute_public_key()
        .map_err(|_| BastionError::Desktop("计算中继临时公钥失败".into()))?;
    let eph_pub_b64 = base64::engine::general_purpose::STANDARD.encode(eph_pub.as_ref());

    let sig_input = relay_challenge_sig_input(RELAY_PROTOCOL_VERSION, &nonce, &eph_pub_b64);
    let challenge_sig = state.relay_identity.sign(&sig_input);
    let challenge_sig_b64 = base64::engine::general_purpose::STANDARD.encode(challenge_sig.as_ref());

    write_json_line(
        &mut stream,
        &RelayServerMsg::Challenge {
            nonce: nonce.clone(),
            version: RELAY_PROTOCOL_VERSION,
            min_version: Some(MIN_SUPPORTED_RELAY_PROTOCOL_VERSION),
            max_version: Some(RELAY_PROTOCOL_VERSION),
            capabilities: RELAY_CAPABILITIES.iter().map(|s| (*s).to_string()).collect(),
            x25519_pub_b64: Some(eph_pub_b64.clone()),
            relay_pubkey_b64: Some(state.relay_pubkey_b64.clone()),
            challenge_sig_b64: Some(challenge_sig_b64),
        },
    )
    .await?;

    let first_line = tokio::select! {
        changed = shutdown_rx.changed() => {
            if changed.is_err() || *shutdown_rx.borrow() {
                return Ok(());
            }
            tokio::time::timeout(AUTH_TIMEOUT, read_line_exact(&mut stream))
                .await
                .map_err(|_| BastionError::AuthFailed("中继认证超时".into()))??
        }
        res = tokio::time::timeout(AUTH_TIMEOUT, read_line_exact(&mut stream)) => {
            res.map_err(|_| BastionError::AuthFailed("中继认证超时".into()))??
        }
    };
    let first_msg: RelayClientMsg = serde_json::from_str(&first_line)?;

    let mut stream_opt = Some(stream);
    let op_res: std::result::Result<(), RelayOpError> = match first_msg {
        RelayClientMsg::AccountAuth {
            client_x25519_pub_b64,
            ciphertext_b64,
        } => {
            handle_account_auth(
                stream_opt.as_mut().expect("stream present"),
                peer_ip,
                &state,
                &token,
                &nonce,
                eph_priv,
                &eph_pub_b64,
                &client_x25519_pub_b64,
                &ciphertext_b64,
            )
            .await
        }
        RelayClientMsg::LogoutAccount {
            account,
            device_id,
            proof,
        } => {
            handle_logout_account(
                stream_opt.as_mut().expect("stream present"),
                &state,
                &token,
                &nonce,
                account,
                device_id,
                proof,
            )
            .await
        }
        RelayClientMsg::RegisterHost {
            proof,
            account,
            host,
        } => {
            match prepare_register_host(
                stream_opt.as_mut().expect("stream present"),
                &state,
                &token,
                &nonce,
                proof,
                account,
                host,
            )
            .await
            {
                Ok(prepared) => {
                    let s = stream_opt.take().expect("stream present");
                    run_registered_host_loop(s, prepared, &state, shutdown_rx).await;
                    Ok(())
                }
                Err(e) => Err(e),
            }
        }
        RelayClientMsg::ListPeers {
            proof,
            account,
            device_id,
        } => {
            handle_list_peers(
                stream_opt.as_mut().expect("stream present"),
                &state,
                &token,
                &nonce,
                proof,
                account,
                device_id,
            )
            .await
        }
        RelayClientMsg::Connect {
            proof,
            account,
            from_device_id,
            target_device_id,
        } => {
            handle_connect(
                stream_opt.as_mut().expect("stream present"),
                &state,
                &token,
                &nonce,
                proof,
                account,
                from_device_id,
                target_device_id,
                shutdown_rx,
            )
            .await
        }
        RelayClientMsg::Accept {
            proof,
            account,
            device_id,
            session_token,
        } => {
            match prepare_accept(
                &state,
                &token,
                &nonce,
                proof,
                account,
                device_id,
                session_token,
            )
            .await
            {
                Ok(bridge) => {
                    let s = stream_opt.take().expect("stream present");
                    let _ = bridge.controller_tx.send(s);
                    Ok(())
                }
                Err(e) => Err(e),
            }
        }
        RelayClientMsg::Ping => Ok(()),
    };

    match op_res {
        Ok(()) => Ok(()),
        Err(RelayOpError::Client(message)) => {
            if let Some(mut s) = stream_opt {
                let _ = write_json_line(&mut s, &RelayServerMsg::Error { message }).await;
            }
            Ok(())
        }
        Err(RelayOpError::Transport(err)) => Err(err),
    }
}
