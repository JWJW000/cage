use super::identity::{
    generate_account_trust_pkcs8_b64, hash_access_password, hex_decode, hex_encode,
    normalize_account_username, normalize_device_id, pubkey_fingerprint,
    sign_account_device_cert_with_pkcs8, verify_access_password,
};
use crate::vault::write_private_atomic;
use crate::{BastionError, Result};
use base64::Engine as _;
use chrono::Utc;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::agreement::{self, EphemeralPrivateKey, X25519};
use ring::hkdf::{KeyType, Salt, HKDF_SHA256};
use ring::hmac::{self, HMAC_SHA256};
use ring::rand::{SecureRandom as _, SystemRandom};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt as _;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, Mutex, RwLock};

pub const DEFAULT_RELAY_PORT: u16 = 24433;
/// Public GitHub OAuth App Client ID for Device Flow (no client secret required).
pub const DEFAULT_GITHUB_CLIENT_ID: &str = "Ov23liOEipAN84igsWcp";
const MAX_LINE_BYTES: usize = 16 * 1024;
const AUTH_TIMEOUT: Duration = Duration::from_secs(8);
const PENDING_BRIDGE_TIMEOUT: Duration = Duration::from_secs(15);
const HOST_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(25);
const HOST_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const MAX_PENDING_BRIDGES: usize = 256;
const MAX_PENDING_GITHUB_FLOWS: usize = 64;

#[derive(Debug, Clone)]
pub struct RelayServerConfig {
    pub relay_token: String,
    pub data_dir: Option<PathBuf>,
    pub github_client_id: Option<String>,
    /// Optional lowercase GitHub login allowlist (e.g. ["jwjw000"]).
    /// When non-empty, only listed GitHub users can sign in (no invite code needed).
    pub github_allowlist: Vec<String>,
    pub github_web_base: String,
    pub github_api_base: String,
}

impl Default for RelayServerConfig {
    fn default() -> Self {
        Self {
            relay_token: String::new(),
            data_dir: None,
            github_client_id: Some(DEFAULT_GITHUB_CLIENT_ID.to_string()),
            github_allowlist: Vec::new(),
            github_web_base: "https://github.com".to_string(),
            github_api_base: "https://api.github.com".to_string(),
        }
    }
}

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
    #[serde(default)]
    pub same_account: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_tag: Option<String>,
    pub last_seen_ms: i64,
}

#[derive(Debug, Clone)]
pub enum RelayAuth {
    SharedToken(String),
    Account {
        username: String,
        session_token: String,
    },
}

impl RelayAuth {
    fn account_name(&self) -> Option<String> {
        match self {
            RelayAuth::SharedToken(_) => None,
            RelayAuth::Account { username, .. } => Some(username.clone()),
        }
    }

    fn secret(&self) -> &str {
        match self {
            RelayAuth::SharedToken(tok) => tok,
            RelayAuth::Account { session_token, .. } => session_token,
        }
    }

    fn is_account(&self) -> bool {
        matches!(self, RelayAuth::Account { .. })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayAccountLoginResult {
    pub username: String,
    pub session_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_pub_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_cert_b64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GithubDeviceStartResult {
    pub flow_id: String,
    pub user_code: String,
    pub verification_uri: String,
    pub expires_in: u64,
    pub interval: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum GithubDevicePollResult {
    Pending { interval: u64 },
    Completed(RelayAccountLoginResult),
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_tag: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum RelayServerMsg {
    Challenge {
        nonce: String,
        version: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        x25519_pub_b64: Option<String>,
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
    AccountAuthed {
        ciphertext_b64: String,
    },
    LoggedOut,
    Error {
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum RelayClientMsg {
    RegisterHost {
        proof: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account: Option<String>,
        host: RelayHostRegistration,
    },
    Ping,
    ListPeers {
        proof: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account: Option<String>,
        device_id: String,
    },
    Connect {
        proof: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account: Option<String>,
        from_device_id: String,
        target_device_id: String,
    },
    Accept {
        proof: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account: Option<String>,
        device_id: String,
        session_token: String,
    },
    AccountAuth {
        client_x25519_pub_b64: String,
        ciphertext_b64: String,
    },
    LogoutAccount {
        account: String,
        device_id: String,
        proof: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum AccountAuthPayload {
    Register {
        username: String,
        auth_secret_hex: String,
        invite_code: String,
        device_id: String,
        device_name: String,
    },
    Login {
        username: String,
        auth_secret_hex: String,
        device_id: String,
        device_name: String,
    },
    GithubStart {
        #[serde(default)]
        invite_code: String,
    },
    GithubPoll {
        flow_id: String,
        device_id: String,
        device_name: String,
        device_pubkey_b64: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RelayDeviceSession {
    token: String,
    device_name: String,
    updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RelayAccountUser {
    username: String,
    #[serde(default)]
    auth_secret_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    github_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    trust_pkcs8_b64: Option<String>,
    created_at_ms: i64,
    #[serde(default)]
    sessions: HashMap<String, RelayDeviceSession>,
}

struct PendingGithubFlow {
    device_code: String,
    invite_code: String,
    interval_secs: u64,
    expires_at: Instant,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct RelayAccountsFile {
    #[serde(default)]
    users: HashMap<String, RelayAccountUser>,
}

struct AccountStore {
    file_path: Option<PathBuf>,
    data: RelayAccountsFile,
}

impl AccountStore {
    fn load(data_dir: Option<&Path>) -> Self {
        let Some(dir) = data_dir else {
            return Self {
                file_path: None,
                data: RelayAccountsFile::default(),
            };
        };
        let path = dir.join("accounts.json");
        let data = std::fs::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str::<RelayAccountsFile>(&raw).ok())
            .unwrap_or_default();
        Self {
            file_path: Some(path),
            data,
        }
    }

    fn save(&self) -> Result<()> {
        let Some(ref path) = self.file_path else {
            return Ok(());
        };
        let bytes = serde_json::to_vec_pretty(&self.data)?;
        write_private_atomic(path, &bytes)
    }

    fn verify_device_session_namespace(
        &self,
        username: &str,
        device_id: &str,
        nonce: &str,
        role: &str,
        proof: &str,
    ) -> Option<String> {
        let norm_user = normalize_account_username(username).ok()?;
        let user = self.data.users.get(&norm_user)?;
        let sess = user.sessions.get(device_id)?;
        if sess.token.is_empty() || !verify_auth_proof(&sess.token, nonce, role, device_id, proof) {
            return None;
        }
        if let Some(gid) = user.github_id {
            Some(format!("gh:{gid}"))
        } else {
            Some(format!("acct:{norm_user}"))
        }
    }
}

struct RegisteredHostEntry {
    info: RelayHostRegistration,
    notify_tx: mpsc::UnboundedSender<RelayServerMsg>,
    conn_id: u64,
}

struct PendingBridge {
    controller_tx: oneshot::Sender<TcpStream>,
    namespace: String,
    created_at: Instant,
}

struct RelayState {
    hosts: RwLock<HashMap<(String, String), RegisteredHostEntry>>,
    pending: Mutex<HashMap<String, PendingBridge>>,
    github_flows: Mutex<HashMap<String, PendingGithubFlow>>,
    accounts: Mutex<AccountStore>,
    config: RelayServerConfig,
    http: reqwest::Client,
    next_conn_id: std::sync::atomic::AtomicU64,
}

impl RelayState {
    fn new(config: RelayServerConfig) -> Result<Self> {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let http = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(12))
            .user_agent("Bastion-Relay/1.0")
            .build()
            .map_err(|e| BastionError::Desktop(format!("初始化中继 HTTP 客户端失败: {e}")))?;
        let accounts = AccountStore::load(config.data_dir.as_deref());
        Ok(Self {
            hosts: RwLock::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
            github_flows: Mutex::new(HashMap::new()),
            accounts: Mutex::new(accounts),
            config,
            http,
            next_conn_id: std::sync::atomic::AtomicU64::new(0),
        })
    }
}

struct RelayKeyLen(usize);
impl KeyType for RelayKeyLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn derive_account_auth_keys(
    my_priv: EphemeralPrivateKey,
    peer_pub_b64: &str,
    nonce: &str,
) -> Result<(LessSafeKey, LessSafeKey)> {
    let peer_bytes = base64::engine::general_purpose::STANDARD
        .decode(peer_pub_b64.trim())
        .map_err(|_| BastionError::AuthFailed("无效的加密握手公钥".into()))?;
    let peer_key = agreement::UnparsedPublicKey::new(&X25519, &peer_bytes);
    let (c2s_raw, s2c_raw) = agreement::agree_ephemeral(my_priv, &peer_key, |shared| {
        let salt = Salt::new(HKDF_SHA256, nonce.as_bytes());
        let prk = salt.extract(shared);
        let mut c2s = [0u8; 32];
        let mut s2c = [0u8; 32];
        prk.expand(&[b"bastion-relay-acct-c2s-v1"], RelayKeyLen(32))
            .expect("hkdf expand c2s")
            .fill(&mut c2s)
            .expect("hkdf fill c2s");
        prk.expand(&[b"bastion-relay-acct-s2c-v1"], RelayKeyLen(32))
            .expect("hkdf expand s2c")
            .fill(&mut s2c)
            .expect("hkdf fill s2c");
        (c2s, s2c)
    })
    .map_err(|_| BastionError::AuthFailed("账号信道密钥协商失败".into()))?;

    let c2s = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, &c2s_raw)
            .map_err(|_| BastionError::Desktop("初始化账号加密密钥失败".into()))?,
    );
    let s2c = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, &s2c_raw)
            .map_err(|_| BastionError::Desktop("初始化账号解密密钥失败".into()))?,
    );
    Ok((c2s, s2c))
}

fn seal_relay_json<T: Serialize>(key: &LessSafeKey, value: &T) -> Result<String> {
    let mut buf = serde_json::to_vec(value)?;
    let nonce = Nonce::assume_unique_for_key([0u8; 12]);
    key.seal_in_place_append_tag(nonce, Aad::empty(), &mut buf)
        .map_err(|_| BastionError::Desktop("加密账号认证载荷失败".into()))?;
    Ok(base64::engine::general_purpose::STANDARD.encode(buf))
}

fn open_relay_json<T: for<'de> Deserialize<'de>>(key: &LessSafeKey, b64: &str) -> Result<T> {
    let mut buf = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .map_err(|_| BastionError::AuthFailed("账号认证密文格式错误".into()))?;
    let nonce = Nonce::assume_unique_for_key([0u8; 12]);
    let plain = key
        .open_in_place(nonce, Aad::empty(), &mut buf)
        .map_err(|_| BastionError::AuthFailed("账号认证密文校验失败".into()))?;
    serde_json::from_slice(plain).map_err(BastionError::from)
}

async fn resolve_caller_namespace(
    state: &RelayState,
    shared_token: &str,
    nonce: &str,
    role: &str,
    device_id: &str,
    account: Option<&str>,
    proof: &str,
) -> std::result::Result<String, &'static str> {
    if let Some(raw_acct) = account.map(str::trim).filter(|s| !s.is_empty()) {
        let norm_user = normalize_account_username(raw_acct).map_err(|_| "无效的账号名称")?;
        let store = state.accounts.lock().await;
        store
            .verify_device_session_namespace(&norm_user, device_id, nonce, role, proof)
            .ok_or("账号会话已失效，请重新登录")
    } else if verify_auth_proof(shared_token, nonce, role, device_id, proof) {
        Ok(String::new())
    } else {
        Err("中继访问令牌校验失败")
    }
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

fn constant_time_str_eq(a: &str, b: &str, domain: &str) -> bool {
    let key = hmac::Key::new(HMAC_SHA256, domain.as_bytes());
    let expected = hmac::sign(&key, b.as_bytes());
    hmac::verify(&key, a.as_bytes(), expected.as_ref()).is_ok()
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
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    if let Some(tx) = ready_tx {
        let _ = tx.send(local_addr);
    }

    let token = Arc::new(config.relay_token.clone());
    let state = Arc::new(RelayState::new(config)?);

    // Background janitor for expired pending bridges and GitHub Device Flows
    let janitor_state = Arc::clone(&state);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(10));
        loop {
            ticker.tick().await;
            {
                let mut guard = janitor_state.pending.lock().await;
                guard.retain(|_, v| v.created_at.elapsed() < PENDING_BRIDGE_TIMEOUT);
            }
            {
                let now = Instant::now();
                let mut flows = janitor_state.github_flows.lock().await;
                flows.retain(|_, v| v.expires_at > now);
            }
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

async fn handle_github_device_start(
    state: &RelayState,
    invite_code: String,
) -> std::result::Result<GithubDeviceStartResult, String> {
    let Some(client_id) = state
        .config
        .github_client_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err("中继服务器未启用 GitHub 登录".into());
    };

    let url = format!(
        "{}/login/device/code",
        state.config.github_web_base.trim_end_matches('/')
    );
    let resp = state
        .http
        .post(&url)
        .header("Accept", "application/json")
        .form(&[("client_id", client_id), ("scope", "read:user")])
        .send()
        .await
        .map_err(|e| format!("请求 GitHub 授权码失败: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("GitHub 授权接口返回异常状态 ({})", resp.status()));
    }
    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("解析 GitHub 授权响应失败: {e}"))?;
    if let Some(err) = body.get("error").and_then(|v| v.as_str()) {
        let desc = body
            .get("error_description")
            .and_then(|v| v.as_str())
            .unwrap_or(err);
        return Err(format!("GitHub 授权初始化失败: {desc}"));
    }

    let device_code = body
        .get("device_code")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let user_code = body
        .get("user_code")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let verification_uri = body
        .get("verification_uri")
        .and_then(|v| v.as_str())
        .unwrap_or("https://github.com/login/device")
        .trim()
        .to_string();
    let expires_in = body
        .get("expires_in")
        .and_then(|v| v.as_u64())
        .unwrap_or(900)
        .clamp(60, 1800);
    let interval = body
        .get("interval")
        .and_then(|v| v.as_u64())
        .unwrap_or(5)
        .clamp(1, 30);

    if device_code.is_empty() || user_code.is_empty() {
        return Err("GitHub 未返回有效的设备授权码".into());
    }

    let flow_id = random_hex(16).map_err(|e| e.to_string())?;
    let mut flows = state.github_flows.lock().await;
    let now = Instant::now();
    flows.retain(|_, v| v.expires_at > now);
    if flows.len() >= MAX_PENDING_GITHUB_FLOWS {
        return Err("当前并发 GitHub 登录请求过多，请稍后重试".into());
    }
    flows.insert(
        flow_id.clone(),
        PendingGithubFlow {
            device_code,
            invite_code: invite_code.trim().to_string(),
            interval_secs: interval,
            expires_at: now + Duration::from_secs(expires_in),
        },
    );

    Ok(GithubDeviceStartResult {
        flow_id,
        user_code,
        verification_uri,
        expires_in,
        interval,
    })
}

async fn handle_github_device_poll(
    state: &RelayState,
    nonce: &str,
    flow_id: String,
    device_id: String,
    device_name: String,
    device_pubkey_b64: String,
) -> std::result::Result<GithubDevicePollResult, String> {
    let norm_dev = normalize_device_id(&device_id);
    if norm_dev.len() != 9 {
        return Err("无效的 9 位设备 ID".into());
    }
    if device_pubkey_b64.trim().is_empty() {
        return Err("缺少设备公钥信息".into());
    }

    let Some(client_id) = state
        .config
        .github_client_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err("中继服务器未启用 GitHub 登录".into());
    };

    let (device_code, invite_code, interval_secs) = {
        let mut flows = state.github_flows.lock().await;
        let Some(flow) = flows.get(&flow_id) else {
            return Err("GitHub 登录会话不存在或已过期，请重试".into());
        };
        if flow.expires_at <= Instant::now() {
            flows.remove(&flow_id);
            return Err("GitHub 授权码已过期，请重新获取".into());
        }
        (
            flow.device_code.clone(),
            flow.invite_code.clone(),
            flow.interval_secs,
        )
    };

    let token_url = format!(
        "{}/login/oauth/access_token",
        state.config.github_web_base.trim_end_matches('/')
    );
    let resp = state
        .http
        .post(&token_url)
        .header("Accept", "application/json")
        .form(&[
            ("client_id", client_id),
            ("device_code", device_code.as_str()),
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
        ])
        .send()
        .await
        .map_err(|e| format!("查询 GitHub 授权状态失败: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("GitHub 令牌接口返回异常状态 ({})", resp.status()));
    }
    let token_body: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("解析 GitHub 令牌响应失败: {e}"))?;

    if let Some(err) = token_body.get("error").and_then(|v| v.as_str()) {
        return match err {
            "authorization_pending" => Ok(GithubDevicePollResult::Pending {
                interval: interval_secs,
            }),
            "slow_down" => {
                let next_iv = token_body
                    .get("interval")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(interval_secs + 5)
                    .clamp(2, 30);
                if let Some(flow) = state.github_flows.lock().await.get_mut(&flow_id) {
                    flow.interval_secs = next_iv;
                }
                Ok(GithubDevicePollResult::Pending { interval: next_iv })
            }
            "expired_token" => {
                state.github_flows.lock().await.remove(&flow_id);
                Err("GitHub 授权码已过期，请重新获取".into())
            }
            "access_denied" => {
                state.github_flows.lock().await.remove(&flow_id);
                Err("已取消 GitHub 授权".into())
            }
            other => {
                state.github_flows.lock().await.remove(&flow_id);
                Err(format!("GitHub 授权失败: {other}"))
            }
        };
    }

    let Some(access_token) = token_body
        .get("access_token")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(GithubDevicePollResult::Pending {
            interval: interval_secs,
        });
    };

    // Consume pending flow immediately once token is obtained
    state.github_flows.lock().await.remove(&flow_id);

    // Verify GitHub identity directly from GitHub API and discard the OAuth access token right after
    let user_url = format!("{}/user", state.config.github_api_base.trim_end_matches('/'));
    let user_resp = state
        .http
        .get(&user_url)
        .header("Accept", "application/vnd.github+json")
        .header("Authorization", format!("Bearer {access_token}"))
        .send()
        .await
        .map_err(|e| format!("获取 GitHub 用户信息失败: {e}"))?;
    if !user_resp.status().is_success() {
        return Err(format!("验证 GitHub 身份失败 ({})", user_resp.status()));
    }
    let user_json: serde_json::Value = user_resp
        .json()
        .await
        .map_err(|e| format!("解析 GitHub 用户信息失败: {e}"))?;
    let Some(gh_id) = user_json.get("id").and_then(|v| v.as_u64()) else {
        return Err("无法读取 GitHub 用户 ID".into());
    };
    let Some(gh_login_raw) = user_json
        .get("login")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err("无法读取 GitHub 用户名".into());
    };
    let gh_login_lower = gh_login_raw.to_ascii_lowercase();

    // Enforce server GitHub allowlist if configured
    if !state.config.github_allowlist.is_empty() {
        let allowed = state
            .config
            .github_allowlist
            .iter()
            .any(|u| u.trim().trim_start_matches('@').eq_ignore_ascii_case(&gh_login_lower));
        if !allowed {
            return Err(format!("GitHub 账号 @{gh_login_lower} 不在此中继服务器的允许名单中"));
        }
    }

    let acct_username = format!("@{gh_login_lower}");
    let mut store = state.accounts.lock().await;

    // Locate existing GitHub user by immutable numeric github_id (survives GitHub handle renames)
    let existing_key = store
        .data
        .users
        .iter()
        .find(|(_, u)| u.github_id == Some(gh_id))
        .map(|(k, _)| k.clone());

    if existing_key.is_none()
        && state.config.github_allowlist.is_empty()
        && !state.config.relay_token.is_empty()
        && !constant_time_str_eq(&invite_code, &state.config.relay_token, nonce)
    {
        return Err("首次使用 GitHub 登录该私有中继需要填写服务器邀请码".into());
    }

    let now = Utc::now().timestamp_millis();
    let session_token = random_hex(32).map_err(|_| "生成登录会话失败".to_string())?;

    let mut user_entry = if let Some(old_key) = existing_key {
        let mut entry = store.data.users.remove(&old_key).unwrap();
        entry.username = acct_username.clone();
        entry
    } else {
        let trust_pkcs8 =
            generate_account_trust_pkcs8_b64().map_err(|e| e.to_string())?;
        RelayAccountUser {
            username: acct_username.clone(),
            auth_secret_hash: String::new(),
            github_id: Some(gh_id),
            trust_pkcs8_b64: Some(trust_pkcs8),
            created_at_ms: now,
            sessions: HashMap::new(),
        }
    };

    if user_entry.trust_pkcs8_b64.is_none() {
        user_entry.trust_pkcs8_b64 =
            Some(generate_account_trust_pkcs8_b64().map_err(|e| e.to_string())?);
    }
    let pkcs8_b64 = user_entry.trust_pkcs8_b64.as_deref().unwrap_or("");
    let (trust_pub_b64, device_cert_b64) = sign_account_device_cert_with_pkcs8(
        pkcs8_b64,
        &acct_username,
        &norm_dev,
        device_pubkey_b64.trim(),
    )
    .map_err(|e| e.to_string())?;

    user_entry.sessions.insert(
        norm_dev,
        RelayDeviceSession {
            token: session_token.clone(),
            device_name: device_name.trim().to_string(),
            updated_at_ms: now,
        },
    );
    store.data.users.insert(acct_username.clone(), user_entry);
    if let Err(e) = store.save() {
        return Err(format!("保存 GitHub 账号会话失败: {e}"));
    }

    Ok(GithubDevicePollResult::Completed(RelayAccountLoginResult {
        username: acct_username,
        session_token,
        trust_pub_b64: Some(trust_pub_b64),
        device_cert_b64: Some(device_cert_b64),
    }))
}

async fn handle_relay_connection(
    mut stream: TcpStream,
    state: Arc<RelayState>,
    token: Arc<String>,
) -> Result<()> {
    let nonce = random_hex(24)?;
    let rng = SystemRandom::new();
    let eph_priv = EphemeralPrivateKey::generate(&X25519, &rng)
        .map_err(|_| BastionError::Desktop("生成中继临时密钥失败".into()))?;
    let eph_pub = eph_priv
        .compute_public_key()
        .map_err(|_| BastionError::Desktop("计算中继临时公钥失败".into()))?;
    let eph_pub_b64 = base64::engine::general_purpose::STANDARD.encode(eph_pub.as_ref());

    write_json_line(
        &mut stream,
        &RelayServerMsg::Challenge {
            nonce: nonce.clone(),
            version: 1,
            x25519_pub_b64: Some(eph_pub_b64),
        },
    )
    .await?;

    let first_line = tokio::time::timeout(AUTH_TIMEOUT, read_line_exact(&mut stream))
        .await
        .map_err(|_| BastionError::AuthFailed("中继认证超时".into()))??;
    let first_msg: RelayClientMsg = serde_json::from_str(&first_line)?;

    match first_msg {
        RelayClientMsg::AccountAuth {
            client_x25519_pub_b64,
            ciphertext_b64,
        } => {
            let Ok((c2s_key, s2c_key)) =
                derive_account_auth_keys(eph_priv, &client_x25519_pub_b64, &nonce)
            else {
                let _ = write_json_line(
                    &mut stream,
                    &RelayServerMsg::Error {
                        message: "账号加密握手失败".into(),
                    },
                )
                .await;
                return Ok(());
            };
            let Ok(payload) = open_relay_json::<AccountAuthPayload>(&c2s_key, &ciphertext_b64)
            else {
                let _ = write_json_line(
                    &mut stream,
                    &RelayServerMsg::Error {
                        message: "账号认证数据包校验失败".into(),
                    },
                )
                .await;
                return Ok(());
            };

            let encoded_res: std::result::Result<String, String> = match payload {
                AccountAuthPayload::Register {
                    username,
                    auth_secret_hex,
                    invite_code,
                    device_id,
                    device_name,
                } => {
                    let norm_dev = normalize_device_id(&device_id);
                    if norm_dev.len() != 9 {
                        Err("无效的 9 位设备 ID".into())
                    } else if !token.is_empty()
                        && !constant_time_str_eq(invite_code.trim(), &token, &nonce)
                    {
                        tokio::time::sleep(Duration::from_millis(500)).await;
                        Err("服务器邀请码错误".into())
                    } else if auth_secret_hex.len() != 64
                        || hex_decode(&auth_secret_hex).is_none()
                    {
                        Err("账号认证凭证格式无效".into())
                    } else {
                        match normalize_account_username(&username) {
                            Err(e) => Err(e.to_string()),
                            Ok(norm_user) if norm_user.starts_with('@') => {
                                Err("以 @ 开头的账号保留给 GitHub 登录使用".into())
                            }
                            Ok(norm_user) => {
                                let mut store = state.accounts.lock().await;
                                if store.data.users.contains_key(&norm_user) {
                                    Err("该账号已注册，请直接登录".into())
                                } else {
                                    match (hash_access_password(&auth_secret_hex), random_hex(32)) {
                                        (Ok(secret_hash), Ok(session_token)) => {
                                            let now = Utc::now().timestamp_millis();
                                            let mut sessions = HashMap::new();
                                            sessions.insert(
                                                norm_dev,
                                                RelayDeviceSession {
                                                    token: session_token.clone(),
                                                    device_name: device_name.trim().to_string(),
                                                    updated_at_ms: now,
                                                },
                                            );
                                            store.data.users.insert(
                                                norm_user.clone(),
                                                RelayAccountUser {
                                                    username: norm_user.clone(),
                                                    auth_secret_hash: secret_hash,
                                                    github_id: None,
                                                    trust_pkcs8_b64: None,
                                                    created_at_ms: now,
                                                    sessions,
                                                },
                                            );
                                            if let Err(e) = store.save() {
                                                Err(format!("保存账号数据失败: {e}"))
                                            } else {
                                                seal_relay_json(
                                                    &s2c_key,
                                                    &RelayAccountLoginResult {
                                                        username: norm_user,
                                                        session_token,
                                                        trust_pub_b64: None,
                                                        device_cert_b64: None,
                                                    },
                                                )
                                                .map_err(|e| e.to_string())
                                            }
                                        }
                                        _ => Err("服务端生成账号凭证失败".into()),
                                    }
                                }
                            }
                        }
                    }
                }
                AccountAuthPayload::Login {
                    username,
                    auth_secret_hex,
                    device_id,
                    device_name,
                } => {
                    let norm_dev = normalize_device_id(&device_id);
                    if norm_dev.len() != 9 {
                        Err("无效的 9 位设备 ID".into())
                    } else {
                        match normalize_account_username(&username) {
                            Err(_) => {
                                tokio::time::sleep(Duration::from_millis(500)).await;
                                Err("账号或密码错误".into())
                            }
                            Ok(norm_user) => {
                                let mut store = state.accounts.lock().await;
                                let verified = store.data.users.get(&norm_user).is_some_and(|u| {
                                    u.github_id.is_none()
                                        && !u.auth_secret_hash.is_empty()
                                        && verify_access_password(
                                            &auth_secret_hex,
                                            &u.auth_secret_hash,
                                        )
                                });
                                if !verified {
                                    drop(store);
                                    tokio::time::sleep(Duration::from_millis(500)).await;
                                    Err("账号或密码错误".into())
                                } else {
                                    match random_hex(32) {
                                        Ok(session_token) => {
                                            let now = Utc::now().timestamp_millis();
                                            if let Some(u) = store.data.users.get_mut(&norm_user) {
                                                u.sessions.insert(
                                                    norm_dev,
                                                    RelayDeviceSession {
                                                        token: session_token.clone(),
                                                        device_name: device_name.trim().to_string(),
                                                        updated_at_ms: now,
                                                    },
                                                );
                                            }
                                            if let Err(e) = store.save() {
                                                Err(format!("保存登录会话失败: {e}"))
                                            } else {
                                                seal_relay_json(
                                                    &s2c_key,
                                                    &RelayAccountLoginResult {
                                                        username: norm_user,
                                                        session_token,
                                                        trust_pub_b64: None,
                                                        device_cert_b64: None,
                                                    },
                                                )
                                                .map_err(|e| e.to_string())
                                            }
                                        }
                                        Err(_) => Err("生成登录会话失败".into()),
                                    }
                                }
                            }
                        }
                    }
                }
                AccountAuthPayload::GithubStart { invite_code } => {
                    match handle_github_device_start(&state, invite_code).await {
                        Ok(started) => seal_relay_json(&s2c_key, &started).map_err(|e| e.to_string()),
                        Err(e) => Err(e),
                    }
                }
                AccountAuthPayload::GithubPoll {
                    flow_id,
                    device_id,
                    device_name,
                    device_pubkey_b64,
                } => {
                    match handle_github_device_poll(
                        &state,
                        &nonce,
                        flow_id,
                        device_id,
                        device_name,
                        device_pubkey_b64,
                    )
                    .await
                    {
                        Ok(polled) => seal_relay_json(&s2c_key, &polled).map_err(|e| e.to_string()),
                        Err(e) => Err(e),
                    }
                }
            };

            match encoded_res {
                Ok(ct) => {
                    let _ = write_json_line(
                        &mut stream,
                        &RelayServerMsg::AccountAuthed { ciphertext_b64: ct },
                    )
                    .await;
                }
                Err(message) => {
                    let _ = write_json_line(&mut stream, &RelayServerMsg::Error { message }).await;
                }
            }
            Ok(())
        }
        RelayClientMsg::LogoutAccount {
            account,
            device_id,
            proof,
        } => {
            let dev_id = normalize_device_id(&device_id);
            let namespace = match resolve_caller_namespace(
                &state,
                &token,
                &nonce,
                "logout",
                &dev_id,
                Some(&account),
                &proof,
            )
            .await
            {
                Ok(ns) => ns,
                Err(message) => {
                    let _ = write_json_line(
                        &mut stream,
                        &RelayServerMsg::Error {
                            message: message.into(),
                        },
                    )
                    .await;
                    return Ok(());
                }
            };
            if let Ok(norm_user) = normalize_account_username(&account) {
                let mut store = state.accounts.lock().await;
                if let Some(u) = store.data.users.get_mut(&norm_user) {
                    u.sessions.remove(&dev_id);
                    let _ = store.save();
                }
            }
            state.hosts.write().await.remove(&(namespace, dev_id));
            let _ = write_json_line(&mut stream, &RelayServerMsg::LoggedOut).await;
            Ok(())
        }
        RelayClientMsg::RegisterHost {
            proof,
            account,
            mut host,
        } => {
            host.device_id = normalize_device_id(&host.device_id);
            if host.device_id.len() != 9 {
                let _ = write_json_line(
                    &mut stream,
                    &RelayServerMsg::Error {
                        message: "无效的 9 位设备 ID".into(),
                    },
                )
                .await;
                return Ok(());
            }
            let namespace = match resolve_caller_namespace(
                &state,
                &token,
                &nonce,
                "register_host",
                &host.device_id,
                account.as_deref(),
                &proof,
            )
            .await
            {
                Ok(ns) => ns,
                Err(message) => {
                    let _ = write_json_line(
                        &mut stream,
                        &RelayServerMsg::Error {
                            message: message.into(),
                        },
                    )
                    .await;
                    return Ok(());
                }
            };

            let device_id = host.device_id.clone();
            let host_key = (namespace.clone(), device_id.clone());
            let conn_id = state
                .next_conn_id
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                + 1;
            let (notify_tx, mut notify_rx) = mpsc::unbounded_channel();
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
                                    if let Some(entry) = hosts.get_mut(&host_key) {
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
            if let Some(entry) = hosts.get(&host_key) {
                if entry.conn_id == conn_id {
                    hosts.remove(&host_key);
                }
            }
            Ok(())
        }
        RelayClientMsg::ListPeers {
            proof,
            account,
            device_id,
        } => {
            let caller_id = normalize_device_id(&device_id);
            let namespace = match resolve_caller_namespace(
                &state,
                &token,
                &nonce,
                "list_peers",
                &caller_id,
                account.as_deref(),
                &proof,
            )
            .await
            {
                Ok(ns) => ns,
                Err(message) => {
                    let _ = write_json_line(
                        &mut stream,
                        &RelayServerMsg::Error {
                            message: message.into(),
                        },
                    )
                    .await;
                    return Ok(());
                }
            };
            let peers: Vec<RelayHostRegistration> = {
                let hosts = state.hosts.read().await;
                hosts
                    .iter()
                    .filter(|((ns, dev_id), _)| ns == &namespace && dev_id != &caller_id)
                    .map(|(_, e)| e.info.clone())
                    .collect()
            };
            write_json_line(&mut stream, &RelayServerMsg::Peers { peers }).await?;
            Ok(())
        }
        RelayClientMsg::Connect {
            proof,
            account,
            from_device_id,
            target_device_id,
        } => {
            let from_id = normalize_device_id(&from_device_id);
            let target_id = normalize_device_id(&target_device_id);
            let namespace = match resolve_caller_namespace(
                &state,
                &token,
                &nonce,
                "connect",
                &from_id,
                account.as_deref(),
                &proof,
            )
            .await
            {
                Ok(ns) => ns,
                Err(message) => {
                    let _ = write_json_line(
                        &mut stream,
                        &RelayServerMsg::Error {
                            message: message.into(),
                        },
                    )
                    .await;
                    return Ok(());
                }
            };

            let target_tx = {
                let hosts = state.hosts.read().await;
                hosts
                    .get(&(namespace.clone(), target_id))
                    .map(|e| e.notify_tx.clone())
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
                        namespace,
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
            account,
            device_id,
            session_token,
        } => {
            let dev_id = normalize_device_id(&device_id);
            let namespace = match resolve_caller_namespace(
                &state,
                &token,
                &nonce,
                "accept",
                &dev_id,
                account.as_deref(),
                &proof,
            )
            .await
            {
                Ok(ns) => ns,
                Err(message) => {
                    let _ = write_json_line(
                        &mut stream,
                        &RelayServerMsg::Error {
                            message: message.into(),
                        },
                    )
                    .await;
                    return Ok(());
                }
            };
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
            if bridge.namespace != namespace {
                let _ = write_json_line(
                    &mut stream,
                    &RelayServerMsg::Error {
                        message: "中继会话命名空间不匹配".into(),
                    },
                )
                .await;
                return Ok(());
            }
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

async fn read_challenge(stream: &mut TcpStream) -> Result<(String, Option<String>)> {
    let line = tokio::time::timeout(AUTH_TIMEOUT, read_line_exact(stream))
        .await
        .map_err(|_| BastionError::Desktop("等待中继握手超时".into()))??;
    match serde_json::from_str::<RelayServerMsg>(&line)? {
        RelayServerMsg::Challenge {
            nonce,
            x25519_pub_b64,
            ..
        } => Ok((nonce, x25519_pub_b64)),
        RelayServerMsg::Error { message } => Err(BastionError::AuthFailed(message)),
        _ => Err(BastionError::Desktop("中继服务器响应异常".into())),
    }
}

async fn send_encrypted_account_auth<T: for<'de> Deserialize<'de>>(
    relay_addr: &str,
    payload: AccountAuthPayload,
) -> Result<T> {
    let mut stream = connect_relay_tcp(relay_addr).await?;
    let (nonce, server_pub_opt) = read_challenge(&mut stream).await?;
    let Some(server_pub_b64) = server_pub_opt else {
        return Err(BastionError::Desktop(
            "中继服务器版本过旧，不支持账号登录（请先升级服务端 bastion relay）".into(),
        ));
    };

    let rng = SystemRandom::new();
    let eph_priv = EphemeralPrivateKey::generate(&X25519, &rng)
        .map_err(|_| BastionError::Desktop("生成客户端临时密钥失败".into()))?;
    let eph_pub = eph_priv
        .compute_public_key()
        .map_err(|_| BastionError::Desktop("计算客户端临时公钥失败".into()))?;
    let client_x25519_pub_b64 = base64::engine::general_purpose::STANDARD.encode(eph_pub.as_ref());
    let (c2s_key, s2c_key) = derive_account_auth_keys(eph_priv, &server_pub_b64, &nonce)?;
    let ciphertext_b64 = seal_relay_json(&c2s_key, &payload)?;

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
            open_relay_json::<T>(&s2c_key, &ciphertext_b64)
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
    send_encrypted_account_auth(
        relay_addr,
        AccountAuthPayload::GithubStart {
            invite_code: invite_code.to_string(),
        },
    )
    .await
}

/// Polls an active GitHub OAuth Device Flow via the self-hosted relay server.
pub async fn relay_github_device_poll(
    relay_addr: &str,
    flow_id: &str,
    device_id: &str,
    device_name: &str,
    device_pubkey_b64: &str,
) -> Result<GithubDevicePollResult> {
    send_encrypted_account_auth(
        relay_addr,
        AccountAuthPayload::GithubPoll {
            flow_id: flow_id.to_string(),
            device_id: normalize_device_id(device_id),
            device_name: device_name.to_string(),
            device_pubkey_b64: device_pubkey_b64.to_string(),
        },
    )
    .await
}

/// Registers a new account on the self-hosted relay server over an ephemeral X25519 encrypted channel.
pub async fn relay_register_account(
    relay_addr: &str,
    username: &str,
    auth_secret_hex: &str,
    invite_code: &str,
    device_id: &str,
    device_name: &str,
) -> Result<RelayAccountLoginResult> {
    send_encrypted_account_auth(
        relay_addr,
        AccountAuthPayload::Register {
            username: username.to_string(),
            auth_secret_hex: auth_secret_hex.to_string(),
            invite_code: invite_code.to_string(),
            device_id: normalize_device_id(device_id),
            device_name: device_name.to_string(),
        },
    )
    .await
}

/// Logs an existing account in on the self-hosted relay server over an ephemeral X25519 encrypted channel.
pub async fn relay_login_account(
    relay_addr: &str,
    username: &str,
    auth_secret_hex: &str,
    device_id: &str,
    device_name: &str,
) -> Result<RelayAccountLoginResult> {
    send_encrypted_account_auth(
        relay_addr,
        AccountAuthPayload::Login {
            username: username.to_string(),
            auth_secret_hex: auth_secret_hex.to_string(),
            device_id: normalize_device_id(device_id),
            device_name: device_name.to_string(),
        },
    )
    .await
}

/// Revokes this device's account session token on the self-hosted relay server.
pub async fn relay_logout_account(
    relay_addr: &str,
    username: &str,
    session_token: &str,
    device_id: &str,
) -> Result<()> {
    let mut stream = connect_relay_tcp(relay_addr).await?;
    let (nonce, _) = read_challenge(&mut stream).await?;
    let norm_id = normalize_device_id(device_id);
    let proof = compute_auth_proof(session_token, &nonce, "logout", &norm_id);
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
        _ => Ok(()),
    }
}

/// Queries online peer hosts registered with the private relay.
pub async fn relay_list_peers(
    relay_addr: &str,
    auth: &RelayAuth,
    my_device_id: &str,
) -> Result<Vec<DiscoveredPeer>> {
    let mut stream = connect_relay_tcp(relay_addr).await?;
    let (nonce, _) = read_challenge(&mut stream).await?;
    let norm_id = normalize_device_id(my_device_id);
    let proof = compute_auth_proof(auth.secret(), &nonce, "list_peers", &norm_id);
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

/// Estimates steady-state Controller <-> Relay <-> Host RTT from:
/// - `rtt_cr`: Controller <-> Relay TCP SYN-ACK time (~1 * RTT_CR)
/// - `bridge_elapsed`: `Connect` -> `Bridged` (~1 * RTT_CR + 2.5 * RTT_HR)
pub(crate) fn estimate_relay_steady_rtt(rtt_cr: Duration, bridge_elapsed: Duration) -> Duration {
    let host_setup = bridge_elapsed.saturating_sub(rtt_cr);
    let est_rtt_hr = host_setup.mul_f64(0.4);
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
    let tcp_start = Instant::now();
    let mut stream = connect_relay_tcp(relay_addr).await?;
    let rtt_cr = tcp_start.elapsed();
    let (nonce, _) = read_challenge(&mut stream).await?;
    let from_id = normalize_device_id(my_device_id);
    let target_id = normalize_device_id(target_device_id);
    let proof = compute_auth_proof(auth.secret(), &nonce, "connect", &from_id);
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
    let (nonce, _) = read_challenge(&mut stream).await?;
    let dev_id = normalize_device_id(my_device_id);
    let proof = compute_auth_proof(auth.secret(), &nonce, "accept", &dev_id);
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
    let mut stream = connect_relay_tcp(relay_addr).await?;
    let (nonce, _) = read_challenge(&mut stream).await?;
    let proof = compute_auth_proof(
        auth.secret(),
        &nonce,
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
        let bad_auth = RelayAuth::SharedToken("bad-token".into());
        assert!(relay_list_peers(&addr, &bad_auth, "111222333").await.is_err());

        let auth = RelayAuth::SharedToken(token.clone());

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
            account_tag: None,
        };
        let (reg_tx, reg_rx) = oneshot::channel::<()>();
        let reg_tx = Arc::new(Mutex::new(Some(reg_tx)));
        let (in_tx, mut in_rx) = mpsc::unbounded_channel::<String>();

        let addr_h = addr.clone();
        let auth_h = auth.clone();
        let host_task = tokio::spawn(async move {
            let _ = run_relay_host_session(
                &addr_h,
                &auth_h,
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
        let peers = relay_list_peers(&addr, &auth, "111222333").await.unwrap();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].device_id, "999888777");
        assert_eq!(peers[0].lan_addrs, vec!["192.168.31.117:21118"]);

        // Controller opens bridged stream; Host accepts incoming token
        let addr_c = addr.clone();
        let auth_c = auth.clone();
        let ctrl_fut = tokio::spawn(async move {
            let mut s = relay_open_peer_stream(&addr_c, &auth_c, "111222333", "999888777")
                .await
                .unwrap();
            s.write_all(b"ping-from-controller").await.unwrap();
            let mut buf = [0u8; 14];
            s.read_exact(&mut buf).await.unwrap();
            buf
        });

        let session_token = in_rx.recv().await.unwrap();
        let mut host_bridge =
            relay_accept_peer_stream(&addr, &auth, "999888777", &session_token)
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

    #[tokio::test]
    async fn relay_account_register_login_isolation_bridge_and_logout() {
        use crate::peer::identity::derive_account_credentials;

        let invite = "invite-code-2026".to_string();
        let data_dir = std::env::temp_dir().join(format!("bastion-relay-acct-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&data_dir).unwrap();

        let (ready_tx, ready_rx) = oneshot::channel();
        let inv_srv = invite.clone();
        let dir_srv = data_dir.clone();
        let srv = tokio::spawn(async move {
            let _ = run_relay_server_with_store("127.0.0.1:0", inv_srv, Some(dir_srv), Some(ready_tx)).await;
        });
        let addr = ready_rx.await.unwrap().to_string();

        let alice_d1 = derive_account_credentials("Alice", "alice-secret-99", "111111111", "pub-a1").unwrap();
        let alice_d2 = derive_account_credentials("alice", "alice-secret-99", "222222222", "pub-a2").unwrap();
        let bob_d3 = derive_account_credentials("bob", "bob-secret-88", "333333333", "pub-b3").unwrap();

        // Wrong invite code rejected
        assert!(
            relay_register_account(&addr, "alice", &alice_d1.auth_secret_hex, "bad-invite", "111111111", "Mac 1")
                .await
                .is_err()
        );

        // Register Alice on Device 1
        let reg_a1 = relay_register_account(&addr, "Alice", &alice_d1.auth_secret_hex, &invite, "111111111", "Mac 1")
            .await
            .unwrap();
        assert_eq!(reg_a1.username, "alice");
        assert!(data_dir.join("accounts.json").is_file());

        // Duplicate registration rejected
        assert!(
            relay_register_account(&addr, "alice", &alice_d1.auth_secret_hex, &invite, "111111111", "Mac 1")
                .await
                .is_err()
        );

        // Wrong password login rejected
        let wrong_secret = derive_account_credentials("alice", "wrong-pass-00", "222222222", "pub-a2").unwrap();
        assert!(
            relay_login_account(&addr, "alice", &wrong_secret.auth_secret_hex, "222222222", "Mac 2")
                .await
                .is_err()
        );

        // Login Alice on Device 2 + Register Bob on Device 3
        let login_a2 = relay_login_account(&addr, "alice", &alice_d2.auth_secret_hex, "222222222", "Mac 2")
            .await
            .unwrap();
        let reg_b3 = relay_register_account(&addr, "bob", &bob_d3.auth_secret_hex, &invite, "333333333", "Bob Mac")
            .await
            .unwrap();

        let auth_a1 = RelayAuth::Account { username: reg_a1.username.clone(), session_token: reg_a1.session_token.clone() };
        let auth_a2 = RelayAuth::Account { username: login_a2.username.clone(), session_token: login_a2.session_token.clone() };
        let auth_b3 = RelayAuth::Account { username: reg_b3.username.clone(), session_token: reg_b3.session_token.clone() };

        // Start Alice Device 1 host registration
        let (reg_tx, reg_rx) = oneshot::channel::<()>();
        let reg_tx = Arc::new(Mutex::new(Some(reg_tx)));
        let (in_tx, mut in_rx) = mpsc::unbounded_channel::<String>();
        let addr_h = addr.clone();
        let auth_h = auth_a1.clone();
        let host_a1 = tokio::spawn(async move {
            let _ = run_relay_host_session(
                &addr_h,
                &auth_h,
                RelayHostRegistration {
                    device_id: "111111111".into(),
                    device_name: "Alice Mac 1".into(),
                    pubkey_b64: "pub-a1".into(),
                    os: "macOS".into(),
                    arch: "aarch64".into(),
                    lan_addrs: vec![],
                    has_password: false,
                    allow_approval: false,
                    account_tag: Some("aabbccdd11223344".into()),
                },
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

        // Bob MUST NOT see Alice's device or bridge to it
        let bob_peers = relay_list_peers(&addr, &auth_b3, "333333333").await.unwrap();
        assert!(bob_peers.is_empty());
        assert!(relay_open_peer_stream(&addr, &auth_b3, "333333333", "111111111").await.is_err());

        // Legacy shared-token caller MUST NOT see Alice's account device either
        let legacy_auth = RelayAuth::SharedToken(invite.clone());
        assert!(relay_list_peers(&addr, &legacy_auth, "444444444").await.unwrap().is_empty());

        // Alice Device 2 sees Alice Device 1 marked same_account + is_trusted and bridges cleanly
        let alice_peers = relay_list_peers(&addr, &auth_a2, "222222222").await.unwrap();
        assert_eq!(alice_peers.len(), 1);
        assert_eq!(alice_peers[0].device_id, "111111111");
        assert!(alice_peers[0].same_account);
        assert!(alice_peers[0].is_trusted);

        let addr_c = addr.clone();
        let auth_c = auth_a2.clone();
        let ctrl_task = tokio::spawn(async move {
            let mut s = relay_open_peer_stream(&addr_c, &auth_c, "222222222", "111111111")
                .await
                .unwrap();
            s.write_all(b"hello-acct").await.unwrap();
            let mut buf = [0u8; 7];
            s.read_exact(&mut buf).await.unwrap();
            buf
        });
        let st = in_rx.recv().await.unwrap();
        let mut h_bridge = relay_accept_peer_stream(&addr, &auth_a1, "111111111", &st)
            .await
            .unwrap();
        let mut got = [0u8; 10];
        h_bridge.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello-acct");
        h_bridge.write_all(b"ok-acct").await.unwrap();
        assert_eq!(&ctrl_task.await.unwrap(), b"ok-acct");

        // Logout revokes Device 2's session token immediately
        relay_logout_account(&addr, "alice", &login_a2.session_token, "222222222")
            .await
            .unwrap();
        assert!(relay_list_peers(&addr, &auth_a2, "222222222").await.is_err());

        host_a1.abort();
        srv.abort();
        let _ = std::fs::remove_dir_all(&data_dir);
    }

    #[tokio::test]
    async fn relay_github_device_flow_enforces_allowlist_and_issues_shared_e2e_certs() {
        use crate::peer::identity::verify_account_device_cert;
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Tiny local HTTP mock simulating GitHub Device Flow + /user API
        let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_listener.local_addr().unwrap();
        let poll_counter = Arc::new(AtomicUsize::new(0));
        let poll_c = Arc::clone(&poll_counter);
        let mock_srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = mock_listener.accept().await else {
                    break;
                };
                let counter = Arc::clone(&poll_c);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let Ok(n) = sock.read(&mut buf).await else { return };
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let first_line = req.lines().next().unwrap_or("");
                    let body = if first_line.starts_with("POST /login/device/code") {
                        r#"{"device_code":"dev_code_abc","user_code":"WXYZ-1234","verification_uri":"https://github.com/login/device","expires_in":900,"interval":1}"#.to_string()
                    } else if first_line.starts_with("POST /login/oauth/access_token") {
                        let step = counter.fetch_add(1, Ordering::SeqCst);
                        match step {
                            0 => r#"{"error":"authorization_pending"}"#.to_string(),
                            1 => r#"{"access_token":"gho_stranger_token"}"#.to_string(),
                            2 => r#"{"access_token":"gho_jw_token_1"}"#.to_string(),
                            _ => r#"{"access_token":"gho_jw_token_2"}"#.to_string(),
                        }
                    } else if first_line.starts_with("GET /user") {
                        if req.contains("Bearer gho_stranger_token") {
                            r#"{"id":999999,"login":"StrangerUser"}"#.to_string()
                        } else {
                            r#"{"id":424242,"login":"JWJW000"}"#.to_string()
                        }
                    } else {
                        "{}".to_string()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let data_dir =
            std::env::temp_dir().join(format!("bastion-relay-gh-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&data_dir).unwrap();
        let base_url = format!("http://{mock_addr}");
        let cfg = RelayServerConfig {
            relay_token: "unused-invite".into(),
            data_dir: Some(data_dir.clone()),
            github_client_id: Some("Ov23liTestClientId".into()),
            github_allowlist: vec!["jwjw000".into()],
            github_web_base: base_url.clone(),
            github_api_base: base_url,
        };
        let (ready_tx, ready_rx) = oneshot::channel();
        let srv = tokio::spawn(async move {
            let _ = run_relay_server_with_config("127.0.0.1:0", cfg, Some(ready_tx)).await;
        });
        let relay_addr = ready_rx.await.unwrap().to_string();

        // 1. Start Device Flow -> returns user_code
        let started1 = relay_github_device_start(&relay_addr, "").await.unwrap();
        assert_eq!(started1.user_code, "WXYZ-1234");
        assert_eq!(started1.verification_uri, "https://github.com/login/device");

        // 2. First poll -> authorization_pending
        match relay_github_device_poll(&relay_addr, &started1.flow_id, "111222333", "Mac 1", "pub-1")
            .await
            .unwrap()
        {
            GithubDevicePollResult::Pending { interval } => assert_eq!(interval, 1),
            other => panic!("expected Pending, got {other:?}"),
        }

        // 3. Second poll returns stranger -> rejected by allowlist!
        assert!(
            relay_github_device_poll(&relay_addr, &started1.flow_id, "111222333", "Mac 1", "pub-1")
                .await
                .is_err()
        );

        // 4. Allowed user JWJW000 logs in on Device 1 and Device 2 (no invite code needed!)
        let s_d1 = relay_github_device_start(&relay_addr, "").await.unwrap();
        let d1 = match relay_github_device_poll(
            &relay_addr,
            &s_d1.flow_id,
            "111222333",
            "MacBook",
            "pub-d1",
        )
        .await
        .unwrap()
        {
            GithubDevicePollResult::Completed(res) => res,
            other => panic!("expected Completed for d1, got {other:?}"),
        };
        assert_eq!(d1.username, "@jwjw000");

        let s_d2 = relay_github_device_start(&relay_addr, "").await.unwrap();
        let d2 = match relay_github_device_poll(
            &relay_addr,
            &s_d2.flow_id,
            "444555666",
            "Mac mini",
            "pub-d2",
        )
        .await
        .unwrap()
        {
            GithubDevicePollResult::Completed(res) => res,
            other => panic!("expected Completed for d2, got {other:?}"),
        };
        assert_eq!(d2.username, "@jwjw000");

        // Both devices received the exact same account trust pubkey and valid Ed25519 certs!
        let trust_pub = d1.trust_pub_b64.as_deref().unwrap();
        assert_eq!(Some(trust_pub), d2.trust_pub_b64.as_deref());
        assert!(verify_account_device_cert(
            trust_pub,
            "@jwjw000",
            "111222333",
            "pub-d1",
            d1.device_cert_b64.as_deref().unwrap()
        ));
        assert!(verify_account_device_cert(
            trust_pub,
            "@jwjw000",
            "444555666",
            "pub-d2",
            d2.device_cert_b64.as_deref().unwrap()
        ));

        srv.abort();
        mock_srv.abort();
        let _ = std::fs::remove_dir_all(&data_dir);
    }

    #[test]
    fn estimates_steady_state_relay_rtt_from_handshake_timings() {
        // Both endpoints ~60ms from relay: bridge takes ~60 + 2.5*60 = 210ms -> steady RTT ~120ms
        let est = estimate_relay_steady_rtt(Duration::from_millis(60), Duration::from_millis(210));
        assert_eq!(est, Duration::from_millis(120));

        // Asymmetric endpoints: controller 20ms, host 100ms -> bridge ~270ms -> steady RTT ~120ms
        let est2 = estimate_relay_steady_rtt(Duration::from_millis(20), Duration::from_millis(270));
        assert_eq!(est2, Duration::from_millis(120));

        // Underflow-safe when jitter makes bridge_elapsed smaller than rtt_cr
        let est3 = estimate_relay_steady_rtt(Duration::from_millis(80), Duration::from_millis(50));
        assert_eq!(est3, Duration::from_millis(80));
    }
}
