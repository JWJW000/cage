use super::identity::{
    append_lp_bytes, append_lp_str, backup_corrupt_file, hash_access_password, hex_decode,
    hex_encode, normalize_account_username, normalize_device_id, pubkey_fingerprint,
    sign_account_device_cert, verify_access_password, verify_account_device_cert,
    verify_ed25519_sig, verify_or_pin_relay_pubkey, verify_or_pin_relay_pubkey_at,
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
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt as _, AsyncRead, AsyncWrite, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, Mutex, RwLock, Semaphore};

pub const DEFAULT_RELAY_PORT: u16 = 24433;
/// Public GitHub OAuth App Client ID for Device Flow (no client secret required).
pub const DEFAULT_GITHUB_CLIENT_ID: &str = "Ov23liOEipAN84igsWcp";
const RELAY_PROTOCOL_VERSION: u16 = 2;
const MAX_LINE_BYTES: usize = 16 * 1024;
const AUTH_TIMEOUT: Duration = Duration::from_secs(8);
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const PENDING_BRIDGE_TIMEOUT: Duration = Duration::from_secs(15);
const HOST_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(25);
const HOST_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const MAX_PENDING_BRIDGES: usize = 256;
const MAX_PENDING_GITHUB_FLOWS: usize = 64;
const MAX_CONCURRENT_CONNECTIONS: usize = 512;
const NOTIFY_CHANNEL_CAPACITY: usize = 32;
const MAX_SESSIONS_PER_ACCOUNT: usize = 32;
const MAX_DEVICES_PER_ACCOUNT: usize = 64;
const SESSION_TTL_MS: i64 = 90 * 24 * 60 * 60 * 1000;
const GITHUB_START_RATE_WINDOW: Duration = Duration::from_secs(60);
const GITHUB_START_RATE_LIMIT_PER_IP: usize = 8;
const MAX_TRACKED_RATE_LIMIT_IPS: usize = 4096;
const ACCT_AUTH_DIR_C2S: u8 = 0xC2;
const ACCT_AUTH_DIR_S2C: u8 = 0x52;
const DUMMY_PBKDF2_HASH: &str =
    "pbkdf2_sha256$100000$00112233445566778899aabbccddeeff$00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        relay_pubkey_b64: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        challenge_sig_b64: Option<String>,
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
struct RelayRegisteredDevice {
    device_id: String,
    device_name: String,
    pubkey_b64: String,
    updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RelayAccountUser {
    username: String,
    #[serde(default)]
    auth_secret_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    github_id: Option<u64>,
    /// Legacy server-held trust private key field: read only to detect & scrub from disk, never serialized.
    #[serde(default, rename = "trust_pkcs8_b64", skip_serializing)]
    legacy_trust_pkcs8_b64: Option<String>,
    created_at_ms: i64,
    #[serde(default)]
    sessions: HashMap<String, RelayDeviceSession>,
    #[serde(default)]
    devices: HashMap<String, RelayRegisteredDevice>,
}

impl RelayAccountUser {
    fn upsert_session(&mut self, device_id: String, session: RelayDeviceSession, now_ms: i64) {
        self.sessions.insert(device_id, session);
        self.prune_sessions(now_ms);
    }

    fn prune_sessions(&mut self, now_ms: i64) {
        self.sessions
            .retain(|_, s| now_ms.saturating_sub(s.updated_at_ms) <= SESSION_TTL_MS);
        while self.sessions.len() > MAX_SESSIONS_PER_ACCOUNT {
            if let Some(oldest_key) = self
                .sessions
                .iter()
                .min_by_key(|(_, s)| s.updated_at_ms)
                .map(|(k, _)| k.clone())
            {
                self.sessions.remove(&oldest_key);
            } else {
                break;
            }
        }
    }

    fn upsert_device(&mut self, device: RelayRegisteredDevice) {
        self.devices.insert(device.device_id.clone(), device);
        while self.devices.len() > MAX_DEVICES_PER_ACCOUNT {
            if let Some(oldest_key) = self
                .devices
                .iter()
                .min_by_key(|(_, d)| d.updated_at_ms)
                .map(|(k, _)| k.clone())
            {
                self.devices.remove(&oldest_key);
            } else {
                break;
            }
        }
    }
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

impl RelayAccountsFile {
    /// Looks up a user by immutable `gh:<github_id>`, password account username, or `@github_handle` alias.
    fn find_user_key(&self, raw_ref: &str) -> Option<String> {
        let trimmed = raw_ref.trim();
        if let Some(id_str) = trimmed.strip_prefix("gh:") {
            if !id_str.is_empty() && id_str.chars().all(|c| c.is_ascii_digit()) {
                let key = format!("gh:{id_str}");
                if self.users.contains_key(&key) {
                    return Some(key);
                }
                if let Ok(gid) = id_str.parse::<u64>() {
                    return self
                        .users
                        .iter()
                        .find(|(_, u)| u.github_id == Some(gid))
                        .map(|(k, _)| k.clone());
                }
            }
            return None;
        }
        let norm = normalize_account_username(trimmed).ok()?;
        if self.users.contains_key(&norm) {
            return Some(norm);
        }
        if norm.starts_with('@') {
            return self
                .users
                .iter()
                .find(|(_, u)| u.github_id.is_some() && u.username.eq_ignore_ascii_case(&norm))
                .map(|(k, _)| k.clone());
        }
        None
    }

    fn verify_device_session_namespace(
        &self,
        account_ref: &str,
        device_id: &str,
        nonce: &str,
        role: &str,
        proof: &str,
    ) -> Option<String> {
        let user_key = self.find_user_key(account_ref)?;
        let user = self.users.get(&user_key)?;
        let sess = user.sessions.get(device_id)?;
        let now_ms = Utc::now().timestamp_millis();
        if now_ms.saturating_sub(sess.updated_at_ms) > SESSION_TTL_MS {
            return None;
        }
        if sess.token.is_empty() || !verify_auth_proof(&sess.token, nonce, role, device_id, proof) {
            return None;
        }
        if let Some(gid) = user.github_id {
            Some(format!("gh:{gid}"))
        } else {
            Some(format!("acct:{}", user.username))
        }
    }
}

struct AccountStore {
    file_path: Option<PathBuf>,
    data: RelayAccountsFile,
}

impl AccountStore {
    fn load(data_dir: Option<&Path>) -> Result<Self> {
        let Some(dir) = data_dir else {
            return Ok(Self {
                file_path: None,
                data: RelayAccountsFile::default(),
            });
        };
        if let Ok(dir_meta) = std::fs::symlink_metadata(dir) {
            if dir_meta.file_type().is_symlink() {
                return Err(BastionError::SafetyBlocked(format!(
                    "拒绝访问符号链接中继数据目录: {}",
                    dir.display()
                )));
            }
        }
        let path = dir.join("accounts.json");
        let mut data = match std::fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(BastionError::SafetyBlocked(format!(
                        "拒绝读取符号链接账号文件: {}",
                        path.display()
                    )));
                }
                if !meta.is_file() {
                    return Err(BastionError::SafetyBlocked(format!(
                        "账号存储路径不是普通文件: {}",
                        path.display()
                    )));
                }
                let raw_bytes = std::fs::read(&path)?;
                match std::str::from_utf8(&raw_bytes)
                    .ok()
                    .and_then(|s| serde_json::from_str::<RelayAccountsFile>(s).ok())
                {
                    Some(parsed) => parsed,
                    None => {
                        let backup = backup_corrupt_file(&path, &raw_bytes)?;
                        return Err(BastionError::Desktop(format!(
                            "中继账号文件已损坏，已备份至 {}（拒绝自动清空）",
                            backup.display()
                        )));
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => RelayAccountsFile::default(),
            Err(e) => return Err(BastionError::Io(e)),
        };

        // Scrub legacy plaintext trust_pkcs8_b64 and migrate legacy @handle keys to immutable gh:<id>
        let mut dirty = false;
        let now_ms = Utc::now().timestamp_millis();
        let legacy_gh_keys: Vec<(String, u64)> = data
            .users
            .iter()
            .filter_map(|(k, u)| {
                let gid = u.github_id?;
                let canonical = format!("gh:{gid}");
                if k != &canonical {
                    Some((k.clone(), gid))
                } else {
                    None
                }
            })
            .collect();
        for (old_key, gid) in legacy_gh_keys {
            if let Some(entry) = data.users.remove(&old_key) {
                data.users.insert(format!("gh:{gid}"), entry);
                dirty = true;
            }
        }
        for user in data.users.values_mut() {
            if user.legacy_trust_pkcs8_b64.take().is_some() {
                dirty = true;
            }
            let before = user.sessions.len();
            user.prune_sessions(now_ms);
            if user.sessions.len() != before {
                dirty = true;
            }
        }
        if dirty {
            let bytes = serde_json::to_vec_pretty(&data)?;
            write_private_atomic(&path, &bytes)?;
        }

        Ok(Self {
            file_path: Some(path),
            data,
        })
    }
}

fn load_or_create_relay_identity(data_dir: Option<&Path>) -> Result<(Arc<Ed25519KeyPair>, String)> {
    let rng = SystemRandom::new();
    let Some(dir) = data_dir else {
        let doc = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| BastionError::Desktop("生成中继临时身份密钥失败".into()))?;
        let kp = Ed25519KeyPair::from_pkcs8(doc.as_ref())
            .map_err(|_| BastionError::Desktop("解析中继临时身份密钥失败".into()))?;
        let pub_b64 = base64::engine::general_purpose::STANDARD.encode(kp.public_key().as_ref());
        return Ok((Arc::new(kp), pub_b64));
    };

    if let Ok(dir_meta) = std::fs::symlink_metadata(dir) {
        if dir_meta.file_type().is_symlink() {
            return Err(BastionError::SafetyBlocked(format!(
                "拒绝访问符号链接中继数据目录: {}",
                dir.display()
            )));
        }
    }
    let key_path = dir.join("relay_identity.key");
    match std::fs::symlink_metadata(&key_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(BastionError::SafetyBlocked(format!(
                    "拒绝读取符号链接中继密钥文件: {}",
                    key_path.display()
                )));
            }
            if !meta.is_file() {
                return Err(BastionError::SafetyBlocked(format!(
                    "中继密钥路径不是普通文件: {}",
                    key_path.display()
                )));
            }
            let raw_bytes = std::fs::read(&key_path)?;
            let kp_opt = std::str::from_utf8(&raw_bytes)
                .ok()
                .and_then(|s| base64::engine::general_purpose::STANDARD.decode(s.trim()).ok())
                .and_then(|pkcs8| Ed25519KeyPair::from_pkcs8(&pkcs8).ok());
            match kp_opt {
                Some(kp) => {
                    let pub_b64 =
                        base64::engine::general_purpose::STANDARD.encode(kp.public_key().as_ref());
                    Ok((Arc::new(kp), pub_b64))
                }
                None => {
                    let backup = backup_corrupt_file(&key_path, &raw_bytes)?;
                    Err(BastionError::Desktop(format!(
                        "中继身份密钥已损坏，已备份至 {}（拒绝静默轮换密钥）",
                        backup.display()
                    )))
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let doc = Ed25519KeyPair::generate_pkcs8(&rng)
                .map_err(|_| BastionError::Desktop("生成中继身份密钥失败".into()))?;
            let kp = Ed25519KeyPair::from_pkcs8(doc.as_ref())
                .map_err(|_| BastionError::Desktop("解析中继身份密钥失败".into()))?;
            let pkcs8_b64 = base64::engine::general_purpose::STANDARD.encode(doc.as_ref());
            write_private_atomic(&key_path, pkcs8_b64.as_bytes())?;
            let pub_b64 =
                base64::engine::general_purpose::STANDARD.encode(kp.public_key().as_ref());
            Ok((Arc::new(kp), pub_b64))
        }
        Err(e) => Err(BastionError::Io(e)),
    }
}

struct RegisteredHostEntry {
    info: RelayHostRegistration,
    notify_tx: mpsc::Sender<RelayServerMsg>,
    conn_id: u64,
}

struct PendingBridge {
    controller_tx: oneshot::Sender<TcpStream>,
    namespace: String,
    target_device_id: String,
    created_at: Instant,
}

struct RelayState {
    hosts: RwLock<HashMap<(String, String), RegisteredHostEntry>>,
    pending: Mutex<HashMap<String, PendingBridge>>,
    github_flows: Mutex<HashMap<String, PendingGithubFlow>>,
    github_start_rates: Mutex<HashMap<IpAddr, VecDeque<Instant>>>,
    accounts: RwLock<AccountStore>,
    accounts_persist_lock: Mutex<()>,
    relay_identity: Arc<Ed25519KeyPair>,
    relay_pubkey_b64: String,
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
        let (relay_identity, relay_pubkey_b64) =
            load_or_create_relay_identity(config.data_dir.as_deref())?;
        let accounts = AccountStore::load(config.data_dir.as_deref())?;
        Ok(Self {
            hosts: RwLock::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
            github_flows: Mutex::new(HashMap::new()),
            github_start_rates: Mutex::new(HashMap::new()),
            accounts: RwLock::new(accounts),
            accounts_persist_lock: Mutex::new(()),
            relay_identity,
            relay_pubkey_b64,
            config,
            http,
            next_conn_id: std::sync::atomic::AtomicU64::new(0),
        })
    }

    /// Transactionally mutates the account store on a cloned snapshot, persists atomically off-lock
    /// inside `spawn_blocking`, and swaps live state only if persistence succeeds.
    async fn mutate_accounts_transactional<F, R>(&self, mutator: F) -> std::result::Result<R, String>
    where
        F: FnOnce(&mut RelayAccountsFile) -> std::result::Result<R, String>,
    {
        let _persist_guard = self.accounts_persist_lock.lock().await;
        let (mut next_data, file_path) = {
            let store = self.accounts.read().await;
            (store.data.clone(), store.file_path.clone())
        };
        let result = mutator(&mut next_data)?;
        if let Some(path) = file_path {
            let bytes =
                serde_json::to_vec_pretty(&next_data).map_err(|e| format!("序列化账号数据失败: {e}"))?;
            tokio::task::spawn_blocking(move || write_private_atomic(&path, &bytes))
                .await
                .map_err(|_| "保存账号数据任务异常".to_string())?
                .map_err(|e| format!("保存账号数据失败: {e}"))?;
        }
        {
            let mut store = self.accounts.write().await;
            store.data = next_data;
        }
        Ok(result)
    }

    async fn check_github_start_rate_limit(&self, peer_ip: IpAddr) -> bool {
        let now = Instant::now();
        let mut rates = self.github_start_rates.lock().await;
        if rates.len() >= MAX_TRACKED_RATE_LIMIT_IPS && !rates.contains_key(&peer_ip) {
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
            if rates.len() >= MAX_TRACKED_RATE_LIMIT_IPS {
                return false;
            }
        }
        let entries = rates.entry(peer_ip).or_default();
        while let Some(&front) = entries.front() {
            if now.duration_since(front) > GITHUB_START_RATE_WINDOW {
                entries.pop_front();
            } else {
                break;
            }
        }
        if entries.len() >= GITHUB_START_RATE_LIMIT_PER_IP {
            return false;
        }
        entries.push_back(now);
        true
    }
}

struct RelayKeyLen(usize);
impl KeyType for RelayKeyLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn relay_challenge_sig_input(version: u16, nonce: &str, x25519_pub_b64: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    append_lp_str(&mut out, "bastion-relay-challenge-v2");
    append_lp_bytes(&mut out, &version.to_be_bytes());
    append_lp_str(&mut out, nonce);
    append_lp_str(&mut out, x25519_pub_b64);
    out
}

fn account_auth_transcript(
    client_x25519_pub_b64: &str,
    server_x25519_pub_b64: &str,
    nonce: &str,
    relay_pubkey_b64: &str,
) -> [u8; 32] {
    let mut canonical = Vec::with_capacity(256);
    append_lp_str(&mut canonical, "bastion-relay-acct-v2");
    append_lp_str(&mut canonical, nonce);
    append_lp_str(&mut canonical, client_x25519_pub_b64);
    append_lp_str(&mut canonical, server_x25519_pub_b64);
    append_lp_str(&mut canonical, relay_pubkey_b64);
    let digest = Sha256::digest(&canonical);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn derive_account_auth_keys(
    my_priv: EphemeralPrivateKey,
    peer_pub_b64: &str,
    client_x25519_pub_b64: &str,
    server_x25519_pub_b64: &str,
    nonce: &str,
    relay_pubkey_b64: &str,
) -> Result<(LessSafeKey, LessSafeKey, [u8; 32])> {
    let peer_bytes = base64::engine::general_purpose::STANDARD
        .decode(peer_pub_b64.trim())
        .map_err(|_| BastionError::AuthFailed("无效的加密握手公钥".into()))?;
    let transcript = account_auth_transcript(
        client_x25519_pub_b64,
        server_x25519_pub_b64,
        nonce,
        relay_pubkey_b64,
    );
    let peer_key = agreement::UnparsedPublicKey::new(&X25519, &peer_bytes);
    let (c2s_raw, s2c_raw) = agreement::agree_ephemeral(my_priv, &peer_key, |shared| {
        let salt = Salt::new(HKDF_SHA256, &transcript);
        let prk = salt.extract(shared);
        let mut c2s = [0u8; 32];
        let mut s2c = [0u8; 32];
        prk.expand(&[b"bastion-relay-acct-c2s-v2", &transcript], RelayKeyLen(32))
            .expect("hkdf expand c2s")
            .fill(&mut c2s)
            .expect("hkdf fill c2s");
        prk.expand(&[b"bastion-relay-acct-s2c-v2", &transcript], RelayKeyLen(32))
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
    Ok((c2s, s2c, transcript))
}

fn make_account_auth_nonce(dir: u8) -> Nonce {
    let mut bytes = [0u8; 12];
    bytes[0] = dir;
    Nonce::assume_unique_for_key(bytes)
}

fn seal_relay_json<T: Serialize>(
    key: &LessSafeKey,
    aad: &[u8],
    dir: u8,
    value: &T,
) -> Result<String> {
    let mut buf = serde_json::to_vec(value)?;
    let nonce = make_account_auth_nonce(dir);
    key.seal_in_place_append_tag(nonce, Aad::from(aad), &mut buf)
        .map_err(|_| BastionError::Desktop("加密账号认证载荷失败".into()))?;
    Ok(base64::engine::general_purpose::STANDARD.encode(buf))
}

fn open_relay_json<T: for<'de> Deserialize<'de>>(
    key: &LessSafeKey,
    aad: &[u8],
    dir: u8,
    b64: &str,
) -> Result<T> {
    let mut buf = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .map_err(|_| BastionError::AuthFailed("账号认证密文格式错误".into()))?;
    let nonce = make_account_auth_nonce(dir);
    let plain = key
        .open_in_place(nonce, Aad::from(aad), &mut buf)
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
        let store = state.accounts.read().await;
        store
            .data
            .verify_device_session_namespace(raw_acct, device_id, nonce, role, proof)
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

/// Cancel-safe, bounded `\n`-terminated UTF-8 line reader backed by `BufReader`.
/// Safe to use directly inside `tokio::select!` because its sole `.await` point is `fill_buf()`;
/// cancelling mid-line never discards partial bytes already read from the socket.
struct BoundedLineReader<R> {
    reader: BufReader<R>,
    buf: Vec<u8>,
    max_bytes: usize,
}

impl<R: AsyncRead + Unpin> BoundedLineReader<R> {
    fn new(inner: R, max_bytes: usize) -> Self {
        Self {
            reader: BufReader::new(inner),
            buf: Vec::with_capacity(256),
            max_bytes,
        }
    }

    async fn next_line(&mut self) -> Result<String> {
        loop {
            let available = self
                .reader
                .fill_buf()
                .await
                .map_err(|e| BastionError::Desktop(format!("读取中继控制帧失败: {e}")))?;
            if available.is_empty() {
                return Err(BastionError::Desktop("中继连接已关闭".into()));
            }
            if let Some(pos) = available.iter().position(|&b| b == b'\n') {
                let take = pos + 1;
                if self.buf.len() + take > self.max_bytes {
                    return Err(BastionError::Desktop("中继控制帧超过长度上限".into()));
                }
                self.buf.extend_from_slice(&available[..pos]);
                self.reader.consume(take);
                if self.buf.last() == Some(&b'\r') {
                    self.buf.pop();
                }
                let raw = std::mem::take(&mut self.buf);
                return String::from_utf8(raw)
                    .map_err(|_| BastionError::Desktop("中继控制帧非有效 UTF-8".into()));
            }
            let avail_len = available.len();
            if self.buf.len() + avail_len > self.max_bytes {
                return Err(BastionError::Desktop("中继控制帧超过长度上限".into()));
            }
            self.buf.extend_from_slice(available);
            self.reader.consume(avail_len);
        }
    }
}

struct AbortTaskOnDrop(tokio::task::AbortHandle);

impl Drop for AbortTaskOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Reads exactly one `\n`-terminated UTF-8 line without ever over-reading past `\n`,
/// so raw binary protocol bytes immediately following the newline stay intact in the socket.
/// Used strictly on non-`select!` pre-splice paths (`Challenge`, initial op, `Connect`/`Accept`).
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

async fn write_json_line<W: AsyncWrite + Unpin, T: Serialize>(
    stream: &mut W,
    msg: &T,
) -> Result<()> {
    let mut bytes = serde_json::to_vec(msg)?;
    bytes.push(b'\n');
    tokio::time::timeout(WRITE_TIMEOUT, async {
        stream.write_all(&bytes).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| BastionError::Desktop("写入中继消息超时".into()))?
    .map_err(|e| BastionError::Desktop(format!("写入中继消息失败: {e}")))?;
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
    let token = Arc::new(config.relay_token.clone());
    let state = Arc::new(RelayState::new(config)?);
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    if let Some(tx) = ready_tx {
        let _ = tx.send(local_addr);
    }

    // Background janitor for expired pending bridges, GitHub Device Flows, and rate-limit buckets
    let janitor_state = Arc::clone(&state);
    let janitor = tokio::spawn(async move {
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
            {
                let now = Instant::now();
                let mut rates = janitor_state.github_start_rates.lock().await;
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
    });
    let _janitor_guard = AbortTaskOnDrop(janitor.abort_handle());

    let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
    loop {
        let permit = match Arc::clone(&conn_sem).acquire_owned().await {
            Ok(p) => p,
            Err(_) => break,
        };
        let (stream, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(_) => {
                drop(permit);
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let st = Arc::clone(&state);
        let tok = Arc::clone(&token);
        tokio::spawn(async move {
            let _permit = permit;
            let _ = handle_relay_connection(stream, peer.ip(), st, tok).await;
        });
    }
    Ok(())
}

async fn handle_github_device_start(
    state: &RelayState,
    peer_ip: IpAddr,
    nonce: &str,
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

    if !state.check_github_start_rate_limit(peer_ip).await {
        return Err("GitHub 登录请求过于频繁，请稍后重试".into());
    }

    if state.config.github_allowlist.is_empty()
        && !state.config.relay_token.is_empty()
        && !constant_time_str_eq(invite_code.trim(), &state.config.relay_token, nonce)
    {
        tokio::time::sleep(Duration::from_millis(500)).await;
        return Err("使用 GitHub 登录该私有中继需要填写正确的服务器邀请码".into());
    }

    {
        let mut flows = state.github_flows.lock().await;
        let now = Instant::now();
        flows.retain(|_, v| v.expires_at > now);
        if flows.len() >= MAX_PENDING_GITHUB_FLOWS {
            return Err("当前并发 GitHub 登录请求过多，请稍后重试".into());
        }
    }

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
    let clean_dev_pub = device_pubkey_b64.trim().to_string();
    if clean_dev_pub.is_empty() || clean_dev_pub.len() > 256 {
        return Err("缺少有效的设备公钥信息".into());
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

    let account_key = format!("gh:{gh_id}");
    let acct_username = format!("@{gh_login_lower}");
    let now = Utc::now().timestamp_millis();
    let session_token = random_hex(32).map_err(|_| "生成登录会话失败".to_string())?;
    let device_cert_b64 =
        sign_account_device_cert(&state.relay_identity, &account_key, &norm_dev, &clean_dev_pub);
    let trust_pub_b64 = state.relay_pubkey_b64.clone();

    let allowlist_empty = state.config.github_allowlist.is_empty();
    let relay_token = state.config.relay_token.clone();
    let nonce_owned = nonce.to_string();
    let clean_dev_name = device_name.trim().to_string();

    state
        .mutate_accounts_transactional(|data| {
            let existing_key = if data.users.contains_key(&account_key) {
                Some(account_key.clone())
            } else {
                data.users
                    .iter()
                    .find(|(_, u)| u.github_id == Some(gh_id))
                    .map(|(k, _)| k.clone())
            };

            if existing_key.is_none()
                && allowlist_empty
                && !relay_token.is_empty()
                && !constant_time_str_eq(&invite_code, &relay_token, &nonce_owned)
            {
                return Err("首次使用 GitHub 登录该私有中继需要填写服务器邀请码".into());
            }

            let mut user_entry = if let Some(old_key) = existing_key {
                let mut entry = data.users.remove(&old_key).unwrap();
                entry.username = acct_username.clone();
                entry.github_id = Some(gh_id);
                entry.legacy_trust_pkcs8_b64 = None;
                entry
            } else {
                RelayAccountUser {
                    username: acct_username.clone(),
                    auth_secret_hash: String::new(),
                    github_id: Some(gh_id),
                    legacy_trust_pkcs8_b64: None,
                    created_at_ms: now,
                    sessions: HashMap::new(),
                    devices: HashMap::new(),
                }
            };

            user_entry.upsert_device(RelayRegisteredDevice {
                device_id: norm_dev.clone(),
                device_name: clean_dev_name.clone(),
                pubkey_b64: clean_dev_pub.clone(),
                updated_at_ms: now,
            });
            user_entry.upsert_session(
                norm_dev.clone(),
                RelayDeviceSession {
                    token: session_token.clone(),
                    device_name: clean_dev_name,
                    updated_at_ms: now,
                },
                now,
            );
            data.users.insert(account_key.clone(), user_entry);
            Ok(())
        })
        .await?;

    Ok(GithubDevicePollResult::Completed(RelayAccountLoginResult {
        username: acct_username,
        account_id: Some(account_key),
        session_token,
        trust_pub_b64: Some(trust_pub_b64),
        device_cert_b64: Some(device_cert_b64),
    }))
}

async fn handle_relay_connection(
    mut stream: TcpStream,
    peer_ip: IpAddr,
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

    let sig_input = relay_challenge_sig_input(RELAY_PROTOCOL_VERSION, &nonce, &eph_pub_b64);
    let challenge_sig = state.relay_identity.sign(&sig_input);
    let challenge_sig_b64 = base64::engine::general_purpose::STANDARD.encode(challenge_sig.as_ref());

    write_json_line(
        &mut stream,
        &RelayServerMsg::Challenge {
            nonce: nonce.clone(),
            version: RELAY_PROTOCOL_VERSION,
            x25519_pub_b64: Some(eph_pub_b64.clone()),
            relay_pubkey_b64: Some(state.relay_pubkey_b64.clone()),
            challenge_sig_b64: Some(challenge_sig_b64),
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
            let Ok((c2s_key, s2c_key, transcript)) = derive_account_auth_keys(
                eph_priv,
                &client_x25519_pub_b64,
                &client_x25519_pub_b64,
                &eph_pub_b64,
                &nonce,
                &state.relay_pubkey_b64,
            ) else {
                let _ = write_json_line(
                    &mut stream,
                    &RelayServerMsg::Error {
                        message: "账号加密握手失败".into(),
                    },
                )
                .await;
                return Ok(());
            };
            let Ok(payload) = open_relay_json::<AccountAuthPayload>(
                &c2s_key,
                &transcript,
                ACCT_AUTH_DIR_C2S,
                &ciphertext_b64,
            ) else {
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
                                let already_exists = {
                                    let store = state.accounts.read().await;
                                    store.data.users.contains_key(&norm_user)
                                };
                                if already_exists {
                                    Err("该账号已注册，请直接登录".into())
                                } else {
                                    let secret_for_hash = auth_secret_hex.clone();
                                    let hash_res = tokio::task::spawn_blocking(move || {
                                        hash_access_password(&secret_for_hash)
                                    })
                                    .await
                                    .map_err(|_| "服务端生成账号凭证失败".to_string());
                                    match (hash_res, random_hex(32)) {
                                        (Ok(Ok(secret_hash)), Ok(session_token)) => {
                                            let now = Utc::now().timestamp_millis();
                                            let dev_name_clean = device_name.trim().to_string();
                                            let norm_user_commit = norm_user.clone();
                                            let session_token_commit = session_token.clone();
                                            let save_res = state
                                                .mutate_accounts_transactional(|data| {
                                                    if data.users.contains_key(&norm_user_commit) {
                                                        return Err(
                                                            "该账号已注册，请直接登录".into()
                                                        );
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
                                                .await;
                                            match save_res {
                                                Ok(()) => seal_relay_json(
                                                    &s2c_key,
                                                    &transcript,
                                                    ACCT_AUTH_DIR_S2C,
                                                    &RelayAccountLoginResult {
                                                        username: norm_user,
                                                        account_id: None,
                                                        session_token,
                                                        trust_pub_b64: None,
                                                        device_cert_b64: None,
                                                    },
                                                )
                                                .map_err(|e| e.to_string()),
                                                Err(e) => Err(e),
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
                            Err("账号或密码错误".into())
                        } else if let Some(norm_user) = norm_user_opt {
                            match random_hex(32) {
                                Ok(session_token) => {
                                    let now = Utc::now().timestamp_millis();
                                    let dev_name_clean = device_name.trim().to_string();
                                    let norm_user_commit = norm_user.clone();
                                    let session_token_commit = session_token.clone();
                                    let save_res = state
                                        .mutate_accounts_transactional(|data| {
                                            let Some(u) = data.users.get_mut(&norm_user_commit)
                                            else {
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
                                        .await;
                                    match save_res {
                                        Ok(()) => seal_relay_json(
                                            &s2c_key,
                                            &transcript,
                                            ACCT_AUTH_DIR_S2C,
                                            &RelayAccountLoginResult {
                                                username: norm_user,
                                                account_id: None,
                                                session_token,
                                                trust_pub_b64: None,
                                                device_cert_b64: None,
                                            },
                                        )
                                        .map_err(|e| e.to_string()),
                                        Err(e) => Err(e),
                                    }
                                }
                                Err(_) => Err("生成登录会话失败".into()),
                            }
                        } else {
                            Err("账号或密码错误".into())
                        }
                    }
                }
                AccountAuthPayload::GithubStart { invite_code } => {
                    match handle_github_device_start(&state, peer_ip, &nonce, invite_code).await {
                        Ok(started) => seal_relay_json(
                            &s2c_key,
                            &transcript,
                            ACCT_AUTH_DIR_S2C,
                            &started,
                        )
                        .map_err(|e| e.to_string()),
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
                        Ok(polled) => seal_relay_json(
                            &s2c_key,
                            &transcript,
                            ACCT_AUTH_DIR_S2C,
                            &polled,
                        )
                        .map_err(|e| e.to_string()),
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
            let initial_pubkey_b64 = host.pubkey_b64.clone();
            let host_key = (namespace.clone(), device_id.clone());
            let conn_id = state
                .next_conn_id
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                + 1;
            let (notify_tx, mut notify_rx) = mpsc::channel(NOTIFY_CHANNEL_CAPACITY);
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

            // Cancel-safe keepalive & incoming bridge notification loop with real idle deadline
            let (read_half, mut write_half) = stream.into_split();
            let mut line_reader = BoundedLineReader::new(read_half, MAX_LINE_BYTES);
            let idle_sleep = tokio::time::sleep(HOST_IDLE_TIMEOUT);
            tokio::pin!(idle_sleep);

            loop {
                tokio::select! {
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
                    .get(&(namespace.clone(), target_id.clone()))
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
            let at_capacity = {
                let mut pending = state.pending.lock().await;
                if pending.len() >= MAX_PENDING_BRIDGES {
                    true
                } else {
                    pending.insert(
                        session_token.clone(),
                        PendingBridge {
                            controller_tx: tx,
                            namespace,
                            target_device_id: target_id,
                            created_at: Instant::now(),
                        },
                    );
                    false
                }
            };
            if at_capacity {
                let _ = write_json_line(
                    &mut stream,
                    &RelayServerMsg::Error {
                        message: "中继并发会话数已达上限".into(),
                    },
                )
                .await;
                return Ok(());
            }

            if notify_tx
                .try_send(RelayServerMsg::Incoming {
                    session_token: session_token.clone(),
                    from_device_id: from_id,
                })
                .is_err()
            {
                state.pending.lock().await.remove(&session_token);
                let _ = write_json_line(
                    &mut stream,
                    &RelayServerMsg::Error {
                        message: "目标设备控制通道已断开或繁忙".into(),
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

            // Raw bidirectional splice with 64 KB buffers — zero decryption, zero re-framing
            let _ = tokio::io::copy_bidirectional_with_sizes(
                &mut stream,
                &mut host_stream,
                64 * 1024,
                64 * 1024,
            )
            .await;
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
            // Validate (namespace, target_device_id) BEFORE removing session_token so probes cannot destroy valid bridges
            let bridge_res: std::result::Result<PendingBridge, &'static str> = {
                let mut pending = state.pending.lock().await;
                match pending.get(&session_token) {
                    None => Err("中继会话已过期或不存在"),
                    Some(b) if b.namespace != namespace => Err("中继会话命名空间不匹配"),
                    Some(b) if b.target_device_id != dev_id => Err("中继会话目标设备不匹配"),
                    Some(_) => Ok(pending
                        .remove(&session_token)
                        .expect("pending bridge checked present")),
                }
            };
            let bridge = match bridge_res {
                Ok(b) => b,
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
            let _ = bridge.controller_tx.send(stream);
            Ok(())
        }
        RelayClientMsg::Ping => Ok(()),
    }
}

struct VerifiedChallenge {
    nonce: String,
    x25519_pub_b64: String,
    relay_pubkey_b64: String,
}

async fn connect_relay_tcp(relay_addr: &str) -> Result<TcpStream> {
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

async fn read_challenge_verified(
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

/// Revokes this device's account session token on the self-hosted relay server.
pub async fn relay_logout_account(
    relay_addr: &str,
    username: &str,
    session_token: &str,
    device_id: &str,
) -> Result<()> {
    let mut stream = connect_relay_tcp(relay_addr).await?;
    let challenge = read_challenge_verified(&mut stream, relay_addr, None).await?;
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
        _ => Err(BastionError::Desktop("退出登录返回异常响应".into())),
    }
}

async fn relay_list_peers_with_pin(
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
async fn run_relay_host_session_with_timeouts<F, S>(
    relay_addr: &str,
    auth: &RelayAuth,
    registration: RelayHostRegistration,
    heartbeat_interval: Duration,
    idle_timeout: Duration,
    pin_path: Option<&Path>,
    on_status: S,
    on_incoming: F,
) -> Result<()>
where
    S: Fn(bool, Option<String>) + Send + Sync,
    F: Fn(String) + Send + Sync,
{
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
        tokio::select! {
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
        on_status,
        on_incoming,
    )
    .await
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

        // Both devices received the exact same pinned relay trust pubkey and valid Ed25519 certs bound to gh:424242!
        assert_eq!(d1.account_id.as_deref(), Some("gh:424242"));
        assert_eq!(d2.account_id.as_deref(), Some("gh:424242"));
        let trust_pub = d1.trust_pub_b64.as_deref().unwrap();
        assert_eq!(Some(trust_pub), d2.trust_pub_b64.as_deref());
        assert!(verify_account_device_cert(
            trust_pub,
            "gh:424242",
            "111222333",
            "pub-d1",
            d1.device_cert_b64.as_deref().unwrap()
        ));
        assert!(verify_account_device_cert(
            trust_pub,
            "gh:424242",
            "444555666",
            "pub-d2",
            d2.device_cert_b64.as_deref().unwrap()
        ));

        // accounts.json MUST NOT contain plaintext trust_pkcs8_b64 and MUST key by gh:424242 with registered devices
        let raw_accounts = std::fs::read_to_string(data_dir.join("accounts.json")).unwrap();
        assert!(!raw_accounts.contains("trust_pkcs8_b64"));
        assert!(raw_accounts.contains("\"gh:424242\""));
        assert!(raw_accounts.contains("\"pub-d1\""));
        assert!(raw_accounts.contains("\"pub-d2\""));
        assert!(data_dir.join("relay_identity.key").is_file());

        // Handle lookup works by both immutable gh:424242 and @jwjw000
        let auth_gh_id = RelayAuth::Account {
            username: "gh:424242".into(),
            session_token: d1.session_token.clone(),
        };
        let auth_handle = RelayAuth::Account {
            username: "@jwjw000".into(),
            session_token: d2.session_token.clone(),
        };
        assert!(relay_list_peers(&relay_addr, &auth_gh_id, "111222333")
            .await
            .is_ok());
        assert!(relay_list_peers(&relay_addr, &auth_handle, "444555666")
            .await
            .is_ok());

        srv.abort();
        mock_srv.abort();
        let _ = std::fs::remove_dir_all(&data_dir);
    }

    #[test]
    fn estimates_steady_state_relay_rtt_from_handshake_timings() {
        // Both endpoints ~60ms from relay: bridge takes ~60 + 3.0*60 = 240ms -> steady RTT ~120ms
        let est = estimate_relay_steady_rtt(Duration::from_millis(60), Duration::from_millis(240));
        assert_eq!(est, Duration::from_millis(120));

        // Asymmetric endpoints: controller 20ms, host 100ms -> bridge ~320ms -> steady RTT ~120ms
        let est2 = estimate_relay_steady_rtt(Duration::from_millis(20), Duration::from_millis(320));
        assert_eq!(est2, Duration::from_millis(120));

        // Underflow-safe when jitter makes bridge_elapsed smaller than rtt_cr
        let est3 = estimate_relay_steady_rtt(Duration::from_millis(80), Duration::from_millis(50));
        assert_eq!(est3, Duration::from_millis(80));
    }

    #[tokio::test]
    async fn relay_v2_signed_challenge_tofu_pin_persists_and_rejects_mitm_and_downgrade() {
        let data_dir =
            std::env::temp_dir().join(format!("bastion-relay-tofu-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&data_dir).unwrap();
        let pin_file = data_dir.join("client_peer_identity.json");

        // Start server 1 with persistent relay_identity.key
        let (ready_tx, ready_rx) = oneshot::channel();
        let dir1 = data_dir.clone();
        let srv1 = tokio::spawn(async move {
            let _ = run_relay_server_with_store(
                "127.0.0.1:0",
                "tok-v2".into(),
                Some(dir1),
                Some(ready_tx),
            )
            .await;
        });
        let addr1 = ready_rx.await.unwrap().to_string();
        let auth = RelayAuth::SharedToken("tok-v2".into());

        // First call verifies v2 signature and TOFU-pins relay_pubkey_b64
        relay_list_peers_with_pin(&addr1, &auth, "111222333", Some(&pin_file))
            .await
            .unwrap();
        let id_after_pin =
            crate::peer::identity::load_or_create_identity_at(&pin_file).unwrap();
        let pinned_key = id_after_pin.pinned_relays.get(&addr1).cloned().unwrap();
        assert!(!pinned_key.is_empty());

        // Second call against same server succeeds
        relay_list_peers_with_pin(&addr1, &auth, "111222333", Some(&pin_file))
            .await
            .unwrap();
        srv1.abort();

        // Reloading relay identity from same data_dir keeps the exact same Ed25519 key
        let (_, reloaded_pub) = load_or_create_relay_identity(Some(&data_dir)).unwrap();
        assert_eq!(reloaded_pub, pinned_key);

        // Pre-seed a DIFFERENT pubkey for a brand-new server address to simulate MITM key swap
        let (ready_tx2, ready_rx2) = oneshot::channel();
        let srv2 = tokio::spawn(async move {
            let _ = run_relay_server("127.0.0.1:0", "tok-v2".into(), Some(ready_tx2)).await;
        });
        let addr2 = ready_rx2.await.unwrap().to_string();
        {
            let mut id = crate::peer::identity::load_or_create_identity_at(&pin_file).unwrap();
            id.pinned_relays.insert(addr2.clone(), pinned_key.clone());
            crate::peer::identity::save_identity_at(&pin_file, &id).unwrap();
        }
        let mitm_err = relay_list_peers_with_pin(&addr2, &auth, "111222333", Some(&pin_file))
            .await
            .unwrap_err();
        assert!(matches!(mitm_err, BastionError::AuthFailed(_)));
        srv2.abort();

        // Mock server sending unsigned v1 downgrade Challenge must be hard-rejected
        let v1_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let v1_addr = v1_listener.local_addr().unwrap().to_string();
        let v1_srv = tokio::spawn(async move {
            if let Ok((mut s, _)) = v1_listener.accept().await {
                let _ = write_json_line(
                    &mut s,
                    &RelayServerMsg::Challenge {
                        nonce: "deadbeef".into(),
                        version: 1,
                        x25519_pub_b64: Some("AAAA".into()),
                        relay_pubkey_b64: None,
                        challenge_sig_b64: None,
                    },
                )
                .await;
            }
        });
        let v1_err = relay_list_peers_with_pin(&v1_addr, &auth, "111222333", Some(&pin_file))
            .await
            .unwrap_err();
        assert!(matches!(v1_err, BastionError::AuthFailed(_)));
        v1_srv.abort();

        // Mock server sending tampered v2 signature must be hard-rejected
        let bad_sig_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bad_sig_addr = bad_sig_listener.local_addr().unwrap().to_string();
        let pinned_for_bad = pinned_key.clone();
        let bad_sig_srv = tokio::spawn(async move {
            if let Ok((mut s, _)) = bad_sig_listener.accept().await {
                let _ = write_json_line(
                    &mut s,
                    &RelayServerMsg::Challenge {
                        nonce: "deadbeef".into(),
                        version: 2,
                        x25519_pub_b64: Some("AAAA".into()),
                        relay_pubkey_b64: Some(pinned_for_bad),
                        challenge_sig_b64: Some(
                            base64::engine::general_purpose::STANDARD.encode([0u8; 64]),
                        ),
                    },
                )
                .await;
            }
        });
        let sig_err =
            relay_list_peers_with_pin(&bad_sig_addr, &auth, "111222333", Some(&pin_file))
                .await
                .unwrap_err();
        assert!(matches!(sig_err, BastionError::AuthFailed(_)));
        bad_sig_srv.abort();

        let _ = std::fs::remove_dir_all(&data_dir);
    }

    #[test]
    fn accounts_store_scrubs_legacy_trust_pkcs8_migrates_gh_id_and_fails_closed_on_corrupt() {
        let dir =
            std::env::temp_dir().join(format!("bastion-acct-scrub-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let acct_path = dir.join("accounts.json");

        // 1. Legacy accounts.json with plaintext trust_pkcs8_b64 and @handle key is scrubbed & migrated
        let legacy_json = r#"{
            "users": {
                "@oldhandle": {
                    "username": "@oldhandle",
                    "auth_secret_hash": "",
                    "github_id": 778899,
                    "trust_pkcs8_b64": "SECRET_PLAINTEXT_PRIVATE_KEY",
                    "created_at_ms": 1700000000000,
                    "sessions": {}
                }
            }
        }"#;
        std::fs::write(&acct_path, legacy_json).unwrap();
        let loaded = AccountStore::load(Some(&dir)).unwrap();
        assert!(loaded.data.users.contains_key("gh:778899"));
        assert!(!loaded.data.users.contains_key("@oldhandle"));
        let disk_after = std::fs::read_to_string(&acct_path).unwrap();
        assert!(!disk_after.contains("trust_pkcs8_b64"));
        assert!(!disk_after.contains("SECRET_PLAINTEXT_PRIVATE_KEY"));

        // 2. Corrupt accounts.json fails closed with .corrupt.<ts> backup without wiping original
        let corrupt_dir =
            std::env::temp_dir().join(format!("bastion-acct-corrupt-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&corrupt_dir).unwrap();
        let corrupt_path = corrupt_dir.join("accounts.json");
        std::fs::write(&corrupt_path, "{broken-json").unwrap();
        assert!(AccountStore::load(Some(&corrupt_dir)).is_err());
        assert_eq!(std::fs::read_to_string(&corrupt_path).unwrap(), "{broken-json");
        let backups: Vec<_> = std::fs::read_dir(&corrupt_dir)
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("accounts.json.corrupt.")
            })
            .collect();
        assert_eq!(backups.len(), 1);

        // 3. Session cap (32) and 90d TTL pruning
        let now = Utc::now().timestamp_millis();
        let mut user = RelayAccountUser {
            username: "tester".into(),
            auth_secret_hash: String::new(),
            github_id: None,
            legacy_trust_pkcs8_b64: None,
            created_at_ms: now,
            sessions: HashMap::new(),
            devices: HashMap::new(),
        };
        // Insert an expired session (> 90d old)
        user.upsert_session(
            "expired00".into(),
            RelayDeviceSession {
                token: "old".into(),
                device_name: "Old Mac".into(),
                updated_at_ms: now - SESSION_TTL_MS - 10_000,
            },
            now,
        );
        assert!(!user.sessions.contains_key("expired00"));
        for i in 0..40usize {
            user.upsert_session(
                format!("{:09}", 100_000_000 + i),
                RelayDeviceSession {
                    token: format!("tok-{i}"),
                    device_name: format!("Mac {i}"),
                    updated_at_ms: now + i as i64,
                },
                now + 50,
            );
        }
        assert_eq!(user.sessions.len(), MAX_SESSIONS_PER_ACCOUNT);
        // Oldest sessions 0..8 should be evicted, newest 8..40 retained
        assert!(!user.sessions.contains_key("100000000"));
        assert!(user.sessions.contains_key("100000039"));

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&corrupt_dir);
    }

    #[tokio::test]
    async fn pending_bridge_validates_namespace_and_target_before_removing_and_blocks_register_spoof()
    {
        use crate::peer::identity::derive_account_credentials;

        let invite = "iso-invite-2026".to_string();
        let (ready_tx, ready_rx) = oneshot::channel();
        let inv_srv = invite.clone();
        let srv = tokio::spawn(async move {
            let _ = run_relay_server("127.0.0.1:0", inv_srv, Some(ready_tx)).await;
        });
        let addr = ready_rx.await.unwrap().to_string();

        let shared_auth = RelayAuth::SharedToken(invite.clone());
        let bob_creds =
            derive_account_credentials("bob", "bob-pass-1234", "333333333", "pub-bob").unwrap();
        let bob_reg = relay_register_account(
            &addr,
            "bob",
            &bob_creds.auth_secret_hex,
            &invite,
            "333333333",
            "Bob Mac",
        )
        .await
        .unwrap();
        let bob_auth = RelayAuth::Account {
            username: bob_reg.username,
            session_token: bob_reg.session_token,
        };

        // Register real host 999888777 in shared namespace
        let (reg_tx, reg_rx) = oneshot::channel::<()>();
        let reg_tx = Arc::new(Mutex::new(Some(reg_tx)));
        let (in_tx, mut in_rx) = mpsc::unbounded_channel::<String>();
        let addr_h = addr.clone();
        let auth_h = shared_auth.clone();
        let host_task = tokio::spawn(async move {
            let _ = run_relay_host_session(
                &addr_h,
                &auth_h,
                RelayHostRegistration {
                    device_id: "999888777".into(),
                    device_name: "Target Mac".into(),
                    pubkey_b64: "pub-target".into(),
                    os: "macOS".into(),
                    arch: "aarch64".into(),
                    lan_addrs: vec![],
                    has_password: false,
                    allow_approval: true,
                    account_tag: None,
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

        // Start controller Connect to 999888777
        let addr_c = addr.clone();
        let auth_c = shared_auth.clone();
        let ctrl_task = tokio::spawn(async move {
            let mut s = relay_open_peer_stream(&addr_c, &auth_c, "111222333", "999888777")
                .await
                .unwrap();
            s.write_all(b"secret").await.unwrap();
            s
        });

        let session_token = in_rx.recv().await.unwrap();

        // 1. Cross-namespace Accept probe (Bob) MUST fail and MUST NOT delete session_token!
        assert!(relay_accept_peer_stream(&addr, &bob_auth, "333333333", &session_token)
            .await
            .is_err());

        // 2. Same-namespace WRONG target_device_id Accept probe MUST fail and MUST NOT delete session_token!
        assert!(relay_accept_peer_stream(&addr, &shared_auth, "555666777", &session_token)
            .await
            .is_err());

        // 3. Real target host 999888777 STILL succeeds because probes did not remove the pending bridge!
        let mut bridged = relay_accept_peer_stream(&addr, &shared_auth, "999888777", &session_token)
            .await
            .unwrap();
        let mut got = [0u8; 6];
        bridged.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"secret");
        let _ = ctrl_task.await.unwrap();

        // 4. Mid-session RegisterHost spoofing device_id is forced back to authenticated device_id
        let mut raw_stream = connect_relay_tcp(&addr).await.unwrap();
        let ch = read_challenge_verified(&mut raw_stream, &addr, None)
            .await
            .unwrap();
        let proof = compute_auth_proof(&invite, &ch.nonce, "register_host", "888777666");
        write_json_line(
            &mut raw_stream,
            &RelayClientMsg::RegisterHost {
                proof,
                account: None,
                host: RelayHostRegistration {
                    device_id: "888777666".into(),
                    device_name: "Original".into(),
                    pubkey_b64: "orig-pub".into(),
                    os: "macOS".into(),
                    arch: "aarch64".into(),
                    lan_addrs: vec![],
                    has_password: false,
                    allow_approval: true,
                    account_tag: None,
                },
            },
        )
        .await
        .unwrap();
        let _ = read_line_exact(&mut raw_stream).await.unwrap();
        // Attempt to spoof device_id & pubkey_b64 mid-session
        write_json_line(
            &mut raw_stream,
            &RelayClientMsg::RegisterHost {
                proof: String::new(),
                account: None,
                host: RelayHostRegistration {
                    device_id: "111111111".into(),
                    device_name: "Updated".into(),
                    pubkey_b64: "spoof-pub".into(),
                    os: "macOS".into(),
                    arch: "aarch64".into(),
                    lan_addrs: vec!["192.168.1.10:21118".into()],
                    has_password: true,
                    allow_approval: false,
                    account_tag: None,
                },
            },
        )
        .await
        .unwrap();
        // Send Ping + wait for Pong so we know the server processed the mid-session update
        write_json_line(&mut raw_stream, &RelayClientMsg::Ping)
            .await
            .unwrap();
        let _ = read_line_exact(&mut raw_stream).await.unwrap();

        let listed = relay_list_peers(&addr, &shared_auth, "222333444")
            .await
            .unwrap();
        let entry = listed.iter().find(|p| p.device_name == "Updated").unwrap();
        assert_eq!(entry.device_id, "888777666");
        assert_eq!(entry.pubkey_b64, "orig-pub");
        assert!(!listed.iter().any(|p| p.device_id == "111111111"));

        drop(raw_stream);
        host_task.abort();
        srv.abort();
    }

    #[tokio::test]
    async fn bounded_line_reader_is_cancel_safe_and_host_idle_timeout_fires_despite_pings() {
        // 1. Cancel-safety under fragmented writes + frequent tokio::select! timer cancellations
        let (mut writer, reader) = tokio::io::duplex(64);
        let mut line_reader = BoundedLineReader::new(reader, MAX_LINE_BYTES);
        let expected = r#"{"op":"incoming","session_token":"tok123456","from_device_id":"111222333"}"#;
        let expected_owned = format!("{expected}\n");
        let w_task = tokio::spawn(async move {
            for chunk in expected_owned.as_bytes().chunks(3) {
                writer.write_all(chunk).await.unwrap();
                tokio::time::sleep(Duration::from_millis(8)).await;
            }
        });

        let mut tick = tokio::time::interval(Duration::from_millis(3));
        let mut cancel_count = 0usize;
        let got = loop {
            tokio::select! {
                _ = tick.tick() => {
                    cancel_count += 1;
                }
                res = line_reader.next_line() => {
                    break res.unwrap();
                }
            }
        };
        w_task.await.unwrap();
        assert_eq!(got, expected);
        assert!(cancel_count > 0);

        // 2. Oversized line rejected cleanly
        let (mut w2, r2) = tokio::io::duplex(64 * 1024);
        let mut lr2 = BoundedLineReader::new(r2, 64);
        let w2_task = tokio::spawn(async move {
            let _ = w2.write_all(&[b'a'; 128]).await;
        });
        assert!(lr2.next_line().await.is_err());
        let _ = w2_task.await;

        // 3. Host idle timeout MUST fire even when outbound Ping ticks faster than idle timeout
        let (kp, pub_b64) = load_or_create_relay_identity(None).unwrap();
        let silent_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent_listener.local_addr().unwrap().to_string();
        let silent_srv = tokio::spawn(async move {
            let Ok((mut s, _)) = silent_listener.accept().await else {
                return;
            };
            let nonce = "aabbccdd".to_string();
            let x_pub = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
            let sig = kp.sign(&relay_challenge_sig_input(RELAY_PROTOCOL_VERSION, &nonce, &x_pub));
            let _ = write_json_line(
                &mut s,
                &RelayServerMsg::Challenge {
                    nonce,
                    version: RELAY_PROTOCOL_VERSION,
                    x25519_pub_b64: Some(x_pub),
                    relay_pubkey_b64: Some(pub_b64),
                    challenge_sig_b64: Some(
                        base64::engine::general_purpose::STANDARD.encode(sig.as_ref()),
                    ),
                },
            )
            .await;
            let _ = read_line_exact(&mut s).await;
            let _ = write_json_line(
                &mut s,
                &RelayServerMsg::Registered {
                    device_id: "999888777".into(),
                },
            )
            .await;
            // Stay silent (never reply Pong) while draining incoming pings
            let mut sink = [0u8; 256];
            while let Ok(n) = s.read(&mut sink).await {
                if n == 0 {
                    break;
                }
            }
        });

        let pin_dir =
            std::env::temp_dir().join(format!("bastion-idle-pin-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&pin_dir).unwrap();
        let pin_path = pin_dir.join("id.json");

        let start = Instant::now();
        let res = run_relay_host_session_with_timeouts(
            &silent_addr,
            &RelayAuth::SharedToken("tok".into()),
            RelayHostRegistration {
                device_id: "999888777".into(),
                device_name: "Idle Test".into(),
                pubkey_b64: "pub".into(),
                os: "macOS".into(),
                arch: "aarch64".into(),
                lan_addrs: vec![],
                has_password: false,
                allow_approval: false,
                account_tag: None,
            },
            Duration::from_millis(30),
            Duration::from_millis(140),
            Some(&pin_path),
            |_, _| {},
            |_| {},
        )
        .await;
        assert!(res.is_err());
        assert!(res.unwrap_err().to_string().contains("超时"));
        assert!(start.elapsed() < Duration::from_secs(2));

        silent_srv.abort();
        let _ = std::fs::remove_dir_all(&pin_dir);
    }

    #[tokio::test]
    async fn github_start_enforces_early_invite_and_per_ip_rate_limit() {
        let cfg = RelayServerConfig {
            relay_token: "secret-invite".into(),
            data_dir: None,
            github_client_id: Some("Ov23liTest".into()),
            github_allowlist: Vec::new(),
            // Point to closed local port to prove early invite & rate limit fail BEFORE outbound HTTP
            github_web_base: "http://127.0.0.1:1".into(),
            github_api_base: "http://127.0.0.1:1".into(),
        };
        let (ready_tx, ready_rx) = oneshot::channel();
        let srv = tokio::spawn(async move {
            let _ = run_relay_server_with_config("127.0.0.1:0", cfg, Some(ready_tx)).await;
        });
        let addr = ready_rx.await.unwrap().to_string();

        // Wrong invite code rejected immediately with invite error (not HTTP connection error!)
        let inv_err = relay_github_device_start(&addr, "wrong-invite")
            .await
            .unwrap_err();
        assert!(inv_err.to_string().contains("邀请码"));

        // Exhaust per-IP rate limit (8 attempts in window -> 9th rejected by rate limiter)
        for _ in 0..(GITHUB_START_RATE_LIMIT_PER_IP - 1) {
            let _ = relay_github_device_start(&addr, "secret-invite").await;
        }
        let rl_err = relay_github_device_start(&addr, "secret-invite")
            .await
            .unwrap_err();
        assert!(rl_err.to_string().contains("频繁"));

        srv.abort();
    }

    #[test]
    fn account_auth_hkdf_and_aead_bind_both_x25519_pubkeys_nonce_and_relay_pubkey() {
        let rng = SystemRandom::new();
        let c_priv = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
        let c_pub = base64::engine::general_purpose::STANDARD
            .encode(c_priv.compute_public_key().unwrap().as_ref());
        let s_priv = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
        let s_pub = base64::engine::general_purpose::STANDARD
            .encode(s_priv.compute_public_key().unwrap().as_ref());

        let (c2s_c, _s2c_c, aad_c) =
            derive_account_auth_keys(c_priv, &s_pub, &c_pub, &s_pub, "nonce-1", "relay-pub-1")
                .unwrap();
        let (c2s_s, _s2c_s, aad_s) =
            derive_account_auth_keys(s_priv, &c_pub, &c_pub, &s_pub, "nonce-1", "relay-pub-1")
                .unwrap();
        assert_eq!(aad_c, aad_s);

        let ct = seal_relay_json(
            &c2s_c,
            &aad_c,
            ACCT_AUTH_DIR_C2S,
            &AccountAuthPayload::GithubStart {
                invite_code: "ok".into(),
            },
        )
        .unwrap();
        let opened: AccountAuthPayload =
            open_relay_json(&c2s_s, &aad_s, ACCT_AUTH_DIR_C2S, &ct).unwrap();
        assert!(matches!(opened, AccountAuthPayload::GithubStart { .. }));

        // Tampered AAD (e.g. substituted nonce/x25519 pubkey/relay pubkey) must fail AEAD open
        let tampered_aad = account_auth_transcript(&c_pub, &s_pub, "nonce-2", "relay-pub-1");
        assert!(
            open_relay_json::<AccountAuthPayload>(&c2s_s, &tampered_aad, ACCT_AUTH_DIR_C2S, &ct)
                .is_err()
        );
        // Wrong direction nonce must also fail AEAD open
        assert!(
            open_relay_json::<AccountAuthPayload>(&c2s_s, &aad_s, ACCT_AUTH_DIR_S2C, &ct).is_err()
        );
    }
}
