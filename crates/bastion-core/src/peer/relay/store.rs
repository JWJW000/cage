use super::crypto::verify_auth_proof;
use super::wire::{RelayHostRegistration, RelayServerConfig, RelayServerMsg};
use super::{
    GITHUB_START_RATE_LIMIT_PER_IP, GITHUB_START_RATE_WINDOW, MAX_DEVICES_PER_ACCOUNT,
    MAX_SESSIONS_PER_ACCOUNT, MAX_TRACKED_RATE_LIMIT_IPS, SESSION_TTL_MS,
};
use crate::peer::identity::{backup_corrupt_file, normalize_account_username};
use crate::vault::write_private_atomic;
use crate::{BastionError, Result};
use base64::Engine as _;
use chrono::Utc;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, Mutex, RwLock};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct RelayDeviceSession {
    pub(super) token: String,
    pub(super) device_name: String,
    pub(super) updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct RelayRegisteredDevice {
    pub(super) device_id: String,
    pub(super) device_name: String,
    pub(super) pubkey_b64: String,
    pub(super) updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct RelayAccountUser {
    pub(super) username: String,
    #[serde(default)]
    pub(super) auth_secret_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) github_id: Option<u64>,
    /// Legacy server-held trust private key field: read only to detect & scrub from disk, never serialized.
    #[serde(default, rename = "trust_pkcs8_b64", skip_serializing)]
    pub(super) legacy_trust_pkcs8_b64: Option<String>,
    pub(super) created_at_ms: i64,
    #[serde(default)]
    pub(super) sessions: HashMap<String, RelayDeviceSession>,
    #[serde(default)]
    pub(super) devices: HashMap<String, RelayRegisteredDevice>,
}

impl RelayAccountUser {
    pub(super) fn upsert_session(
        &mut self,
        device_id: String,
        session: RelayDeviceSession,
        now_ms: i64,
    ) {
        self.sessions.insert(device_id, session);
        self.prune_sessions(now_ms);
    }

    pub(super) fn prune_sessions(&mut self, now_ms: i64) {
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

    pub(super) fn upsert_device(&mut self, device: RelayRegisteredDevice) {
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

pub(super) struct PendingGithubFlow {
    pub(super) device_code: String,
    pub(super) invite_code: String,
    pub(super) interval_secs: u64,
    pub(super) expires_at: Instant,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct RelayAccountsFile {
    #[serde(default)]
    pub(super) users: HashMap<String, RelayAccountUser>,
}

impl RelayAccountsFile {
    /// Looks up a user by immutable `gh:<github_id>`, password account username, or `@github_handle` alias.
    pub(super) fn find_user_key(&self, raw_ref: &str) -> Option<String> {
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

    pub(super) fn verify_device_session_namespace(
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

pub(super) struct AccountStore {
    pub(super) file_path: Option<PathBuf>,
    pub(super) data: RelayAccountsFile,
}

impl AccountStore {
    pub(super) fn load(data_dir: Option<&Path>) -> Result<Self> {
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

pub(super) fn load_or_create_relay_identity(
    data_dir: Option<&Path>,
) -> Result<(Arc<Ed25519KeyPair>, String)> {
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

pub(super) struct RegisteredHostEntry {
    pub(super) info: RelayHostRegistration,
    pub(super) notify_tx: mpsc::Sender<RelayServerMsg>,
    pub(super) conn_id: u64,
}

pub(super) struct PendingBridge {
    pub(super) controller_tx: oneshot::Sender<TcpStream>,
    pub(super) namespace: String,
    pub(super) target_device_id: String,
    pub(super) created_at: Instant,
}

pub(super) struct RelayState {
    pub(super) hosts: RwLock<HashMap<(String, String), RegisteredHostEntry>>,
    pub(super) pending: Mutex<HashMap<String, PendingBridge>>,
    pub(super) github_flows: Mutex<HashMap<String, PendingGithubFlow>>,
    pub(super) github_start_rates: Mutex<HashMap<IpAddr, VecDeque<Instant>>>,
    pub(super) accounts: RwLock<AccountStore>,
    pub(super) accounts_persist_lock: Mutex<()>,
    pub(super) relay_identity: Arc<Ed25519KeyPair>,
    pub(super) relay_pubkey_b64: String,
    pub(super) config: RelayServerConfig,
    pub(super) http: reqwest::Client,
    pub(super) next_conn_id: std::sync::atomic::AtomicU64,
    pub(super) max_pending_bridges: usize,
}

impl RelayState {
    pub(super) fn new(config: RelayServerConfig, max_pending_bridges: usize) -> Result<Self> {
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
            max_pending_bridges: max_pending_bridges.max(1),
        })
    }

    /// Transactionally mutates the account store on a cloned snapshot, persists atomically off-lock
    /// inside `spawn_blocking`, and swaps live state only if persistence succeeds.
    pub(super) async fn mutate_accounts_transactional<F, R>(
        &self,
        mutator: F,
    ) -> std::result::Result<R, String>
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
            let bytes = serde_json::to_vec_pretty(&next_data)
                .map_err(|e| format!("序列化账号数据失败: {e}"))?;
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

    pub(super) async fn check_github_start_rate_limit(&self, peer_ip: IpAddr) -> bool {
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

    pub(super) async fn resolve_caller_namespace(
        &self,
        shared_token: &str,
        nonce: &str,
        role: &str,
        device_id: &str,
        account: Option<&str>,
        proof: &str,
    ) -> std::result::Result<String, &'static str> {
        if let Some(raw_acct) = account.map(str::trim).filter(|s| !s.is_empty()) {
            let store = self.accounts.read().await;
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
}
