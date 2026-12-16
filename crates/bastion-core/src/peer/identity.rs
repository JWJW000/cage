use crate::vault::{config_dir, write_private_atomic};
use crate::{BastionError, Result};
use base64::Engine as _;
use chrono::{DateTime, Utc};
use ring::digest::{self, Context as Sha256Context, SHA256};
use ring::pbkdf2::{self, PBKDF2_HMAC_SHA256};
use ring::rand::{SecureRandom as _, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair as _, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

static IDENTITY_FILE_LOCK: Mutex<()> = Mutex::new(());

pub const RELAY_TOKEN_KEYCHAIN_ACCOUNT: &str = "bastion-relay-token";
pub const ACCOUNT_SESSION_KEYCHAIN_ACCOUNT: &str = "bastion-account-session";
const PBKDF2_ITERATIONS: u32 = 100_000;
const ACCOUNT_PBKDF2_ITERATIONS: u32 = 150_000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustedPeer {
    pub pubkey_b64: String,
    pub device_id: String,
    pub device_name: String,
    pub trusted_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PeerIdentityFile {
    /// 9-digit normalized numeric device ID (e.g. "482910374")
    pub device_id: String,
    pub device_name: String,
    pub ed25519_pkcs8_b64: String,
    pub host_enabled: bool,
    pub allow_approval: bool,
    /// PBKDF2-HMAC-SHA256 hash ("pbkdf2_sha256$<iters>$<salt_hex>$<dk_hex>") — never plaintext
    pub access_password_hash: Option<String>,
    /// Optional self-hosted relay endpoint ("host:port", default port 24433)
    pub relay_addr: Option<String>,
    /// Logged-in self-hosted relay account username (normalized lowercase, or "@handle" for GitHub)
    #[serde(default)]
    pub account_username: Option<String>,
    /// Immutable account subject identifier (e.g. "gh:<github_id>" for GitHub accounts)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    /// Public Ed25519 key of the account trust authority (client-derived or TOFU-pinned relay key)
    #[serde(default)]
    pub account_trust_pub_b64: Option<String>,
    /// Ed25519 signature certifying this device belongs to the logged-in account
    #[serde(default)]
    pub account_device_cert_b64: Option<String>,
    /// TOFU-pinned relay server Ed25519 public keys keyed by normalized relay address ("host:port")
    #[serde(default)]
    pub pinned_relays: HashMap<String, String>,
    pub trusted_peers: Vec<TrustedPeer>,
}

impl Default for PeerIdentityFile {
    fn default() -> Self {
        Self {
            device_id: String::new(),
            device_name: default_device_name(),
            ed25519_pkcs8_b64: String::new(),
            host_enabled: false,
            allow_approval: true,
            access_password_hash: None,
            relay_addr: None,
            account_username: None,
            account_id: None,
            account_trust_pub_b64: None,
            account_device_cert_b64: None,
            pinned_relays: HashMap::new(),
            trusted_peers: Vec::new(),
        }
    }
}

pub fn default_device_name() -> String {
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = std::process::Command::new("scutil")
            .args(["--get", "ComputerName"])
            .output()
        {
            if out.status.success() {
                let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !s.is_empty() {
                    return s;
                }
            }
        }
    }
    if let Ok(out) = std::process::Command::new("hostname").output() {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout)
                .trim()
                .trim_end_matches(".local")
                .to_string();
            if !s.is_empty() {
                return s;
            }
        }
    }
    "My Mac".into()
}

pub fn peer_identity_path() -> Result<PathBuf> {
    config_dir()
        .map(|d| d.join("peer_identity.json"))
        .ok_or_else(|| BastionError::InvalidInput("无法定位 Bastion 配置目录".into()))
}

pub fn normalize_device_id(raw: &str) -> String {
    raw.chars().filter(|c| c.is_ascii_digit()).collect()
}

pub fn format_device_id(raw: &str) -> String {
    let digits = normalize_device_id(raw);
    if digits.len() == 9 {
        format!("{} {} {}", &digits[0..3], &digits[3..6], &digits[6..9])
    } else {
        digits
    }
}

fn generate_device_id(rng: &SystemRandom) -> Result<String> {
    let mut buf = [0u8; 8];
    rng.fill(&mut buf)
        .map_err(|_| BastionError::Desktop("生成设备 ID 随机数失败".into()))?;
    let val = u64::from_be_bytes(buf) % 900_000_000 + 100_000_000;
    Ok(format!("{val:09}"))
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    let s = hex.trim();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        let byte = u8::from_str_radix(&s[i..i + 2], 16).ok()?;
        out.push(byte);
    }
    Some(out)
}

pub fn pubkey_fingerprint(pubkey_b64: &str) -> String {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(pubkey_b64.trim())
        .unwrap_or_else(|_| pubkey_b64.as_bytes().to_vec());
    let digest = digest::digest(&SHA256, &bytes);
    hex_encode(&digest.as_ref()[..8])
}

pub fn hash_access_password(plain: &str) -> Result<String> {
    let trimmed = plain.trim();
    if trimmed.is_empty() {
        return Err(BastionError::InvalidInput("访问密码不能为空".into()));
    }
    let rng = SystemRandom::new();
    let mut salt = [0u8; 16];
    rng.fill(&mut salt)
        .map_err(|_| BastionError::Desktop("生成密码盐值失败".into()))?;
    let mut dk = [0u8; 32];
    let iters = NonZeroU32::new(PBKDF2_ITERATIONS).expect("non-zero iterations");
    pbkdf2::derive(PBKDF2_HMAC_SHA256, iters, &salt, trimmed.as_bytes(), &mut dk);
    Ok(format!(
        "pbkdf2_sha256${PBKDF2_ITERATIONS}${}${}",
        hex_encode(&salt),
        hex_encode(&dk)
    ))
}

pub fn verify_access_password(plain: &str, encoded: &str) -> bool {
    let parts: Vec<&str> = encoded.split('$').collect();
    if parts.len() != 4 || parts[0] != "pbkdf2_sha256" {
        return false;
    }
    let Ok(iters_raw) = parts[1].parse::<u32>() else {
        return false;
    };
    let Some(iters) = NonZeroU32::new(iters_raw) else {
        return false;
    };
    let (Some(salt), Some(dk)) = (hex_decode(parts[2]), hex_decode(parts[3])) else {
        return false;
    };
    if salt.len() < 8 || dk.len() != 32 {
        return false;
    }
    pbkdf2::verify(PBKDF2_HMAC_SHA256, iters, &salt, plain.trim().as_bytes(), &dk).is_ok()
}

pub(crate) fn append_lp_bytes(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
}

pub(crate) fn append_lp_str(buf: &mut Vec<u8>, s: &str) {
    append_lp_bytes(buf, s.as_bytes());
}

pub fn verify_ed25519_sig(pubkey_b64: &str, message: &[u8], sig_b64: &str) -> Result<()> {
    let pub_bytes = base64::engine::general_purpose::STANDARD
        .decode(pubkey_b64.trim())
        .map_err(|_| BastionError::AuthFailed("无效的设备公钥格式".into()))?;
    if pub_bytes.len() != 32 {
        return Err(BastionError::AuthFailed("无效的 Ed25519 公钥长度".into()));
    }
    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(sig_b64.trim())
        .map_err(|_| BastionError::AuthFailed("无效的设备签名格式".into()))?;
    UnparsedPublicKey::new(&ED25519, &pub_bytes)
        .verify(message, &sig_bytes)
        .map_err(|_| BastionError::AuthFailed("设备身份签名校验失败".into()))
}

#[derive(Debug, Clone)]
pub struct DerivedAccountCredentials {
    pub username: String,
    /// Domain-separated secret sent (encrypted) to the relay for login/register verification.
    /// Completely independent of `trust_pub_b64`, which the relay never knows the private key for.
    pub auth_secret_hex: String,
    pub trust_pub_b64: String,
    pub device_cert_b64: String,
}

pub fn normalize_account_username(raw: &str) -> Result<String> {
    let norm = raw.trim().to_ascii_lowercase();
    if !(3..=48).contains(&norm.len()) {
        return Err(BastionError::InvalidInput(
            "账号长度需在 3 到 48 个字符之间".into(),
        ));
    }
    if !norm
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@'))
    {
        return Err(BastionError::InvalidInput(
            "账号仅支持字母、数字及 . _ - @ 符号".into(),
        ));
    }
    Ok(norm)
}

fn account_device_cert_payload(username: &str, device_id: &str, device_pubkey_b64: &str) -> String {
    format!(
        "bastion-account-device-v1|{}|{}|{}",
        username.trim().to_ascii_lowercase(),
        normalize_device_id(device_id),
        device_pubkey_b64.trim()
    )
}

/// Derives split client-side credentials from `(username, password)`:
/// 1. `auth_secret_hex`: used strictly to authenticate against the self-hosted relay.
/// 2. Zero-knowledge Ed25519 account trust keypair: transiently signs this device's public key
///    into `device_cert_b64`, exports only the public key `trust_pub_b64`, and discards the seed.
pub fn derive_account_credentials(
    username: &str,
    password: &str,
    device_id: &str,
    device_pubkey_b64: &str,
) -> Result<DerivedAccountCredentials> {
    let norm_user = normalize_account_username(username)?;
    if norm_user.starts_with('@') {
        return Err(BastionError::InvalidInput(
            "以 @ 开头的账号保留给 GitHub 登录使用".into(),
        ));
    }
    if password.len() < 6 {
        return Err(BastionError::InvalidInput("账号密码至少 6 位".into()));
    }
    let iters = NonZeroU32::new(ACCOUNT_PBKDF2_ITERATIONS).expect("non-zero iterations");

    let auth_salt = format!("bastion-account-auth-v1:{norm_user}");
    let mut auth_secret = [0u8; 32];
    pbkdf2::derive(
        PBKDF2_HMAC_SHA256,
        iters,
        auth_salt.as_bytes(),
        password.as_bytes(),
        &mut auth_secret,
    );

    let trust_salt = format!("bastion-account-e2e-trust-v1:{norm_user}");
    let mut trust_seed = [0u8; 32];
    pbkdf2::derive(
        PBKDF2_HMAC_SHA256,
        iters,
        trust_salt.as_bytes(),
        password.as_bytes(),
        &mut trust_seed,
    );
    let trust_kp = Ed25519KeyPair::from_seed_unchecked(&trust_seed)
        .map_err(|_| BastionError::Desktop("派生账号端到端信任密钥失败".into()))?;
    let trust_pub_b64 = base64::engine::general_purpose::STANDARD.encode(trust_kp.public_key().as_ref());
    let cert_msg = account_device_cert_payload(&norm_user, device_id, device_pubkey_b64);
    let cert_sig = trust_kp.sign(cert_msg.as_bytes());
    let device_cert_b64 = base64::engine::general_purpose::STANDARD.encode(cert_sig.as_ref());

    Ok(DerivedAccountCredentials {
        username: norm_user,
        auth_secret_hex: hex_encode(&auth_secret),
        trust_pub_b64,
        device_cert_b64,
    })
}

pub fn verify_account_device_cert(
    trust_pub_b64: &str,
    username: &str,
    device_id: &str,
    device_pubkey_b64: &str,
    cert_b64: &str,
) -> bool {
    let msg = account_device_cert_payload(username, device_id, device_pubkey_b64);
    verify_ed25519_sig(trust_pub_b64, msg.as_bytes(), cert_b64).is_ok()
}

pub(crate) fn sign_account_device_cert(
    keypair: &Ed25519KeyPair,
    subject: &str,
    device_id: &str,
    device_pubkey_b64: &str,
) -> String {
    let msg = account_device_cert_payload(subject, device_id, device_pubkey_b64);
    let sig = keypair.sign(msg.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(sig.as_ref())
}

/// Computes an opaque 16-hex discovery tag from `account_trust_pub_b64` so devices logged into
/// the same account recognize each other on LAN/Tailscale without leaking plaintext usernames.
pub fn compute_account_tag(trust_pub_b64: &str) -> String {
    let mut h = Sha256Context::new(&SHA256);
    h.update(b"bastion-account-tag-v1|");
    h.update(trust_pub_b64.trim().as_bytes());
    let digest = h.finish();
    hex_encode(&digest.as_ref()[..8])
}

/// Computes an opaque 16-hex discovery tag scoped to an immutable `account_id` (e.g. `gh:<id>`),
/// ensuring distinct GitHub users sharing the same relay signing key never collide on LAN.
pub(crate) fn compute_scoped_account_tag(trust_pub_b64: &str, account_id: &str) -> String {
    let mut h = Sha256Context::new(&SHA256);
    h.update(b"bastion-account-tag-v2|");
    h.update(trust_pub_b64.trim().as_bytes());
    h.update(b"|");
    h.update(account_id.trim().to_ascii_lowercase().as_bytes());
    let digest = h.finish();
    hex_encode(&digest.as_ref()[..8])
}

impl PeerIdentityFile {
    pub fn keypair(&self) -> Result<Ed25519KeyPair> {
        let pkcs8 = base64::engine::general_purpose::STANDARD
            .decode(self.ed25519_pkcs8_b64.trim())
            .map_err(|_| BastionError::Desktop("读取本机设备密钥失败".into()))?;
        Ed25519KeyPair::from_pkcs8(&pkcs8)
            .map_err(|_| BastionError::Desktop("解析本机 Ed25519 密钥失败".into()))
    }

    pub fn pubkey_b64(&self) -> Result<String> {
        let kp = self.keypair()?;
        Ok(base64::engine::general_purpose::STANDARD.encode(kp.public_key().as_ref()))
    }

    pub fn fingerprint(&self) -> String {
        self.pubkey_b64()
            .map(|p| pubkey_fingerprint(&p))
            .unwrap_or_default()
    }

    pub fn sign_b64(&self, message: &[u8]) -> Result<String> {
        let kp = self.keypair()?;
        let sig = kp.sign(message);
        Ok(base64::engine::general_purpose::STANDARD.encode(sig.as_ref()))
    }

    pub fn is_trusted_pubkey(&self, pubkey_b64: &str) -> bool {
        self.trusted_peers
            .iter()
            .any(|p| p.pubkey_b64 == pubkey_b64)
    }

    pub fn trust_peer(&mut self, pubkey_b64: String, device_id: String, device_name: String) {
        if let Some(existing) = self
            .trusted_peers
            .iter_mut()
            .find(|p| p.pubkey_b64 == pubkey_b64)
        {
            existing.device_id = device_id;
            existing.device_name = device_name;
            existing.trusted_at = Utc::now();
        } else {
            self.trusted_peers.push(TrustedPeer {
                pubkey_b64,
                device_id,
                device_name,
                trusted_at: Utc::now(),
            });
        }
    }

    pub fn revoke_trusted_peer(&mut self, pubkey_b64: &str) -> bool {
        let before = self.trusted_peers.len();
        self.trusted_peers.retain(|p| p.pubkey_b64 != pubkey_b64);
        self.trusted_peers.len() != before
    }

    pub fn account_subject(&self) -> Option<&str> {
        self.account_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                self.account_username
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
    }

    pub fn account_tag(&self) -> Option<String> {
        let trust_pub = self
            .account_trust_pub_b64
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        if let Some(acct_id) = self
            .account_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(compute_scoped_account_tag(trust_pub, acct_id))
        } else {
            Some(compute_account_tag(trust_pub))
        }
    }

    pub fn is_same_account_peer(
        &self,
        peer_username: Option<&str>,
        peer_device_id: &str,
        peer_pubkey_b64: &str,
        peer_cert_b64: Option<&str>,
    ) -> bool {
        let (Some(my_subject), Some(my_trust_pub), Some(p_subject), Some(p_cert)) = (
            self.account_subject(),
            self.account_trust_pub_b64.as_deref(),
            peer_username,
            peer_cert_b64,
        ) else {
            return false;
        };
        if !my_subject.eq_ignore_ascii_case(p_subject.trim()) {
            return false;
        }
        verify_account_device_cert(
            my_trust_pub,
            my_subject,
            peer_device_id,
            peer_pubkey_b64,
            p_cert,
        )
    }

    pub fn clear_account(&mut self) {
        self.account_username = None;
        self.account_id = None;
        self.account_trust_pub_b64 = None;
        self.account_device_cert_b64 = None;
    }

    /// TOFU-verifies or pins a relay server's persistent Ed25519 public key.
    /// Returns `Ok(true)` if newly pinned, `Ok(false)` if already matching, or `Err(AuthFailed)` on MITM mismatch.
    pub fn verify_or_pin_relay_pubkey(
        &mut self,
        relay_addr: &str,
        relay_pubkey_b64: &str,
    ) -> Result<bool> {
        let key = normalize_relay_addr(relay_addr)
            .unwrap_or_else(|| relay_addr.trim().to_ascii_lowercase());
        if key.is_empty() {
            return Err(BastionError::InvalidInput("无效的中继服务器地址".into()));
        }
        let pub_trimmed = relay_pubkey_b64.trim();
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(pub_trimmed)
            .map_err(|_| BastionError::AuthFailed("无效的中继服务器公钥格式".into()))?;
        if decoded.len() != 32 {
            return Err(BastionError::AuthFailed("无效的中继服务器 Ed25519 公钥长度".into()));
        }
        if let Some(expected) = self.pinned_relays.get(&key) {
            if expected == pub_trimmed {
                return Ok(false);
            }
            return Err(BastionError::AuthFailed(format!(
                "中继服务器身份公钥不匹配，疑似中间人攻击 ({key} · 预期 {}，实际 {})",
                pubkey_fingerprint(expected),
                pubkey_fingerprint(pub_trimmed)
            )));
        }
        self.pinned_relays.insert(key, pub_trimmed.to_string());
        Ok(true)
    }
}

pub(crate) fn backup_corrupt_file(path: &Path, raw_bytes: &[u8]) -> Result<PathBuf> {
    let parent = path
        .parent()
        .ok_or_else(|| BastionError::InvalidInput("无法定位损坏文件所在目录".into()))?;
    let base_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file.json");
    let prefix = format!("{base_name}.corrupt.");

    // Avoid creating duplicate backups if the exact same corrupt bytes are already backed up
    if let Ok(entries) = fs::read_dir(parent) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name.to_string_lossy().starts_with(&prefix) {
                if let Ok(existing) = fs::read(entry.path()) {
                    if existing == raw_bytes {
                        return Ok(entry.path());
                    }
                }
            }
        }
    }

    let ts = Utc::now().timestamp_millis();
    let backup = parent.join(format!("{prefix}{ts}"));
    write_private_atomic(&backup, raw_bytes)?;
    Ok(backup)
}

fn load_or_create_identity_at_unlocked(path: &Path) -> Result<PeerIdentityFile> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(BastionError::SafetyBlocked(format!(
                    "拒绝读取符号链接设备身份文件: {}",
                    path.display()
                )));
            }
            if !meta.is_file() {
                return Err(BastionError::SafetyBlocked(format!(
                    "设备身份路径不是普通文件: {}",
                    path.display()
                )));
            }
            let raw_bytes = fs::read(path)?;
            let parsed_res = std::str::from_utf8(&raw_bytes)
                .ok()
                .and_then(|s| serde_json::from_str::<PeerIdentityFile>(s).ok());
            let mut parsed = match parsed_res {
                Some(p) => p,
                None => {
                    let backup = backup_corrupt_file(path, &raw_bytes)?;
                    return Err(BastionError::Desktop(format!(
                        "设备身份文件已损坏，已备份至 {}（拒绝自动覆盖）",
                        backup.display()
                    )));
                }
            };

            let mut dirty = false;
            let norm_id = normalize_device_id(&parsed.device_id);
            if norm_id.len() != 9 {
                let rng = SystemRandom::new();
                parsed.device_id = generate_device_id(&rng)?;
                dirty = true;
            } else if norm_id != parsed.device_id {
                parsed.device_id = norm_id;
                dirty = true;
            }
            if parsed.device_name.trim().is_empty() {
                parsed.device_name = default_device_name();
                dirty = true;
            }
            if parsed.ed25519_pkcs8_b64.trim().is_empty() {
                let rng = SystemRandom::new();
                let doc = Ed25519KeyPair::generate_pkcs8(&rng)
                    .map_err(|_| BastionError::Desktop("生成设备密钥失败".into()))?;
                parsed.ed25519_pkcs8_b64 =
                    base64::engine::general_purpose::STANDARD.encode(doc.as_ref());
                dirty = true;
            } else if parsed.keypair().is_err() {
                let backup = backup_corrupt_file(path, &raw_bytes)?;
                return Err(BastionError::Desktop(format!(
                    "设备身份密钥已损坏，已备份至 {}（拒绝自动覆盖）",
                    backup.display()
                )));
            }
            if dirty {
                save_identity_at_unlocked(path, &parsed)?;
            }
            Ok(parsed)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let rng = SystemRandom::new();
            let doc = Ed25519KeyPair::generate_pkcs8(&rng)
                .map_err(|_| BastionError::Desktop("生成设备密钥失败".into()))?;
            let id = PeerIdentityFile {
                device_id: generate_device_id(&rng)?,
                device_name: default_device_name(),
                ed25519_pkcs8_b64: base64::engine::general_purpose::STANDARD.encode(doc.as_ref()),
                host_enabled: false,
                allow_approval: true,
                access_password_hash: None,
                relay_addr: None,
                account_username: None,
                account_id: None,
                account_trust_pub_b64: None,
                account_device_cert_b64: None,
                pinned_relays: HashMap::new(),
                trusted_peers: Vec::new(),
            };
            save_identity_at_unlocked(path, &id)?;
            Ok(id)
        }
        Err(e) => Err(BastionError::Io(e)),
    }
}

fn save_identity_at_unlocked(path: &Path, identity: &PeerIdentityFile) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(identity)?;
    write_private_atomic(path, &bytes)
}

pub fn load_or_create_identity_at(path: &Path) -> Result<PeerIdentityFile> {
    let _guard = IDENTITY_FILE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    load_or_create_identity_at_unlocked(path)
}

pub fn save_identity_at(path: &Path, identity: &PeerIdentityFile) -> Result<()> {
    let _guard = IDENTITY_FILE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    save_identity_at_unlocked(path, identity)
}

pub(crate) fn verify_or_pin_relay_pubkey_at(
    path: &Path,
    relay_addr: &str,
    relay_pubkey_b64: &str,
) -> Result<()> {
    let _guard = IDENTITY_FILE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut id = load_or_create_identity_at_unlocked(path)?;
    if id.verify_or_pin_relay_pubkey(relay_addr, relay_pubkey_b64)? {
        save_identity_at_unlocked(path, &id)?;
    }
    Ok(())
}

pub(crate) fn verify_or_pin_relay_pubkey(relay_addr: &str, relay_pubkey_b64: &str) -> Result<()> {
    let path = peer_identity_path()?;
    verify_or_pin_relay_pubkey_at(&path, relay_addr, relay_pubkey_b64)
}

#[cfg(feature = "desktop")]
pub(crate) fn save_identity_preserving_pins(identity: &mut PeerIdentityFile) -> Result<()> {
    let path = peer_identity_path()?;
    let _guard = IDENTITY_FILE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Ok(disk) = load_or_create_identity_at_unlocked(&path) {
        for (addr, pubkey) in disk.pinned_relays {
            identity.pinned_relays.entry(addr).or_insert(pubkey);
        }
    }
    save_identity_at_unlocked(&path, identity)
}

pub fn load_or_create_identity() -> Result<PeerIdentityFile> {
    let path = peer_identity_path()?;
    load_or_create_identity_at(&path)
}

pub fn save_identity(identity: &PeerIdentityFile) -> Result<()> {
    let path = peer_identity_path()?;
    save_identity_at(&path, identity)
}

pub fn normalize_relay_addr(raw: &str) -> Option<String> {
    let cleaned = raw
        .trim()
        .trim_start_matches("bastion://")
        .trim_start_matches("tcp://")
        .trim_end_matches('/');
    if cleaned.is_empty() {
        return None;
    }
    if let Ok(sock) = cleaned.parse::<SocketAddr>() {
        return Some(sock.to_string());
    }
    if let Ok(ip) = cleaned.parse::<IpAddr>() {
        return Some(match ip {
            IpAddr::V4(v4) => format!("{v4}:24433"),
            IpAddr::V6(v6) => format!("[{v6}]:24433"),
        });
    }
    if let Some(rest) = cleaned.strip_prefix('[') {
        if let Some(inner) = rest.strip_suffix(']') {
            if let Ok(v6) = inner.parse::<std::net::Ipv6Addr>() {
                return Some(format!("[{v6}]:24433"));
            }
        }
        return Some(cleaned.to_ascii_lowercase());
    }
    if let Some((host, port_str)) = cleaned.rsplit_once(':') {
        if !host.is_empty() && !host.contains(':') && port_str.parse::<u16>().is_ok() {
            return Some(format!("{}:{port_str}", host.to_ascii_lowercase()));
        }
    }
    Some(format!("{}:24433", cleaned.to_ascii_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_persists_signs_and_verifies_password_hash() {
        let dir = std::env::temp_dir().join(format!("bastion-peer-id-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("peer_identity.json");

        let mut id = load_or_create_identity_at(&path).unwrap();
        assert_eq!(id.device_id.len(), 9);
        assert_eq!(format_device_id(&id.device_id).len(), 11);

        let pubkey = id.pubkey_b64().unwrap();
        let sig = id.sign_b64(b"bastion-test-msg").unwrap();
        verify_ed25519_sig(&pubkey, b"bastion-test-msg", &sig).unwrap();
        assert!(verify_ed25519_sig(&pubkey, b"tampered", &sig).is_err());

        let hash = hash_access_password("my-secret-888").unwrap();
        assert!(!hash.contains("my-secret-888"));
        assert!(verify_access_password("my-secret-888", &hash));
        assert!(!verify_access_password("wrong-pass", &hash));

        id.access_password_hash = Some(hash);
        id.trust_peer("peer-pub-1".into(), "123456789".into(), "Studio".into());
        save_identity_at(&path, &id).unwrap();

        let reloaded = load_or_create_identity_at(&path).unwrap();
        assert_eq!(reloaded.device_id, id.device_id);
        assert_eq!(reloaded.pubkey_b64().unwrap(), pubkey);
        assert!(reloaded.is_trusted_pubkey("peer-pub-1"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_peer_identity_fails_closed_with_backup_and_refuses_symlinks() {
        let dir = std::env::temp_dir().join(format!("bastion-peer-corrupt-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("peer_identity.json");
        fs::write(&path, "{not-valid-json").unwrap();

        let err = load_or_create_identity_at(&path).unwrap_err();
        assert!(err.to_string().contains("损坏") || err.to_string().contains("corrupt"));
        // Original corrupt file must NOT be silently overwritten
        assert_eq!(fs::read_to_string(&path).unwrap(), "{not-valid-json");

        // A .corrupt.<ts> backup must exist with identical contents
        let backups: Vec<PathBuf> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n.starts_with("peer_identity.json.corrupt."))
            })
            .collect();
        assert_eq!(backups.len(), 1);
        assert_eq!(fs::read_to_string(&backups[0]).unwrap(), "{not-valid-json");

        #[cfg(unix)]
        {
            let target = dir.join("real.json");
            fs::write(&target, "{}").unwrap();
            let link = dir.join("link_identity.json");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(matches!(
                load_or_create_identity_at(&link),
                Err(BastionError::SafetyBlocked(_))
            ));
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pins_relay_pubkey_tofu_rejects_mitm_and_handles_ipv6_addrs() {
        let dir = std::env::temp_dir().join(format!("bastion-peer-pin-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("peer_identity.json");

        let rng = SystemRandom::new();
        let kp1 = Ed25519KeyPair::from_pkcs8(
            Ed25519KeyPair::generate_pkcs8(&rng).unwrap().as_ref(),
        )
        .unwrap();
        let kp2 = Ed25519KeyPair::from_pkcs8(
            Ed25519KeyPair::generate_pkcs8(&rng).unwrap().as_ref(),
        )
        .unwrap();
        let pub1 = base64::engine::general_purpose::STANDARD.encode(kp1.public_key().as_ref());
        let pub2 = base64::engine::general_purpose::STANDARD.encode(kp2.public_key().as_ref());

        verify_or_pin_relay_pubkey_at(&path, "Relay.Example.COM", &pub1).unwrap();
        // Normalized with default port matches same entry
        verify_or_pin_relay_pubkey_at(&path, "relay.example.com:24433", &pub1).unwrap();
        // Different pubkey on same relay address is hard-rejected as MITM
        let mitm_err = verify_or_pin_relay_pubkey_at(&path, "relay.example.com:24433", &pub2)
            .unwrap_err();
        assert!(matches!(mitm_err, BastionError::AuthFailed(_)));

        // IPv6 address normalization
        assert_eq!(normalize_relay_addr("::1").as_deref(), Some("[::1]:24433"));
        assert_eq!(normalize_relay_addr("[::1]").as_deref(), Some("[::1]:24433"));
        assert_eq!(
            normalize_relay_addr("[2001:db8::1]:25000").as_deref(),
            Some("[2001:db8::1]:25000")
        );
        assert_eq!(
            normalize_relay_addr("relay.example.com").as_deref(),
            Some("relay.example.com:24433")
        );

        // Distinct GitHub account IDs sharing same relay trust pubkey produce distinct account tags
        let mut u1 = load_or_create_identity_at(&path).unwrap();
        u1.account_username = Some("@alice".into());
        u1.account_id = Some("gh:1001".into());
        u1.account_trust_pub_b64 = Some(pub1.clone());

        let mut u2 = u1.clone();
        u2.account_username = Some("@bob".into());
        u2.account_id = Some("gh:2002".into());
        assert_ne!(u1.account_tag(), u2.account_tag());

        let _ = fs::remove_dir_all(&dir);
    }
}
