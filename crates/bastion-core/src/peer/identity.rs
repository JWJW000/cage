use crate::vault::{config_dir, write_private_atomic};
use crate::{BastionError, Result};
use base64::Engine as _;
use chrono::{DateTime, Utc};
use ring::pbkdf2::{self, PBKDF2_HMAC_SHA256};
use ring::rand::{SecureRandom as _, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair as _, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::fs;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

pub const RELAY_TOKEN_KEYCHAIN_ACCOUNT: &str = "bastion-relay-token";
const PBKDF2_ITERATIONS: u32 = 100_000;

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
    /// Optional self-hosted relay endpoint ("host:port", default port 21116)
    pub relay_addr: Option<String>,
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
    let digest = Sha256::digest(&bytes);
    hex_encode(&digest[..8])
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

pub fn verify_ed25519_sig(pubkey_b64: &str, message: &[u8], sig_b64: &str) -> Result<()> {
    let pub_bytes = base64::engine::general_purpose::STANDARD
        .decode(pubkey_b64.trim())
        .map_err(|_| BastionError::AuthFailed("无效的设备公钥格式".into()))?;
    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(sig_b64.trim())
        .map_err(|_| BastionError::AuthFailed("无效的设备签名格式".into()))?;
    UnparsedPublicKey::new(&ED25519, &pub_bytes)
        .verify(message, &sig_bytes)
        .map_err(|_| BastionError::AuthFailed("设备身份签名校验失败".into()))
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
}

pub fn load_or_create_identity_at(path: &Path) -> Result<PeerIdentityFile> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(BastionError::SafetyBlocked(format!(
                "拒绝读取符号链接设备身份文件: {}",
                path.display()
            )));
        }
    }

    if path.is_file() {
        if let Ok(raw) = fs::read_to_string(path) {
            if let Ok(mut parsed) = serde_json::from_str::<PeerIdentityFile>(&raw) {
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
                if parsed.keypair().is_err() {
                    let rng = SystemRandom::new();
                    let doc = Ed25519KeyPair::generate_pkcs8(&rng)
                        .map_err(|_| BastionError::Desktop("生成设备密钥失败".into()))?;
                    parsed.ed25519_pkcs8_b64 =
                        base64::engine::general_purpose::STANDARD.encode(doc.as_ref());
                    dirty = true;
                }
                if dirty {
                    save_identity_at(path, &parsed)?;
                }
                return Ok(parsed);
            }
        }
    }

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
        trusted_peers: Vec::new(),
    };
    save_identity_at(path, &id)?;
    Ok(id)
}

pub fn save_identity_at(path: &Path, identity: &PeerIdentityFile) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(identity)?;
    write_private_atomic(path, &bytes)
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
    if cleaned.contains(':') {
        Some(cleaned.to_string())
    } else {
        Some(format!("{cleaned}:24433"))
    }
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
}
