use crate::vault::ensure_private_dir;
use crate::{BastionError, Result};
use russh::keys::{known_hosts, HashAlg, PublicKey};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostKeyCheckResult {
    Verified {
        key_type: String,
        fingerprint: String,
    },
    Unknown {
        key_type: String,
        fingerprint: String,
    },
    Mismatch {
        key_type: String,
        expected_fingerprint: String,
        actual_fingerprint: String,
    },
}

pub fn default_known_hosts_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".ssh").join("known_hosts"))
}

pub fn fingerprint_sha256(key: &PublicKey) -> String {
    key.fingerprint(HashAlg::Sha256).to_string()
}

pub fn verify_host_key_at(
    known_hosts_file: &Path,
    host: &str,
    port: u16,
    server_key: &PublicKey,
) -> HostKeyCheckResult {
    let key_type = server_key.algorithm().to_string();
    let actual_fp = fingerprint_sha256(server_key);

    if !known_hosts_file.is_file() {
        return HostKeyCheckResult::Unknown {
            key_type,
            fingerprint: actual_fp,
        };
    }

    match known_hosts::check_known_hosts_path(host, port, server_key, known_hosts_file) {
        Ok(true) => HostKeyCheckResult::Verified {
            key_type,
            fingerprint: actual_fp,
        },
        Ok(false) => HostKeyCheckResult::Unknown {
            key_type,
            fingerprint: actual_fp,
        },
        Err(russh::keys::Error::KeyChanged { .. }) => {
            let expected_fp = known_hosts::known_host_keys_path(host, port, known_hosts_file)
                .ok()
                .and_then(|keys| {
                    keys.into_iter()
                        .find(|(_, k)| k.algorithm() == server_key.algorithm())
                        .map(|(_, k)| fingerprint_sha256(&k))
                })
                .unwrap_or_else(|| "(known_hosts 中存在冲突指纹)".into());
            HostKeyCheckResult::Mismatch {
                key_type,
                expected_fingerprint: expected_fp,
                actual_fingerprint: actual_fp,
            }
        }
        Err(_) => HostKeyCheckResult::Unknown {
            key_type,
            fingerprint: actual_fp,
        },
    }
}

pub fn trust_host_key_at(
    known_hosts_file: &Path,
    host: &str,
    port: u16,
    server_key: &PublicKey,
) -> Result<()> {
    if let Some(parent) = known_hosts_file.parent() {
        ensure_private_dir(parent)?;
    }
    known_hosts::learn_known_hosts_path(host, port, server_key, known_hosts_file)
        .map_err(|e| BastionError::Ssh(format!("写入 known_hosts 失败: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(known_hosts_file, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}
