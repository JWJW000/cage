use crate::vault::ensure_private_dir;
use crate::{BastionError, Result};
use russh::keys::{known_hosts, HashAlg, PublicKey};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

static KNOWN_HOSTS_WRITE_LOCK: Mutex<()> = Mutex::new(());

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

fn ensure_known_hosts_not_symlink(known_hosts_file: &Path) -> Result<bool> {
    if let Some(parent) = known_hosts_file.parent().filter(|p| !p.as_os_str().is_empty()) {
        if let Ok(pmeta) = fs::symlink_metadata(parent) {
            if pmeta.file_type().is_symlink() {
                return Err(BastionError::SafetyBlocked(format!(
                    "拒绝访问符号链接目录: {}",
                    parent.display()
                )));
            }
        }
    }
    match fs::symlink_metadata(known_hosts_file) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(BastionError::SafetyBlocked(format!(
                    "拒绝访问符号链接 known_hosts: {}",
                    known_hosts_file.display()
                )));
            }
            if !meta.is_file() {
                return Err(BastionError::SafetyBlocked(format!(
                    "known_hosts 路径不是普通文件: {}",
                    known_hosts_file.display()
                )));
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(BastionError::Io(e)),
    }
}

/// Verifies a server host key against `known_hosts_file`, failing closed (`Err`) on
/// symlink paths, non-regular files, or IO/parse/`@revoked` errors instead of downgrading
/// to `Unknown`.
pub fn verify_host_key_at(
    known_hosts_file: &Path,
    host: &str,
    port: u16,
    server_key: &PublicKey,
) -> Result<HostKeyCheckResult> {
    let key_type = server_key.algorithm().to_string();
    let actual_fp = fingerprint_sha256(server_key);

    if !ensure_known_hosts_not_symlink(known_hosts_file)? {
        return Ok(HostKeyCheckResult::Unknown {
            key_type,
            fingerprint: actual_fp,
        });
    }

    match known_hosts::check_known_hosts_path(host, port, server_key, known_hosts_file) {
        Ok(true) => Ok(HostKeyCheckResult::Verified {
            key_type,
            fingerprint: actual_fp,
        }),
        Ok(false) => Ok(HostKeyCheckResult::Unknown {
            key_type,
            fingerprint: actual_fp,
        }),
        Err(russh::keys::Error::KeyChanged { .. }) => {
            let expected_fp = known_hosts::known_host_keys_path(host, port, known_hosts_file)
                .ok()
                .and_then(|keys| {
                    keys.into_iter()
                        .find(|(_, k)| k.algorithm() == server_key.algorithm())
                        .map(|(_, k)| fingerprint_sha256(&k))
                })
                .unwrap_or_else(|| "(known_hosts 中存在冲突指纹)".into());
            Ok(HostKeyCheckResult::Mismatch {
                key_type,
                expected_fingerprint: expected_fp,
                actual_fingerprint: actual_fp,
            })
        }
        Err(err) => Err(BastionError::Ssh(format!(
            "校验 known_hosts 失败 ({}): {err}",
            known_hosts_file.display()
        ))),
    }
}

pub fn trust_host_key_at(
    known_hosts_file: &Path,
    host: &str,
    port: u16,
    server_key: &PublicKey,
) -> Result<()> {
    let _guard = KNOWN_HOSTS_WRITE_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _ = ensure_known_hosts_not_symlink(known_hosts_file)?;
    if let Some(parent) = known_hosts_file.parent().filter(|p| !p.as_os_str().is_empty()) {
        ensure_private_dir(parent)?;
    }
    known_hosts::learn_known_hosts_path(host, port, server_key, known_hosts_file)
        .map_err(|e| BastionError::Ssh(format!("写入 known_hosts 失败: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(known_hosts_file, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::{Algorithm, PrivateKey};

    #[test]
    fn fails_closed_on_corrupt_known_hosts_and_refuses_symlinks() {
        let dir = std::env::temp_dir().join(format!("bastion-kh-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let pubkey = key.public_key();

        // 1. Corrupt / malformed known_hosts must fail closed (Err), never Unknown.
        let corrupt = dir.join("known_hosts_corrupt");
        fs::write(&corrupt, "127.0.0.1 ssh-ed25519 NOT_VALID_BASE64!!!\n").unwrap();
        let res = verify_host_key_at(&corrupt, "127.0.0.1", 22, pubkey);
        assert!(res.is_err(), "corrupt known_hosts must fail closed, got {res:?}");

        // 2. Symlink known_hosts must be rejected by both verify and trust.
        #[cfg(unix)]
        {
            let target = dir.join("real_kh");
            fs::write(&target, "").unwrap();
            let sym = dir.join("sym_kh");
            std::os::unix::fs::symlink(&target, &sym).unwrap();
            assert!(matches!(
                verify_host_key_at(&sym, "127.0.0.1", 22, pubkey),
                Err(BastionError::SafetyBlocked(_))
            ));
            assert!(matches!(
                trust_host_key_at(&sym, "127.0.0.1", 22, pubkey),
                Err(BastionError::SafetyBlocked(_))
            ));
        }

        // 3. Normal TOFU save sets 0600 and verifies cleanly.
        let kh = dir.join("known_hosts");
        assert!(matches!(
            verify_host_key_at(&kh, "127.0.0.1", 2222, pubkey).unwrap(),
            HostKeyCheckResult::Unknown { .. }
        ));
        trust_host_key_at(&kh, "127.0.0.1", 2222, pubkey).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&kh).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert!(matches!(
            verify_host_key_at(&kh, "127.0.0.1", 2222, pubkey).unwrap(),
            HostKeyCheckResult::Verified { .. }
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
