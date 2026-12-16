use crate::known_hosts::HostKeyCheckResult;
use crate::vault::{config_dir, write_private_atomic};
use crate::{BastionError, Result};
use base64::Engine as _;
use ring::digest::{digest, SHA256};
use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

static CERT_STORE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn cert_store_lock() -> &'static Mutex<()> {
    CERT_STORE_LOCK.get_or_init(|| Mutex::new(()))
}

pub fn default_known_rdp_certs_path() -> Option<PathBuf> {
    config_dir().map(|d| d.join("known_rdp_certs.json"))
}

pub fn cert_fingerprint_sha256(cert_der: &[u8]) -> String {
    let digest = digest(&SHA256, cert_der);
    let b64 = base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest.as_ref());
    format!("SHA256:{b64}")
}

fn scoped_host_port_key(scope: Option<&str>, host: &str, port: u16) -> String {
    let norm_host = host.trim().to_ascii_lowercase();
    match scope.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => format!("{}|{norm_host}:{port}", s.to_ascii_lowercase()),
        None => format!("{norm_host}:{port}"),
    }
}

fn load_cert_map(path: &Path) -> Result<BTreeMap<String, String>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(BastionError::Io(e)),
    };
    if meta.file_type().is_symlink() {
        return Err(BastionError::SafetyBlocked(format!(
            "拒绝读取符号链接 RDP 证书库: {}",
            path.display()
        )));
    }
    if !meta.is_file() {
        return Err(BastionError::SafetyBlocked(format!(
            "已知 RDP 证书库路径不是常规文件: {}",
            path.display()
        )));
    }
    let raw = fs::read_to_string(path)?;
    serde_json::from_str::<BTreeMap<String, String>>(&raw).map_err(|e| {
        BastionError::SafetyBlocked(format!(
            "已知 RDP 证书库 JSON 已损坏，已拒绝连接 ({}): {e}",
            path.display()
        ))
    })
}

pub fn verify_rdp_cert_at_scoped(
    certs_file: &Path,
    scope: Option<&str>,
    host: &str,
    port: u16,
    cert_der: &[u8],
) -> Result<HostKeyCheckResult> {
    let _guard = cert_store_lock()
        .lock()
        .map_err(|_| BastionError::Desktop("获取 RDP 证书库锁失败".into()))?;
    let actual_fp = cert_fingerprint_sha256(cert_der);
    let key_type = "TLS-X509".to_string();
    let map = load_cert_map(certs_file)?;
    let key = scoped_host_port_key(scope, host, port);

    Ok(match map.get(&key) {
        Some(expected) if expected == &actual_fp => HostKeyCheckResult::Verified {
            key_type,
            fingerprint: actual_fp,
        },
        Some(expected) => HostKeyCheckResult::Mismatch {
            key_type,
            expected_fingerprint: expected.clone(),
            actual_fingerprint: actual_fp,
        },
        None => HostKeyCheckResult::Unknown {
            key_type,
            fingerprint: actual_fp,
        },
    })
}

pub fn verify_rdp_cert_at(
    certs_file: &Path,
    host: &str,
    port: u16,
    cert_der: &[u8],
) -> Result<HostKeyCheckResult> {
    verify_rdp_cert_at_scoped(certs_file, None, host, port, cert_der)
}

pub fn trust_rdp_cert_at_scoped(
    certs_file: &Path,
    scope: Option<&str>,
    host: &str,
    port: u16,
    cert_der: &[u8],
) -> Result<()> {
    let _guard = cert_store_lock()
        .lock()
        .map_err(|_| BastionError::Desktop("获取 RDP 证书库锁失败".into()))?;
    let mut map = load_cert_map(certs_file)?;
    map.insert(
        scoped_host_port_key(scope, host, port),
        cert_fingerprint_sha256(cert_der),
    );
    let json = serde_json::to_vec_pretty(&map)?;
    write_private_atomic(certs_file, &json)
}

pub fn trust_rdp_cert_at(certs_file: &Path, host: &str, port: u16, cert_der: &[u8]) -> Result<()> {
    trust_rdp_cert_at_scoped(certs_file, None, host, port, cert_der)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_cert_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bastion-rdp-certs-{label}-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn tofu_verify_trust_and_detect_mismatch_for_rdp_certs() {
        let dir = temp_cert_dir("tofu");
        let path = dir.join("known_rdp_certs.json");
        let cert_a = b"mock-x509-der-certificate-a";
        let cert_b = b"mock-x509-der-certificate-b";

        assert!(matches!(
            verify_rdp_cert_at(&path, "win.local", 3389, cert_a).unwrap(),
            HostKeyCheckResult::Unknown { .. }
        ));

        trust_rdp_cert_at(&path, "win.local", 3389, cert_a).unwrap();

        assert!(matches!(
            verify_rdp_cert_at(&path, "WIN.LOCAL", 3389, cert_a).unwrap(),
            HostKeyCheckResult::Verified { .. }
        ));

        assert!(matches!(
            verify_rdp_cert_at(&path, "win.local", 3389, cert_b).unwrap(),
            HostKeyCheckResult::Mismatch { .. }
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tunnel_scoped_keys_isolate_loopback_hosts() {
        let dir = temp_cert_dir("scoped");
        let path = dir.join("known_rdp_certs.json");
        let cert_a = b"host-a-x509-der-cert";
        let cert_b = b"host-b-x509-der-cert";

        trust_rdp_cert_at_scoped(&path, Some("jump:bastion-a"), "127.0.0.1", 3389, cert_a).unwrap();
        trust_rdp_cert_at_scoped(&path, Some("jump:bastion-b"), "127.0.0.1", 3389, cert_b).unwrap();

        assert!(matches!(
            verify_rdp_cert_at_scoped(&path, Some("jump:bastion-a"), "127.0.0.1", 3389, cert_a)
                .unwrap(),
            HostKeyCheckResult::Verified { .. }
        ));
        assert!(matches!(
            verify_rdp_cert_at_scoped(&path, Some("jump:bastion-b"), "127.0.0.1", 3389, cert_b)
                .unwrap(),
            HostKeyCheckResult::Verified { .. }
        ));
        // Swapped cert under bastion-a must still be flagged as Mismatch
        assert!(matches!(
            verify_rdp_cert_at_scoped(&path, Some("jump:bastion-a"), "127.0.0.1", 3389, cert_b)
                .unwrap(),
            HostKeyCheckResult::Mismatch { .. }
        ));
        // Unscoped 127.0.0.1:3389 remains distinct
        assert!(matches!(
            verify_rdp_cert_at(&path, "127.0.0.1", 3389, cert_a).unwrap(),
            HostKeyCheckResult::Unknown { .. }
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fails_closed_on_symlink_and_corrupt_json() {
        let dir = temp_cert_dir("fail-closed");
        let real_file = dir.join("real.json");
        let cert_a = b"cert-a";
        trust_rdp_cert_at(&real_file, "win.local", 3389, cert_a).unwrap();

        // Corrupt JSON must fail closed (never downgrade to Unknown or silently wipe)
        let corrupt = dir.join("corrupt.json");
        fs::write(&corrupt, b"{not-valid-json").unwrap();
        assert!(verify_rdp_cert_at(&corrupt, "win.local", 3389, cert_a).is_err());
        assert!(trust_rdp_cert_at(&corrupt, "win.local", 3389, cert_a).is_err());

        // Symlink must be refused on BOTH read (verify) and write (trust)
        #[cfg(unix)]
        {
            let link = dir.join("link.json");
            std::os::unix::fs::symlink(&real_file, &link).unwrap();
            assert!(matches!(
                verify_rdp_cert_at(&link, "win.local", 3389, cert_a),
                Err(BastionError::SafetyBlocked(_))
            ));
            assert!(matches!(
                trust_rdp_cert_at(&link, "win.local", 3389, cert_a),
                Err(BastionError::SafetyBlocked(_))
            ));
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
