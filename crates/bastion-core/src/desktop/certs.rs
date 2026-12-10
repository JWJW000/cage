use crate::known_hosts::HostKeyCheckResult;
use crate::vault::{config_dir, write_private_atomic};
use crate::Result;
use base64::Engine as _;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub fn default_known_rdp_certs_path() -> Option<PathBuf> {
    config_dir().map(|d| d.join("known_rdp_certs.json"))
}

pub fn cert_fingerprint_sha256(cert_der: &[u8]) -> String {
    let digest = Sha256::digest(cert_der);
    let b64 = base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest);
    format!("SHA256:{b64}")
}

fn host_port_key(host: &str, port: u16) -> String {
    format!("{}:{port}", host.trim().to_ascii_lowercase())
}

fn load_cert_map(path: &Path) -> BTreeMap<String, String> {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return BTreeMap::new();
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return BTreeMap::new();
    }
    let Ok(raw) = fs::read_to_string(path) else {
        return BTreeMap::new();
    };
    serde_json::from_str::<BTreeMap<String, String>>(&raw).unwrap_or_default()
}

pub fn verify_rdp_cert_at(
    certs_file: &Path,
    host: &str,
    port: u16,
    cert_der: &[u8],
) -> HostKeyCheckResult {
    let actual_fp = cert_fingerprint_sha256(cert_der);
    let key_type = "TLS-X509".to_string();
    let map = load_cert_map(certs_file);
    let key = host_port_key(host, port);

    match map.get(&key) {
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
    }
}

pub fn trust_rdp_cert_at(certs_file: &Path, host: &str, port: u16, cert_der: &[u8]) -> Result<()> {
    let mut map = load_cert_map(certs_file);
    map.insert(host_port_key(host, port), cert_fingerprint_sha256(cert_der));
    let json = serde_json::to_vec_pretty(&map)?;
    write_private_atomic(certs_file, &json)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tofu_verify_trust_and_detect_mismatch_for_rdp_certs() {
        let dir = std::env::temp_dir().join(format!(
            "bastion-rdp-certs-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let path = dir.join("known_rdp_certs.json");
        let cert_a = b"mock-x509-der-certificate-a";
        let cert_b = b"mock-x509-der-certificate-b";

        assert!(matches!(
            verify_rdp_cert_at(&path, "win.local", 3389, cert_a),
            HostKeyCheckResult::Unknown { .. }
        ));

        trust_rdp_cert_at(&path, "win.local", 3389, cert_a).unwrap();

        assert!(matches!(
            verify_rdp_cert_at(&path, "WIN.LOCAL", 3389, cert_a),
            HostKeyCheckResult::Verified { .. }
        ));

        assert!(matches!(
            verify_rdp_cert_at(&path, "win.local", 3389, cert_b),
            HostKeyCheckResult::Mismatch { .. }
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
