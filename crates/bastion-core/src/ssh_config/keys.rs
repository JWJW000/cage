use super::LocalSshKeyInfo;
use crate::{BastionError, Result};
use std::collections::HashSet;
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};

const MAX_PRIVATE_KEY_BYTES: u64 = 256 * 1024;
const MAX_FIRST_LINE_BYTES: u64 = 512;

pub(super) fn read_first_line_fast(path: &Path) -> Option<String> {
    let file = fs::File::open(path).ok()?;
    let mut reader = BufReader::new(file.take(MAX_FIRST_LINE_BYTES));
    let mut line = String::new();
    let n = reader.read_line(&mut line).ok()?;
    if n == 0 {
        None
    } else {
        Some(line.trim().to_string())
    }
}

pub fn bastion_keys_dir() -> Result<PathBuf> {
    crate::vault::config_dir()
        .map(|d| d.join("keys"))
        .ok_or_else(|| BastionError::InvalidInput("无法解析用户配置目录".into()))
}

fn infer_key_type_from_header(name: &str, first_line: &str) -> String {
    if first_line.contains("BEGIN RSA PRIVATE KEY") || name.contains("rsa") {
        "ssh-rsa".into()
    } else if first_line.contains("BEGIN EC PRIVATE KEY") || name.contains("ecdsa") {
        "ecdsa".into()
    } else if name.contains("ed25519") {
        "ssh-ed25519".into()
    } else if first_line.contains("BEGIN OPENSSH PRIVATE KEY") {
        "openssh-key".into()
    } else {
        "private-key".into()
    }
}

fn inspect_private_key_file(path: &Path, managed: bool) -> Option<LocalSshKeyInfo> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_PRIVATE_KEY_BYTES {
        return None;
    }
    let name = path.file_name()?.to_str()?;
    if name.ends_with(".pub")
        || matches!(
            name,
            "config" | "known_hosts" | "known_hosts.old" | "authorized_keys" | "environment"
        )
        || name.starts_with('.')
    {
        return None;
    }
    // Bound header probe to first line (<= 512B) so non-key files in ~/.ssh never trigger full reads.
    let first_line = read_first_line_fast(path)?;
    if !first_line.contains("PRIVATE KEY") {
        return None;
    }
    let raw = fs::read_to_string(path).ok()?;
    let encrypted = is_private_key_encrypted_fast(&raw);

    let pub_candidate = PathBuf::from(format!("{}.pub", path.display()));
    let (pub_path, key_type, fingerprint) = if pub_candidate.is_file() {
        let parsed = russh::keys::load_public_key(&pub_candidate).ok();
        let kt = parsed
            .as_ref()
            .map(|pk| pk.algorithm().to_string())
            .unwrap_or_else(|| infer_key_type_from_header(name, &first_line));
        let fp = parsed.map(|pk| pk.fingerprint(russh::keys::HashAlg::Sha256).to_string());
        (Some(pub_candidate.display().to_string()), kt, fp)
    } else if !encrypted {
        if let Ok(secret) = russh::keys::decode_secret_key(&raw, None) {
            let kt = secret.algorithm().to_string();
            let fp = Some(secret.fingerprint(russh::keys::HashAlg::Sha256).to_string());
            (None, kt, fp)
        } else {
            (None, infer_key_type_from_header(name, &first_line), None)
        }
    } else {
        (None, infer_key_type_from_header(name, &first_line), None)
    };

    #[cfg(unix)]
    let permissions_ok = {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o077) == 0
    };
    #[cfg(not(unix))]
    let permissions_ok = true;

    Some(LocalSshKeyInfo {
        name: name.to_string(),
        path: path.display().to_string(),
        pub_path,
        key_type,
        fingerprint,
        encrypted,
        permissions_ok,
        managed,
    })
}

fn scan_keys_dir(dir: &Path, managed: bool) -> Vec<LocalSshKeyInfo> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut keys = Vec::new();
    for entry in entries.flatten() {
        if let Some(info) = inspect_private_key_file(&entry.path(), managed) {
            keys.push(info);
        }
    }
    keys.sort_by(|a, b| a.name.cmp(&b.name));
    keys
}

pub fn scan_local_ssh_keys_in(ssh_dir: &Path) -> Vec<LocalSshKeyInfo> {
    scan_keys_dir(ssh_dir, false)
}

pub fn scan_local_ssh_keys() -> Vec<LocalSshKeyInfo> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();

    if let Ok(managed_dir) = bastion_keys_dir() {
        for key in scan_keys_dir(&managed_dir, true) {
            let canon = fs::canonicalize(&key.path)
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| key.path.clone());
            if seen.insert(canon) {
                out.push(key);
            }
        }
    }

    if let Some(home) = dirs::home_dir() {
        for key in scan_keys_dir(&home.join(".ssh"), false) {
            let canon = fs::canonicalize(&key.path)
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| key.path.clone());
            if seen.insert(canon) {
                out.push(key);
            }
        }
    }

    out
}

fn sanitize_key_filename(raw: &str) -> String {
    let base = Path::new(raw)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(raw)
        .trim();
    let mut clean: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    while clean.starts_with('.') {
        clean.remove(0);
    }
    if clean.ends_with(".pub") {
        clean.truncate(clean.len() - 4);
    }
    clean.truncate(64);
    let clean = clean.trim_matches('.').to_string();
    if clean.is_empty() {
        "imported_key".into()
    } else {
        clean
    }
}

fn validate_and_normalize_private_key(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(BastionError::InvalidInput("私钥内容不能为空".into()));
    }
    if trimmed.len() as u64 > MAX_PRIVATE_KEY_BYTES {
        return Err(BastionError::InvalidInput(
            "私钥文件过大，请确认选择的是 SSH 私钥".into(),
        ));
    }
    if trimmed.starts_with("ssh-ed25519 ")
        || trimmed.starts_with("ssh-rsa ")
        || trimmed.starts_with("ecdsa-sha2-")
        || trimmed.starts_with("sk-ssh-")
    {
        return Err(BastionError::InvalidInput(
            "检测到公钥文件，请上传私钥文件（而非 .pub 公钥）".into(),
        ));
    }
    if trimmed.starts_with("PuTTY-User-Key-File") {
        return Err(BastionError::InvalidInput(
            "暂不支持 PuTTY .ppk 格式，请先转换为 OpenSSH/PEM 私钥".into(),
        ));
    }

    let normalized = format!("{}\n", trimmed.replace("\r\n", "\n").replace('\r', "\n"));
    let first_line = normalized.lines().next().unwrap_or("");
    if !(first_line.starts_with("-----BEGIN ")
        && first_line.contains("PRIVATE KEY-----")
        && normalized.contains("-----END "))
    {
        return Err(BastionError::InvalidInput(
            "无效的 SSH 私钥格式（需为 OpenSSH 或 PEM 私钥）".into(),
        ));
    }

    if !is_private_key_encrypted_fast(&normalized) {
        russh::keys::decode_secret_key(&normalized, None)
            .map_err(|e| BastionError::InvalidInput(format!("私钥解析失败: {e}")))?;
    }

    Ok(normalized)
}

pub fn import_private_key_content_in(
    keys_dir: &Path,
    name: &str,
    content: &str,
) -> Result<LocalSshKeyInfo> {
    let normalized = validate_and_normalize_private_key(content)?;
    crate::vault::ensure_private_dir(keys_dir)?;

    let base_name = sanitize_key_filename(name);
    let mut target = keys_dir.join(&base_name);
    if target.exists() {
        if fs::read_to_string(&target).ok().as_deref() == Some(normalized.as_str()) {
            return inspect_private_key_file(&target, true)
                .ok_or_else(|| BastionError::InvalidInput("无法读取已导入的私钥".into()));
        }
        let stem = Path::new(&base_name)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(&base_name);
        let ext = Path::new(&base_name).extension().and_then(|e| e.to_str());
        let mut resolved_candidate = None;
        for idx in 2..=999 {
            let candidate_name = match ext {
                Some(e) if !e.is_empty() => format!("{stem}-{idx}.{e}"),
                _ => format!("{base_name}-{idx}"),
            };
            let candidate = keys_dir.join(candidate_name);
            if !candidate.exists() {
                resolved_candidate = Some(candidate);
                break;
            }
        }
        target = resolved_candidate.ok_or_else(|| {
            BastionError::SafetyBlocked("同名私钥数量过多，请指定新的私钥名称".into())
        })?;
    }

    crate::vault::write_private_atomic(&target, normalized.as_bytes())?;
    inspect_private_key_file(&target, true)
        .ok_or_else(|| BastionError::InvalidInput("导入后无法校验私钥文件".into()))
}

pub fn import_private_key_content(name: &str, content: &str) -> Result<LocalSshKeyInfo> {
    let keys_dir = bastion_keys_dir()?;
    import_private_key_content_in(&keys_dir, name, content)
}

pub fn import_private_key_file(
    source_path: &Path,
    custom_name: Option<&str>,
) -> Result<LocalSshKeyInfo> {
    let meta = fs::metadata(source_path).map_err(|_| {
        BastionError::NotFound(format!("私钥文件不存在: {}", source_path.display()))
    })?;
    if !meta.is_file() {
        return Err(BastionError::InvalidInput("所选路径不是有效文件".into()));
    }
    if meta.len() > MAX_PRIVATE_KEY_BYTES {
        return Err(BastionError::InvalidInput(
            "私钥文件过大，请确认选择的是 SSH 私钥".into(),
        ));
    }
    let raw = fs::read_to_string(source_path).map_err(|_| {
        BastionError::InvalidInput("无法按文本读取私钥，请确认选择的是 OpenSSH/PEM 私钥".into())
    })?;
    let _ = validate_and_normalize_private_key(&raw)?;

    let canon_src = fs::canonicalize(source_path).unwrap_or_else(|_| source_path.to_path_buf());
    if custom_name.map(str::trim).filter(|s| !s.is_empty()).is_none() {
        if let Ok(managed_dir) = bastion_keys_dir() {
            if let Ok(canon_managed) = fs::canonicalize(&managed_dir) {
                if canon_src.starts_with(&canon_managed) {
                    if let Some(info) = inspect_private_key_file(&canon_src, true) {
                        return Ok(info);
                    }
                }
            }
        }
        if let Some(home) = dirs::home_dir() {
            if let Ok(canon_ssh) = fs::canonicalize(home.join(".ssh")) {
                if canon_src.starts_with(&canon_ssh) {
                    if let Some(info) = inspect_private_key_file(&canon_src, false) {
                        if info.permissions_ok {
                            return Ok(info);
                        }
                    }
                }
            }
        }
    }

    let suggested_name = custom_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| source_path.file_name().and_then(|n| n.to_str()))
        .unwrap_or("imported_key");
    import_private_key_content(suggested_name, &raw)
}

pub fn delete_managed_ssh_key_in(keys_dir: &Path, path: &Path) -> Result<bool> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(BastionError::SafetyBlocked("拒绝删除符号链接".into()));
        }
    } else {
        return Ok(false);
    }
    let canon_dir = fs::canonicalize(keys_dir)
        .map_err(|_| BastionError::SafetyBlocked("密钥库目录不存在".into()))?;
    let canon_path = fs::canonicalize(path)
        .map_err(|_| BastionError::NotFound(format!("密钥文件不存在: {}", path.display())))?;
    if !canon_path.starts_with(&canon_dir) || canon_path == canon_dir {
        return Err(BastionError::SafetyBlocked(
            "仅允许删除导入到 Bastion 的私钥，不会删除 ~/.ssh 原文件".into(),
        ));
    }
    fs::remove_file(&canon_path)?;
    Ok(true)
}

pub fn delete_managed_ssh_key(path: &str) -> Result<bool> {
    let keys_dir = bastion_keys_dir()?;
    delete_managed_ssh_key_in(&keys_dir, Path::new(path))
}

/// Fast zero-KDF header inspection to determine if a PEM or OpenSSH private key is encrypted.
/// Inspects only the PEM header lines (or OpenSSH cipher header prefix), avoiding false matches
/// in trailing body text.
pub(crate) fn is_private_key_encrypted_fast(raw: &str) -> bool {
    let mut header_lines = raw.lines().take(6);
    let Some(first) = header_lines.next() else {
        return false;
    };
    let first_t = first.trim();
    if first_t.contains("BEGIN ENCRYPTED PRIVATE KEY") {
        return true;
    }
    if first_t.contains("BEGIN OPENSSH PRIVATE KEY") {
        use base64::Engine as _;
        let mut body = String::with_capacity(128);
        for line in raw.lines().skip(1) {
            let t = line.trim();
            if t.starts_with("-----END") {
                break;
            }
            body.push_str(t);
            if body.len() >= 120 {
                break;
            }
        }
        // Align base64 prefix to multiple of 4
        let usable = (body.len() / 4) * 4;
        if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(&body[..usable]) {
            // OpenSSH key magic "openssh-key-v1\0" (15 bytes) + u32 ciphername len + ciphername
            const MAGIC: &[u8] = b"openssh-key-v1\0";
            if decoded.starts_with(MAGIC) && decoded.len() >= MAGIC.len() + 8 {
                let off = MAGIC.len();
                let len = u32::from_be_bytes([
                    decoded[off],
                    decoded[off + 1],
                    decoded[off + 2],
                    decoded[off + 3],
                ]) as usize;
                let end = off + 4 + len;
                if end <= decoded.len() {
                    return &decoded[off + 4..end] != b"none";
                }
            }
        }
        return false;
    }

    for line in header_lines {
        let t = line.trim();
        if t.is_empty() || t.starts_with("-----END") {
            break;
        }
        if t.starts_with("Proc-Type:") && t.contains("ENCRYPTED") {
            return true;
        }
        if t.starts_with("DEK-Info:") {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_ed25519_pem() -> String {
        let mut rng = rand::rng();
        let key = russh::keys::PrivateKey::random(&mut rng, russh::keys::Algorithm::Ed25519)
            .expect("ed25519 keygen");
        key.to_openssh(russh::keys::ssh_key::LineEnding::LF)
            .expect("openssh pem")
            .to_string()
    }

    #[test]
    fn imports_validates_disambiguates_and_deletes_managed_keys() {
        let base = std::env::temp_dir().join(format!("bastion-key-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&base).unwrap();
        let keys_dir = base.join("keys");
        let outside = base.join("outside_key");
        fs::write(&outside, "not-managed").unwrap();

        let pem1 = generate_ed25519_pem();
        let pem2 = generate_ed25519_pem();

        // Rejects public keys and junk
        assert!(import_private_key_content_in(&keys_dir, "bad", "ssh-ed25519 AAAAC3... user@h").is_err());
        assert!(import_private_key_content_in(&keys_dir, "junk", "hello world").is_err());

        // Imports valid Ed25519 key with strict 0600 permissions
        let info1 = import_private_key_content_in(&keys_dir, "aws-prod.pem", &pem1).unwrap();
        assert_eq!(info1.name, "aws-prod.pem");
        assert!(info1.managed);
        assert!(info1.permissions_ok);
        assert!(!info1.encrypted);
        assert_eq!(info1.key_type, "ssh-ed25519");
        assert!(info1.fingerprint.as_deref().unwrap_or("").starts_with("SHA256:"));

        // Idempotent on identical content
        let info1_again = import_private_key_content_in(&keys_dir, "aws-prod.pem", &pem1).unwrap();
        assert_eq!(info1_again.path, info1.path);

        // Collision disambiguation when different key has same name
        let info2 = import_private_key_content_in(&keys_dir, "aws-prod.pem", &pem2).unwrap();
        assert_eq!(info2.name, "aws-prod-2.pem");
        assert_ne!(info2.path, info1.path);

        // Refuses deleting outside files; allows deleting managed key
        assert!(delete_managed_ssh_key_in(&keys_dir, &outside).is_err());
        assert!(delete_managed_ssh_key_in(&keys_dir, Path::new(&info1.path)).unwrap());
        assert!(!Path::new(&info1.path).exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn pem_header_encryption_check_and_first_line_probe_stay_bounded() {
        let pem_encrypted = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----\n";
        assert!(is_private_key_encrypted_fast(pem_encrypted));

        let pkcs8_encrypted = "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n";
        assert!(is_private_key_encrypted_fast(pkcs8_encrypted));

        let unencrypted = generate_ed25519_pem();
        assert!(!is_private_key_encrypted_fast(&unencrypted));

        // Body text mentioning ENCRYPTED or DEK-Info after blank separator must not trigger false positive.
        let body_false_positive = "-----BEGIN RSA PRIVATE KEY-----\n\nDEK-Info: fake\nProc-Type: 4,ENCRYPTED\n-----END RSA PRIVATE KEY-----\n";
        assert!(!is_private_key_encrypted_fast(body_false_positive));

        let base = std::env::temp_dir().join(format!("bastion-firstline-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&base).unwrap();
        let non_key = base.join("single_line_blob");
        fs::write(&non_key, "A".repeat(4096)).unwrap();
        let first = read_first_line_fast(&non_key).unwrap();
        assert_eq!(first.len(), MAX_FIRST_LINE_BYTES as usize);
        assert!(inspect_private_key_file(&non_key, false).is_none());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn import_rejects_after_999_filename_collisions() {
        let base = std::env::temp_dir().join(format!("bastion-key-collide-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&base).unwrap();
        let pem = generate_ed25519_pem();

        // Pre-populate base + -2..-999 with distinct placeholder files.
        fs::write(base.join("dup.pem"), "other").unwrap();
        for idx in 2..=999 {
            fs::write(base.join(format!("dup-{idx}.pem")), "other").unwrap();
        }

        let err = import_private_key_content_in(&base, "dup.pem", &pem).unwrap_err();
        assert!(matches!(err, BastionError::SafetyBlocked(_)));
        assert_eq!(fs::read_to_string(base.join("dup-999.pem")).unwrap(), "other");

        let _ = fs::remove_dir_all(&base);
    }
}
