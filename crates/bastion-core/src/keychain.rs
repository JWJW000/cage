use crate::vault::HostProfile;
use crate::{BastionError, Result};
use std::collections::{HashMap, HashSet};

pub const SSH_CONFIG_ACCOUNT_PREFIX: &str = "ssh-config::";
pub const LEGACY_SSH_CONFIG_ACCOUNT_PREFIX: &str = "sshcfg:";

#[cfg(target_os = "macos")]
const SERVICE_NAME: &str = "dev.bastionapp.ssh";

/// Returns the canonical macOS Keychain account identifier for an `~/.ssh/config` alias.
pub fn ssh_config_account_key(alias: &str) -> String {
    format!("{SSH_CONFIG_ACCOUNT_PREFIX}{}", alias.trim())
}

/// Returns the canonical macOS Keychain account identifier for any `HostProfile`
/// (unifying `"ssh-config::{alias}"` for SSH Config entries and `host.id` for vault entries).
pub fn host_account_key(host: &HostProfile) -> String {
    if host.source == "ssh_config"
        || host.id.starts_with(LEGACY_SSH_CONFIG_ACCOUNT_PREFIX)
        || host.id.starts_with(SSH_CONFIG_ACCOUNT_PREFIX)
    {
        let alias = host.name.trim();
        let effective = if !alias.is_empty() {
            alias
        } else {
            host.id
                .strip_prefix(LEGACY_SSH_CONFIG_ACCOUNT_PREFIX)
                .or_else(|| host.id.strip_prefix(SSH_CONFIG_ACCOUNT_PREFIX))
                .unwrap_or(&host.id)
                .trim()
        };
        ssh_config_account_key(effective)
    } else {
        host.id.trim().to_string()
    }
}

/// Resolves an arbitrary host/account identifier into `(canonical, optional_legacy_fallback)`.
/// Normalizes legacy `"sshcfg:{alias}"` to `"ssh-config::{alias}"` while keeping `"sshcfg:{alias}"`
/// available for transparent fallback reads/deletes.
pub fn canonical_and_legacy_account(host_id: &str) -> Result<(String, Option<String>)> {
    let clean = sanitize_account(host_id)?;
    if let Some(alias) = clean.strip_prefix(LEGACY_SSH_CONFIG_ACCOUNT_PREFIX) {
        let alias = alias.trim();
        if alias.is_empty() {
            return Err(BastionError::InvalidInput("非法的密钥库账号标识".into()));
        }
        let canonical = sanitize_account(&format!("{SSH_CONFIG_ACCOUNT_PREFIX}{alias}"))?;
        Ok((canonical, Some(clean)))
    } else if let Some(alias) = clean.strip_prefix(SSH_CONFIG_ACCOUNT_PREFIX) {
        let alias = alias.trim();
        if alias.is_empty() {
            return Err(BastionError::InvalidInput("非法的密钥库账号标识".into()));
        }
        let legacy = sanitize_account(&format!("{LEGACY_SSH_CONFIG_ACCOUNT_PREFIX}{alias}")).ok();
        Ok((clean, legacy))
    } else {
        Ok((clean, None))
    }
}

fn sanitize_account(host_id: &str) -> Result<String> {
    let clean = host_id.trim();
    if clean.is_empty()
        || clean.len() > 128
        || clean
            .chars()
            .any(|c| c.is_control() || matches!(c, '"' | '\'' | '\\'))
    {
        return Err(BastionError::InvalidInput("非法的密钥库账号标识".into()));
    }
    Ok(clean.to_string())
}

#[cfg(any(target_os = "macos", test))]
fn decode_hex_utf8(hex_str: &str) -> Option<String> {
    let hex = hex_str.trim();
    if hex.is_empty() || !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    for i in (0..hex.len()).step_by(2) {
        let byte = u8::from_str_radix(&hex[i..i + 2], 16).ok()?;
        bytes.push(byte);
    }
    String::from_utf8(bytes).ok()
}

/// Parses an `"acct"<blob>=...` attribute line emitted by macOS `/usr/bin/security`.
/// Handles both ASCII quoted values (`"acct"<blob>="host-1"`) and hex UTF-8 values
/// (`"acct"<blob>=0xE6B58BE8AF95  "..."`).
#[cfg(any(target_os = "macos", test))]
fn parse_security_acct_line(line: &str) -> Option<String> {
    let trimmed = line.trim();
    let rest = trimmed.strip_prefix("\"acct\"<blob>=")?;
    if let Some(hex_part) = rest.strip_prefix("0x") {
        let hex_digits = hex_part.split_whitespace().next().unwrap_or("");
        return decode_hex_utf8(hex_digits);
    }
    let quoted = rest.strip_prefix('"')?.strip_suffix('"')?;
    Some(quoted.to_string())
}

#[cfg(any(target_os = "macos", test))]
fn strip_single_trailing_newline(raw: &str) -> &str {
    raw.strip_suffix('\n').unwrap_or(raw)
}

/// Batch-checks which accounts exist in macOS Keychain using a single `/usr/bin/security -i`
/// subprocess, feeding stdin concurrently from a scoped thread while draining stdout to prevent
/// pipe buffer deadlocks on large host lists. Automatically probes legacy `sshcfg:` fallbacks.
#[cfg(target_os = "macos")]
pub fn existing_password_accounts(accounts: &[String]) -> HashSet<String> {
    use std::io::{Read, Write};
    use std::process::{Command, Stdio};

    let mut query_accounts: Vec<String> = Vec::with_capacity(accounts.len());
    let mut query_seen: HashSet<String> = HashSet::with_capacity(accounts.len());
    // Map each probed Keychain account name -> all caller-supplied strings that should be reported as found
    let mut reverse_map: HashMap<String, Vec<String>> = HashMap::with_capacity(accounts.len());

    for raw in accounts {
        let Ok((canonical, legacy)) = canonical_and_legacy_account(raw) else {
            continue;
        };
        if query_seen.insert(canonical.clone()) {
            query_accounts.push(canonical.clone());
        }
        reverse_map.entry(canonical).or_default().push(raw.clone());
        if let Some(leg) = legacy {
            if query_seen.insert(leg.clone()) {
                query_accounts.push(leg.clone());
            }
            reverse_map.entry(leg).or_default().push(raw.clone());
        }
    }
    if query_accounts.is_empty() {
        return HashSet::new();
    }

    let Ok(mut child) = Command::new("/usr/bin/security")
        .arg("-i")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return HashSet::new();
    };

    let stdin_opt = child.stdin.take();
    let stdout_opt = child.stdout.take();
    let mut stdout_bytes = Vec::new();

    std::thread::scope(|s| {
        let writer = s.spawn(move || {
            if let Some(mut stdin) = stdin_opt {
                for acc in &query_accounts {
                    if writeln!(
                        stdin,
                        "find-generic-password -s \"{SERVICE_NAME}\" -a \"{acc}\""
                    )
                    .is_err()
                    {
                        break;
                    }
                }
            }
        });
        if let Some(mut stdout) = stdout_opt {
            let _ = stdout.read_to_end(&mut stdout_bytes);
        }
        let _ = writer.join();
    });
    let _ = child.wait();

    let stdout = String::from_utf8_lossy(&stdout_bytes);
    let mut found = HashSet::new();
    for line in stdout.lines() {
        if let Some(acct) = parse_security_acct_line(line) {
            if let Some(originals) = reverse_map.get(&acct) {
                found.insert(acct);
                for orig in originals {
                    found.insert(orig.clone());
                }
            }
        }
    }
    found
}

#[cfg(not(target_os = "macos"))]
pub fn existing_password_accounts(_accounts: &[String]) -> HashSet<String> {
    let _ = HashMap::<String, Vec<String>>::new();
    HashSet::new()
}

#[cfg(target_os = "macos")]
pub fn save_host_password(host_id: &str, secret: &str) -> Result<()> {
    use std::io::{Read, Write};
    use std::process::{Command, Stdio};

    if secret.is_empty() {
        return Err(BastionError::InvalidInput("密钥内容不能为空".into()));
    }
    let (account, _legacy) = canonical_and_legacy_account(host_id)?;
    let hex_secret: String = secret.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
    // Pipe via `security -i` stdin with hex (-X) so the secret never appears in `ps` argv
    // and handles arbitrary characters safely. Feed stdin on a scoped thread while draining stderr
    // concurrently to avoid pipe deadlocks on large secrets.
    let mut child = Command::new("/usr/bin/security")
        .arg("-i")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdin_opt = child.stdin.take();
    let stderr_opt = child.stderr.take();
    let cmd_line =
        format!("add-generic-password -U -s \"{SERVICE_NAME}\" -a \"{account}\" -X {hex_secret}\n");
    let mut write_err: Option<std::io::Error> = None;
    let mut stderr_bytes = Vec::new();
    std::thread::scope(|s| {
        let writer = s.spawn(move || {
            if let Some(mut stdin) = stdin_opt {
                stdin.write_all(cmd_line.as_bytes())
            } else {
                Ok(())
            }
        });
        if let Some(mut stderr) = stderr_opt {
            let _ = stderr.read_to_end(&mut stderr_bytes);
        }
        if let Ok(Err(e)) = writer.join() {
            write_err = Some(e);
        }
    });
    let status = child.wait()?;
    if let Some(e) = write_err {
        return Err(BastionError::Io(e));
    }
    if !status.success() {
        let msg = String::from_utf8_lossy(&stderr_bytes);
        let detail = msg.trim();
        if detail.is_empty() {
            return Err(BastionError::SafetyBlocked("写入 macOS 钥匙串失败".into()));
        }
        return Err(BastionError::SafetyBlocked(format!(
            "写入 macOS 钥匙串失败: {detail}"
        )));
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
pub fn save_host_password(host_id: &str, secret: &str) -> Result<()> {
    if secret.is_empty() {
        return Err(BastionError::InvalidInput("密钥内容不能为空".into()));
    }
    let _ = canonical_and_legacy_account(host_id)?;
    Err(BastionError::SafetyBlocked(
        "当前平台暂不支持系统钥匙串存储".into(),
    ))
}

#[cfg(target_os = "macos")]
fn get_host_password_exact(account: &str) -> Option<String> {
    use std::process::Command;

    let out = Command::new("/usr/bin/security")
        .args([
            "find-generic-password",
            "-s",
            SERVICE_NAME,
            "-a",
            account,
            "-w",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let raw = String::from_utf8(out.stdout).ok()?;
    let trimmed = strip_single_trailing_newline(&raw);
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

#[cfg(target_os = "macos")]
pub fn get_host_password(host_id: &str) -> Option<String> {
    let (canonical, legacy) = canonical_and_legacy_account(host_id).ok()?;
    if let Some(pw) = get_host_password_exact(&canonical) {
        return Some(pw);
    }
    if let Some(leg) = legacy {
        return get_host_password_exact(&leg);
    }
    None
}

#[cfg(not(target_os = "macos"))]
pub fn get_host_password(_host_id: &str) -> Option<String> {
    None
}

#[cfg(target_os = "macos")]
fn has_host_password_exact(account: &str) -> bool {
    use std::process::Command;

    Command::new("/usr/bin/security")
        .args(["find-generic-password", "-s", SERVICE_NAME, "-a", account])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[cfg(target_os = "macos")]
pub fn has_host_password(host_id: &str) -> bool {
    let Ok((canonical, legacy)) = canonical_and_legacy_account(host_id) else {
        return false;
    };
    if has_host_password_exact(&canonical) {
        return true;
    }
    legacy.as_deref().is_some_and(has_host_password_exact)
}

#[cfg(not(target_os = "macos"))]
pub fn has_host_password(_host_id: &str) -> bool {
    false
}

#[cfg(target_os = "macos")]
fn delete_host_password_exact(account: &str) -> Result<()> {
    use std::process::Command;

    // Exit code 44 is macOS `errSecItemNotFound` ("The specified item could not be found in the keychain").
    const ERR_SEC_ITEM_NOT_FOUND_EXIT: i32 = 44;

    let out = Command::new("/usr/bin/security")
        .args(["delete-generic-password", "-s", SERVICE_NAME, "-a", account])
        .output()?;
    if out.status.success() || out.status.code() == Some(ERR_SEC_ITEM_NOT_FOUND_EXIT) {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    let detail = stderr.trim();
    if detail.contains("could not be found") {
        return Ok(());
    }
    Err(BastionError::SafetyBlocked(format!(
        "删除 macOS 钥匙串条目失败: {detail}"
    )))
}

#[cfg(target_os = "macos")]
pub fn delete_host_password(host_id: &str) -> Result<()> {
    let (canonical, legacy) = canonical_and_legacy_account(host_id)?;
    delete_host_password_exact(&canonical)?;
    if let Some(leg) = legacy {
        delete_host_password_exact(&leg)?;
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
pub fn delete_host_password(host_id: &str) -> Result<()> {
    let _ = canonical_and_legacy_account(host_id)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ascii_and_hex_utf8_security_acct_lines() {
        assert_eq!(
            parse_security_acct_line("    \"acct\"<blob>=\"host-123\"").as_deref(),
            Some("host-123")
        );
        assert_eq!(
            parse_security_acct_line("    \"acct\"<blob>=\"ssh-config::prod-api\"").as_deref(),
            Some("ssh-config::prod-api")
        );
        // UTF-8 hex for "ssh-config::测试"
        let hex: String = "ssh-config::测试"
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect();
        let line =
            format!("    \"acct\"<blob>=0x{hex}  \"ssh-config::\\346\\265\\213\\350\\257\\225\"");
        assert_eq!(
            parse_security_acct_line(&line).as_deref(),
            Some("ssh-config::测试")
        );
        assert_eq!(
            parse_security_acct_line("    \"svce\"<blob>=\"dev.bastionapp.ssh\""),
            None
        );
    }

    #[test]
    fn canonicalizes_ssh_config_and_vault_account_keys() {
        let vault_host = HostProfile {
            id: "host-abc".into(),
            name: "prod".into(),
            source: "vault".into(),
            ..Default::default()
        };
        assert_eq!(host_account_key(&vault_host), "host-abc");

        let ssh_cfg_host = HostProfile {
            id: "sshcfg:prod-api".into(),
            name: "prod-api".into(),
            source: "ssh_config".into(),
            ..Default::default()
        };
        assert_eq!(host_account_key(&ssh_cfg_host), "ssh-config::prod-api");

        let (canon1, leg1) = canonical_and_legacy_account("sshcfg:prod-api").unwrap();
        assert_eq!(canon1, "ssh-config::prod-api");
        assert_eq!(leg1.as_deref(), Some("sshcfg:prod-api"));

        let (canon2, leg2) = canonical_and_legacy_account("ssh-config::prod-api").unwrap();
        assert_eq!(canon2, "ssh-config::prod-api");
        assert_eq!(leg2.as_deref(), Some("sshcfg:prod-api"));

        let (canon3, leg3) = canonical_and_legacy_account("host-abc").unwrap();
        assert_eq!(canon3, "host-abc");
        assert_eq!(leg3, None);
    }

    #[test]
    fn strip_single_trailing_newline_preserves_password_carriage_return() {
        assert_eq!(strip_single_trailing_newline("pass\n"), "pass");
        assert_eq!(strip_single_trailing_newline("pass\r\n"), "pass\r");
        assert_eq!(strip_single_trailing_newline("pass\n\n"), "pass\n");
        assert_eq!(strip_single_trailing_newline("pass"), "pass");
    }

    #[test]
    fn save_host_password_rejects_empty_secret() {
        let err = save_host_password("host-empty", "").unwrap_err();
        assert!(matches!(err, BastionError::InvalidInput(_)));
    }
}
