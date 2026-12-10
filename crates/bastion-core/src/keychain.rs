use crate::{BastionError, Result};
use std::collections::HashSet;

#[cfg(target_os = "macos")]
const SERVICE_NAME: &str = "dev.bastionapp.ssh";

#[cfg(target_os = "macos")]
fn sanitize_account(host_id: &str) -> Result<String> {
    let clean = host_id.trim();
    if clean.is_empty()
        || clean.len() > 128
        || clean.chars().any(|c| c.is_control() || matches!(c, '"' | '\'' | '\\'))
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

/// Batch-checks which accounts exist in macOS Keychain using a single `/usr/bin/security -i`
/// subprocess instead of spawning one process per host (30x+ faster on large SSH configs).
#[cfg(target_os = "macos")]
pub fn existing_password_accounts(accounts: &[String]) -> HashSet<String> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let mut clean_accounts: Vec<String> = Vec::with_capacity(accounts.len());
    let mut seen = HashSet::with_capacity(accounts.len());
    for acc in accounts {
        if let Ok(clean) = sanitize_account(acc) {
            if seen.insert(clean.clone()) {
                clean_accounts.push(clean);
            }
        }
    }
    if clean_accounts.is_empty() {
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

    if let Some(mut stdin) = child.stdin.take() {
        for acc in &clean_accounts {
            let _ = writeln!(
                stdin,
                "find-generic-password -s \"{SERVICE_NAME}\" -a \"{acc}\""
            );
        }
    }

    let Ok(out) = child.wait_with_output() else {
        return HashSet::new();
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut found = HashSet::new();
    for line in stdout.lines() {
        if let Some(acct) = parse_security_acct_line(line) {
            if seen.contains(&acct) {
                found.insert(acct);
            }
        }
    }
    found
}

#[cfg(not(target_os = "macos"))]
pub fn existing_password_accounts(_accounts: &[String]) -> HashSet<String> {
    HashSet::new()
}

#[cfg(target_os = "macos")]
pub fn save_host_password(host_id: &str, secret: &str) -> Result<()> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let account = sanitize_account(host_id)?;
    let hex_secret: String = secret.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
    // Pipe via `security -i` stdin with hex (-X) so the secret never appears in `ps` argv
    // and handles arbitrary characters safely.
    let mut child = Command::new("/usr/bin/security")
        .arg("-i")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        writeln!(
            stdin,
            "add-generic-password -U -s \"{SERVICE_NAME}\" -a \"{account}\" -X {hex_secret}"
        )?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(BastionError::SafetyBlocked("写入 macOS 钥匙串失败".into()));
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
pub fn save_host_password(_host_id: &str, _secret: &str) -> Result<()> {
    Err(BastionError::SafetyBlocked("当前平台暂不支持系统钥匙串存储".into()))
}

#[cfg(target_os = "macos")]
pub fn get_host_password(host_id: &str) -> Option<String> {
    use std::process::Command;

    let account = sanitize_account(host_id).ok()?;
    let out = Command::new("/usr/bin/security")
        .args(["find-generic-password", "-s", SERVICE_NAME, "-a", &account, "-w"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let raw = String::from_utf8(out.stdout).ok()?;
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

#[cfg(not(target_os = "macos"))]
pub fn get_host_password(_host_id: &str) -> Option<String> {
    None
}

#[cfg(target_os = "macos")]
pub fn has_host_password(host_id: &str) -> bool {
    use std::process::Command;

    let Ok(account) = sanitize_account(host_id) else {
        return false;
    };
    Command::new("/usr/bin/security")
        .args(["find-generic-password", "-s", SERVICE_NAME, "-a", &account])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[cfg(not(target_os = "macos"))]
pub fn has_host_password(_host_id: &str) -> bool {
    false
}

#[cfg(target_os = "macos")]
pub fn delete_host_password(host_id: &str) -> Result<()> {
    use std::process::Command;

    let account = sanitize_account(host_id)?;
    let _ = Command::new("/usr/bin/security")
        .args(["delete-generic-password", "-s", SERVICE_NAME, "-a", &account])
        .output();
    Ok(())
}

#[cfg(not(target_os = "macos"))]
pub fn delete_host_password(_host_id: &str) -> Result<()> {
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
        let line = format!("    \"acct\"<blob>=0x{hex}  \"ssh-config::\\346\\265\\213\\350\\257\\225\"");
        assert_eq!(
            parse_security_acct_line(&line).as_deref(),
            Some("ssh-config::测试")
        );
        assert_eq!(parse_security_acct_line("    \"svce\"<blob>=\"dev.bastionapp.ssh\""), None);
    }
}
