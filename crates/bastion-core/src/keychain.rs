use crate::{BastionError, Result};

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
