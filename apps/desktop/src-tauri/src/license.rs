use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LicenseState {
    pub plan: String, // "free" | "pro" | "pro_eval"
    pub active: bool,
    pub masked_key: Option<String>,
    pub instance_id: Option<String>,
    pub provider: String,
    pub activated_at: Option<DateTime<Utc>>,
    pub last_verified_at: Option<DateTime<Utc>>,
    pub offline_grace_until: Option<DateTime<Utc>>,
    pub message: String,
}

impl Default for LicenseState {
    fn default() -> Self {
        Self {
            plan: "free".into(),
            active: false,
            masked_key: None,
            instance_id: None,
            provider: "creem".into(),
            activated_at: None,
            last_verified_at: None,
            offline_grace_until: None,
            message: "Free preview active. Activate a license key to unlock Pro.".into(),
        }
    }
}

fn license_file_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".config").join("cage").join("license.json"))
}

pub fn load_license() -> LicenseState {
    let path = match license_file_path() {
        Some(p) if p.exists() => p,
        _ => return LicenseState::default(),
    };
    let text = match fs::read_to_string(&path) {
        Ok(t) => t,
        Err(_) => return LicenseState::default(),
    };
    let mut state: LicenseState = serde_json::from_str(&text).unwrap_or_default();
    if state.active {
        if let Some(grace) = state.offline_grace_until {
            if Utc::now() > grace && state.plan != "pro_eval" {
                state.message = "Offline verification grace window expired; click Re-verify when online.".into();
            }
        }
    }
    state
}

fn save_license(state: &LicenseState) -> Result<(), String> {
    let path = license_file_path().ok_or_else(|| "Unable to locate home directory".to_string())?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let body = serde_json::to_string_pretty(state).map_err(|e| e.to_string())?;
    fs::write(&path, format!("{body}\n")).map_err(|e| e.to_string())
}

pub fn deactivate_license() -> Result<LicenseState, String> {
    if let Some(path) = license_file_path() {
        if path.exists() {
            let _ = fs::remove_file(path);
        }
    }
    Ok(LicenseState::default())
}

/// Activate a license key against Creem's official License API (`https://api.creem.io/v1/licenses/activate`).
/// Supports a local evaluation key prefix (`CAGE-EVAL-...`) so developers can test the full Pro flow offline before publishing on Creem.
pub fn activate_license(raw_key: &str) -> Result<LicenseState, String> {
    activate_license_at(license_file_path().as_deref(), raw_key)
}

fn activate_license_at(save_path: Option<&Path>, raw_key: &str) -> Result<LicenseState, String> {
    let key = raw_key.trim();
    if key.len() < 8 {
        return Err("License key is too short.".into());
    }

    let now = Utc::now();
    let masked = mask_key(key);

    // Offline local evaluation key for testing Pro flows prior to configuring Creem API key
    if key.to_ascii_uppercase().starts_with("CAGE-EVAL-") {
        let state = LicenseState {
            plan: "pro_eval".into(),
            active: true,
            masked_key: Some(masked),
            instance_id: Some(local_machine_name()),
            provider: "local-eval".into(),
            activated_at: Some(now),
            last_verified_at: Some(now),
            offline_grace_until: Some(now + Duration::days(30)),
            message: "Local Pro evaluation license activated.".into(),
        };
        if let Some(p) = save_path {
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            let body = serde_json::to_string_pretty(&state).map_err(|e| e.to_string())?;
            fs::write(p, format!("{body}\n")).map_err(|e| e.to_string())?;
        } else {
            save_license(&state)?;
        }
        return Ok(state);
    }

    // Live Creem License Activation API (zero telemetry, only sends key + machine hostname)
    let api_base = std::env::var("CAGE_CREEM_API_URL")
        .unwrap_or_else(|_| "https://api.creem.io/v1/licenses/activate".to_string());
    let api_base = validate_creem_api_url(&api_base)?;
    let api_key = std::env::var("CAGE_CREEM_API_KEY").unwrap_or_default();

    let payload = json!({
        "key": key,
        "instance_name": local_machine_name(),
    })
    .to_string();

    let mut cmd = Command::new("curl");
    cmd.env_remove("http_proxy")
        .env_remove("https_proxy")
        .env_remove("all_proxy")
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .env_remove("ALL_PROXY");
    cmd.args([
        "-sS",
        "--noproxy",
        "*",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--max-time",
        "10",
        "-X",
        "POST",
        &api_base,
        "-H",
        "Content-Type: application/json",
    ]);
    if !api_key.is_empty() {
        cmd.args(["-H", &format!("x-api-key: {api_key}")]);
    }
    cmd.args(["-d", &payload]);

    let output = cmd
        .output()
        .map_err(|e| format!("Failed to reach license server: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("License server unreachable: {}", stderr.trim()));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: Value = serde_json::from_str(&stdout)
        .map_err(|_| "Unexpected response from license API. Check key or API configuration.".to_string())?;

    let status_str = parsed
        .get("status")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    if status_str == "active" || parsed.get("instance").is_some() {
        let instance_id = parsed
            .get("instance")
            .and_then(|i| i.get("id"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .or_else(|| Some(local_machine_name()));

        let state = LicenseState {
            plan: "pro".into(),
            active: true,
            masked_key: Some(masked),
            instance_id,
            provider: "creem".into(),
            activated_at: Some(now),
            last_verified_at: Some(now),
            offline_grace_until: Some(now + Duration::days(14)),
            message: "Cage Pro license activated.".into(),
        };
        if let Some(p) = save_path {
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            let body = serde_json::to_string_pretty(&state).map_err(|e| e.to_string())?;
            fs::write(p, format!("{body}\n")).map_err(|e| e.to_string())?;
        } else {
            save_license(&state)?;
        }
        Ok(state)
    } else {
        let err_msg = parsed
            .get("message")
            .or_else(|| parsed.get("error"))
            .and_then(|v| v.as_str())
            .unwrap_or("License key was rejected.");
        Err(err_msg.to_string())
    }
}

fn validate_creem_api_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if !trimmed.starts_with("https://")
        || trimmed.len() <= 8
        || trimmed[8..].starts_with('/')
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("License API URL must use https:// without whitespace or control characters.".into());
    }
    Ok(trimmed.to_string())
}

fn mask_key(key: &str) -> String {
    let chars: Vec<char> = key.chars().collect();
    if chars.len() <= 8 {
        return "****".into();
    }
    let prefix: String = chars[..4].iter().collect();
    let suffix: String = chars[chars.len() - 4..].iter().collect();
    format!("{prefix}••••{suffix}")
}

fn local_machine_name() -> String {
    Command::new("scutil")
        .args(["--get", "ComputerName"])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "cage-workstation".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn license_default_and_eval_messages_comply_with_clean_ui_copy() {
        let def = LicenseState::default();
        for forbidden in ["(", ")", "Early Bird", "0600", "LaunchAgent", "Creem"] {
            assert!(
                !def.message.contains(forbidden),
                "default message contains '{forbidden}': {}",
                def.message
            );
        }

        let dir = std::env::temp_dir().join(format!("cage-lic-test-{}", std::process::id()));
        let path = dir.join("license.json");
        let eval = activate_license_at(Some(&path), "CAGE-EVAL-2026").unwrap();
        assert!(eval.active);
        assert_eq!(eval.plan, "pro_eval");
        assert!(!eval.message.contains('(') && !eval.message.contains(')'));

        let short_err = activate_license_at(Some(&path), "short").unwrap_err();
        assert!(!short_err.contains('(') && !short_err.contains(')'));

        assert!(validate_creem_api_url("https://api.creem.io/v1/licenses/activate").is_ok());
        assert!(validate_creem_api_url("http://127.0.0.1:8080/activate").is_err());
        assert!(validate_creem_api_url("file:///etc/passwd").is_err());
        assert!(validate_creem_api_url("https://api.creem.io/v1\nX: 1").is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
