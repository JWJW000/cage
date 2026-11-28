use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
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
            message: "Free preview active. Activate a $9 Early Bird / $19 Lifetime license key (Creem / Mianbaoduo) to unlock Pro desktop automation.".into(),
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
    let key = raw_key.trim();
    if key.len() < 8 {
        return Err("License key is too short. Expected a Creem license key or `CAGE-EVAL-XXXX`.".into());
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
            message: "Local Pro evaluation license activated (for development & QA testing).".into(),
        };
        save_license(&state)?;
        return Ok(state);
    }

    // Live Creem License Activation API (zero telemetry, only sends key + machine hostname)
    let api_base = std::env::var("CAGE_CREEM_API_URL")
        .unwrap_or_else(|_| "https://api.creem.io/v1/licenses/activate".to_string());
    let api_key = std::env::var("CAGE_CREEM_API_KEY").unwrap_or_default();

    let payload = json!({
        "key": key,
        "instance_name": local_machine_name(),
    })
    .to_string();

    let mut cmd = Command::new("curl");
    cmd.args([
        "-sS",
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
        .map_err(|_| "Unexpected response from Creem license API. Check key or API configuration.".to_string())?;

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
            message: "Cage Pro lifetime license activated via Creem (valid for 2 machines).".into(),
        };
        save_license(&state)?;
        Ok(state)
    } else {
        let err_msg = parsed
            .get("message")
            .or_else(|| parsed.get("error"))
            .and_then(|v| v.as_str())
            .unwrap_or("License key was rejected by Creem API.");
        Err(format!("{err_msg} (Tip: use `CAGE-EVAL-2026` to preview Pro mode locally.)"))
    }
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
