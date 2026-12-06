use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const MAX_LICENSE_FILE_BYTES: usize = 64 * 1024;
const MAX_CREEM_RESPONSE_BYTES: u64 = 64 * 1024;
const MAX_CREEM_STDERR_BYTES: u64 = 16 * 1024;
const HTTP_STATUS_MARKER: &str = "\n__CAGE_HTTP_STATUS__:";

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
    let (Some(home), Some(path)) = (dirs::home_dir(), license_file_path()) else {
        return LicenseState::default();
    };
    let Some(safe_path) = cage_core::system::confined_non_symlink_under(&home, &path, false) else {
        return LicenseState::default();
    };
    load_license_from(&safe_path)
}

fn load_license_from(path: &Path) -> LicenseState {
    let text = match cage_core::system::read_file_capped_nofollow(path, MAX_LICENSE_FILE_BYTES) {
        Some(t) => t,
        None => return LicenseState::default(),
    };
    let mut state: LicenseState = serde_json::from_str(&text).unwrap_or_default();
    if state.active {
        if state.plan.trim().is_empty() || state.plan.trim().eq_ignore_ascii_case("free") {
            state.active = false;
            state.message = "License file is invalid; activate a valid Pro key.".into();
        } else {
            match state.offline_grace_until {
                Some(grace) if Utc::now() <= grace => {}
                _ => {
                    state.active = false;
                    state.message =
                        "Offline verification grace window expired; click Re-verify when online."
                            .into();
                }
            }
        }
    }
    state
}

fn save_license_to(path: &Path, state: &LicenseState) -> Result<(), String> {
    let body = serde_json::to_string_pretty(state).map_err(|e| e.to_string())?;
    cage_core::config::write_private_atomic_file(path, format!("{body}\n").as_bytes())
        .map_err(|e| e.to_string())
}

fn save_license(state: &LicenseState) -> Result<(), String> {
    let path = license_file_path().ok_or_else(|| "Unable to locate home directory".to_string())?;
    save_license_to(&path, state)
}

pub fn deactivate_license() -> Result<LicenseState, String> {
    let (Some(home), Some(path)) = (dirs::home_dir(), license_file_path()) else {
        return Ok(LicenseState::default());
    };
    deactivate_license_in(&home, &path)
}

fn deactivate_license_in(home: &Path, path: &Path) -> Result<LicenseState, String> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(LicenseState::default()),
        Err(e) => return Err(format!("Failed to inspect license file: {e}")),
        Ok(_) => {}
    }
    let safe_path = cage_core::system::confined_non_symlink_under(home, path, false)
        .ok_or_else(|| "License file path is unsafe; refusing to deactivate.".to_string())?;
    if let Err(e) = fs::remove_file(&safe_path) {
        if e.kind() != std::io::ErrorKind::NotFound {
            return Err(format!("Failed to remove license file: {e}"));
        }
    }
    Ok(LicenseState::default())
}

struct PrivateTempPayload(PathBuf);

impl PrivateTempPayload {
    fn create(bytes: &[u8]) -> Result<Self, String> {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let dir = std::env::temp_dir();
        let pid = std::process::id();
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = dir.join(format!(".cage-lic-payload-{pid}-{seq}-{nanos}.json"));

        let mut opts = fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&path)
            .map_err(|e| format!("Failed to stage license request: {e}"))?;
        if let Err(e) = f.write_all(bytes) {
            let _ = fs::remove_file(&path);
            return Err(format!("Failed to write license request: {e}"));
        }
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for PrivateTempPayload {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn curl_config_quote(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn find_curl_bin() -> Option<&'static str> {
    [
        "/usr/bin/curl",
        "/opt/homebrew/opt/curl/bin/curl",
        "/usr/local/bin/curl",
    ]
    .into_iter()
    .find(|&cand| Path::new(cand).is_file())
}

fn parse_creem_activation_response(http_status: u16, body: &str) -> Result<Option<String>, String> {
    if !(200..=299).contains(&http_status) {
        if let Ok(parsed) = serde_json::from_str::<Value>(body) {
            if let Some(msg) = parsed
                .get("message")
                .or_else(|| parsed.get("error"))
                .and_then(|v| v.as_str())
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
            {
                return Err(cage_core::guard::redact_secrets_in_text(msg));
            }
        }
        return Err(format!("License server returned HTTP {http_status}."));
    }

    let parsed: Value = serde_json::from_str(body)
        .map_err(|_| "Unexpected response from license API. Check key or API configuration.".to_string())?;

    let has_error = match parsed.get("error") {
        None | Some(Value::Null) | Some(Value::Bool(false)) => false,
        Some(Value::String(s)) => !s.trim().is_empty(),
        Some(_) => true,
    };
    if has_error {
        let err_msg = parsed
            .get("message")
            .or_else(|| parsed.get("error"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or("License key was rejected.");
        return Err(cage_core::guard::redact_secrets_in_text(err_msg));
    }

    let status_str = parsed
        .get("status")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let instance_obj = parsed.get("instance").and_then(|v| v.as_object());

    if status_str == "active" || (status_str.is_empty() && instance_obj.is_some()) {
        let instance_id = instance_obj
            .and_then(|i| i.get("id"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        Ok(instance_id)
    } else {
        let err_msg = parsed
            .get("message")
            .or_else(|| parsed.get("error"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or("License key was rejected.");
        Err(cage_core::guard::redact_secrets_in_text(err_msg))
    }
}

/// Activate a license key against Creem's official License API (`https://api.creem.io/v1/licenses/activate`).
/// Supports a local evaluation key prefix (`CAGE-EVAL-...`) so developers can test the full Pro flow offline before publishing on Creem.
pub fn activate_license(raw_key: &str) -> Result<LicenseState, String> {
    activate_license_at(license_file_path().as_deref(), raw_key)
}

fn activate_license_at(save_path: Option<&Path>, raw_key: &str) -> Result<LicenseState, String> {
    let key = raw_key.trim();
    let char_count = key.chars().count();
    if char_count < 8 {
        return Err("License key is too short.".into());
    }
    if char_count > 256 {
        return Err("License key is too long.".into());
    }
    if key.chars().any(|c| c.is_control()) {
        return Err("License key contains invalid characters.".into());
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
            save_license_to(p, &state)?;
        } else {
            save_license(&state)?;
        }
        return Ok(state);
    }

    let api_base = std::env::var("CAGE_CREEM_API_URL")
        .unwrap_or_else(|_| "https://api.creem.io/v1/licenses/activate".to_string());
    let api_base = validate_creem_api_url(&api_base)?;
    let api_key = std::env::var("CAGE_CREEM_API_KEY").unwrap_or_default();
    if api_key.chars().any(|c| c.is_control()) {
        return Err("License API key contains invalid control characters.".into());
    }

    let curl_bin =
        find_curl_bin().ok_or_else(|| "System curl binary not found.".to_string())?;
    let payload = json!({
        "key": key,
        "instance_name": local_machine_name(),
    })
    .to_string();
    let payload_file = PrivateTempPayload::create(payload.as_bytes())?;

    let mut curl_cfg = format!(
        "url = {}\nrequest = \"POST\"\nheader = \"Content-Type: application/json\"\ndata-binary = {}\n",
        curl_config_quote(&api_base),
        curl_config_quote(&format!("@{}", payload_file.path().display())),
    );
    if !api_key.is_empty() {
        curl_cfg.push_str(&format!(
            "header = {}\n",
            curl_config_quote(&format!("x-api-key: {api_key}"))
        ));
    }

    let mut cmd = Command::new(curl_bin);
    cage_core::system::clear_proxy_env(&mut cmd);
    cmd.env_remove("CURL_HOME")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .args([
            "-q",
            "-g",
            "-sS",
            "--noproxy",
            "*",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--connect-timeout",
            "5",
            "--max-time",
            "10",
            "--max-filesize",
            "65536",
            "-w",
            "\n__CAGE_HTTP_STATUS__:%{http_code}",
            "-K",
            "-",
        ]);

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to reach license server: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(curl_cfg.as_bytes());
    }

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(out) = stdout_pipe {
            let _ = out.take(MAX_CREEM_RESPONSE_BYTES + 64).read_to_end(&mut buf);
        }
        buf
    });
    let stderr_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(err) = stderr_pipe {
            let _ = err.take(MAX_CREEM_STDERR_BYTES).read_to_end(&mut buf);
        }
        buf
    });

    let status = child
        .wait()
        .map_err(|e| format!("Failed waiting for license server: {e}"))?;
    let stdout_bytes = stdout_handle.join().unwrap_or_default();
    let stderr_bytes = stderr_handle.join().unwrap_or_default();

    if !status.success() {
        let stderr = cage_core::guard::redact_secrets_in_text(&String::from_utf8_lossy(&stderr_bytes));
        return Err(format!("License server unreachable: {}", stderr.trim()));
    }

    let raw_stdout = String::from_utf8_lossy(&stdout_bytes);
    let (body, http_status) = match raw_stdout.rsplit_once(HTTP_STATUS_MARKER) {
        Some((b, code)) => (b, code.trim().parse::<u16>().unwrap_or(0)),
        None => return Err("Unexpected response from license API.".into()),
    };

    let instance_id = parse_creem_activation_response(http_status, body)?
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
        save_license_to(p, &state)?;
    } else {
        save_license(&state)?;
    }
    Ok(state)
}

fn validate_creem_api_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if !trimmed.starts_with("https://")
        || trimmed.len() <= 8
        || trimmed.chars().any(|c| {
            c.is_control() || c.is_whitespace() || matches!(c, '"' | '\'' | '\\')
        })
    {
        return Err("License API URL must use https:// without whitespace or control characters.".into());
    }
    let rest = &trimmed[8..];
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err("License API URL must specify a valid host without embedded credentials.".into());
    }
    let host = if let Some(after) = authority.strip_prefix('[') {
        after.split_once(']').map(|(v6, _)| v6).unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') {
        return Err("License API URL host is invalid.".into());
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
    let scutil_bin = if Path::new("/usr/sbin/scutil").is_file() {
        "/usr/sbin/scutil"
    } else {
        return "cage-workstation".into();
    };
    Command::new(scutil_bin)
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
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("license.json");
        let eval = activate_license_at(Some(&path), "CAGE-EVAL-2026").unwrap();
        assert!(eval.active);
        assert_eq!(eval.plan, "pro_eval");
        assert!(!eval.message.contains('(') && !eval.message.contains(')'));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "license.json must be written with 0600 permissions");
        }

        let short_err = activate_license_at(Some(&path), "short").unwrap_err();
        assert!(!short_err.contains('(') && !short_err.contains(')'));

        assert!(validate_creem_api_url("https://api.creem.io/v1/licenses/activate").is_ok());
        assert!(validate_creem_api_url("http://127.0.0.1:8080/activate").is_err());
        assert!(validate_creem_api_url("file:///etc/passwd").is_err());
        assert!(validate_creem_api_url("https://api.creem.io/v1\nX: 1").is_err());
        assert!(validate_creem_api_url("https://?x=1").is_err());
        assert!(validate_creem_api_url("https://#frag").is_err());
        assert!(validate_creem_api_url("https://user:pass@api.creem.io/v1").is_err());
        assert!(validate_creem_api_url("https://api.creem.io/v1\"bad").is_err());
        assert!(validate_creem_api_url("https://api.creem.io/v1\\bad").is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_creem_activation_rejects_non_2xx_and_null_instance_and_inactive_status() {
        // Non-2xx status must be rejected even if JSON has status=active
        assert!(
            parse_creem_activation_response(403, r#"{"status":"active","instance":{"id":"i1"}}"#)
                .is_err()
        );
        assert!(
            parse_creem_activation_response(500, r#"{"error":"internal"}"#).is_err()
        );
        // 200 with instance: null or status: inactive/expired must be rejected
        assert!(
            parse_creem_activation_response(200, r#"{"status":"inactive","instance":null}"#).is_err()
        );
        assert!(
            parse_creem_activation_response(200, r#"{"status":"expired","instance":{"id":"i1"}}"#)
                .is_err()
        );
        assert!(
            parse_creem_activation_response(200, r#"{"instance":null}"#).is_err()
        );
        assert!(
            parse_creem_activation_response(200, r#"{"status":"active","error":"revoked"}"#)
                .is_err()
        );
        // Valid 200 active responses succeed
        assert_eq!(
            parse_creem_activation_response(200, r#"{"status":"active","instance":{"id":"inst-42"}}"#)
                .unwrap(),
            Some("inst-42".to_string())
        );
        assert_eq!(
            parse_creem_activation_response(200, r#"{"instance":{"id":"inst-99"}}"#).unwrap(),
            Some("inst-99".to_string())
        );
    }

    #[test]
    fn license_save_rejects_symlink_target() {
        let dir = std::env::temp_dir().join(format!("cage-lic-sym-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim.json");
        fs::write(&victim, "KEEP").unwrap();
        #[cfg(unix)]
        {
            let sym = dir.join("license.json");
            std::os::unix::fs::symlink(&victim, &sym).unwrap();
            assert!(activate_license_at(Some(&sym), "CAGE-EVAL-2026").is_err());
            assert_eq!(fs::read_to_string(&victim).unwrap(), "KEEP");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn expired_pro_eval_license_deactivates_after_grace_window() {
        let dir = std::env::temp_dir().join(format!("cage-lic-exp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("license.json");
        let mut eval = activate_license_at(Some(&path), "CAGE-EVAL-2026").unwrap();
        eval.offline_grace_until = Some(Utc::now() - Duration::days(1));
        save_license_to(&path, &eval).unwrap();
        let loaded = load_license_from(&path);
        assert!(!loaded.active, "expired pro_eval license must become inactive");

        // Missing grace window or active=true with plan="free" must deactivate
        eval.offline_grace_until = None;
        save_license_to(&path, &eval).unwrap();
        assert!(!load_license_from(&path).active, "missing offline_grace_until must deactivate");

        eval.offline_grace_until = Some(Utc::now() + Duration::days(10));
        eval.plan = "free".into();
        save_license_to(&path, &eval).unwrap();
        assert!(!load_license_from(&path).active, "active=true with plan=free must deactivate");

        // Key length boundaries (chars, max 256)
        assert!(activate_license_at(Some(&path), "你好世界").is_err());
        assert!(activate_license_at(Some(&path), &"A".repeat(257)).is_err());

        // Deactivate rejects symlink target instead of silently succeeding
        #[cfg(unix)]
        {
            let sym = dir.join("sym_license.json");
            std::os::unix::fs::symlink(&path, &sym).unwrap();
            assert!(deactivate_license_in(&dir, &sym).is_err());
        }
        assert!(deactivate_license_in(&dir, &path).is_ok());
        assert!(!path.exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
