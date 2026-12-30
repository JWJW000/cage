use super::err_to_ipc;
use bastion_core::ssh_config::{self, LocalSshKeyInfo};
use bastion_core::BastionError;
use std::path::PathBuf;
#[cfg(target_os = "macos")]
use std::process::Command;
use std::sync::OnceLock;

static MONO_FONTS_CACHE: OnceLock<Vec<MonoFontOption>> = OnceLock::new();

pub(crate) fn resolve_macos_privacy_url(pane: &str) -> Result<&'static str, BastionError> {
    match pane.trim() {
        "screen_recording" => {
            Ok("x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture")
        }
        "accessibility" => {
            Ok("x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility")
        }
        _ => Err(BastionError::SafetyBlocked(
            "仅支持打开系统屏幕录制或辅助功能设置".into(),
        )),
    }
}

pub(crate) fn validate_external_url(url: &str) -> Result<&str, BastionError> {
    let clean = url.trim();
    if clean.len() > 2048
        || clean.chars().any(char::is_control)
        || !(clean.starts_with("https://") || clean.starts_with("http://"))
    {
        return Err(BastionError::SafetyBlocked(
            "仅允许打开 http:// 或 https:// 链接".into(),
        ));
    }
    Ok(clean)
}

pub(crate) fn validate_local_port(port: u16) -> Result<String, BastionError> {
    if port == 0 {
        return Err(BastionError::InvalidInput("无效端口号".into()));
    }
    Ok(format!("http://127.0.0.1:{port}"))
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn sanitize_save_filename(default_name: &str) -> String {
    let sanitized: String = default_name
        .chars()
        .filter(|c| !matches!(c, '/' | '\\' | '\0' | '\n' | '\r'))
        .take(128)
        .collect();
    if sanitized.is_empty() {
        "download.bin".to_string()
    } else {
        sanitized
    }
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn normalize_picked_folder_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed == "/" {
        return Some("/".to_string());
    }
    let stripped = trimmed.trim_end_matches('/');
    if stripped.is_empty() {
        Some("/".to_string())
    } else {
        Some(stripped.to_string())
    }
}

#[cfg(target_os = "macos")]
async fn spawn_and_reap_open(args: Vec<String>) -> Result<(), String> {
    let mut child = tokio::process::Command::new("/usr/bin/open")
        .args(&args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| err_to_ipc(BastionError::Io(e)))?;
    tokio::spawn(async move {
        let _ = child.wait().await;
    });
    Ok(())
}

#[tauri::command]
pub async fn open_macos_privacy_pane(pane: String) -> Result<(), String> {
    let url = resolve_macos_privacy_url(&pane).map_err(err_to_ipc)?;
    #[cfg(target_os = "macos")]
    {
        spawn_and_reap_open(vec![url.to_string()]).await?;
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = url;
    }
    Ok(())
}

#[tauri::command]
pub async fn pick_private_key_file() -> Result<Option<String>, String> {
    #[cfg(target_os = "macos")]
    {
        let out = tokio::task::spawn_blocking(|| {
            Command::new("/usr/bin/osascript")
                .args([
                    "-e",
                    r#"POSIX path of (choose file with prompt "选择 SSH 私钥" invisibles true)"#,
                ])
                .output()
        })
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Ok(None);
        }
        let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if p.is_empty() {
            Ok(None)
        } else {
            Ok(Some(p))
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(None)
    }
}

#[tauri::command]
pub async fn import_ssh_key_file(
    source_path: String,
    name: Option<String>,
) -> Result<LocalSshKeyInfo, String> {
    tokio::task::spawn_blocking(move || {
        ssh_config::import_private_key_file(std::path::Path::new(&source_path), name.as_deref())
            .map_err(err_to_ipc)
    })
    .await
    .map_err(|e| err_to_ipc(BastionError::Ssh(e.to_string())))?
}

#[tauri::command]
pub async fn import_ssh_key_content(
    name: String,
    content: String,
) -> Result<LocalSshKeyInfo, String> {
    tokio::task::spawn_blocking(move || {
        ssh_config::import_private_key_content(&name, &content).map_err(err_to_ipc)
    })
    .await
    .map_err(|e| err_to_ipc(BastionError::Ssh(e.to_string())))?
}

#[tauri::command]
pub async fn delete_managed_ssh_key(path: String) -> Result<bool, String> {
    tokio::task::spawn_blocking(move || ssh_config::delete_managed_ssh_key(&path).map_err(err_to_ipc))
        .await
        .map_err(|e| err_to_ipc(BastionError::Ssh(e.to_string())))?
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct MonoFontOption {
    pub label: String,
    pub value: String,
}

fn scan_mono_fonts() -> Vec<MonoFontOption> {
    let mut dirs_to_scan: Vec<PathBuf> = vec![
        PathBuf::from("/System/Library/Fonts"),
        PathBuf::from("/Library/Fonts"),
    ];
    if let Some(home) = dirs::home_dir() {
        dirs_to_scan.push(home.join("Library/Fonts"));
    }

    let mut filenames = Vec::new();
    for dir in dirs_to_scan {
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str() {
                    filenames.push(name.to_ascii_lowercase());
                }
                if entry.file_type().is_ok_and(|t| t.is_dir()) {
                    if let Ok(sub_entries) = std::fs::read_dir(entry.path()) {
                        for sub in sub_entries.flatten() {
                            if let Some(sub_name) = sub.file_name().to_str() {
                                filenames.push(sub_name.to_ascii_lowercase());
                            }
                        }
                    }
                }
            }
        }
    }

    let has_font = |needle: &str| filenames.iter().any(|f| f.contains(needle));

    let mut out = vec![MonoFontOption {
        label: "SF Mono".into(),
        value: "ui-monospace, \"SF Mono\", Menlo, monospace".into(),
    }];

    let candidates: &[(&str, &str, &str)] = &[
        (
            "jetbrainsmononerdfontmono",
            "JetBrainsMono Nerd Font Mono",
            "\"JetBrainsMono Nerd Font Mono\", \"JetBrainsMono Nerd Font\", ui-monospace, \"SF Mono\", Menlo, monospace",
        ),
        (
            "jetbrainsmononerdfont",
            "JetBrainsMono Nerd Font",
            "\"JetBrainsMono Nerd Font\", ui-monospace, \"SF Mono\", Menlo, monospace",
        ),
        (
            "jetbrainsmono",
            "JetBrains Mono",
            "\"JetBrains Mono\", ui-monospace, \"SF Mono\", Menlo, monospace",
        ),
        (
            "firacodenerdfont",
            "FiraCode Nerd Font",
            "\"FiraCode Nerd Font\", ui-monospace, \"SF Mono\", Menlo, monospace",
        ),
        (
            "firacode",
            "Fira Code",
            "\"Fira Code\", ui-monospace, \"SF Mono\", Menlo, monospace",
        ),
        (
            "meslolgs",
            "MesloLGS NF",
            "\"MesloLGS NF\", ui-monospace, \"SF Mono\", Menlo, monospace",
        ),
        (
            "maplemono",
            "Maple Mono",
            "\"Maple Mono\", ui-monospace, \"SF Mono\", Menlo, monospace",
        ),
        (
            "cascadia",
            "Cascadia Code",
            "\"Cascadia Code\", ui-monospace, \"SF Mono\", Menlo, monospace",
        ),
        (
            "hack",
            "Hack",
            "\"Hack\", ui-monospace, \"SF Mono\", Menlo, monospace",
        ),
        (
            "iosevka",
            "Iosevka",
            "\"Iosevka\", ui-monospace, \"SF Mono\", Menlo, monospace",
        ),
        (
            "sourcecodepro",
            "Source Code Pro",
            "\"Source Code Pro\", ui-monospace, \"SF Mono\", Menlo, monospace",
        ),
        (
            "ibmplexmono",
            "IBM Plex Mono",
            "\"IBM Plex Mono\", ui-monospace, \"SF Mono\", Menlo, monospace",
        ),
    ];

    for (needle, label, value) in candidates {
        if has_font(needle) {
            out.push(MonoFontOption {
                label: (*label).into(),
                value: (*value).into(),
            });
        }
    }

    out.push(MonoFontOption {
        label: "Menlo".into(),
        value: "Menlo, Monaco, monospace".into(),
    });
    out
}

#[tauri::command]
pub async fn list_mono_fonts() -> Result<Vec<MonoFontOption>, String> {
    if let Some(cached) = MONO_FONTS_CACHE.get() {
        return Ok(cached.clone());
    }
    tokio::task::spawn_blocking(|| MONO_FONTS_CACHE.get_or_init(scan_mono_fonts).clone())
        .await
        .map_err(|e| err_to_ipc(BastionError::Ssh(e.to_string())))
}

#[tauri::command]
pub async fn pick_local_files() -> Result<Vec<String>, String> {
    #[cfg(target_os = "macos")]
    {
        let out = tokio::task::spawn_blocking(|| {
            Command::new("/usr/bin/osascript")
                .args([
                    "-e",
                    r#"set chosenFiles to choose file with prompt "选择上传文件" with multiple selections allowed"#,
                    "-e",
                    r#"set outText to """#,
                    "-e",
                    "repeat with f in chosenFiles",
                    "-e",
                    r#"set outText to outText & POSIX path of f & linefeed"#,
                    "-e",
                    "end repeat",
                    "-e",
                    "return outText",
                ])
                .output()
        })
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Ok(Vec::new());
        }
        let paths = String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        Ok(paths)
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(Vec::new())
    }
}

#[tauri::command]
pub async fn open_external_url(url: String) -> Result<(), String> {
    let clean = validate_external_url(&url).map_err(err_to_ipc)?;
    #[cfg(target_os = "macos")]
    {
        spawn_and_reap_open(vec!["--".into(), clean.to_string()]).await?;
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = clean;
    }
    Ok(())
}

#[tauri::command]
pub async fn pick_local_file() -> Result<Option<String>, String> {
    #[cfg(target_os = "macos")]
    {
        let out = tokio::task::spawn_blocking(|| {
            Command::new("/usr/bin/osascript")
                .args(["-e", "POSIX path of (choose file)"])
                .output()
        })
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Ok(None);
        }
        let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if p.is_empty() {
            Ok(None)
        } else {
            Ok(Some(p))
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(None)
    }
}

#[tauri::command]
pub async fn pick_local_folder() -> Result<Option<String>, String> {
    #[cfg(target_os = "macos")]
    {
        let out = tokio::task::spawn_blocking(|| {
            Command::new("/usr/bin/osascript")
                .args([
                    "-e",
                    r#"POSIX path of (choose folder with prompt "选择文件夹")"#,
                ])
                .output()
        })
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Ok(None);
        }
        let raw = String::from_utf8_lossy(&out.stdout);
        Ok(normalize_picked_folder_path(&raw))
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(None)
    }
}

#[tauri::command]
pub async fn pick_local_save_path(default_name: String) -> Result<Option<String>, String> {
    #[cfg(target_os = "macos")]
    {
        let safe_name = sanitize_save_filename(&default_name);
        let out = tokio::task::spawn_blocking(move || {
            Command::new("/usr/bin/osascript")
                .args([
                    "-e",
                    "on run argv",
                    "-e",
                    "POSIX path of (choose file name default name (item 1 of argv))",
                    "-e",
                    "end run",
                    "--",
                    &safe_name,
                ])
                .output()
        })
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Ok(None);
        }
        let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if p.is_empty() {
            Ok(None)
        } else {
            Ok(Some(p))
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = default_name;
        Ok(None)
    }
}

#[tauri::command]
pub async fn open_local_url(port: u16) -> Result<(), String> {
    let url = validate_local_port(port).map_err(err_to_ipc)?;
    #[cfg(target_os = "macos")]
    {
        spawn_and_reap_open(vec![url]).await?;
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = url;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_local_url_rejects_zero_port() {
        assert!(validate_local_port(0).is_err());
        assert_eq!(
            validate_local_port(8080).unwrap(),
            "http://127.0.0.1:8080"
        );
    }

    #[test]
    fn open_external_url_blocks_non_http_schemes_and_oversized_urls() {
        assert!(validate_external_url("file:///etc/passwd").is_err());
        assert!(validate_external_url("javascript:alert(1)").is_err());
        assert!(validate_external_url("ssh://root@1.2.3.4").is_err());
        assert!(validate_external_url("https://example.com\nfoo").is_err());
        let oversized = format!("https://example.com/{}", "a".repeat(2040));
        assert!(validate_external_url(&oversized).is_err());
        assert_eq!(
            validate_external_url("  https://example.com/a  ").unwrap(),
            "https://example.com/a"
        );
    }

    #[test]
    fn privacy_pane_whitelist_rejects_arbitrary_values() {
        assert!(resolve_macos_privacy_url("screen_recording").is_ok());
        assert!(resolve_macos_privacy_url("accessibility").is_ok());
        assert!(resolve_macos_privacy_url("full_disk").is_err());
    }

    #[test]
    fn save_filename_sanitization_strips_separators_and_caps_length() {
        assert_eq!(sanitize_save_filename(""), "download.bin");
        assert_eq!(sanitize_save_filename("///\\\0\r\n"), "download.bin");
        assert_eq!(sanitize_save_filename("../etc/passwd"), "..etcpasswd");
        let long = "a".repeat(200);
        assert_eq!(sanitize_save_filename(&long).len(), 128);
    }

    #[test]
    fn picked_folder_path_normalization_strips_trailing_slash_except_root() {
        assert_eq!(normalize_picked_folder_path(""), None);
        assert_eq!(normalize_picked_folder_path("  \n "), None);
        assert_eq!(normalize_picked_folder_path("/\n").as_deref(), Some("/"));
        assert_eq!(normalize_picked_folder_path("///").as_deref(), Some("/"));
        assert_eq!(
            normalize_picked_folder_path("/Users/ops/deploy/\n").as_deref(),
            Some("/Users/ops/deploy")
        );
        assert_eq!(
            normalize_picked_folder_path("/Users/ops/deploy").as_deref(),
            Some("/Users/ops/deploy")
        );
    }
}
