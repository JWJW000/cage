use crate::{CageError, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use walkdir::WalkDir;

pub const DEFAULT_RELEASE_REPO: &str = "JWJW000/cage";
const MAX_CURL_JSON_BYTES: usize = 4 * 1024 * 1024;
const MAX_CURL_STATUS_STDOUT_BYTES: usize = 16 * 1024;
const MAX_CURL_STDERR_BYTES: usize = 32 * 1024;
const MAX_SHA256_FILE_BYTES: u64 = 64 * 1024;
const MAX_ASSET_DOWNLOAD_BYTES: u64 = 256 * 1024 * 1024;
const MAX_TAR_ENTRIES: usize = 10_000;
const MAX_TAR_UNCOMPRESSED_BYTES: u64 = 512 * 1024 * 1024;
const MAX_TAR_LISTING_BYTES: usize = 8 * 1024 * 1024;
static UPDATE_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppUpdateInfo {
    pub current_version: String,
    pub latest_version: String,
    pub has_update: bool,
    pub release_name: String,
    pub release_notes: String,
    pub published_at: Option<String>,
    pub html_url: String,
    pub asset_name: Option<String>,
    pub asset_api_url: Option<String>,
    pub asset_browser_url: Option<String>,
    pub asset_size_bytes: u64,
    pub sha256_asset_api_url: Option<String>,
    pub dmg_asset_api_url: Option<String>,
    pub can_auto_replace: bool,
    pub install_target_path: Option<String>,
    pub checked_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppUpdateInstallResult {
    pub dry_run: bool,
    pub installed_version: String,
    pub replaced_in_place: bool,
    pub target_path: String,
    pub backup_path: Option<String>,
    pub sha256_verified: bool,
    pub should_relaunch: bool,
    pub message: String,
}

pub fn current_app_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

fn parse_semver_full(raw: &str) -> Option<(u64, u64, u64, Vec<String>)> {
    let trimmed = raw.trim();
    let trimmed = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    let without_build = match trimmed.split_once('+') {
        Some((before, build)) => {
            if build.is_empty()
                || build.split('.').any(|s| {
                    s.is_empty() || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
            {
                return None;
            }
            before
        }
        None => trimmed,
    };
    let (core, pre_ids) = match without_build.split_once('-') {
        Some((c, pre)) => {
            if pre.is_empty() {
                return None;
            }
            let ids: Vec<String> = pre.split('.').map(str::to_string).collect();
            if ids.iter().any(|s| {
                s.is_empty() || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }) {
                return None;
            }
            (c, ids)
        }
        None => (without_build, Vec::new()),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = match parts.next() {
        Some(p) => p.parse::<u64>().ok()?,
        None => 0,
    };
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch, pre_ids))
}

pub fn parse_semver(raw: &str) -> Option<(u64, u64, u64, bool)> {
    let (major, minor, patch, pre) = parse_semver_full(raw)?;
    Some((major, minor, patch, !pre.is_empty()))
}

fn cmp_prerelease(a: &[String], b: &[String]) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    for (x, y) in a.iter().zip(b.iter()) {
        let ord = match (x.parse::<u64>(), y.parse::<u64>()) {
            (Ok(nx), Ok(ny)) => nx.cmp(&ny),
            (Ok(_), Err(_)) => Ordering::Less,
            (Err(_), Ok(_)) => Ordering::Greater,
            (Err(_), Err(_)) => x.cmp(y),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    a.len().cmp(&b.len())
}

pub fn is_newer_version(current: &str, latest: &str) -> bool {
    match (parse_semver_full(current), parse_semver_full(latest)) {
        (Some((c1, c2, c3, c_pre)), Some((l1, l2, l3, l_pre))) => {
            if (l1, l2, l3) != (c1, c2, c3) {
                return (l1, l2, l3) > (c1, c2, c3);
            }
            match (c_pre.is_empty(), l_pre.is_empty()) {
                (true, true) => false,
                (false, true) => true,
                (true, false) => false,
                (false, false) => cmp_prerelease(&l_pre, &c_pre) == std::cmp::Ordering::Greater,
            }
        }
        _ => false,
    }
}

/// Detect whether the currently running executable lives inside a writable macOS `.app` bundle
/// (e.g. `/Applications/Cage.app` or `~/Applications/Cage.app`, excluding read-only `/Volumes/` DMGs).
pub fn detect_running_app_bundle() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let bundle = detect_app_bundle_from_exe(&exe)?;
    bundle.join("Contents/Info.plist").is_file().then_some(bundle)
}

pub(crate) fn detect_app_bundle_from_exe(exe: &Path) -> Option<PathBuf> {
    let macos_dir = exe.parent()?;
    if macos_dir.file_name().and_then(|s| s.to_str()) != Some("MacOS") {
        return None;
    }
    let contents_dir = macos_dir.parent()?;
    if contents_dir.file_name().and_then(|s| s.to_str()) != Some("Contents") {
        return None;
    }
    let bundle = contents_dir.parent()?;
    if !bundle
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("app"))
    {
        return None;
    }
    if bundle.to_string_lossy().starts_with("/Volumes/") {
        return None;
    }
    Some(bundle.to_path_buf())
}

fn next_unique_suffix() -> String {
    let seq = UPDATE_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    format!("{}-{}-{}", std::process::id(), seq, nanos)
}

fn open_exclusive_nofollow(path: &Path) -> std::io::Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(path)
}

fn is_dir_writable(dir: &Path) -> bool {
    if fs::symlink_metadata(dir)
        .map(|m| m.file_type().is_symlink() || !m.is_dir())
        .unwrap_or(true)
    {
        return false;
    }
    let probe = dir.join(format!(".cage-update-probe-{}", next_unique_suffix()));
    match open_exclusive_nofollow(&probe) {
        Ok(_) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

struct TempPathGuard {
    path: PathBuf,
    armed: bool,
}

impl TempPathGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempPathGuard {
    fn drop(&mut self) {
        if self.armed {
            if fs::symlink_metadata(&self.path)
                .map(|m| m.is_dir() && !m.file_type().is_symlink())
                .unwrap_or(false)
            {
                let _ = fs::remove_dir_all(&self.path);
            } else {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}

fn resolve_github_token() -> Option<String> {
    for key in ["GITHUB_TOKEN", "GH_TOKEN"] {
        if let Ok(v) = std::env::var(key) {
            let t = v.trim();
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }
    #[cfg(target_os = "macos")]
    const GH_CANDIDATES: &[&str] = &["/opt/homebrew/bin/gh", "/usr/local/bin/gh"];
    #[cfg(not(target_os = "macos"))]
    const GH_CANDIDATES: &[&str] = &["/usr/local/bin/gh", "/usr/bin/gh", "gh"];

    for gh_bin in GH_CANDIDATES {
        let mut cmd = Command::new(gh_bin);
        cmd.args(["auth", "token"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => break,
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break Some(st),
                Ok(None) => {
                    if std::time::Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        break None;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
            }
        };
        if let Some(st) = status {
            if st.success() {
                if let Some(mut stdout) = child.stdout.take() {
                    let mut buf = Vec::new();
                    let _ = std::io::Read::take(&mut stdout, 4096).read_to_end(&mut buf);
                    let tok = String::from_utf8_lossy(&buf).trim().to_string();
                    if !tok.is_empty() {
                        return Some(tok);
                    }
                }
            }
        }
        break;
    }
    None
}

pub(crate) fn sanitize_curl_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CageError::SafetyBlocked("更新 URL 不能为空".into()));
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '"' | '\'' | '\\'))
    {
        return Err(CageError::SafetyBlocked(
            "更新 URL 包含非法控制字符、空白或引号".into(),
        ));
    }
    let prefix = trimmed.get(..8).unwrap_or("");
    if !prefix.eq_ignore_ascii_case("https://") {
        return Err(CageError::SafetyBlocked(
            "更新请求仅允许使用 https:// 协议".into(),
        ));
    }
    let rest = &trimmed[8..];
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if rest.is_empty() || rest.starts_with('/') || authority.is_empty() || authority.contains('@') {
        return Err(CageError::SafetyBlocked("更新 URL 缺少合法主机名或包含凭据".into()));
    }
    Ok(format!("https://{rest}"))
}

pub(crate) fn validate_safe_release_component(raw: &str, label: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.chars().any(|c| c.is_control())
    {
        return Err(CageError::SafetyBlocked(format!(
            "Release {label} 包含非法路径字符"
        )));
    }
    Ok(trimmed.to_string())
}

pub(crate) fn sanitize_curl_header_value(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed
        .chars()
        .any(|c| c.is_control() || matches!(c, '\r' | '\n' | '\0' | '"' | '\\'))
    {
        return Err(CageError::SafetyBlocked(
            "请求头包含非法控制字符或引号".into(),
        ));
    }
    Ok(trimmed.to_string())
}

pub(crate) fn url_host_allows_github_token(safe_url: &str) -> bool {
    let Some(rest) = safe_url.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let host = match authority.rsplit_once(':') {
        Some((h, "443")) => h,
        Some(_) => return false,
        None => authority,
    };
    matches!(
        host.to_ascii_lowercase().as_str(),
        "api.github.com" | "github.com"
    )
}

fn run_curl_with_bounded_pipes(
    mut child: std::process::Child,
    cfg: &str,
    max_stdout: usize,
) -> Result<(std::process::ExitStatus, Vec<u8>, Vec<u8>)> {
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(cfg.as_bytes());
    }
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let out_handle = std::thread::spawn(move || -> (Vec<u8>, bool) {
        let mut buf = Vec::new();
        let mut overflow = false;
        if let Some(pipe) = stdout_pipe {
            let mut limited = pipe.take((max_stdout as u64).saturating_add(1));
            let _ = limited.read_to_end(&mut buf);
            if buf.len() > max_stdout {
                overflow = true;
                buf.truncate(max_stdout);
            }
        }
        (buf, overflow)
    });

    let err_handle = std::thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(pipe) = stderr_pipe {
            let mut limited = pipe.take(MAX_CURL_STDERR_BYTES as u64);
            let _ = limited.read_to_end(&mut buf);
        }
        buf
    });

    let (stdout_bytes, overflow) = out_handle.join().unwrap_or_default();
    if overflow {
        let _ = child.kill();
        let _ = child.wait();
        let _ = err_handle.join();
        return Err(CageError::SafetyBlocked(
            "更新服务器响应体积超出安全上限，已中止下载".into(),
        ));
    }

    let status = child
        .wait()
        .map_err(|e| CageError::Command(format!("网络请求中断: {e}")))?;
    let stderr_bytes = err_handle.join().unwrap_or_default();
    Ok((status, stdout_bytes, stderr_bytes))
}

fn curl_get_direct(
    url: &str,
    accept: &str,
    token: Option<&str>,
    out_file: Option<&Path>,
    timeout_secs: u32,
    max_filesize: u64,
) -> Result<(u16, String)> {
    let safe_url = sanitize_curl_url(url)?;
    let safe_accept = sanitize_curl_header_value(accept)?;
    let safe_token = match token {
        Some(t) if url_host_allows_github_token(&safe_url) => {
            Some(sanitize_curl_header_value(t)?)
        }
        _ => None,
    };

    let mut cfg = String::new();
    cfg.push_str(&format!("url = \"{safe_url}\"\n"));
    cfg.push_str(&format!("header = \"Accept: {safe_accept}\"\n"));
    cfg.push_str("header = \"User-Agent: Cage-Desktop-Updater\"\n");
    cfg.push_str("header = \"X-GitHub-Api-Version: 2022-11-28\"\n");
    if let Some(tok) = safe_token {
        cfg.push_str(&format!("header = \"Authorization: Bearer {tok}\"\n"));
    }

    let mut cmd = Command::new("/usr/bin/curl");
    crate::system::clear_proxy_env(&mut cmd);
    cmd.arg("-q")
        .arg("-g")
        .arg("--noproxy")
        .arg("*")
        .arg("--tlsv1.2")
        .arg("--proto")
        .arg("=https")
        .arg("--proto-redir")
        .arg("=https")
        .arg("--max-redirs")
        .arg("5")
        .arg("--max-filesize")
        .arg(max_filesize.to_string())
        .arg("-sS")
        .arg("-L")
        .arg("--connect-timeout")
        .arg("8")
        .arg("--max-time")
        .arg(timeout_secs.to_string())
        .arg("-K")
        .arg("-");

    let max_stdout = if let Some(dest) = out_file {
        cmd.arg("-o").arg(dest).arg("-w").arg("%{http_code}");
        MAX_CURL_STATUS_STDOUT_BYTES
    } else {
        cmd.arg("-w").arg("\n__HTTP_STATUS__:%{http_code}");
        MAX_CURL_JSON_BYTES
    };

    let child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| CageError::Command(format!("启动 curl 失败: {e}")))?;

    let (status, stdout_bytes, stderr_bytes) =
        run_curl_with_bounded_pipes(child, &cfg, max_stdout)?;

    if !status.success() {
        let err = crate::guard::redact_secrets_in_text(
            String::from_utf8_lossy(&stderr_bytes).trim(),
        );
        return Err(CageError::Command(format!(
            "连接 GitHub Releases 失败（直连）: {err}"
        )));
    }

    let raw = String::from_utf8_lossy(&stdout_bytes).to_string();
    if out_file.is_some() {
        let code = raw.trim().parse::<u16>().unwrap_or(0);
        return Ok((code, String::new()));
    }

    if let Some((body, code_str)) = raw.rsplit_once("\n__HTTP_STATUS__:") {
        let code = code_str.trim().parse::<u16>().unwrap_or(0);
        Ok((code, body.to_string()))
    } else {
        Ok((0, raw))
    }
}

/// Download a GitHub Release asset directly without leaking the `Authorization` header
/// to cross-host S3/CDN redirects (`objects.githubusercontent.com` rejects dual auth with HTTP 400).
fn curl_download_asset_direct(
    url: &str,
    token: Option<&str>,
    dest: &Path,
    timeout_secs: u32,
    max_filesize: u64,
) -> Result<u16> {
    let safe_url = sanitize_curl_url(url)?;
    let safe_token = match token {
        Some(t) if url_host_allows_github_token(&safe_url) => {
            Some(sanitize_curl_header_value(t)?)
        }
        _ => None,
    };

    let mut cfg = String::new();
    cfg.push_str(&format!("url = \"{safe_url}\"\n"));
    cfg.push_str("header = \"Accept: application/octet-stream\"\n");
    cfg.push_str("header = \"User-Agent: Cage-Desktop-Updater\"\n");
    cfg.push_str("header = \"X-GitHub-Api-Version: 2022-11-28\"\n");
    if let Some(tok) = safe_token {
        cfg.push_str(&format!("header = \"Authorization: Bearer {tok}\"\n"));
    }

    let mut cmd = Command::new("/usr/bin/curl");
    crate::system::clear_proxy_env(&mut cmd);
    let child = cmd
        .arg("-q")
        .arg("-g")
        .arg("--noproxy")
        .arg("*")
        .arg("--tlsv1.2")
        .arg("--proto")
        .arg("=https")
        .arg("--proto-redir")
        .arg("=https")
        .arg("--max-filesize")
        .arg(max_filesize.to_string())
        .arg("-sS")
        .arg("--connect-timeout")
        .arg("8")
        .arg("--max-time")
        .arg(timeout_secs.to_string())
        .arg("-K")
        .arg("-")
        .arg("-o")
        .arg(dest)
        .arg("-w")
        .arg("%{http_code}\n%{redirect_url}")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| CageError::Command(format!("启动 curl 下载失败: {e}")))?;

    let (status, stdout_bytes, stderr_bytes) =
        run_curl_with_bounded_pipes(child, &cfg, MAX_CURL_STATUS_STDOUT_BYTES)?;

    if !status.success() {
        let err = crate::guard::redact_secrets_in_text(
            String::from_utf8_lossy(&stderr_bytes).trim(),
        );
        let _ = fs::remove_file(dest);
        return Err(CageError::Command(format!("直连下载更新包失败: {err}")));
    }

    let meta = String::from_utf8_lossy(&stdout_bytes);
    let mut lines = meta.lines();
    let code = lines
        .next()
        .and_then(|s| s.trim().parse::<u16>().ok())
        .unwrap_or(0);
    let redirect_url = lines.next().unwrap_or("").trim();

    if matches!(code, 301 | 302 | 303 | 307 | 308) && !redirect_url.is_empty() {
        let safe_redirect = sanitize_curl_url(redirect_url)?;
        let _ = fs::remove_file(dest);
        let (final_code, _) = curl_get_direct(
            &safe_redirect,
            "application/octet-stream",
            None,
            Some(dest),
            timeout_secs,
            max_filesize,
        )?;
        return Ok(final_code);
    }

    Ok(code)
}

pub(crate) fn parse_release_payload(
    json_text: &str,
    current_version: &str,
    arch: &str,
    app_bundle: Option<&Path>,
) -> Result<AppUpdateInfo> {
    let v: Value = serde_json::from_str(json_text)
        .map_err(|e| CageError::Command(format!("解析 GitHub Release 响应失败: {e}")))?;

    let tag = v
        .get("tag_name")
        .and_then(|x| x.as_str())
        .ok_or_else(|| CageError::NotFound("未在 Release 响应中找到 tag_name".into()))?;
    let latest_version =
        validate_safe_release_component(tag.trim_start_matches(['v', 'V']), "版本号")?;
    let has_update = is_newer_version(current_version, tag);

    let release_name = v
        .get("name")
        .and_then(|x| x.as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(tag)
        .to_string();
    let release_notes = v
        .get("body")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let published_at = v
        .get("published_at")
        .and_then(|x| x.as_str())
        .map(|s| s.to_string());
    let html_url = v
        .get("html_url")
        .and_then(|x| x.as_str())
        .unwrap_or("https://github.com/JWJW000/cage/releases")
        .to_string();

    let arch_needle = if arch == "aarch64" || arch == "arm64" {
        "macos-arm64"
    } else {
        "macos-x64"
    };

    let assets = v
        .get("assets")
        .and_then(|x| x.as_array())
        .cloned()
        .unwrap_or_default();

    let find_asset = |pred: &dyn Fn(&str) -> bool| -> Option<&Value> {
        assets.iter().find(|a| {
            a.get("name")
                .and_then(|n| n.as_str())
                .map(pred)
                .unwrap_or(false)
        })
    };

    let app_tar = find_asset(&|n| {
        (n.contains(arch_needle) || n.contains("universal")) && n.ends_with(".app.tar.gz")
    });

    let dmg_asset = find_asset(&|n| {
        (n.contains(arch_needle) || n.contains("universal")) && n.ends_with(".dmg")
    });

    let primary = app_tar.or(dmg_asset);
    let asset_name = match primary
        .and_then(|a| a.get("name"))
        .and_then(|x| x.as_str())
    {
        Some(n) => Some(validate_safe_release_component(n, "安装包文件名")?),
        None => None,
    };
    let asset_api_url = primary
        .and_then(|a| a.get("url"))
        .and_then(|x| x.as_str())
        .map(|s| s.to_string());
    let asset_browser_url = primary
        .and_then(|a| a.get("browser_download_url"))
        .and_then(|x| x.as_str())
        .map(|s| s.to_string());
    let asset_size_bytes = primary
        .and_then(|a| a.get("size"))
        .and_then(|x| x.as_u64())
        .unwrap_or(0);

    let sha256_asset_api_url = asset_name.as_deref().and_then(|aname| {
        let target_sha = format!("{aname}.sha256");
        find_asset(&|n| n == target_sha)
            .and_then(|a| a.get("url"))
            .and_then(|x| x.as_str())
            .map(|s| s.to_string())
    });

    let dmg_asset_api_url = dmg_asset
        .and_then(|a| a.get("url"))
        .and_then(|x| x.as_str())
        .map(|s| s.to_string());

    let can_auto_replace = app_bundle
        .and_then(|p| p.parent())
        .map(is_dir_writable)
        .unwrap_or(false)
        && app_tar.is_some();

    Ok(AppUpdateInfo {
        current_version: current_version.to_string(),
        latest_version,
        has_update,
        release_name,
        release_notes,
        published_at,
        html_url,
        asset_name,
        asset_api_url,
        asset_browser_url,
        asset_size_bytes,
        sha256_asset_api_url,
        dmg_asset_api_url,
        can_auto_replace,
        install_target_path: app_bundle.map(|p| p.display().to_string()),
        checked_at: Utc::now().to_rfc3339(),
    })
}

/// Check GitHub Releases (`JWJW000/cage`) for a newer version of Cage (direct-first, supports private repos via `gh auth token`).
fn fetch_github_latest_release_json(token: &mut Option<String>) -> Result<(u16, String)> {
    let url = format!("https://api.github.com/repos/{DEFAULT_RELEASE_REPO}/releases/latest");
    let (mut code, mut body) = curl_get_direct(
        &url,
        "application/vnd.github+json",
        token.as_deref(),
        None,
        15,
        MAX_CURL_JSON_BYTES as u64,
    )?;
    if code == 401 && token.is_some() {
        let (retry_code, retry_body) = curl_get_direct(
            &url,
            "application/vnd.github+json",
            None,
            None,
            15,
            MAX_CURL_JSON_BYTES as u64,
        )?;
        if (200..300).contains(&retry_code) {
            code = retry_code;
            body = retry_body;
            *token = None;
        }
    }
    Ok((code, body))
}

pub fn check_for_updates() -> Result<AppUpdateInfo> {
    let mut token = resolve_github_token();
    check_for_updates_with_token(&mut token)
}

fn check_for_updates_with_token(token: &mut Option<String>) -> Result<AppUpdateInfo> {
    let (code, body) = fetch_github_latest_release_json(token)?;

    if code == 404 || code == 401 || code == 403 {
        return Err(CageError::Command(if token.is_none() {
            "无法读取私有仓库 Release（请先在终端登录 `gh auth login` 或配置 GITHUB_TOKEN）".into()
        } else {
            format!("GitHub Releases 请求返回 HTTP {code}，请确认仓库已发布 Release 且当前账号具备访问权限")
        }));
    }
    if !(200..300).contains(&code) {
        return Err(CageError::Command(format!(
            "检查更新失败：GitHub API 返回 HTTP {code}"
        )));
    }

    let current = current_app_version();
    let app_bundle = detect_running_app_bundle();
    parse_release_payload(&body, &current, std::env::consts::ARCH, app_bundle.as_deref())
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(crate) fn compute_file_sha256(path: &Path) -> Result<String> {
    #[cfg(target_os = "macos")]
    let out = Command::new("/usr/bin/shasum")
        .args(["-a", "256", "--"])
        .arg(path)
        .output()
        .map_err(|e| CageError::Command(format!("执行 shasum 校验失败: {e}")))?;
    #[cfg(not(target_os = "macos"))]
    let out = Command::new("sha256sum")
        .arg("--")
        .arg(path)
        .output()
        .map_err(|e| CageError::Command(format!("执行 sha256sum 校验失败: {e}")))?;
    if !out.status.success() {
        return Err(CageError::Command("计算文件 SHA256 失败".into()));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let hash = text
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if !is_valid_sha256_hex(&hash) {
        return Err(CageError::Command("无效的 SHA256 摘要输出".into()));
    }
    Ok(hash)
}

fn read_sha256_file_bounded(path: &Path) -> Result<String> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(CageError::SafetyBlocked(
            "SHA256 校验文件不是普通文件，已拒绝读取".into(),
        ));
    }
    if meta.len() > MAX_SHA256_FILE_BYTES {
        return Err(CageError::SafetyBlocked(
            "SHA256 校验文件体积异常，已拒绝读取".into(),
        ));
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let f = opts.open(path)?;
    if !f.metadata()?.is_file() {
        return Err(CageError::SafetyBlocked(
            "SHA256 校验文件不是普通文件，已拒绝读取".into(),
        ));
    }
    let mut buf = Vec::with_capacity((meta.len() as usize).min(4096));
    f.take(MAX_SHA256_FILE_BYTES).read_to_end(&mut buf)?;
    String::from_utf8(buf)
        .map_err(|_| CageError::Command("远端 .sha256 校验文件包含非法非 UTF-8 内容".into()))
}

pub(crate) fn verify_sha256_against_text(file_path: &Path, expected_text: &str) -> Result<bool> {
    let expected = expected_text
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if !is_valid_sha256_hex(&expected) {
        return Err(CageError::Command("远端 .sha256 校验文件格式异常".into()));
    }
    let actual = compute_file_sha256(file_path)?;
    if actual != expected {
        return Err(CageError::SafetyBlocked(format!(
            "SHA256 校验失败（期望 {}…，实际 {}…），已中止安装以防包体损坏或被篡改",
            &expected[..12],
            &actual[..12]
        )));
    }
    Ok(true)
}

fn tar_binary() -> &'static str {
    if cfg!(target_os = "macos") {
        "/usr/bin/tar"
    } else {
        "tar"
    }
}

fn validate_tar_member_path(path: &str) -> Result<Vec<String>> {
    if path.is_empty()
        || path.starts_with('/')
        || path.contains('\\')
        || path.chars().any(|c| c.is_control())
    {
        return Err(CageError::SafetyBlocked(format!(
            "更新归档包含非法路径条目: {path}"
        )));
    }
    let mut normalized = Vec::new();
    for comp in Path::new(path).components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.is_empty() {
                    return Err(CageError::SafetyBlocked("更新归档包含空路径段".into()));
                }
                normalized.push(s.into_owned());
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(CageError::SafetyBlocked(format!(
                    "更新归档包含目录逃逸路径: {path}"
                )));
            }
        }
    }
    if normalized.is_empty() && path != "." && path != "./" {
        return Err(CageError::SafetyBlocked(format!(
            "更新归档包含无效路径: {path}"
        )));
    }
    Ok(normalized)
}

fn validate_tar_symlink_target(link_parts: &[String], target: &str) -> Result<()> {
    if target.is_empty()
        || target.starts_with('/')
        || target.contains('\\')
        || target.chars().any(|c| c.is_control())
    {
        return Err(CageError::SafetyBlocked(format!(
            "更新归档包含越界或绝对软链目标: {target}"
        )));
    }
    let mut depth: isize = (link_parts.len().saturating_sub(1)) as isize;
    for comp in Path::new(target).components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(_) => depth += 1,
            Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return Err(CageError::SafetyBlocked(format!(
                        "更新归档包含逃逸解压目录的软链目标: {target}"
                    )));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(CageError::SafetyBlocked(format!(
                    "更新归档包含绝对软链目标: {target}"
                )));
            }
        }
    }
    Ok(())
}

fn parse_tar_verbose_line(line: &str, require_numeric_owner: bool) -> Result<(char, u64, &str)> {
    let mut iter = line.char_indices().peekable();
    let mut tokens: Vec<(usize, usize, &str)> = Vec::new();
    while let Some(&(start, ch)) = iter.peek() {
        if ch.is_ascii_whitespace() {
            iter.next();
            continue;
        }
        let mut end = start;
        while let Some(&(i, c)) = iter.peek() {
            if c.is_ascii_whitespace() {
                break;
            }
            end = i + c.len_utf8();
            iter.next();
        }
        tokens.push((start, end, &line[start..end]));
        if tokens.len() >= 8 {
            break;
        }
    }
    let Some(&(_, _, mode)) = tokens.first() else {
        return Err(CageError::SafetyBlocked("更新归档清单存在空条目".into()));
    };
    let entry_type = mode
        .chars()
        .next()
        .ok_or_else(|| CageError::SafetyBlocked("更新归档条目缺少权限字段".into()))?;

    // Check GNU tar layout: mode owner/group size YYYY-MM-DD HH:MM name
    if tokens.len() >= 5 {
        let owner_group = tokens[1].2;
        let size_tok = tokens[2].2;
        let d = tokens[3].2;
        let t = tokens[4].2;
        let is_gnu_owner = owner_group.split_once('/').is_some_and(|(u, g)| {
            !u.is_empty()
                && !g.is_empty()
                && (!require_numeric_owner
                    || (u.bytes().all(|b| b.is_ascii_digit())
                        && g.bytes().all(|b| b.is_ascii_digit())))
        });
        let db = d.as_bytes();
        let is_gnu_date = db.len() == 10
            && db[4] == b'-'
            && db[7] == b'-'
            && db[0..4].iter().all(|b| b.is_ascii_digit())
            && db[5..7].iter().all(|b| b.is_ascii_digit())
            && db[8..10].iter().all(|b| b.is_ascii_digit())
            && t.split(':').count() >= 2
            && t.split(':')
                .all(|seg| seg.len() == 2 && seg.bytes().all(|b| b.is_ascii_digit()));
        if is_gnu_owner && is_gnu_date {
            if let Ok(size) = size_tok.parse::<u64>() {
                let tail = line[tokens[4].1..]
                    .strip_prefix(' ')
                    .unwrap_or(line[tokens[4].1..].trim_start());
                return Ok((entry_type, size, tail));
            }
        }
    }

    // Check BSD tar layout (LC_ALL=C): mode nlink owner group size MMM DD HH:MM|YYYY name
    if tokens.len() >= 8 {
        let nlink_ok = tokens[1].2.parse::<u64>().is_ok();
        let owner_ok = !require_numeric_owner
            || (tokens[2].2.bytes().all(|b| b.is_ascii_digit())
                && !tokens[2].2.is_empty()
                && tokens[3].2.bytes().all(|b| b.is_ascii_digit())
                && !tokens[3].2.is_empty());
        let month = tokens[5].2;
        let is_bsd_month = matches!(
            month,
            "Jan" | "Feb" | "Mar" | "Apr" | "May" | "Jun" | "Jul" | "Aug" | "Sep" | "Oct" | "Nov" | "Dec"
        );
        let day_ok = tokens[6].2.parse::<u8>().is_ok_and(|d| (1..=31).contains(&d));
        let year_or_time = tokens[7].2;
        let yt_ok = (year_or_time.len() == 4 && year_or_time.bytes().all(|b| b.is_ascii_digit()))
            || (year_or_time.len() == 5
                && year_or_time.as_bytes()[2] == b':'
                && year_or_time.as_bytes()[0..2].iter().all(|b| b.is_ascii_digit())
                && year_or_time.as_bytes()[3..5].iter().all(|b| b.is_ascii_digit()));
        if nlink_ok && owner_ok && is_bsd_month && day_ok && yt_ok {
            if let Ok(size) = tokens[4].2.parse::<u64>() {
                let tail = line[tokens[7].1..]
                    .strip_prefix(' ')
                    .unwrap_or(line[tokens[7].1..].trim_start());
                return Ok((entry_type, size, tail));
            }
        }
    }

    Err(CageError::SafetyBlocked(format!(
        "无法解析更新归档清单行，已拒绝解压: {line}"
    )))
}

#[cfg(test)]
fn audit_tar_listing(listing: &str, allow_symlinks: bool) -> Result<()> {
    audit_tar_listing_inner(listing, allow_symlinks, false)
}

fn resolve_tar_components_through_symlinks(
    base: &[String],
    rel: &str,
    symlinks: &HashMap<Vec<String>, String>,
    hops: &mut usize,
) -> Result<Vec<String>> {
    if rel.starts_with('/')
        || rel.contains('\\')
        || rel.chars().any(|c| c.is_control())
    {
        return Err(CageError::SafetyBlocked(format!(
            "更新归档包含越界或绝对软链目标: {rel}"
        )));
    }
    let mut cur = base.to_vec();
    for comp in Path::new(rel).components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if cur.pop().is_none() {
                    return Err(CageError::SafetyBlocked(format!(
                        "更新归档包含逃逸解压目录的软链链目标: {rel}"
                    )));
                }
            }
            Component::Normal(seg) => {
                cur.push(seg.to_string_lossy().into_owned());
                let cur_key = tar_symlink_key(&cur);
                if let Some(target) = symlinks.get(&cur_key).cloned() {
                    *hops += 1;
                    if *hops > 32 {
                        return Err(CageError::SafetyBlocked(format!(
                            "更新归档包含循环或过深软链链: {rel}"
                        )));
                    }
                    let link_parent = cur[..cur.len() - 1].to_vec();
                    cur = resolve_tar_components_through_symlinks(
                        &link_parent,
                        &target,
                        symlinks,
                        hops,
                    )?;
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(CageError::SafetyBlocked(format!(
                    "更新归档包含绝对软链目标: {rel}"
                )));
            }
        }
    }
    Ok(cur)
}

fn tar_symlink_key(parts: &[String]) -> Vec<String> {
    parts.iter().map(|s| s.to_ascii_lowercase()).collect()
}

fn resolve_tar_member_parent(
    parts: &[String],
    symlinks: &HashMap<Vec<String>, String>,
) -> Result<Vec<String>> {
    if parts.len() <= 1 {
        return Ok(Vec::new());
    }
    let parent_rel = parts[..parts.len() - 1].join("/");
    let mut hops = 0usize;
    resolve_tar_components_through_symlinks(&[], &parent_rel, symlinks, &mut hops)
}

fn audit_tar_listing_inner(
    listing: &str,
    allow_symlinks: bool,
    require_numeric_owner: bool,
) -> Result<()> {
    let mut entry_count = 0usize;
    let mut total_bytes = 0u64;
    let mut symlinks: HashMap<Vec<String>, String> = HashMap::new();

    for raw_line in listing.lines() {
        if raw_line.trim().is_empty() {
            continue;
        }
        entry_count += 1;
        if entry_count > MAX_TAR_ENTRIES {
            return Err(CageError::SafetyBlocked(
                "更新归档条目数量超出安全上限，已中止解压".into(),
            ));
        }

        let (entry_type, size, tail) = parse_tar_verbose_line(raw_line, require_numeric_owner)?;
        total_bytes = total_bytes.saturating_add(size);
        if total_bytes > MAX_TAR_UNCOMPRESSED_BYTES {
            return Err(CageError::SafetyBlocked(
                "更新归档解压总大小超出安全上限，已中止解压".into(),
            ));
        }

        match entry_type {
            '-' | 'd' => {
                if tail.contains(" link to ") {
                    return Err(CageError::SafetyBlocked(format!(
                        "更新归档包含硬链接条目，已拒绝解压: {tail}"
                    )));
                }
                let parts = validate_tar_member_path(tail)?;
                let parent_resolved = resolve_tar_member_parent(&parts, &symlinks)?;
                if let Some(leaf) = parts.last() {
                    let mut full = parent_resolved;
                    full.push(leaf.clone());
                    if symlinks.contains_key(&tar_symlink_key(&full)) {
                        return Err(CageError::SafetyBlocked(format!(
                            "更新归档试图通过既有软链覆盖路径，已拒绝解压: {tail}"
                        )));
                    }
                }
            }
            'l' => {
                if !allow_symlinks {
                    return Err(CageError::SafetyBlocked(format!(
                        "CLI 更新归档不允许包含符号链接: {tail}"
                    )));
                }
                if tail.matches(" -> ").count() != 1 {
                    return Err(CageError::SafetyBlocked(format!(
                        "更新归档软链格式异常，已拒绝解压: {tail}"
                    )));
                }
                let Some((link_path, target)) = tail.split_once(" -> ") else {
                    return Err(CageError::SafetyBlocked(format!(
                        "无法解析更新归档软链目标: {tail}"
                    )));
                };
                let link_parts = validate_tar_member_path(link_path)?;
                validate_tar_symlink_target(&link_parts, target)?;
                let resolved_parent = resolve_tar_member_parent(&link_parts, &symlinks)?;
                let mut resolved_link = resolved_parent.clone();
                if let Some(leaf) = link_parts.last() {
                    resolved_link.push(leaf.clone());
                }
                let mut hops = 0usize;
                resolve_tar_components_through_symlinks(
                    &resolved_parent,
                    target,
                    &symlinks,
                    &mut hops,
                )?;
                symlinks.insert(tar_symlink_key(&resolved_link), target.to_string());
            }
            other => {
                return Err(CageError::SafetyBlocked(format!(
                    "更新归档包含禁止的文件类型 '{other}'（硬链接/设备/FIFO），已拒绝解压"
                )));
            }
        }
    }

    for (link_parts, target) in &symlinks {
        let parent = &link_parts[..link_parts.len().saturating_sub(1)];
        let mut hops = 0usize;
        resolve_tar_components_through_symlinks(parent, target, &symlinks, &mut hops)?;
    }

    if entry_count == 0 {
        return Err(CageError::SafetyBlocked("更新归档为空，已拒绝安装".into()));
    }
    Ok(())
}

pub(crate) fn extract_tar_archive_safely(
    archive_path: &Path,
    stage_dir: &Path,
    allow_symlinks: bool,
) -> Result<()> {
    let mut list_child = Command::new(tar_binary())
        .env("LC_ALL", "C")
        .args(["--numeric-owner", "-tzvf"])
        .arg(archive_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| CageError::Command(format!("审计更新归档失败: {e}")))?;

    // Drain stderr concurrently on a bounded thread to prevent pipe buffer deadlocks.
    let stderr_handle = list_child.stderr.take().map(|err_pipe| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let mut limited = err_pipe.take(64 * 1024);
            let _ = limited.read_to_end(&mut buf);
        })
    });

    let mut list_buf = Vec::new();
    if let Some(pipe) = list_child.stdout.take() {
        let mut limited = pipe.take((MAX_TAR_LISTING_BYTES as u64).saturating_add(1));
        let _ = limited.read_to_end(&mut list_buf);
    }
    if list_buf.len() > MAX_TAR_LISTING_BYTES {
        let _ = list_child.kill();
        let _ = list_child.wait();
        if let Some(h) = stderr_handle {
            let _ = h.join();
        }
        return Err(CageError::SafetyBlocked(
            "更新归档清单体积超出安全上限，已中止解压".into(),
        ));
    }
    let list_status = list_child
        .wait()
        .map_err(|e| CageError::Command(format!("等待归档审计失败: {e}")))?;
    if let Some(h) = stderr_handle {
        let _ = h.join();
    }
    if !list_status.success() {
        return Err(CageError::Command("读取更新归档内容清单失败".into()));
    }
    let listing = String::from_utf8_lossy(&list_buf);
    audit_tar_listing_inner(&listing, allow_symlinks, true)?;

    let mut extract = Command::new(tar_binary());
    extract
        .arg("-xzf")
        .arg(archive_path)
        .arg("-C")
        .arg(stage_dir)
        .args(["--no-same-owner", "--no-same-permissions"]);
    #[cfg(target_os = "macos")]
    extract.args(["--no-xattrs", "--no-acls", "--no-fflags"]);

    let tar_status = extract
        .status()
        .map_err(|e| CageError::Command(format!("解压更新包失败: {e}")))?;
    if !tar_status.success() {
        return Err(CageError::Command("解压更新归档失败".into()));
    }
    verify_tree_symlinks_confined(stage_dir, allow_symlinks)
}

fn verify_tree_symlinks_confined(root: &Path, allow_symlinks: bool) -> Result<()> {
    let canon_root = fs::canonicalize(root)?;
    for entry in WalkDir::new(root).follow_links(false) {
        let entry = entry.map_err(|e| CageError::Command(format!("校验解压目录失败: {e}")))?;
        let ft = entry.file_type();
        if ft.is_symlink() {
            if !allow_symlinks {
                return Err(CageError::SafetyBlocked(
                    "解压产物中发现意外符号链接，已中止安装".into(),
                ));
            }
            let target = fs::read_link(entry.path())?;
            if target.is_absolute() {
                return Err(CageError::SafetyBlocked(
                    "解压产物包含绝对路径符号链接，已中止安装".into(),
                ));
            }
            match fs::canonicalize(entry.path()) {
                Ok(resolved) => {
                    if !resolved.starts_with(&canon_root) {
                        return Err(CageError::SafetyBlocked(
                            "解压产物符号链接逃逸解压目录，已中止安装".into(),
                        ));
                    }
                }
                Err(_) => {
                    return Err(CageError::SafetyBlocked(
                        "解压产物包含悬空或不可解析符号链接，已中止安装".into(),
                    ));
                }
            }
        } else if !ft.is_file() && !ft.is_dir() {
            return Err(CageError::SafetyBlocked(
                "解压产物包含非法特殊文件类型，已中止安装".into(),
            ));
        }
    }
    Ok(())
}

#[cfg(unix)]
struct UpdateLockGuard {
    _file: fs::File,
}

#[cfg(unix)]
fn acquire_update_lock(updates_root: &Path) -> Result<UpdateLockGuard> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::os::unix::io::AsRawFd;
    ensure_private_dir(updates_root)?;
    let lock_path = updates_root.join(".update.lock");
    if let Ok(meta) = fs::symlink_metadata(&lock_path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(CageError::SafetyBlocked(format!(
                "安全拦截：更新锁文件不是普通文件 {}",
                lock_path.display()
            )));
        }
    }
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&lock_path)?;
    if !file.metadata()?.is_file() {
        return Err(CageError::SafetyBlocked(format!(
            "安全拦截：更新锁文件不是普通文件 {}",
            lock_path.display()
        )));
    }
    let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    loop {
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc == 0 {
            return Ok(UpdateLockGuard { _file: file });
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::Interrupted {
            return Err(CageError::Io(err));
        }
    }
}

fn check_cli_exe_replaceable(current_exe: &Path) -> Result<()> {
    let mut check_paths = vec![current_exe.to_path_buf()];
    if let Ok(canon) = fs::canonicalize(current_exe) {
        if canon != current_exe {
            check_paths.push(canon);
        }
    }
    for p in &check_paths {
        let s = p.to_string_lossy();
        let lower = s.to_ascii_lowercase();
        if s.starts_with("/opt/homebrew/")
            || s.starts_with("/usr/local/Cellar/")
            || s.starts_with("/home/linuxbrew/")
            || lower.contains("/cellar/cage/")
        {
            return Err(CageError::SafetyBlocked(format!(
                "当前 CLI 由 Homebrew 管理（{}），请运行 `brew upgrade cage` 更新",
                p.display()
            )));
        }
        if lower.contains(".app/contents/") {
            return Err(CageError::SafetyBlocked(format!(
                "当前 CLI 位于已签名桌面应用包内（{}），请通过桌面端更新 Cage.app",
                p.display()
            )));
        }
    }
    if let Ok(meta) = fs::symlink_metadata(current_exe) {
        if meta.file_type().is_symlink() {
            return Err(CageError::SafetyBlocked(format!(
                "当前 CLI 入口为符号链接（{}），已拒绝直接原地覆盖",
                current_exe.display()
            )));
        }
    }
    if let Some(parent) = current_exe.parent() {
        if parent.exists() && !is_dir_writable(parent) {
            return Err(CageError::SafetyBlocked(format!(
                "当前 CLI 所在目录不可写（{}），无法执行原地更新",
                parent.display()
            )));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn fchmod_private_dir_nofollow(dir: &Path) -> Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let cpath = CString::new(dir.as_os_str().as_bytes())
        .map_err(|_| CageError::SafetyBlocked("私有目录路径包含空字节".into()))?;
    let fd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(CageError::SafetyBlocked(format!(
            "无法以安全方式打开私有目录：{}",
            dir.display()
        )));
    }
    let rc = unsafe { libc::fchmod(fd, 0o700) };
    unsafe {
        libc::close(fd);
    }
    if rc != 0 {
        return Err(CageError::Io(std::io::Error::last_os_error()));
    }
    Ok(())
}

fn ensure_private_dir(dir: &Path) -> Result<()> {
    crate::system::ensure_non_symlink_parent_dirs(dir)?;
    #[cfg(unix)]
    if let Some(parent) = dir.parent() {
        if parent.file_name().is_some_and(|n| n == "cage")
            && parent
                .parent()
                .and_then(|gp| gp.file_name())
                .is_some_and(|n| n == ".config")
        {
            fchmod_private_dir_nofollow(parent)?;
        }
    }
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(CageError::SafetyBlocked(format!(
                    "拒绝在符号链接或非目录路径上初始化私有目录：{}",
                    dir.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(dir)?;
        }
        Err(e) => return Err(CageError::Io(e)),
    }
    #[cfg(unix)]
    fchmod_private_dir_nofollow(dir)?;
    Ok(())
}

/// Download the latest verified macOS app archive from GitHub Release, verify its SHA256 digest,
/// back up the current `Cage.app`, and atomically swap in the new version (or open in Finder in dev mode).
pub fn install_latest_update(dry_run: bool) -> Result<AppUpdateInstallResult> {
    let mut token = resolve_github_token();
    let info = check_for_updates_with_token(&mut token)?;
    if !info.has_update {
        return Ok(AppUpdateInstallResult {
            dry_run,
            installed_version: info.current_version.clone(),
            replaced_in_place: false,
            target_path: info.install_target_path.unwrap_or_default(),
            backup_path: None,
            sha256_verified: false,
            should_relaunch: false,
            message: format!("当前已是最新版本 v{}", info.current_version),
        });
    }
    let asset_name = info
        .asset_name
        .clone()
        .ok_or_else(|| CageError::NotFound("该 Release 中未找到适配当前架构的 macOS 安装包".into()))?;
    let download_url = info
        .asset_api_url
        .clone()
        .or_else(|| info.asset_browser_url.clone())
        .ok_or_else(|| CageError::NotFound("缺少更新包下载地址".into()))?;

    let safe_version = validate_safe_release_component(&info.latest_version, "版本号")?;
    let safe_asset_name = validate_safe_release_component(&asset_name, "安装包文件名")?;
    let home = dirs::home_dir()
        .ok_or_else(|| CageError::NotFound("无法获取用户主目录".into()))?;
    let update_dir = home
        .join(".config")
        .join("cage")
        .join("updates")
        .join(format!("v{safe_version}"));

    if dry_run {
        let target = info
            .install_target_path
            .clone()
            .unwrap_or_else(|| update_dir.display().to_string());
        return Ok(AppUpdateInstallResult {
            dry_run: true,
            installed_version: safe_version.clone(),
            replaced_in_place: info.can_auto_replace,
            target_path: target,
            backup_path: None,
            sha256_verified: info.sha256_asset_api_url.is_some(),
            should_relaunch: false,
            message: if info.can_auto_replace {
                format!(
                    "演练预览：将下载 {safe_asset_name}，执行 SHA256 校验，备份旧版后原地更新至 v{safe_version} 并重启。"
                )
            } else {
                format!(
                    "演练预览：将下载并校验 {safe_asset_name} 至 {} 并在访达打开（开发模式不替换运行中二进制）。",
                    update_dir.display()
                )
            },
        });
    }

    let updates_root = home.join(".config").join("cage").join("updates");
    #[cfg(unix)]
    let _update_lock = acquire_update_lock(&updates_root)?;
    let run_dir = update_dir.join(format!("run-{}", next_unique_suffix()));
    ensure_private_dir(&run_dir)?;
    let mut run_dir_guard = TempPathGuard::new(run_dir.clone());
    let archive_path = run_dir.join(&safe_asset_name);

    let code = curl_download_asset_direct(
        &download_url,
        token.as_deref(),
        &archive_path,
        180,
        MAX_ASSET_DOWNLOAD_BYTES,
    )?;
    if !(200..300).contains(&code) || !archive_path.exists() {
        let _ = fs::remove_file(&archive_path);
        return Err(CageError::Command(format!(
            "下载更新包失败（HTTP {code}）"
        )));
    }
    verify_downloaded_archive_bounds(&archive_path, MAX_ASSET_DOWNLOAD_BYTES)?;

    let sha_url = info.sha256_asset_api_url.as_ref().ok_or_else(|| {
        let _ = fs::remove_file(&archive_path);
        CageError::SafetyBlocked(
            "该版本发布页缺少 .sha256 校验文件，为确保完整性已拒绝自动安装".into(),
        )
    })?;
    let sha_path = run_dir.join(format!("{safe_asset_name}.sha256"));
    let scode = curl_download_asset_direct(
        sha_url,
        token.as_deref(),
        &sha_path,
        30,
        MAX_SHA256_FILE_BYTES,
    )?;
    if !(200..300).contains(&scode) {
        let _ = fs::remove_file(&archive_path);
        return Err(CageError::Command(format!(
            "下载 SHA256 校验文件失败（HTTP {scode}）"
        )));
    }
    let sha_text = read_sha256_file_bounded(&sha_path)?;
    if let Err(e) = verify_sha256_against_text(&archive_path, &sha_text) {
        let _ = fs::remove_file(&archive_path);
        return Err(e);
    }
    let sha256_verified = true;

    if asset_name.ends_with(".app.tar.gz") {
        let stage_dir = run_dir.join("extracted");
        ensure_private_dir(&stage_dir)?;
        extract_tar_archive_safely(&archive_path, &stage_dir, true)?;

        let staged_app = stage_dir.join("Cage.app");
        let staged_meta = fs::symlink_metadata(&staged_app).ok();
        let plist_meta = fs::symlink_metadata(staged_app.join("Contents/Info.plist")).ok();
        let bin_meta = fs::symlink_metadata(staged_app.join("Contents/MacOS/cage-desktop")).ok();
        let valid_bundle = staged_meta.is_some_and(|m| m.is_dir() && !m.file_type().is_symlink())
            && plist_meta.is_some_and(|m| m.is_file() && !m.file_type().is_symlink())
            && bin_meta.is_some_and(|m| m.is_file() && !m.file_type().is_symlink());
        if !valid_bundle {
            return Err(CageError::SafetyBlocked(
                "解压产物缺少 Cage.app 核心文件或包含非法软链，已中止替换".into(),
            ));
        }
        verify_tree_symlinks_confined(&staged_app, true)?;

        // Clear quarantine attribute without following symlinks (-s)
        let _ = Command::new("/usr/bin/xattr")
            .args(["-drs", "com.apple.quarantine"])
            .arg(&staged_app)
            .status();

        if info.can_auto_replace {
            if let Some(target_str) = info.install_target_path.as_deref() {
                let target_app = PathBuf::from(target_str);
                let target_meta = fs::symlink_metadata(&target_app).map_err(|e| {
                    CageError::Command(format!("无法读取当前 Cage.app 元数据: {e}"))
                })?;
                if target_meta.file_type().is_symlink() || !target_meta.is_dir() {
                    return Err(CageError::SafetyBlocked(
                        "安装目标 Cage.app 不是普通应用目录，已拒绝替换".into(),
                    ));
                }
                let target_parent = target_app.parent().ok_or_else(|| {
                    CageError::SafetyBlocked("无法确定 Cage.app 安装父目录".into())
                })?;
                let safe_current =
                    validate_safe_release_component(&info.current_version, "当前版本号")
                        .unwrap_or_else(|_| "prev".into());
                let backup_dir = home.join(".config").join("cage").join("backups").join("app");
                ensure_private_dir(&backup_dir)?;
                let stamp = Utc::now().format("%Y%m%d%H%M%S");
                let backup_app = backup_dir.join(format!(
                    "Cage-v{safe_current}-{stamp}-{}.app",
                    next_unique_suffix()
                ));

                // Stage on the same volume as `target_app` first so the final swap cannot fail with EXDEV.
                let same_vol_stage = target_parent.join(format!(
                    ".Cage-update-stage-{}.app",
                    next_unique_suffix()
                ));
                let mut stage_guard = TempPathGuard::new(same_vol_stage.clone());
                if fs::rename(&staged_app, &same_vol_stage).is_err() {
                    let ditto_ok = Command::new("/usr/bin/ditto")
                        .arg(&staged_app)
                        .arg(&same_vol_stage)
                        .status()
                        .map(|s| s.success())
                        .unwrap_or(false);
                    if !ditto_ok {
                        return Err(CageError::Command(
                            "跨卷暂存新版 Cage.app 失败，旧版未受影响".into(),
                        ));
                    }
                }

                if let Err(rename_err) = fs::rename(&target_app, &backup_app) {
                    #[cfg(unix)]
                    let is_exdev = rename_err.raw_os_error() == Some(libc::EXDEV);
                    #[cfg(not(unix))]
                    let is_exdev = false;
                    if !is_exdev {
                        return Err(CageError::Command(format!(
                            "备份旧版 Cage.app 失败，旧版未受影响: {rename_err}"
                        )));
                    }
                    let ditto_ok = Command::new("/usr/bin/ditto")
                        .arg(&target_app)
                        .arg(&backup_app)
                        .status()
                        .map(|s| s.success())
                        .unwrap_or(false);
                    if !ditto_ok {
                        return Err(CageError::Command(
                            "跨卷备份旧版 Cage.app 失败，旧版未受影响".into(),
                        ));
                    }
                    if let Err(rm_err) = fs::remove_dir_all(&target_app) {
                        let rb_ok = Command::new("/usr/bin/ditto")
                            .arg(&backup_app)
                            .arg(&target_app)
                            .status()
                            .map(|s| s.success())
                            .unwrap_or(false);
                        return Err(CageError::Command(if rb_ok {
                            format!(
                                "移除旧版 Cage.app 失败，已从备份自动回滚旧版: {rm_err}"
                            )
                        } else {
                            format!(
                                "移除旧版 Cage.app 失败且自动回滚失败（完整备份位于 {}）: {rm_err}",
                                backup_app.display()
                            )
                        }));
                    }
                }

                if let Err(swap_err) = fs::rename(&same_vol_stage, &target_app) {
                    let rollback_res = fs::rename(&backup_app, &target_app).or_else(|_| {
                        let ok = Command::new("/usr/bin/ditto")
                            .arg(&backup_app)
                            .arg(&target_app)
                            .status()
                            .map(|s| s.success())
                            .unwrap_or(false);
                        if ok {
                            Ok(())
                        } else {
                            Err(std::io::Error::other("ditto rollback failed"))
                        }
                    });
                    return match rollback_res {
                        Ok(()) => Err(CageError::Command(format!(
                            "替换新版 Cage.app 失败，已自动回滚旧版: {swap_err}"
                        ))),
                        Err(rb_err) => Err(CageError::Command(format!(
                            "替换新版 Cage.app 失败 ({swap_err}) 且自动回滚失败 ({rb_err})；请手动从备份恢复: {}",
                            backup_app.display()
                        ))),
                    };
                }
                stage_guard.disarm();

                return Ok(AppUpdateInstallResult {
                    dry_run: false,
                    installed_version: info.latest_version.clone(),
                    replaced_in_place: true,
                    target_path: target_app.display().to_string(),
                    backup_path: Some(backup_app.display().to_string()),
                    sha256_verified,
                    should_relaunch: true,
                    message: format!(
                        "已通过 SHA256 校验并更新至 v{}，旧版已备份至 ~/.config/cage/backups/app/，正在重启应用…",
                        info.latest_version
                    ),
                });
            }
        }

        run_dir_guard.disarm();
        if std::env::var_os("CAGE_NO_REVEAL").is_none() {
            let _ = Command::new("/usr/bin/open")
                .args(["-R", "--"])
                .arg(&staged_app)
                .spawn();
        }
        return Ok(AppUpdateInstallResult {
            dry_run: false,
            installed_version: info.latest_version.clone(),
            replaced_in_place: false,
            target_path: staged_app.display().to_string(),
            backup_path: None,
            sha256_verified,
            should_relaunch: false,
            message: format!(
                "已下载并通过 SHA256 校验新版 Cage.app (v{})，当前处于开发/只读模式，已在访达中定位更新包。",
                info.latest_version
            ),
        });
    }

    run_dir_guard.disarm();
    if std::env::var_os("CAGE_NO_REVEAL").is_none() {
        let _ = Command::new("/usr/bin/open")
            .args(["-R", "--"])
            .arg(&archive_path)
            .spawn();
    }
    Ok(AppUpdateInstallResult {
        dry_run: false,
        installed_version: info.latest_version.clone(),
        replaced_in_place: false,
        target_path: archive_path.display().to_string(),
        backup_path: None,
        sha256_verified,
        should_relaunch: false,
        message: format!(
            "已下载并校验安装包 v{}，已打开安装镜像。",
            info.latest_version
        ),
    })
}

/// Download, SHA256-verify, and atomically replace the running `cage` CLI binary from GitHub Releases.
pub fn install_latest_cli_update(
    current_version: &str,
    dry_run: bool,
) -> Result<AppUpdateInstallResult> {
    let target_triple = if cfg!(target_os = "macos") && cfg!(target_arch = "aarch64") {
        "aarch64-apple-darwin"
    } else if cfg!(target_os = "macos") && cfg!(target_arch = "x86_64") {
        "x86_64-apple-darwin"
    } else if cfg!(target_os = "linux") && cfg!(target_arch = "x86_64") {
        "x86_64-unknown-linux-gnu"
    } else {
        return Err(CageError::Command(
            "当前平台暂未提供预编译 CLI 压缩包，请通过 cargo install 升级".into(),
        ));
    };

    let mut token = resolve_github_token();
    let (status, body) = fetch_github_latest_release_json(&mut token)?;
    if status != 200 {
        return Err(CageError::Command(format!(
            "检查 GitHub Releases 失败（HTTP {status}）"
        )));
    }
    let v: Value = serde_json::from_str(&body)?;
    let tag = v
        .get("tag_name")
        .and_then(|x| x.as_str())
        .unwrap_or("v0.0.0");
    let latest_version =
        validate_safe_release_component(tag.trim_start_matches(['v', 'V']), "版本号")?;
    if !is_newer_version(current_version, &latest_version) {
        return Ok(AppUpdateInstallResult {
            dry_run,
            installed_version: current_version.to_string(),
            replaced_in_place: false,
            target_path: String::new(),
            backup_path: None,
            sha256_verified: false,
            should_relaunch: false,
            message: format!("当前 CLI v{current_version} 已是最新版本。"),
        });
    }

    let wanted_name = format!("cage-{target_triple}.tar.gz");
    let wanted_sha = format!("{wanted_name}.sha256");
    let assets = v
        .get("assets")
        .and_then(|x| x.as_array())
        .cloned()
        .unwrap_or_default();
    let find_url = |name: &str| -> Option<String> {
        assets.iter().find_map(|a| {
            if a.get("name").and_then(|n| n.as_str()) == Some(name) {
                a.get("url")
                    .or_else(|| a.get("browser_download_url"))
                    .and_then(|u| u.as_str())
                    .map(|s| s.to_string())
            } else {
                None
            }
        })
    };
    let bin_url = find_url(&wanted_name).ok_or_else(|| {
        CageError::NotFound(format!("Release v{latest_version} 缺少 CLI 产物 {wanted_name}"))
    })?;
    let sha_url = find_url(&wanted_sha).ok_or_else(|| {
        CageError::SafetyBlocked(format!(
            "Release v{latest_version} 缺少校验文件 {wanted_sha}，已拒绝自动替换"
        ))
    })?;

    let current_exe = std::env::current_exe()?;
    check_cli_exe_replaceable(&current_exe)?;
    if dry_run {
        return Ok(AppUpdateInstallResult {
            dry_run: true,
            installed_version: latest_version.clone(),
            replaced_in_place: false,
            target_path: current_exe.display().to_string(),
            backup_path: None,
            sha256_verified: false,
            should_relaunch: false,
            message: format!(
                "演练预览：将下载 {wanted_name}、校验 SHA256 并原子替换 {}",
                current_exe.display()
            ),
        });
    }

    let home = dirs::home_dir()
        .ok_or_else(|| CageError::NotFound("无法获取用户主目录".into()))?;
    let updates_root = home.join(".config").join("cage").join("updates");
    #[cfg(unix)]
    let _update_lock = acquire_update_lock(&updates_root)?;
    let run_dir = updates_root
        .join(format!("cli-v{latest_version}"))
        .join(format!("run-{}", next_unique_suffix()));
    ensure_private_dir(&run_dir)?;
    let _run_dir_guard = TempPathGuard::new(run_dir.clone());
    let archive_path = run_dir.join(&wanted_name);
    let sha_path = run_dir.join(&wanted_sha);

    let code = curl_download_asset_direct(
        &bin_url,
        token.as_deref(),
        &archive_path,
        120,
        MAX_ASSET_DOWNLOAD_BYTES,
    )?;
    if !(200..300).contains(&code) {
        let _ = fs::remove_file(&archive_path);
        return Err(CageError::Command(format!("下载 CLI 更新包失败（HTTP {code}）")));
    }
    verify_downloaded_archive_bounds(&archive_path, MAX_ASSET_DOWNLOAD_BYTES)?;
    let scode = curl_download_asset_direct(
        &sha_url,
        token.as_deref(),
        &sha_path,
        30,
        MAX_SHA256_FILE_BYTES,
    )?;
    if !(200..300).contains(&scode) {
        let _ = fs::remove_file(&archive_path);
        return Err(CageError::Command(format!("下载 CLI SHA256 失败（HTTP {scode}）")));
    }
    let sha_text = read_sha256_file_bounded(&sha_path)?;
    if let Err(e) = verify_sha256_against_text(&archive_path, &sha_text) {
        let _ = fs::remove_file(&archive_path);
        return Err(e);
    }

    let stage_dir = run_dir.join("extracted");
    ensure_private_dir(&stage_dir)?;
    extract_tar_archive_safely(&archive_path, &stage_dir, false)?;

    let new_bin = stage_dir.join("cage");
    let new_bin_meta = fs::symlink_metadata(&new_bin).ok();
    if !new_bin_meta.is_some_and(|m| m.is_file() && !m.file_type().is_symlink()) {
        return Err(CageError::SafetyBlocked(
            "压缩包中未找到合法 cage 普通可执行文件".into(),
        ));
    }

    let target_dir = current_exe
        .parent()
        .ok_or_else(|| CageError::SafetyBlocked("无法确定当前 CLI 所在目录".into()))?;
    let safe_current = validate_safe_release_component(current_version, "当前版本号")
        .unwrap_or_else(|_| "prev".into());
    let backup_dir = home.join(".config").join("cage").join("backups").join("cli");
    ensure_private_dir(&backup_dir)?;
    let backup = backup_dir.join(format!(
        "cage-v{safe_current}-{}-{}",
        Utc::now().format("%Y%m%d%H%M%S"),
        next_unique_suffix()
    ));
    {
        let mut src = fs::File::open(&current_exe)?;
        let mut dst = open_exclusive_nofollow(&backup)?;
        std::io::copy(&mut src, &mut dst)?;
        dst.sync_all()?;
    }

    let tmp_next = target_dir.join(format!(".cage-update-{}.tmp", next_unique_suffix()));
    let mut stage_guard = TempPathGuard::new(tmp_next.clone());
    {
        let mut src = fs::File::open(&new_bin)?;
        let mut dst = open_exclusive_nofollow(&tmp_next)?;
        std::io::copy(&mut src, &mut dst)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            dst.set_permissions(fs::Permissions::from_mode(0o755))?;
        }
        dst.sync_all()?;
    }
    let cur_meta = fs::symlink_metadata(&current_exe)?;
    if cur_meta.file_type().is_symlink() || !cur_meta.is_file() {
        return Err(CageError::SafetyBlocked(format!(
            "当前 CLI 入口已变更为符号链接或非常规文件（{}），已中止替换",
            current_exe.display()
        )));
    }
    fs::rename(&tmp_next, &current_exe)?;
    stage_guard.disarm();

    Ok(AppUpdateInstallResult {
        dry_run: false,
        installed_version: latest_version.clone(),
        replaced_in_place: true,
        target_path: current_exe.display().to_string(),
        backup_path: Some(backup.display().to_string()),
        sha256_verified: true,
        should_relaunch: false,
        message: format!(
            "已通过 SHA256 校验并将 CLI 原地更新至 v{latest_version}（{}）",
            current_exe.display()
        ),
    })
}

fn verify_downloaded_archive_bounds(path: &Path, max_bytes: u64) -> Result<()> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        let _ = fs::remove_file(path);
        CageError::Command(format!("读取已下载更新包元数据失败: {e}"))
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        let _ = fs::remove_file(path);
        return Err(CageError::SafetyBlocked(
            "更新包落盘目标不是普通文件，已中止安装".into(),
        ));
    }
    if meta.len() > max_bytes {
        let _ = fs::remove_file(path);
        return Err(CageError::SafetyBlocked(format!(
            "已下载更新包超过大小上限（{} > {} 字节），已中止安装",
            meta.len(),
            max_bytes
        )));
    }
    Ok(())
}

fn validate_relaunch_bundle_path(app_bundle_path: &str) -> Option<PathBuf> {
    if app_bundle_path.is_empty()
        || app_bundle_path.starts_with('-')
        || app_bundle_path.chars().any(|c| c.is_control())
    {
        return None;
    }
    let path = Path::new(app_bundle_path);
    if !path.is_absolute()
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || path.extension().and_then(|e| e.to_str()) != Some("app")
    {
        return None;
    }
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return None;
    }
    Some(path.to_path_buf())
}

/// Schedule a detached relaunch of `Cage.app` 1 second after exit.
pub fn spawn_relaunch_helper(app_bundle_path: &str) {
    let Some(bundle) = validate_relaunch_bundle_path(app_bundle_path) else {
        return;
    };
    let script = "/bin/sleep 1 && /usr/bin/open -n -- \"$1\"";
    let mut cmd = Command::new("/bin/sh");
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .arg("-c")
        .arg(script)
        .arg("_")
        .arg(&bundle)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(home) = std::env::var_os("HOME") {
        cmd.env("HOME", home);
    }
    crate::system::set_new_process_group(&mut cmd);
    let _ = cmd.spawn();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_comparison_handles_v_prefix_and_prerelease() {
        assert!(is_newer_version("0.3.0", "v0.3.1"));
        assert!(is_newer_version("0.3.0", "0.4.0"));
        assert!(is_newer_version("0.3.0-beta.1", "v0.3.0"));
        assert!(!is_newer_version("0.3.0", "v0.3.0"));
        assert!(!is_newer_version("0.3.1", "v0.3.0"));
        assert!(!is_newer_version("0.3.0", "v0.3.0-rc.1"));
    }

    #[test]
    fn parses_github_release_json_and_picks_arm64_app_and_sha256() {
        let sample = r###"{
            "tag_name": "v0.4.0",
            "name": "Cage v0.4.0",
            "body": "## What's New\n- Fast performance",
            "published_at": "2026-11-29T12:00:00Z",
            "html_url": "https://github.com/JWJW000/cage/releases/tag/v0.4.0",
            "assets": [
                {
                    "name": "Cage-v0.4.0-macos-arm64.app.tar.gz",
                    "url": "https://api.github.com/repos/JWJW000/cage/releases/assets/101",
                    "browser_download_url": "https://github.com/JWJW000/cage/releases/download/v0.4.0/Cage-v0.4.0-macos-arm64.app.tar.gz",
                    "size": 2684002
                },
                {
                    "name": "Cage-v0.4.0-macos-arm64.app.tar.gz.sha256",
                    "url": "https://api.github.com/repos/JWJW000/cage/releases/assets/102",
                    "size": 101
                },
                {
                    "name": "Cage-v0.4.0-macos-arm64.dmg",
                    "url": "https://api.github.com/repos/JWJW000/cage/releases/assets/103",
                    "size": 3234749
                }
            ]
        }"###;

        let info = parse_release_payload(sample, "0.3.0", "aarch64", None).unwrap();
        assert!(info.has_update);
        assert_eq!(info.latest_version, "0.4.0");
        assert_eq!(
            info.asset_name.as_deref(),
            Some("Cage-v0.4.0-macos-arm64.app.tar.gz")
        );
        assert_eq!(
            info.sha256_asset_api_url.as_deref(),
            Some("https://api.github.com/repos/JWJW000/cage/releases/assets/102")
        );
        assert!(!info.can_auto_replace);
    }

    #[test]
    fn verifies_sha256_checksum_match_and_rejects_mismatch() {
        let dir = std::env::temp_dir().join(format!("cage_upd_sha_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("payload.bin");
        fs::write(&file, b"hello cage updater\n").unwrap();

        let real_hash = compute_file_sha256(&file).unwrap();
        assert!(verify_sha256_against_text(&file, &format!("{real_hash}  payload.bin\n")).unwrap());
        assert!(verify_sha256_against_text(&file, &"0".repeat(64)).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_app_bundle_root_and_rejects_volumes_dmg() {
        assert_eq!(
            detect_app_bundle_from_exe(Path::new("/Applications/Cage.app/Contents/MacOS/cage-desktop")),
            Some(PathBuf::from("/Applications/Cage.app"))
        );
        assert_eq!(
            detect_app_bundle_from_exe(Path::new("/Volumes/Cage v0.3.0/Cage.app/Contents/MacOS/cage-desktop")),
            None
        );
        assert_eq!(
            detect_app_bundle_from_exe(Path::new("/Users/dev/workPlace/moves/target/debug/cage-desktop")),
            None
        );
    }

    #[test]
    fn sanitizes_curl_urls_and_headers_against_injection() {
        assert_eq!(
            sanitize_curl_url("HTTPS://api.github.com/repos/a/b").unwrap(),
            "https://api.github.com/repos/a/b"
        );
        assert!(sanitize_curl_url("").is_err());
        assert!(sanitize_curl_url("http://example.com/file").is_err());
        assert!(sanitize_curl_url("file:///etc/passwd").is_err());
        assert!(sanitize_curl_url("https://example.com\"\nheader = \"X: 1").is_err());
        assert!(sanitize_curl_url("https://example.com/a b").is_err());
        assert!(sanitize_curl_url("https://example.com/\\bad").is_err());
        assert!(sanitize_curl_url("https://example.com/'bad").is_err());
        assert!(sanitize_curl_url("https://user:pass@github.com/repos/a/b").is_err());
        assert!(sanitize_curl_url("https://tok@api.github.com/repos/a/b").is_err());

        assert!(validate_safe_release_component("0.5.0", "版本号").is_ok());
        assert!(validate_safe_release_component("Cage-v0.5.0-macos-arm64.dmg", "文件名").is_ok());
        assert!(validate_safe_release_component("../../evil", "版本号").is_err());
        assert!(validate_safe_release_component("dir/asset.dmg", "文件名").is_err());
        assert!(validate_safe_release_component("dir\\asset.dmg", "文件名").is_err());
        assert!(validate_safe_release_component("bad\0name.dmg", "文件名").is_err());

        assert_eq!(
            sanitize_curl_header_value("application/vnd.github+json").unwrap(),
            "application/vnd.github+json"
        );
        assert!(sanitize_curl_header_value("tok\"\nurl = \"https://evil").is_err());
        assert!(sanitize_curl_header_value("tok\r\nX: y").is_err());
        assert!(sanitize_curl_header_value("tok\\bad").is_err());
        assert!(sanitize_curl_header_value("tok\0null").is_err());
    }

    #[test]
    fn host_gates_github_bearer_token() {
        assert!(url_host_allows_github_token("https://api.github.com/repos/a/b"));
        assert!(url_host_allows_github_token("https://github.com/a/b/releases"));
        assert!(url_host_allows_github_token("https://API.GITHUB.COM:443/repos/a/b"));
        assert!(!url_host_allows_github_token("https://objects.githubusercontent.com/file"));
        assert!(!url_host_allows_github_token("https://api.github.com.evil.com/repos"));
        assert!(!url_host_allows_github_token("https://api.github.com:8443/repos"));
        assert!(!url_host_allows_github_token("http://api.github.com/repos"));
    }

    #[test]
    fn verify_sha256_rejects_non_hex_utf8_without_panicking() {
        let dir = std::env::temp_dir().join(format!("cage_upd_utf8_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("payload.bin");
        fs::write(&file, b"hello").unwrap();

        let multibyte_64 = "🔥".repeat(16);
        assert_eq!(multibyte_64.len(), 64);
        assert!(verify_sha256_against_text(&file, &multibyte_64).is_err());
        assert!(verify_sha256_against_text(&file, &"z".repeat(64)).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tar_audit_rejects_traversal_hardlinks_and_escaping_symlinks() {
        let benign = "-rwxr-xr-x  0 root  wheel   1024 Dec  5 14:15 cage\n";
        assert!(audit_tar_listing(benign, false).is_ok());

        let traversal = "-rwxr-xr-x  0 root  wheel   1024 Dec  5 14:15 ../evil\n";
        assert!(audit_tar_listing(traversal, true).is_err());

        let abs = "-rwxr-xr-x  0 root  wheel   1024 Dec  5 14:15 /etc/passwd\n";
        assert!(audit_tar_listing(abs, true).is_err());

        let hardlink = "hrw-r--r--  0 root  wheel      0 Dec  5 14:15 a link to /etc/passwd\n";
        assert!(audit_tar_listing(hardlink, true).is_err());

        let device = "crw-r--r--  0 root  wheel      0 Dec  5 14:15 devnull\n";
        assert!(audit_tar_listing(device, true).is_err());

        let internal_sym = "lrwxr-xr-x  0 root  wheel      0 Dec  5 14:15 Cage.app/Contents/A -> B\n";
        assert!(audit_tar_listing(internal_sym, true).is_ok());
        assert!(audit_tar_listing(internal_sym, false).is_err());

        let escaping_sym = "lrwxr-xr-x  0 root  wheel      0 Dec  5 14:15 Cage.app/escape -> ../../etc/passwd\n";
        assert!(audit_tar_listing(escaping_sym, true).is_err());

        let abs_sym = "lrwxr-xr-x  0 root  wheel      0 Dec  5 14:15 Cage.app/abs -> /etc/passwd\n";
        assert!(audit_tar_listing(abs_sym, true).is_err());

        let spoofed = "-rw-r--r--  0 0 2026-01-01 00:00 999999999 Jan  1  1970 ../evil\n";
        assert!(audit_tar_listing(spoofed, true).is_err());

        let multi_arrow = "lrwxr-xr-x  0 0  0      0 Dec  5 14:15 Cage.app/x -> a/b/c/d -> ../../etc/passwd\n";
        assert!(audit_tar_listing(multi_arrow, true).is_err());
    }

    #[test]
    fn extract_tar_rejects_chained_dangling_symlinks_and_protects_brew_and_app_cli() {
        assert!(check_cli_exe_replaceable(Path::new("/opt/homebrew/bin/cage")).is_err());
        assert!(check_cli_exe_replaceable(Path::new("/opt/homebrew/Cellar/cage/0.7.0/bin/cage")).is_err());
        assert!(check_cli_exe_replaceable(Path::new("/Applications/Cage.app/Contents/MacOS/cage")).is_err());
        assert!(check_cli_exe_replaceable(Path::new("/Users/dev/.local/bin/cage")).is_ok());

        #[cfg(unix)]
        {
            let root = std::env::temp_dir().join(format!("cage_upd_tar_chain_{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            let src = root.join("src");
            let stage = root.join("stage");
            fs::create_dir_all(src.join("Cage.app/a/b/c")).unwrap();
            fs::create_dir_all(&stage).unwrap();
            std::os::unix::fs::symlink("../../..", src.join("Cage.app/a/b/c/up")).unwrap();
            std::os::unix::fs::symlink("up/../../nonexistent_outside", src.join("Cage.app/a/b/c/esc")).unwrap();

            let archive = root.join("evil.tar.gz");
            assert!(Command::new(tar_binary())
                .args(["-czf"])
                .arg(&archive)
                .arg("-C")
                .arg(&src)
                .arg("Cage.app")
                .status()
                .unwrap()
                .success());

            let res = extract_tar_archive_safely(&archive, &stage, true);
            assert!(res.is_err(), "chained dangling escaping symlink must fail post-extraction audit");

            let sym_dir = root.join("sym_priv");
            let ext_dir = root.join("ext_priv");
            fs::create_dir_all(&ext_dir).unwrap();
            std::os::unix::fs::symlink(&ext_dir, &sym_dir).unwrap();
            assert!(ensure_private_dir(&sym_dir).is_err());

            let ro_dir = root.join("ro_bin");
            fs::create_dir_all(&ro_dir).unwrap();
            let fake_cli = ro_dir.join("cage");
            fs::write(&fake_cli, b"bin").unwrap();
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o555)).unwrap();
            let ro_res = check_cli_exe_replaceable(&fake_cli);
            fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o755)).unwrap();
            assert!(ro_res.is_err(), "read-only CLI dir must fail check_cli_exe_replaceable");

            let _ = fs::remove_dir_all(&root);
        }

        assert!(!is_newer_version("1.0.0+git-abc123", "1.0.0"));
        assert!(is_newer_version("1.0.0-rc.1", "1.0.0+git-abc123"));
        assert!(is_newer_version("1.0.0-beta.1", "1.0.0-beta.2"));
        assert!(parse_semver("1.2.3.garbage").is_none());
    }

    #[test]
    fn phase23_updater_semver_chained_tar_symlink_bounds_and_relaunch_validation() {
        assert!(parse_semver("vv1.2.3").is_none());
        assert!(parse_semver("1").is_none());
        assert!(parse_semver("1.2.3-alpha!").is_none());
        assert!(parse_semver("1.2.3+bad!").is_none());
        assert_eq!(parse_semver("v1.2"), Some((1, 2, 0, false)));
        assert_eq!(parse_semver("V1.2.3-rc.1+build.4"), Some((1, 2, 3, true)));

        let chained_escape = "\
drwxr-xr-x 0/0 0 2026-01-01 00:00 Cage.app/a/b/c/
lrwxr-xr-x 0/0 0 2026-01-01 00:00 Cage.app/a/b/c/up -> ../../..
lrwxr-xr-x 0/0 0 2026-01-01 00:00 Cage.app/a/b/c/up/esc -> ../..
";
        assert!(
            audit_tar_listing(chained_escape, true).is_err(),
            "chained symlink escape through earlier symlink must be rejected pre-extraction"
        );

        let cyclic = "\
lrwxr-xr-x 0/0 0 2026-01-01 00:00 Cage.app/a -> b
lrwxr-xr-x 0/0 0 2026-01-01 00:00 Cage.app/b -> a
";
        assert!(
            audit_tar_listing(cyclic, true).is_err(),
            "cyclic symlinks in tar must be rejected"
        );

        let valid_framework = "\
drwxr-xr-x 0/0 0 2026-01-01 00:00 Cage.app/Contents/Frameworks/Foo.framework/Versions/A/
-rw-r--r-- 0/0 12 2026-01-01 00:00 Cage.app/Contents/Frameworks/Foo.framework/Versions/A/Foo
lrwxr-xr-x 0/0 0 2026-01-01 00:00 Cage.app/Contents/Frameworks/Foo.framework/Versions/Current -> A
lrwxr-xr-x 0/0 0 2026-01-01 00:00 Cage.app/Contents/Frameworks/Foo.framework/Foo -> Versions/Current/Foo
";
        assert!(
            audit_tar_listing(valid_framework, true).is_ok(),
            "legitimate macOS Framework symlinks must pass audit"
        );

        let root = std::env::temp_dir().join(format!("cage_upd_p23_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let real_app = root.join("Cage.app");
        fs::create_dir_all(&real_app).unwrap();
        assert!(validate_relaunch_bundle_path(&real_app.display().to_string()).is_some());
        assert!(validate_relaunch_bundle_path("relative/Cage.app").is_none());
        assert!(validate_relaunch_bundle_path("-a/Cage.app").is_none());
        assert!(validate_relaunch_bundle_path(&format!("{}\n", real_app.display())).is_none());
        assert!(validate_relaunch_bundle_path(&root.display().to_string()).is_none());
        #[cfg(unix)]
        {
            let sym_app = root.join("Sym.app");
            std::os::unix::fs::symlink(&real_app, &sym_app).unwrap();
            assert!(validate_relaunch_bundle_path(&sym_app.display().to_string()).is_none());
        }

        let big = root.join("archive.tar.gz");
        fs::write(&big, vec![0u8; 64]).unwrap();
        assert!(verify_downloaded_archive_bounds(&big, 64).is_ok());
        assert!(verify_downloaded_archive_bounds(&big, 32).is_err());
        assert!(!big.exists(), "oversized downloaded archive must be removed");

        assert_eq!(
            detect_app_bundle_from_exe(Path::new("/Users/dev/code/cage.app/target/debug/cage-desktop")),
            None,
            "ancestor .app directory without Contents/MacOS layout must NOT be misidentified as app bundle"
        );
        assert_eq!(
            detect_app_bundle_from_exe(Path::new("/Users/dev/Applications/Cage.app/Contents/MacOS/cage-desktop")),
            Some(PathBuf::from("/Users/dev/Applications/Cage.app"))
        );

        let ci_escape = "\
lrwxr-xr-x 0/0 0 2026-01-01 00:00 Cage.app/a/b/c/up -> ../../..
lrwxr-xr-x 0/0 0 2026-01-01 00:00 Cage.app/a/b/c/esc -> UP/../..
";
        assert!(
            audit_tar_listing(ci_escape, true).is_err(),
            "case-variant symlink traversal must be rejected pre-extraction"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
