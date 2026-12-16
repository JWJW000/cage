use super::LocalStreamPermissions;
#[cfg(target_os = "macos")]
use crate::desktop::stream::{
    find_local_prebuilt_agent, format_stream_session_config, AGENT_INFO_PLIST,
    EMBEDDED_MACOS_AGENT_SWIFT, EXPECTED_AGENT_VERSION, REMOTE_APP_REL, REMOTE_BIN_REL,
};
#[cfg(target_os = "macos")]
use crate::peer::identity::hex_encode;
use crate::{BastionError, Result};
#[cfg(any(target_os = "macos", test))]
use std::path::Path;
use std::path::PathBuf;
#[cfg(target_os = "macos")]
use std::time::Duration;
use tokio::net::TcpStream;

pub const LOCAL_SIGNER_CN: &str = "BastionStream Local Signer";
#[cfg(target_os = "macos")]
pub(super) const MACOS_O_NONBLOCK: i32 = 0x0004;

/// Parses `security find-identity -v -p codesigning` stdout and selects the best stable
/// signing identity (preferring Apple Developer ID Application, then our persistent local signer).
#[cfg(any(target_os = "macos", test))]
pub(crate) fn parse_codesign_identities(stdout: &str) -> Option<(String, String)> {
    let mut local_match: Option<(String, String)> = None;
    for line in stdout.lines() {
        let trimmed = line.trim();
        let Some(after_idx) = trimmed.split_once(')').map(|(_, r)| r.trim()) else {
            continue;
        };
        let Some((hash_part, rest)) = after_idx.split_once(' ') else {
            continue;
        };
        let hash = hash_part.trim();
        if hash.len() != 40 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        let rest = rest.trim();
        let Some(name) = rest.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
            continue;
        };
        if name.starts_with("Developer ID Application:") {
            return Some((hash.to_string(), name.to_string()));
        }
        if name == LOCAL_SIGNER_CN && local_match.is_none() {
            local_match = Some((hash.to_string(), name.to_string()));
        }
    }
    local_match
}

#[cfg(target_os = "macos")]
pub fn find_macos_signing_identity() -> Option<(String, String)> {
    let out = std::process::Command::new("/usr/bin/security")
        .args(["find-identity", "-v", "-p", "codesigning"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_codesign_identities(&String::from_utf8_lossy(&out.stdout))
}

#[cfg(not(target_os = "macos"))]
pub fn find_macos_signing_identity() -> Option<(String, String)> {
    None
}

#[cfg(target_os = "macos")]
fn is_app_signed_with_certificate(app_dir: &Path) -> bool {
    let Ok(out) = std::process::Command::new("/usr/bin/codesign")
        .args(["-dv", app_dir.to_string_lossy().as_ref()])
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    stderr.lines().any(|line| {
        let t = line.trim();
        t == format!("Authority={LOCAL_SIGNER_CN}")
            || t.starts_with("Authority=Developer ID Application:")
    })
}

#[cfg(target_os = "macos")]
fn resolve_login_keychain_path() -> Result<PathBuf> {
    if let Ok(out) = std::process::Command::new("/usr/bin/security")
        .args(["default-keychain", "-d", "user"])
        .output()
    {
        if out.status.success() {
            let raw = String::from_utf8_lossy(&out.stdout)
                .trim()
                .trim_matches('"')
                .to_string();
            if !raw.is_empty() {
                return Ok(PathBuf::from(raw));
            }
        }
    }
    let home = dirs::home_dir()
        .ok_or_else(|| BastionError::InvalidInput("无法定位用户主目录".into()))?;
    Ok(home.join("Library/Keychains/login.keychain-db"))
}

#[cfg(target_os = "macos")]
struct TempDirGuard(PathBuf);

#[cfg(target_os = "macos")]
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(any(target_os = "macos", test))]
fn sanitize_security_interactive_arg(raw: &str, label: &str) -> Result<String> {
    if raw.is_empty()
        || raw
            .chars()
            .any(|c| c.is_control() || matches!(c, '"' | '\'' | '\\'))
    {
        return Err(BastionError::InvalidInput(format!(
            "非法的钥匙串导入参数 ({label})"
        )));
    }
    Ok(raw.to_string())
}

/// Formats the interactive `/usr/bin/security -i` stdin command for importing the local signer
/// PKCS#12 bundle without exposing `-P <pass>` on process argv and strictly trusting only `codesign`.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn format_security_import_stdin(
    p12_path: &Path,
    kc_path: &Path,
    p12_pass: &str,
) -> Result<String> {
    let p12 = sanitize_security_interactive_arg(&p12_path.to_string_lossy(), "p12_path")?;
    let kc = sanitize_security_interactive_arg(&kc_path.to_string_lossy(), "keychain_path")?;
    let pass = sanitize_security_interactive_arg(p12_pass, "p12_pass")?;
    Ok(format!(
        "import \"{p12}\" -k \"{kc}\" -f pkcs12 -P \"{pass}\" -T /usr/bin/codesign\n"
    ))
}

/// One-time setup of a persistent self-signed macOS Code Signing certificate in the user's
/// login keychain (`BastionStream Local Signer`), trusted strictly for `codeSign` policy.
/// Once enabled, future `BastionStream` upgrades retain their Designated Requirement so macOS
/// TCC never requires re-granting Screen Recording or Accessibility permissions.
#[cfg(target_os = "macos")]
pub fn setup_local_macos_signer() -> Result<LocalStreamPermissions> {
    use ring::rand::{SecureRandom as _, SystemRandom};
    use std::io::Write as _;
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
    use std::process::Stdio;

    if find_macos_signing_identity().is_none() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "bastion-signer-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&tmp_dir)?;
        let _guard = TempDirGuard(tmp_dir.clone());

        let cnf_path = tmp_dir.join("cert.cnf");
        let key_path = tmp_dir.join("key.pem");
        let cert_path = tmp_dir.join("cert.pem");
        let p12_path = tmp_dir.join("signer.p12");

        // Pre-create private key and PKCS#12 files atomically with mode 0600 before invoking openssl
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&key_path)?;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&p12_path)?;

        let openssl_cnf = format!(
            "[req]\n\
             distinguished_name = dn\n\
             x509_extensions = v3_codesign\n\
             prompt = no\n\
             [dn]\n\
             CN = {LOCAL_SIGNER_CN}\n\
             [v3_codesign]\n\
             basicConstraints = critical,CA:FALSE\n\
             keyUsage = critical,digitalSignature\n\
             extendedKeyUsage = critical,codeSigning\n\
             subjectKeyIdentifier = hash\n"
        );
        std::fs::write(&cnf_path, openssl_cnf)?;

        let req_out = std::process::Command::new("/usr/bin/openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                key_path.to_string_lossy().as_ref(),
                "-out",
                cert_path.to_string_lossy().as_ref(),
                "-days",
                "7300",
                "-config",
                cnf_path.to_string_lossy().as_ref(),
            ])
            .output()
            .map_err(|e| BastionError::Desktop(format!("调用 openssl 生成签名证书失败: {e}")))?;
        if !req_out.status.success() {
            return Err(BastionError::Desktop(format!(
                "生成本地签名证书失败: {}",
                String::from_utf8_lossy(&req_out.stderr).trim()
            )));
        }
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))?;

        let mut pass_bytes = [0u8; 20];
        SystemRandom::new()
            .fill(&mut pass_bytes)
            .map_err(|_| BastionError::Desktop("生成临时证书口令失败".into()))?;
        let p12_pass = hex_encode(&pass_bytes);

        let p12_out = std::process::Command::new("/usr/bin/openssl")
            .args([
                "pkcs12",
                "-export",
                "-inkey",
                key_path.to_string_lossy().as_ref(),
                "-in",
                cert_path.to_string_lossy().as_ref(),
                "-out",
                p12_path.to_string_lossy().as_ref(),
                "-passout",
                "env:BASTION_P12_PASS",
            ])
            .env("BASTION_P12_PASS", &p12_pass)
            .output()
            .map_err(|e| BastionError::Desktop(format!("导出签名证书包失败: {e}")))?;
        if !p12_out.status.success() {
            return Err(BastionError::Desktop(format!(
                "导出签名证书包失败: {}",
                String::from_utf8_lossy(&p12_out.stderr).trim()
            )));
        }
        std::fs::set_permissions(&p12_path, std::fs::Permissions::from_mode(0o600))?;

        let kc_path = resolve_login_keychain_path()?;
        let kc_str = kc_path.to_string_lossy().to_string();
        let import_stdin = format_security_import_stdin(&p12_path, &kc_path, &p12_pass)?;

        // Pipe `import ... -P <pass>` via `security -i` stdin so the password never appears in `ps` argv
        let mut import_child = std::process::Command::new("/usr/bin/security")
            .arg("-i")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| BastionError::Desktop(format!("启动钥匙串导入进程失败: {e}")))?;
        if let Some(mut stdin) = import_child.stdin.take() {
            stdin
                .write_all(import_stdin.as_bytes())
                .map_err(|e| BastionError::Desktop(format!("写入钥匙串导入指令失败: {e}")))?;
        }
        let import_out = import_child
            .wait_with_output()
            .map_err(|e| BastionError::Desktop(format!("导入签名证书到钥匙串失败: {e}")))?;
        let import_err = String::from_utf8_lossy(&import_out.stderr)
            .trim()
            .to_string();
        if !import_out.status.success() || import_err.contains("SecKeychainItemImport") {
            return Err(BastionError::Desktop(format!(
                "导入签名证书到钥匙串失败: {import_err}"
            )));
        }

        let trust_out = std::process::Command::new("/usr/bin/security")
            .args([
                "add-trusted-cert",
                "-r",
                "trustRoot",
                "-p",
                "codeSign",
                "-k",
                &kc_str,
                cert_path.to_string_lossy().as_ref(),
            ])
            .output()
            .map_err(|e| BastionError::Desktop(format!("信任代码签名证书失败: {e}")))?;
        if !trust_out.status.success() {
            let err_text = String::from_utf8_lossy(&trust_out.stderr)
                .trim()
                .to_string();
            return Err(BastionError::Desktop(
                if err_text.contains("canceled") || err_text.contains("User interaction") {
                    "已取消信任本地签名证书".into()
                } else {
                    format!("信任本地签名证书失败: {err_text}")
                },
            ));
        }
    }

    let Some((sha1, _)) = find_macos_signing_identity() else {
        return Err(BastionError::Desktop(
            "未能在钥匙串中检测到有效的代码签名证书".into(),
        ));
    };

    let app_dir = ensure_local_macos_stream_app()?;
    let was_cert_signed = is_app_signed_with_certificate(&app_dir);
    let sign_out = std::process::Command::new("/usr/bin/codesign")
        .args(["-s", &sha1, "-f", app_dir.to_string_lossy().as_ref()])
        .output()
        .map_err(|e| BastionError::Desktop(format!("使用固定证书签名 BastionStream 失败: {e}")))?;
    if !sign_out.status.success() {
        return Err(BastionError::Desktop(format!(
            "签名 BastionStream 失败: {}",
            String::from_utf8_lossy(&sign_out.stderr).trim()
        )));
    }

    // One final TCC reset when migrating from ad-hoc -> persistent certificate so the user ticks
    // BastionStream once under its permanent Designated Requirement.
    if !was_cert_signed {
        reset_stale_tcc_service("ScreenCapture");
        reset_stale_tcc_service("Accessibility");
    }

    Ok(check_local_stream_permissions())
}

#[cfg(not(target_os = "macos"))]
pub fn setup_local_macos_signer() -> Result<LocalStreamPermissions> {
    Err(BastionError::Desktop("本地代码签名证书仅支持 macOS".into()))
}

#[cfg(target_os = "macos")]
fn local_stream_app_paths() -> Result<(PathBuf, PathBuf, PathBuf)> {
    let home = dirs::home_dir()
        .ok_or_else(|| BastionError::InvalidInput("无法定位用户主目录".into()))?;
    let app_dir = home.join(REMOTE_APP_REL);
    let bin_path = home.join(REMOTE_BIN_REL);
    let plist_path = app_dir.join("Contents/Info.plist");
    Ok((app_dir, bin_path, plist_path))
}

/// Ensures `~/.local/share/bastion/BastionStream.app` exists at `EXPECTED_AGENT_VERSION`.
/// Skips rewriting when version already matches so macOS TCC permissions remain intact.
/// When a persistent signing identity (`BastionStream Local Signer` or Developer ID) is available,
/// signs with it and preserves macOS TCC grants seamlessly across future upgrades.
#[cfg(target_os = "macos")]
pub fn ensure_local_macos_stream_app() -> Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt as _;

    let (app_dir, bin_path, plist_path) = local_stream_app_paths()?;
    let had_existing = bin_path.is_file();
    let was_cert_signed = had_existing && is_app_signed_with_certificate(&app_dir);
    if had_existing && plist_path.is_file() {
        if let Ok(out) = std::process::Command::new(&bin_path).arg("--version").output() {
            if out.status.success()
                && String::from_utf8_lossy(&out.stdout).trim() == EXPECTED_AGENT_VERSION
            {
                return Ok(app_dir);
            }
        }
    }

    let macos_dir = app_dir.join("Contents/MacOS");
    std::fs::create_dir_all(&macos_dir)?;
    std::fs::write(&plist_path, AGENT_INFO_PLIST.as_bytes())?;

    let mut installed = false;
    if let Some(prebuilt) = find_local_prebuilt_agent() {
        if let Ok(bytes) = std::fs::read(&prebuilt) {
            if !bytes.is_empty() {
                std::fs::write(&bin_path, bytes)?;
                installed = true;
            }
        }
    }

    if !installed {
        let swift_tmp = app_dir
            .parent()
            .unwrap_or(&app_dir)
            .join("bastion-stream.swift");
        std::fs::write(&swift_tmp, EMBEDDED_MACOS_AGENT_SWIFT.as_bytes())?;
        let target_triple = if std::env::consts::ARCH == "x86_64" {
            "x86_64-apple-macosx13.0"
        } else {
            "arm64-apple-macosx13.0"
        };
        let status = std::process::Command::new("swiftc")
            .args([
                "-O",
                "-parse-as-library",
                "-target",
                target_triple,
                swift_tmp.to_string_lossy().as_ref(),
                "-framework",
                "ScreenCaptureKit",
                "-framework",
                "VideoToolbox",
                "-framework",
                "CoreMedia",
                "-framework",
                "CoreVideo",
                "-framework",
                "CoreGraphics",
                "-framework",
                "AppKit",
                "-framework",
                "ApplicationServices",
                "-framework",
                "CryptoKit",
                "-framework",
                "IOKit",
                "-o",
                bin_path.to_string_lossy().as_ref(),
            ])
            .status()
            .map_err(|e| BastionError::Desktop(format!("编译本地 BastionStream 失败: {e}")))?;
        if !status.success() {
            return Err(BastionError::Desktop(
                "本地编译 BastionStream 失败，请使用正式发行版或安装 Xcode 命令行工具".into(),
            ));
        }
    }

    let _ = std::fs::set_permissions(&bin_path, std::fs::Permissions::from_mode(0o755));
    let stable_signer = find_macos_signing_identity();
    let sign_target = stable_signer
        .as_ref()
        .map(|(sha1, _)| sha1.as_str())
        .unwrap_or("-");
    let signed_ok = std::process::Command::new("/usr/bin/codesign")
        .args(["-s", sign_target, "-f", app_dir.to_string_lossy().as_ref()])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    let used_stable = stable_signer.is_some() && signed_ok;
    if !signed_ok && sign_target != "-" {
        let _ = std::process::Command::new("/usr/bin/codesign")
            .args(["-s", "-", "-f", app_dir.to_string_lossy().as_ref()])
            .output();
    }

    // Only reset stale TCC rows when upgrading under ad-hoc signing (or transitioning from ad-hoc
    // to a certificate). Certificate-to-certificate upgrades keep the exact same Designated
    // Requirement so macOS TCC preserves existing ScreenCapture & Accessibility grants.
    if had_existing && !(was_cert_signed && used_stable) {
        reset_stale_tcc_service("ScreenCapture");
        reset_stale_tcc_service("Accessibility");
    }

    Ok(app_dir)
}

#[cfg(target_os = "macos")]
fn reset_stale_tcc_service(service: &str) {
    let _ = std::process::Command::new("tccutil")
        .args(["reset", service, "dev.bastionapp.stream"])
        .output();
}

#[cfg(not(target_os = "macos"))]
pub fn ensure_local_macos_stream_app() -> Result<PathBuf> {
    Err(BastionError::Desktop(
        "本机被控视频流托管目前仅支持 macOS".into(),
    ))
}

#[cfg(target_os = "macos")]
fn parse_perm_output(raw: &str) -> (bool, bool) {
    let sr = raw.contains("SCREEN_RECORDING=1");
    let ax = raw.contains("ACCESSIBILITY=1");
    (sr, ax)
}

#[cfg(target_os = "macos")]
fn run_stream_app_perm_flag(flag: &str) -> LocalStreamPermissions {
    let Ok(app_dir) = ensure_local_macos_stream_app() else {
        return LocalStreamPermissions {
            supported: true,
            agent_ready: false,
            ..Default::default()
        };
    };
    let out_file = std::env::temp_dir().join(format!("bastion-perm-{}.txt", uuid::Uuid::new_v4()));
    let _ = std::process::Command::new("open")
        .args([
            "-n",
            "-g",
            "-W",
            app_dir.to_string_lossy().as_ref(),
            "--args",
            flag,
            "--ready-file",
            out_file.to_string_lossy().as_ref(),
        ])
        .output();

    let raw = std::fs::read_to_string(&out_file).unwrap_or_default();
    let _ = std::fs::remove_file(&out_file);
    let (screen_recording, accessibility) = parse_perm_output(&raw);
    let signer = find_macos_signing_identity();
    LocalStreamPermissions {
        screen_recording,
        accessibility,
        agent_ready: true,
        supported: true,
        stable_signer: signer.is_some(),
        signer_name: signer.map(|(_, name)| name),
    }
}

#[cfg(target_os = "macos")]
pub fn check_local_stream_permissions() -> LocalStreamPermissions {
    run_stream_app_perm_flag("--check-permissions")
}

#[cfg(not(target_os = "macos"))]
pub fn check_local_stream_permissions() -> LocalStreamPermissions {
    LocalStreamPermissions::default()
}

#[cfg(target_os = "macos")]
pub fn request_local_stream_permissions() -> LocalStreamPermissions {
    let current = check_local_stream_permissions();
    if !current.screen_recording {
        reset_stale_tcc_service("ScreenCapture");
    }
    if !current.accessibility {
        reset_stale_tcc_service("Accessibility");
    }
    run_stream_app_perm_flag("--request-permissions")
}

#[cfg(not(target_os = "macos"))]
pub fn request_local_stream_permissions() -> LocalStreamPermissions {
    LocalStreamPermissions::default()
}

pub(super) struct AgentPidGuard {
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pid: u32,
}

impl Drop for AgentPidGuard {
    fn drop(&mut self) {
        #[cfg(target_os = "macos")]
        {
            let pid = self.pid;
            if pid <= 1 || pid == std::process::id() {
                return;
            }
            let pid_str = pid.to_string();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = tokio::process::Command::new("/bin/kill")
                        .args(["-TERM", &pid_str])
                        .stdin(std::process::Stdio::null())
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .status()
                        .await;
                });
            } else {
                let _ = std::process::Command::new("/bin/kill")
                    .args(["-TERM", &pid_str])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
            }
        }
    }
}

#[cfg(target_os = "macos")]
struct FileUnlinkGuard(PathBuf);

#[cfg(target_os = "macos")]
impl Drop for FileUnlinkGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[cfg(any(target_os = "macos", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ParsedStreamReady {
    pub(super) port: u16,
    pub(super) enc_w: u16,
    pub(super) enc_h: u16,
    pub(super) agent_pid: Option<u32>,
}

#[cfg(any(target_os = "macos", test))]
pub(super) fn parse_stream_ready_line(line: &str) -> Result<ParsedStreamReady> {
    let trimmed = line.trim();
    if let Some(err) = trimmed.strip_prefix("ERR_") {
        return Err(BastionError::Desktop(format!(
            "被控端视频流启动失败: {err}"
        )));
    }
    let Some(rest) = trimmed.strip_prefix("READY ") else {
        return Err(BastionError::Desktop(format!(
            "被控端视频流返回未知状态: {trimmed}"
        )));
    };
    let parts: Vec<&str> = rest.split_whitespace().collect();
    if parts.len() < 3 {
        return Err(BastionError::Desktop("被控端视频流就绪参数不完整".into()));
    }
    let port: u16 = parts[0].parse().unwrap_or(0);
    let enc_w: u16 = parts[1].parse().unwrap_or(1920);
    let enc_h: u16 = parts[2].parse().unwrap_or(1080);
    if port == 0 {
        return Err(BastionError::Desktop("被控端视频流监听端口无效".into()));
    }
    let agent_pid = parts
        .get(5)
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&pid| pid > 1);
    Ok(ParsedStreamReady {
        port,
        enc_w,
        enc_h,
        agent_pid,
    })
}

/// Polls an already-opened `O_RDONLY | O_NONBLOCK` FIFO asynchronously with zero blocking OS threads.
/// Dropping or timing out immediately closes the file descriptor without leaking any worker thread.
#[cfg(target_os = "macos")]
pub(super) async fn read_ready_fifo_nonblocking(
    mut fifo_file: std::fs::File,
    timeout: Duration,
) -> Result<String> {
    use std::io::Read as _;

    let deadline = tokio::time::Instant::now() + timeout;
    let mut acc = Vec::<u8>::with_capacity(256);
    let mut buf = [0u8; 512];
    loop {
        match fifo_file.read(&mut buf) {
            Ok(n) if n > 0 => {
                acc.extend_from_slice(&buf[..n]);
                if acc.contains(&b'\n') || acc.len() >= 4096 {
                    return Ok(String::from_utf8_lossy(&acc).to_string());
                }
            }
            Ok(_) => {
                if !acc.is_empty() {
                    return Ok(String::from_utf8_lossy(&acc).to_string());
                }
                if tokio::time::Instant::now() >= deadline {
                    return Err(BastionError::Desktop("等待被控端视频流就绪超时".into()));
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                ) =>
            {
                if tokio::time::Instant::now() >= deadline {
                    return Err(BastionError::Desktop("等待被控端视频流就绪超时".into()));
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            Err(e) => {
                return Err(BastionError::Desktop(format!(
                    "读取被控端视频流就绪通道失败: {e}"
                )));
            }
        }
    }
}

#[cfg(target_os = "macos")]
pub(super) async fn spawn_local_macos_stream_for_peer(
    session_key: &[u8; 32],
    max_w: u16,
    max_h: u16,
    fps: u16,
    bitrate: u32,
    codec: Option<&str>,
) -> Result<(TcpStream, u16, u16, Option<AgentPidGuard>)> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let app_dir = tokio::task::spawn_blocking(ensure_local_macos_stream_app)
        .await
        .map_err(|_| BastionError::Desktop("初始化本地 BastionStream 任务失败".into()))??;

    let tag = uuid::Uuid::new_v4().simple().to_string();
    let sess_file = std::env::temp_dir().join(format!("bastion-peer-sess-{tag}"));
    let ready_fifo = std::env::temp_dir().join(format!("bastion-peer-ready-{tag}"));

    let key_hex = hex_encode(session_key);
    let cfg_line = format_stream_session_config(&key_hex, fps, bitrate, max_w, max_h, codec, false);

    // Create session key file atomically with mode 0600 (eliminating umask 0644 TOCTOU) + RAII unlink
    let _sess_guard = FileUnlinkGuard(sess_file.clone());
    let sess_write_path = sess_file.clone();
    tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&sess_write_path)?;
        f.write_all(cfg_line.as_bytes())?;
        f.sync_data()
    })
    .await
    .map_err(|_| BastionError::Desktop("写入视频流会话密钥失败".into()))??;

    // Create a named pipe (FIFO) with mode 0600 + RAII unlink guard
    let _fifo_guard = FileUnlinkGuard(ready_fifo.clone());
    let fifo_status = tokio::process::Command::new("mkfifo")
        .args(["-m", "600", ready_fifo.to_string_lossy().as_ref()])
        .status()
        .await?;
    if !fifo_status.success() {
        return Err(BastionError::Desktop("创建视频流就绪通道失败".into()));
    }

    // Open FIFO with O_RDONLY | O_NONBLOCK BEFORE launching BastionStream.app so writer never blocks
    // and timeout/cancellation never leaks an OS blocking thread.
    let fifo_file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(MACOS_O_NONBLOCK)
        .open(&ready_fifo)
        .map_err(|e| BastionError::Desktop(format!("打开视频流就绪通道失败: {e}")))?;

    let open_status = tokio::process::Command::new("open")
        .args([
            "-n",
            "-g",
            "--env",
            "BASTION_STREAM_BIND=127.0.0.1",
            app_dir.to_string_lossy().as_ref(),
            "--args",
            "--session-file",
            sess_file.to_string_lossy().as_ref(),
            "--ready-file",
            ready_fifo.to_string_lossy().as_ref(),
        ])
        .status()
        .await;

    if open_status.is_err() || !open_status.unwrap().success() {
        return Err(BastionError::Desktop("启动本地 BastionStream.app 失败".into()));
    }

    let raw = read_ready_fifo_nonblocking(fifo_file, Duration::from_secs(12)).await?;
    let line = raw.lines().next().unwrap_or("").trim();
    if line == "ERR_PERMISSION:SCREEN_RECORDING" {
        tokio::task::spawn_blocking(|| {
            reset_stale_tcc_service("ScreenCapture");
            let _ = run_stream_app_perm_flag("--request-permissions");
        });
        return Err(BastionError::Desktop(
            "被控 Mac 尚未授予当前版本 BastionStream 屏幕录制权限：已自动清理旧版本签名缓存，请在被控端重新打开「系统设置 → 隐私与安全性 → 屏幕录制」勾选 BastionStream 后重试".into(),
        ));
    }

    let parsed = parse_stream_ready_line(line)?;
    let agent_guard = parsed.agent_pid.map(|pid| AgentPidGuard { pid });

    let tcp = tokio::time::timeout(
        Duration::from_secs(5),
        TcpStream::connect(("127.0.0.1", parsed.port)),
    )
    .await
    .map_err(|_| BastionError::Desktop("连接本地视频流端口超时".into()))?
    .map_err(|e| BastionError::Desktop(format!("连接本地视频流端口失败: {e}")))?;
    let _ = tcp.set_nodelay(true);
    Ok((tcp, parsed.enc_w, parsed.enc_h, agent_guard))
}

#[cfg(not(target_os = "macos"))]
pub(super) async fn spawn_local_macos_stream_for_peer(
    _session_key: &[u8; 32],
    _max_w: u16,
    _max_h: u16,
    _fps: u16,
    _bitrate: u32,
    _codec: Option<&str>,
) -> Result<(TcpStream, u16, u16, Option<AgentPidGuard>)> {
    Err(BastionError::Desktop(
        "本机被控视频流托管目前仅支持 macOS".into(),
    ))
}
