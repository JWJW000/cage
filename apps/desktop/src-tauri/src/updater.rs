use crate::AppState;
use serde::Serialize;
use std::error::Error as StdError;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter, State};
use tauri_plugin_updater::{Update, UpdaterExt};

const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(180);

#[derive(Debug, Clone, Serialize)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub available: bool,
    pub version: Option<String>,
    pub date: Option<String>,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateProgressEvent {
    pub phase: String,
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
    pub message: Option<String>,
}

pub struct CachedUpdate {
    pub update: Update,
    pub via_direct: bool,
}

#[derive(Default)]
pub struct PendingUpdateState {
    pub pending: tokio::sync::Mutex<Option<CachedUpdate>>,
    pub installing: AtomicBool,
}

pub(crate) struct InstallInFlightGuard<'a> {
    flag: &'a AtomicBool,
}

impl<'a> Drop for InstallInFlightGuard<'a> {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::Release);
    }
}

impl PendingUpdateState {
    pub(crate) fn try_acquire_install(&self) -> Option<InstallInFlightGuard<'_>> {
        self.installing
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| InstallInFlightGuard {
                flag: &self.installing,
            })
    }
}

fn error_chain_string(err: &dyn StdError) -> String {
    let mut parts = vec![err.to_string()];
    let mut cur = err.source();
    while let Some(src) = cur {
        let s = src.to_string();
        if !parts.iter().any(|p| p == &s) {
            parts.push(s);
        }
        cur = src.source();
    }
    parts.join(" | ")
}

fn is_transport_error_chain(chain: &str, is_reqwest: bool) -> bool {
    let lower = chain.to_ascii_lowercase();
    if lower.contains("404")
        || lower.contains("not found")
        || lower.contains("signature")
        || lower.contains("minisign")
        || lower.contains("valid release json")
    {
        return false;
    }
    is_reqwest
        || lower.contains("error sending request")
        || lower.contains("timeout")
        || lower.contains("timed out")
        || lower.contains("eof")
        || lower.contains("reset")
        || lower.contains("connect")
        || lower.contains("dns")
        || lower.contains("proxy")
        || lower.contains("tls")
        || lower.contains("http2")
}

fn is_transport_error(err: &tauri_plugin_updater::Error) -> bool {
    let chain = error_chain_string(err);
    is_transport_error_chain(&chain, matches!(err, tauri_plugin_updater::Error::Reqwest(_)))
}

fn format_updater_error_chain(chain: &str) -> String {
    let lower = chain.to_ascii_lowercase();
    if lower.contains("404")
        || lower.contains("not found")
        || lower.contains("did not contain")
        || lower.contains("valid release json")
    {
        return "尚未发布已签名的新版本".into();
    }
    if lower.contains("signature") || lower.contains("minisign") || lower.contains("verify") {
        return "更新包签名校验失败，已阻止安装".into();
    }
    if lower.contains("timeout") || lower.contains("timed out") {
        return "检查更新超时，请稍后重试".into();
    }
    if lower.contains("dns")
        || lower.contains("connect")
        || lower.contains("network")
        || lower.contains("eof")
        || lower.contains("reset")
        || lower.contains("broken pipe")
        || lower.contains("proxy")
        || lower.contains("error sending request")
    {
        return "无法连接更新服务器，请检查网络或代理设置".into();
    }
    format!("检查更新失败: {chain}")
}

fn format_updater_error(err: &tauri_plugin_updater::Error) -> String {
    format_updater_error_chain(&error_chain_string(err))
}

fn should_fallback_to_proxy(via_direct: bool, is_timeout: bool, is_transport: bool) -> bool {
    via_direct && (is_timeout || is_transport)
}

fn normalize_release_notes(body: Option<&str>) -> Option<String> {
    body.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn format_update_check_result(
    current_version: String,
    available_release: Option<(String, Option<String>, Option<String>)>,
) -> UpdateCheckResult {
    match available_release {
        Some((version, date, notes)) => UpdateCheckResult {
            current_version,
            available: true,
            version: Some(version),
            date,
            notes,
        },
        None => UpdateCheckResult {
            current_version,
            available: false,
            version: None,
            date: None,
            notes: None,
        },
    }
}

async fn check_update_with_mode(
    app: &AppHandle,
    direct: bool,
) -> Result<Option<CachedUpdate>, tauri_plugin_updater::Error> {
    let builder = app.updater_builder();
    let updater = if direct {
        builder.no_proxy().timeout(Duration::from_secs(8)).build()?
    } else {
        builder.timeout(Duration::from_secs(15)).build()?
    };
    Ok(updater.check().await?.map(|update| CachedUpdate {
        update,
        via_direct: direct,
    }))
}

/// Direct-first update check with automatic system-proxy fallback.
/// Preserves the working transport mode on the returned `CachedUpdate`.
async fn check_update_direct_first(
    app: &AppHandle,
) -> Result<Option<CachedUpdate>, tauri_plugin_updater::Error> {
    match check_update_with_mode(app, true).await {
        Ok(res) => Ok(res),
        Err(direct_err) if is_transport_error(&direct_err) => {
            check_update_with_mode(app, false).await
        }
        Err(err) => Err(err),
    }
}

enum DownloadFailure {
    TimedOut,
    Updater(tauri_plugin_updater::Error),
}

async fn download_update_with_timeout(
    app: &AppHandle,
    update: &Update,
    downloaded: &Arc<AtomicU64>,
    last_emit: &Arc<Mutex<Instant>>,
) -> Result<Vec<u8>, DownloadFailure> {
    downloaded.store(0, Ordering::Relaxed);
    if let Ok(mut t) = last_emit.lock() {
        *t = Instant::now() - Duration::from_secs(1);
    }

    let _ = app.emit(
        "bastion://update-progress",
        &UpdateProgressEvent {
            phase: "downloading".into(),
            downloaded_bytes: 0,
            total_bytes: None,
            message: None,
        },
    );

    let emit_handle = app.clone();
    let dl_counter = Arc::clone(downloaded);
    let throttle_clock = Arc::clone(last_emit);

    let finish_handle = app.clone();
    let finish_counter = Arc::clone(downloaded);

    match tokio::time::timeout(
        DOWNLOAD_TIMEOUT,
        update.download(
            move |chunk_len, total_bytes| {
                let total_dl = dl_counter.fetch_add(chunk_len as u64, Ordering::Relaxed)
                    + chunk_len as u64;
                let should_emit = throttle_clock
                    .lock()
                    .map(|mut t| {
                        let now = Instant::now();
                        if now.duration_since(*t) >= Duration::from_millis(80)
                            || total_bytes.is_some_and(|tot| total_dl >= tot)
                        {
                            *t = now;
                            true
                        } else {
                            false
                        }
                    })
                    .unwrap_or(true);
                if should_emit {
                    let _ = emit_handle.emit(
                        "bastion://update-progress",
                        &UpdateProgressEvent {
                            phase: "downloading".into(),
                            downloaded_bytes: total_dl,
                            total_bytes,
                            message: None,
                        },
                    );
                }
            },
            move || {
                let total_dl = finish_counter.load(Ordering::Relaxed);
                let _ = finish_handle.emit(
                    "bastion://update-progress",
                    &UpdateProgressEvent {
                        phase: "installing".into(),
                        downloaded_bytes: total_dl,
                        total_bytes: Some(total_dl),
                        message: None,
                    },
                );
            },
        ),
    )
    .await
    {
        Ok(Ok(bytes)) => Ok(bytes),
        Ok(Err(err)) => Err(DownloadFailure::Updater(err)),
        Err(_) => Err(DownloadFailure::TimedOut),
    }
}

#[tauri::command]
pub fn get_app_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

#[tauri::command]
pub async fn check_for_updates(
    app: AppHandle,
    pending: State<'_, PendingUpdateState>,
) -> Result<UpdateCheckResult, String> {
    let current_version = env!("CARGO_PKG_VERSION").to_string();
    let maybe_update = check_update_direct_first(&app)
        .await
        .map_err(|e| format_updater_error(&e))?;
    match maybe_update {
        Some(cached) => {
            let version = cached.update.version.clone();
            let date = cached.update.date.map(|d| d.to_string());
            let notes = normalize_release_notes(cached.update.body.as_deref());
            *pending.pending.lock().await = Some(cached);
            Ok(format_update_check_result(
                current_version,
                Some((version, date, notes)),
            ))
        }
        None => {
            *pending.pending.lock().await = None;
            Ok(format_update_check_result(current_version, None))
        }
    }
}

#[tauri::command]
pub async fn install_pending_update(
    app: AppHandle,
    state: State<'_, AppState>,
    pending: State<'_, PendingUpdateState>,
) -> Result<(), String> {
    let _in_flight = pending
        .try_acquire_install()
        .ok_or_else(|| "更新正在安装中，请稍候".to_string())?;

    let maybe_cached = pending.pending.lock().await.take();
    let mut cached = match maybe_cached {
        Some(c) => c,
        None => check_update_direct_first(&app)
            .await
            .map_err(|e| format_updater_error(&e))?
            .ok_or_else(|| "当前已是最新版本".to_string())?,
    };

    let downloaded = Arc::new(AtomicU64::new(0));
    let last_emit = Arc::new(Mutex::new(Instant::now() - Duration::from_secs(1)));

    let first_attempt =
        download_update_with_timeout(&app, &cached.update, &downloaded, &last_emit).await;

    let should_retry_via_proxy = |err: &DownloadFailure| match err {
        DownloadFailure::TimedOut => should_fallback_to_proxy(cached.via_direct, true, false),
        DownloadFailure::Updater(u) => {
            should_fallback_to_proxy(cached.via_direct, false, is_transport_error(u))
        }
    };

    let download_res = match first_attempt {
        Ok(bytes) => Ok(bytes),
        Err(err) if should_retry_via_proxy(&err) => {
            // Direct asset CDN download failed/timed out after direct latest.json check:
            // re-fetch with system proxy and retry download.
            match check_update_with_mode(&app, false).await {
                Ok(Some(proxy_cached)) => {
                    cached = proxy_cached;
                    download_update_with_timeout(&app, &cached.update, &downloaded, &last_emit)
                        .await
                }
                Ok(None) => {
                    *pending.pending.lock().await = None;
                    return Err("当前已是最新版本".to_string());
                }
                Err(fetch_err) => Err(DownloadFailure::Updater(fetch_err)),
            }
        }
        Err(err) => Err(err),
    };

    let bytes = match download_res {
        Ok(bytes) => bytes,
        Err(err) => {
            // Preserve the cached update so the user can retry without re-checking.
            *pending.pending.lock().await = Some(cached);
            let msg = match err {
                DownloadFailure::TimedOut => "下载更新超时，请稍后重试".into(),
                DownloadFailure::Updater(u) => format_updater_error(&u),
            };
            let _ = app.emit(
                "bastion://update-progress",
                &UpdateProgressEvent {
                    phase: "error".into(),
                    downloaded_bytes: downloaded.load(Ordering::Relaxed),
                    total_bytes: None,
                    message: Some(msg.clone()),
                },
            );
            return Err(msg);
        }
    };

    if let Err(err) = cached.update.install(bytes) {
        *pending.pending.lock().await = Some(cached);
        let msg = format_updater_error(&err);
        let _ = app.emit(
            "bastion://update-progress",
            &UpdateProgressEvent {
                phase: "error".into(),
                downloaded_bytes: downloaded.load(Ordering::Relaxed),
                total_bytes: None,
                message: Some(msg.clone()),
            },
        );
        return Err(msg);
    }

    let _ = app.emit(
        "bastion://update-progress",
        &UpdateProgressEvent {
            phase: "ready".into(),
            downloaded_bytes: downloaded.load(Ordering::Relaxed),
            total_bytes: None,
            message: None,
        },
    );

    // Gracefully tear down all active services (connects, peers, desktop, PTYs, SSH) before restart
    crate::shutdown_all_services(&state).await;

    app.restart();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_chain_walks_nested_sources() {
        #[derive(Debug)]
        struct Inner;
        impl std::fmt::Display for Inner {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "unexpected eof during tls handshake")
            }
        }
        impl StdError for Inner {}

        #[derive(Debug)]
        struct Outer(Inner);
        impl std::fmt::Display for Outer {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "error sending request for url (https://example.com)")
            }
        }
        impl StdError for Outer {
            fn source(&self) -> Option<&(dyn StdError + 'static)> {
                Some(&self.0)
            }
        }

        let chain = error_chain_string(&Outer(Inner));
        assert!(chain.contains("error sending request"));
        assert!(chain.contains("unexpected eof"));
    }

    #[test]
    fn install_in_flight_guard_blocks_concurrent_install_and_releases_on_drop() {
        let state = PendingUpdateState::default();
        let guard = state.try_acquire_install();
        assert!(guard.is_some(), "first install acquire should succeed");
        assert!(
            state.try_acquire_install().is_none(),
            "concurrent install acquire must be rejected"
        );
        drop(guard);
        assert!(
            state.try_acquire_install().is_some(),
            "acquire should succeed again after guard drops"
        );
    }

    #[test]
    fn updater_error_classification_and_messages() {
        assert!(!is_transport_error_chain(
            "404 Not Found fetching latest.json",
            true
        ));
        assert_eq!(
            format_updater_error_chain("404 Not Found fetching latest.json"),
            "尚未发布已签名的新版本"
        );
        assert_eq!(
            format_updater_error_chain("endpoint did not contain a valid release JSON"),
            "尚未发布已签名的新版本"
        );

        // Signature / Minisign failures must NEVER be misclassified as transport errors
        assert!(!is_transport_error_chain(
            "minisign signature verification failed",
            true
        ));
        assert_eq!(
            format_updater_error_chain("minisign signature verification failed"),
            "更新包签名校验失败，已阻止安装"
        );

        // Network/timeout/TLS/EOF errors are transport errors eligible for proxy fallback
        assert!(is_transport_error_chain("operation timed out", false));
        assert_eq!(
            format_updater_error_chain("operation timed out"),
            "检查更新超时，请稍后重试"
        );
        assert!(is_transport_error_chain(
            "dns error: failed to lookup address information",
            false
        ));
        assert_eq!(
            format_updater_error_chain("dns error: failed to lookup address information"),
            "无法连接更新服务器，请检查网络或代理设置"
        );
        assert!(is_transport_error_chain("tls handshake unexpected eof", false));
        assert!(is_transport_error_chain("generic reqwest failure", true));

        // Unrecognized non-network errors preserve diagnostic context
        assert_eq!(
            format_updater_error_chain("disk full while unpacking archive"),
            "检查更新失败: disk full while unpacking archive"
        );
    }

    #[test]
    fn direct_first_proxy_fallback_policy_is_strict() {
        // Direct attempt failing with timeout or transport error falls back to system proxy
        assert!(should_fallback_to_proxy(true, true, false));
        assert!(should_fallback_to_proxy(true, false, true));
        // Non-transport errors (404, signature verification) never fall back to proxy
        assert!(!should_fallback_to_proxy(true, false, false));
        // Already running through proxy never retries a second proxy loop
        assert!(!should_fallback_to_proxy(false, true, true));
        assert!(!should_fallback_to_proxy(false, false, true));
    }

    #[test]
    fn version_and_release_metadata_formatting() {
        let current = get_app_version();
        assert_eq!(current, env!("CARGO_PKG_VERSION"));
        assert!(
            current.split('.').count() >= 3,
            "expected semver version, got {current}"
        );

        assert_eq!(normalize_release_notes(None), None);
        assert_eq!(normalize_release_notes(Some("   \n\t ")), None);
        assert_eq!(
            normalize_release_notes(Some("  - Fix SFTP virtualization\n")).as_deref(),
            Some("- Fix SFTP virtualization")
        );

        let up_to_date = format_update_check_result(current.clone(), None);
        assert!(!up_to_date.available);
        assert_eq!(up_to_date.current_version, current);
        assert!(up_to_date.version.is_none());
        assert!(up_to_date.notes.is_none());

        let available = format_update_check_result(
            current.clone(),
            Some((
                "0.99.0".into(),
                Some("2026-12-16T00:00:00Z".into()),
                Some("Release notes".into()),
            )),
        );
        assert!(available.available);
        assert_eq!(available.version.as_deref(), Some("0.99.0"));
        assert_eq!(available.date.as_deref(), Some("2026-12-16T00:00:00Z"));
        assert_eq!(available.notes.as_deref(), Some("Release notes"));
    }
}
