use crate::AppState;
use serde::Serialize;
use std::error::Error as StdError;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter, State};
use tauri_plugin_updater::{Update, UpdaterExt};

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

#[derive(Default)]
pub struct PendingUpdateState {
    pub pending: tokio::sync::Mutex<Option<Update>>,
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

fn is_transport_error(err: &tauri_plugin_updater::Error) -> bool {
    let chain = error_chain_string(err).to_ascii_lowercase();
    if chain.contains("404")
        || chain.contains("not found")
        || chain.contains("signature")
        || chain.contains("minisign")
        || chain.contains("valid release json")
    {
        return false;
    }
    matches!(err, tauri_plugin_updater::Error::Reqwest(_))
        || chain.contains("error sending request")
        || chain.contains("timeout")
        || chain.contains("timed out")
        || chain.contains("eof")
        || chain.contains("reset")
        || chain.contains("connect")
        || chain.contains("dns")
        || chain.contains("proxy")
        || chain.contains("tls")
        || chain.contains("http2")
}

fn format_updater_error(err: &tauri_plugin_updater::Error) -> String {
    let chain = error_chain_string(err);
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

/// Direct-first update check with automatic system-proxy fallback.
/// Preserves the working transport mode on the returned `Update` for `download_and_install`.
async fn check_update_direct_first(
    app: &AppHandle,
) -> Result<Option<Update>, tauri_plugin_updater::Error> {
    let direct_updater = app
        .updater_builder()
        .no_proxy()
        .timeout(Duration::from_secs(8))
        .build()?;

    match direct_updater.check().await {
        Ok(res) => Ok(res),
        Err(direct_err) if is_transport_error(&direct_err) => {
            let proxy_updater = app
                .updater_builder()
                .timeout(Duration::from_secs(15))
                .build()?;
            proxy_updater.check().await
        }
        Err(err) => Err(err),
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
        Some(update) => {
            let version = update.version.clone();
            let date = update.date.map(|d| d.to_string());
            let notes = update
                .body
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            *pending.pending.lock().await = Some(update);
            Ok(UpdateCheckResult {
                current_version,
                available: true,
                version: Some(version),
                date,
                notes,
            })
        }
        None => {
            *pending.pending.lock().await = None;
            Ok(UpdateCheckResult {
                current_version,
                available: false,
                version: None,
                date: None,
                notes: None,
            })
        }
    }
}

#[tauri::command]
pub async fn install_pending_update(
    app: AppHandle,
    state: State<'_, AppState>,
    pending: State<'_, PendingUpdateState>,
) -> Result<(), String> {
    let maybe_update = pending.pending.lock().await.take();
    let update = match maybe_update {
        Some(u) => u,
        None => check_update_direct_first(&app)
            .await
            .map_err(|e| format_updater_error(&e))?
            .ok_or_else(|| "当前已是最新版本".to_string())?,
    };

    let downloaded = Arc::new(AtomicU64::new(0));
    let last_emit = Arc::new(Mutex::new(Instant::now() - Duration::from_secs(1)));

    let emit_handle = app.clone();
    let dl_counter = Arc::clone(&downloaded);
    let throttle_clock = Arc::clone(&last_emit);

    let finish_handle = app.clone();
    let finish_counter = Arc::clone(&downloaded);

    let _ = app.emit(
        "bastion://update-progress",
        &UpdateProgressEvent {
            phase: "downloading".into(),
            downloaded_bytes: 0,
            total_bytes: None,
            message: None,
        },
    );

    let res = update
        .download_and_install(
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
        )
        .await;

    if let Err(err) = res {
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

    // Gracefully tear down live PTYs & SSH sessions before replacing and restarting the app
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        state.local_pty.close_all().await;
        state.ssh.disconnect_all().await;
        state.desktop.disconnect_all().await;
    })
    .await;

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
}
