pub(crate) mod billing;
pub(crate) mod memory;
pub(crate) mod runtime;
pub(crate) mod security;

use crate::tray::expand_tilde_path;
use cage_core::config::CageConfig;
use cage_core::cost::analyze_cost_windows;
use cage_core::guard::redact_secrets_in_text;
use cage_core::ports::scan_ports_cached;
use std::path::PathBuf;
use std::time::Duration;

pub(crate) fn redact_ipc_err(err: impl std::fmt::Display) -> String {
    redact_secrets_in_text(&err.to_string())
}

pub(crate) async fn spawn_blocking_ok<T, F>(err_prefix: &str, f: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|e| redact_ipc_err(format!("{err_prefix}: {e}")))
}

pub(crate) async fn spawn_blocking_res<T, E, F>(err_prefix: &str, f: F) -> Result<T, String>
where
    T: Send + 'static,
    E: std::fmt::Display + Send + 'static,
    F: FnOnce() -> Result<T, E> + Send + 'static,
{
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|e| redact_ipc_err(format!("{err_prefix}: {e}")))?
        .map_err(redact_ipc_err)
}

pub(crate) async fn spawn_blocking_invalidating_doctor<T, E, F>(
    err_prefix: &str,
    invalidate: bool,
    f: F,
) -> Result<T, String>
where
    T: Send + 'static,
    E: std::fmt::Display + Send + 'static,
    F: FnOnce() -> Result<T, E> + Send + 'static,
{
    spawn_blocking_res(err_prefix, move || {
        let res = f();
        if invalidate && res.is_ok() {
            cage_core::doctor::invalidate_doctor_cache();
        }
        res
    })
    .await
}

pub(crate) fn active_dev_port_cwds() -> Vec<PathBuf> {
    let mut dirs_to_check: Vec<PathBuf> = Vec::new();
    if let Ok(ports) = scan_ports_cached(true, Duration::from_secs(3)) {
        for p in ports {
            if let Some(c) = p.cwd {
                let pb = PathBuf::from(c);
                if pb.exists() {
                    dirs_to_check.push(pb);
                }
            }
        }
    }
    dirs_to_check
}

pub(crate) fn refresh_budget_cache_snapshot(cfg: &CageConfig) {
    let (t, _, d30, blk) = analyze_cost_windows(cfg);
    cage_core::guard::write_budget_cache_snapshot_full(
        t.total.cost_usd,
        if blk.active { blk.cost_usd } else { 0.0 },
        d30.total.cost_usd,
    );
}

pub(crate) fn expand_trimmed_path(raw: &str) -> String {
    expand_tilde_path(raw.trim()).display().to_string()
}

pub(crate) fn expand_memory_project_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed == cage_core::memory::GLOBAL_PROJECT_PATH || trimmed == "__global__" {
        trimmed.to_string()
    } else {
        expand_tilde_path(trimmed).display().to_string()
    }
}

pub(crate) fn resolve_default_export_path(
    out_path: Option<String>,
    prefix: &str,
    ext: &str,
) -> PathBuf {
    let default_name = format!(
        "~/Downloads/cage-{prefix}-{}.{ext}",
        chrono::Local::now().format("%Y%m%d-%H%M%S")
    );
    let raw_target = out_path
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or(default_name);
    expand_tilde_path(&raw_target)
}
