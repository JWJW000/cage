pub(crate) mod sessions;
pub(crate) mod system;
pub(crate) mod workbench;

use crate::tray::expand_tilde_path;
use cage_core::guard::redact_secrets_in_text;
use std::path::{Path, PathBuf};

pub(crate) fn redact_ipc_err(err: impl std::fmt::Display) -> String {
    redact_secrets_in_text(&err.to_string())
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

pub(crate) fn expand_trimmed_path(raw: &str) -> String {
    expand_tilde_path(raw.trim()).display().to_string()
}

#[allow(dead_code)]
pub(crate) fn validate_safe_export_path(path: &Path, allowed_exts: &[&str]) -> Result<PathBuf, String> {
    cage_core::system::validate_safe_export_path(path, allowed_exts).map_err(|e| e.to_string())
}
