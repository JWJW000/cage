pub(crate) mod billing;
pub(crate) mod memory;
pub(crate) mod runtime;
pub(crate) mod security;

pub(crate) async fn spawn_blocking_res<T, E, F>(err_prefix: &str, f: F) -> Result<T, String>
where
    T: Send + 'static,
    E: std::fmt::Display + Send + 'static,
    F: FnOnce() -> Result<T, E> + Send + 'static,
{
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|e| format!("{err_prefix}: {e}"))?
        .map_err(|e| e.to_string())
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
