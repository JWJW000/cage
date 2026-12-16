use super::err_to_ipc;
use crate::AppState;
use bastion_core::ssh::sftp::{self, SftpDirListing, SftpEntry};
use bastion_core::BastionError;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use tauri::{AppHandle, Emitter, State};

pub(crate) const MAX_SFTP_DIR_LIMIT: usize = 20_000;
pub(crate) const MAX_SFTP_WRITE_BYTES: usize = 4 * 1024 * 1024;
static NEXT_TRANSFER_ID: AtomicU64 = AtomicU64::new(1);

pub(crate) fn clamp_sftp_limit(limit: Option<usize>, default_limit: usize) -> usize {
    limit.unwrap_or(default_limit).clamp(1, MAX_SFTP_DIR_LIMIT)
}

pub(crate) fn validate_sftp_write_size(byte_len: usize) -> Result<(), BastionError> {
    if byte_len > MAX_SFTP_WRITE_BYTES {
        return Err(BastionError::InvalidInput(
            "文件体积超过 4 MiB 在线编辑上限".into(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_sftp_remote_path(path: &str) -> Result<&str, BastionError> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(BastionError::InvalidInput("远端路径不能为空".into()));
    }
    if path.contains('\0') {
        return Err(BastionError::InvalidInput("远端路径包含非法空字节".into()));
    }
    Ok(trimmed)
}

pub(crate) fn next_transfer_id(prefix: &str) -> String {
    let seq = NEXT_TRANSFER_ID.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}-{seq}")
}

#[tauri::command]
pub async fn sftp_list_dir(
    session_id: String,
    path: String,
    limit: Option<usize>,
    state: State<'_, AppState>,
) -> Result<SftpDirListing, String> {
    let clean_path = validate_sftp_remote_path(&path).map_err(err_to_ipc)?;
    let entry = state.ssh.get(&session_id).await.map_err(err_to_ipc)?;
    let lim = clamp_sftp_limit(limit, sftp::DEFAULT_DIR_LIMIT);
    sftp::list_dir_limited(&entry.session, clean_path, lim)
        .await
        .map_err(err_to_ipc)
}

#[tauri::command]
pub async fn sftp_search_dir(
    session_id: String,
    path: String,
    query: String,
    limit: Option<usize>,
    state: State<'_, AppState>,
) -> Result<SftpDirListing, String> {
    let clean_path = validate_sftp_remote_path(&path).map_err(err_to_ipc)?;
    let entry = state.ssh.get(&session_id).await.map_err(err_to_ipc)?;
    let lim = clamp_sftp_limit(limit, sftp::DEFAULT_SEARCH_LIMIT);
    sftp::search_dir(&entry.session, clean_path, &query, lim)
        .await
        .map_err(err_to_ipc)
}

#[tauri::command]
pub async fn sftp_stat_entry(
    session_id: String,
    remote_path: String,
    state: State<'_, AppState>,
) -> Result<SftpEntry, String> {
    let clean_path = validate_sftp_remote_path(&remote_path).map_err(err_to_ipc)?;
    let entry = state.ssh.get(&session_id).await.map_err(err_to_ipc)?;
    sftp::stat_entry(&entry.session, clean_path)
        .await
        .map_err(err_to_ipc)
}

#[tauri::command]
pub async fn sftp_read_text(
    session_id: String,
    remote_path: String,
    state: State<'_, AppState>,
) -> Result<String, String> {
    let clean_path = validate_sftp_remote_path(&remote_path).map_err(err_to_ipc)?;
    let entry = state.ssh.get(&session_id).await.map_err(err_to_ipc)?;
    sftp::read_text_file(&entry.session, clean_path, 2 * 1024 * 1024)
        .await
        .map_err(err_to_ipc)
}

#[tauri::command]
pub async fn sftp_write_text(
    session_id: String,
    remote_path: String,
    content: String,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let clean_path = validate_sftp_remote_path(&remote_path).map_err(err_to_ipc)?;
    validate_sftp_write_size(content.len()).map_err(err_to_ipc)?;
    let entry = state.ssh.get(&session_id).await.map_err(err_to_ipc)?;
    sftp::write_text_file(&entry.session, clean_path, &content)
        .await
        .map_err(err_to_ipc)
}

#[tauri::command]
pub async fn sftp_upload(
    app: AppHandle,
    session_id: String,
    local_path: String,
    remote_path: String,
    state: State<'_, AppState>,
) -> Result<u64, String> {
    let clean_remote = validate_sftp_remote_path(&remote_path).map_err(err_to_ipc)?;
    let entry = state.ssh.get(&session_id).await.map_err(err_to_ipc)?;
    let transfer_id = next_transfer_id("up");
    sftp::upload_file(
        &entry.session,
        &PathBuf::from(local_path),
        clean_remote,
        transfer_id,
        |progress| {
            let _ = app.emit("bastion://sftp-progress", &progress);
        },
    )
    .await
    .map_err(err_to_ipc)
}

#[tauri::command]
pub async fn sftp_download(
    app: AppHandle,
    session_id: String,
    remote_path: String,
    local_path: String,
    state: State<'_, AppState>,
) -> Result<u64, String> {
    let clean_remote = validate_sftp_remote_path(&remote_path).map_err(err_to_ipc)?;
    let entry = state.ssh.get(&session_id).await.map_err(err_to_ipc)?;
    let transfer_id = next_transfer_id("down");
    sftp::download_file(
        &entry.session,
        clean_remote,
        &PathBuf::from(local_path),
        transfer_id,
        |progress| {
            let _ = app.emit("bastion://sftp-progress", &progress);
        },
    )
    .await
    .map_err(err_to_ipc)
}

#[tauri::command]
pub async fn sftp_mkdir(
    session_id: String,
    remote_path: String,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let clean_path = validate_sftp_remote_path(&remote_path).map_err(err_to_ipc)?;
    let entry = state.ssh.get(&session_id).await.map_err(err_to_ipc)?;
    sftp::mkdir(&entry.session, clean_path)
        .await
        .map_err(err_to_ipc)
}

#[tauri::command]
pub async fn sftp_rename(
    session_id: String,
    old_path: String,
    new_path: String,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let clean_old = validate_sftp_remote_path(&old_path).map_err(err_to_ipc)?;
    let clean_new = validate_sftp_remote_path(&new_path).map_err(err_to_ipc)?;
    let entry = state.ssh.get(&session_id).await.map_err(err_to_ipc)?;
    sftp::rename(&entry.session, clean_old, clean_new)
        .await
        .map_err(err_to_ipc)
}

#[tauri::command]
pub async fn sftp_delete(
    session_id: String,
    remote_path: String,
    is_dir: bool,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let clean_path = validate_sftp_remote_path(&remote_path).map_err(err_to_ipc)?;
    let entry = state.ssh.get(&session_id).await.map_err(err_to_ipc)?;
    sftp::remove_entry(&entry.session, clean_path, is_dir)
        .await
        .map_err(err_to_ipc)
}

#[tauri::command]
pub async fn sftp_chmod(
    session_id: String,
    remote_path: String,
    mode: u32,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let clean_path = validate_sftp_remote_path(&remote_path).map_err(err_to_ipc)?;
    let entry = state.ssh.get(&session_id).await.map_err(err_to_ipc)?;
    sftp::chmod(&entry.session, clean_path, mode)
        .await
        .map_err(err_to_ipc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sftp_limit_and_write_size_are_clamped() {
        assert_eq!(clamp_sftp_limit(None, 2_000), 2_000);
        assert_eq!(clamp_sftp_limit(None, 0), 1);
        assert_eq!(clamp_sftp_limit(None, 50_000), MAX_SFTP_DIR_LIMIT);
        assert_eq!(clamp_sftp_limit(Some(0), 2_000), 1);
        assert_eq!(clamp_sftp_limit(Some(1), 2_000), 1);
        assert_eq!(clamp_sftp_limit(Some(500), 2_000), 500);
        assert_eq!(clamp_sftp_limit(Some(MAX_SFTP_DIR_LIMIT), 2_000), MAX_SFTP_DIR_LIMIT);
        assert_eq!(clamp_sftp_limit(Some(usize::MAX), 2_000), MAX_SFTP_DIR_LIMIT);

        assert!(validate_sftp_write_size(0).is_ok());
        assert!(validate_sftp_write_size(MAX_SFTP_WRITE_BYTES).is_ok());
        assert!(validate_sftp_write_size(MAX_SFTP_WRITE_BYTES + 1).is_err());
    }

    #[test]
    fn sftp_remote_path_rejects_empty_and_nul_bytes() {
        assert!(validate_sftp_remote_path("").is_err());
        assert!(validate_sftp_remote_path("   \t\n ").is_err());
        assert!(validate_sftp_remote_path("/etc/\0passwd").is_err());
        assert!(validate_sftp_remote_path("foo\0").is_err());

        assert_eq!(validate_sftp_remote_path(".").unwrap(), ".");
        assert_eq!(validate_sftp_remote_path("/").unwrap(), "/");
        assert_eq!(
            validate_sftp_remote_path("  /etc/nginx/nginx.conf  ").unwrap(),
            "/etc/nginx/nginx.conf"
        );
        assert_eq!(
            validate_sftp_remote_path("/home/ops/数据 2026.yml").unwrap(),
            "/home/ops/数据 2026.yml"
        );
    }

    #[test]
    fn transfer_ids_are_strictly_unique() {
        let a = next_transfer_id("up");
        let b = next_transfer_id("up");
        let c = next_transfer_id("down");
        assert_ne!(a, b);
        assert_ne!(b, c);
        assert!(a.starts_with("up-"));
        assert!(c.starts_with("down-"));
    }
}
