use super::err_to_ipc;
use crate::AppState;
use bastion_core::ssh::sftp::{
    self, SftpBatchDirection, SftpBatchItem, SftpBatchResult, SftpDirListing, SftpEntry,
    SftpTransferProgress,
};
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

pub(crate) fn sanitize_sftp_batch_items(
    mut items: Vec<SftpBatchItem>,
) -> Result<Vec<SftpBatchItem>, BastionError> {
    for item in &mut items {
        let clean_remote = validate_sftp_remote_path(&item.remote_path)?.to_string();
        let local_lossy = item.local_path.as_os_str().to_string_lossy();
        if local_lossy.trim().is_empty() {
            return Err(BastionError::InvalidInput("本地路径不能为空".into()));
        }
        if local_lossy.contains('\0') {
            return Err(BastionError::InvalidInput("本地路径包含非法空字节".into()));
        }
        item.remote_path = clean_remote;
    }
    Ok(items)
}

pub(crate) fn next_transfer_id(prefix: &str) -> String {
    let seq = NEXT_TRANSFER_ID.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}-{seq}")
}

fn emit_sftp_progress(
    app: &AppHandle,
    session_id: &str,
    on_progress: Option<&tauri::ipc::Channel<SftpTransferProgress>>,
    mut progress: SftpTransferProgress,
) {
    progress.session_id = Some(session_id.to_string());
    if let Some(ch) = on_progress {
        let _ = ch.send(progress);
    } else {
        let _ = app.emit("bastion://sftp-progress", &progress);
    }
}

#[tauri::command]
pub async fn sftp_list_dir(
    session_id: String,
    path: String,
    limit: Option<usize>,
    cursor_id: Option<String>,
    state: State<'_, AppState>,
) -> Result<SftpDirListing, String> {
    let clean_path = validate_sftp_remote_path(&path).map_err(err_to_ipc)?;
    let entry = state.ssh.get(&session_id).await.map_err(err_to_ipc)?;
    let lim = clamp_sftp_limit(limit, sftp::DEFAULT_DIR_LIMIT);
    let clean_cursor = cursor_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    sftp::list_dir_page(&entry.session, clean_path, clean_cursor, lim)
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
    size_hint: Option<u64>,
    state: State<'_, AppState>,
) -> Result<tauri::ipc::Response, String> {
    let clean_path = validate_sftp_remote_path(&remote_path).map_err(err_to_ipc)?;
    let entry = state.ssh.get(&session_id).await.map_err(err_to_ipc)?;
    let bytes = sftp::read_text_bytes_with_hint(
        &entry.session,
        clean_path,
        2 * 1024 * 1024,
        size_hint,
    )
    .await
    .map_err(err_to_ipc)?;
    Ok(tauri::ipc::Response::new(bytes))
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
    webview: tauri::Webview,
    session_id: String,
    local_path: String,
    remote_path: String,
    on_progress: Option<tauri::ipc::JavaScriptChannelId>,
    state: State<'_, AppState>,
) -> Result<u64, String> {
    let clean_remote = validate_sftp_remote_path(&remote_path).map_err(err_to_ipc)?;
    let entry = state.ssh.get(&session_id).await.map_err(err_to_ipc)?;
    let transfer_id = next_transfer_id("up");
    let progress_channel = on_progress.map(|id| id.channel_on(webview));
    let sid = session_id.clone();
    sftp::upload_file(
        &entry.session,
        &PathBuf::from(local_path),
        clean_remote,
        transfer_id,
        |progress| {
            emit_sftp_progress(&app, &sid, progress_channel.as_ref(), progress);
        },
    )
    .await
    .map_err(err_to_ipc)
}

#[tauri::command]
pub async fn sftp_download(
    app: AppHandle,
    webview: tauri::Webview,
    session_id: String,
    remote_path: String,
    local_path: String,
    on_progress: Option<tauri::ipc::JavaScriptChannelId>,
    state: State<'_, AppState>,
) -> Result<u64, String> {
    let clean_remote = validate_sftp_remote_path(&remote_path).map_err(err_to_ipc)?;
    let entry = state.ssh.get(&session_id).await.map_err(err_to_ipc)?;
    let transfer_id = next_transfer_id("down");
    let progress_channel = on_progress.map(|id| id.channel_on(webview));
    let sid = session_id.clone();
    sftp::download_file(
        &entry.session,
        clean_remote,
        &PathBuf::from(local_path),
        transfer_id,
        |progress| {
            emit_sftp_progress(&app, &sid, progress_channel.as_ref(), progress);
        },
    )
    .await
    .map_err(err_to_ipc)
}

#[tauri::command]
pub async fn sftp_transfer_batch(
    app: AppHandle,
    webview: tauri::Webview,
    session_id: String,
    direction: SftpBatchDirection,
    items: Vec<SftpBatchItem>,
    on_progress: Option<tauri::ipc::JavaScriptChannelId>,
    state: State<'_, AppState>,
) -> Result<SftpBatchResult, String> {
    let clean_items = sanitize_sftp_batch_items(items).map_err(err_to_ipc)?;
    let entry = state.ssh.get(&session_id).await.map_err(err_to_ipc)?;
    let prefix = match direction {
        SftpBatchDirection::Upload => "batch-up",
        SftpBatchDirection::Download => "batch-down",
    };
    let transfer_id = next_transfer_id(prefix);
    let progress_channel = on_progress.map(|id| id.channel_on(webview));
    let sid = session_id.clone();
    sftp::transfer_batch(
        &entry.session,
        direction,
        clean_items,
        transfer_id,
        |progress| {
            emit_sftp_progress(&app, &sid, progress_channel.as_ref(), progress);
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

    #[test]
    fn batch_item_sanitization_trims_remotes_and_rejects_invalid_paths() {
        let cleaned = sanitize_sftp_batch_items(vec![SftpBatchItem {
            local_path: PathBuf::from("/tmp/upload-dir"),
            remote_path: "  /srv/app/upload-dir  ".into(),
        }])
        .unwrap();
        assert_eq!(cleaned[0].remote_path, "/srv/app/upload-dir");

        assert!(sanitize_sftp_batch_items(vec![SftpBatchItem {
            local_path: PathBuf::from("   "),
            remote_path: "/srv/a".into(),
        }])
        .is_err());

        assert!(sanitize_sftp_batch_items(vec![SftpBatchItem {
            local_path: PathBuf::from("/tmp/a\0b"),
            remote_path: "/srv/a".into(),
        }])
        .is_err());

        assert!(sanitize_sftp_batch_items(vec![SftpBatchItem {
            local_path: PathBuf::from("/tmp/a"),
            remote_path: "/srv/\0a".into(),
        }])
        .is_err());
    }
}
