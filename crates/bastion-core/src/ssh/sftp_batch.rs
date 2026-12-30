//! Dual-tier bulk & recursive SFTP batch engine (`transfer_batch`):
//! 1. **POSIX Streaming `tar` (+ `flate2` SIMD `gzip -1`) Fast-Path**: Multiplexes 1 SSH `exec`
//!    channel on the isolated bulk session (`O(1)` 2–3 RTTs for arbitrary file counts `N`), using
//!    a 100% pure-Rust tar archive writer and a strict path-sanitized pure-Rust tar extractor
//!    (blocking `..`, absolute paths, NUL bytes, devices/FIFOs, setuid/setgid files, escaping
//!    symlinks/hardlinks, and two-stage symlink-parent tar-slip attacks via `SafetyBlocked`,
//!    writing every extracted file via `.bastion-part` atomic rename).
//! 2. **Pure-SFTP 64-File Pipelined Fallback**: Works on Windows OpenSSH, `internal-sftp` chroots,
//!    in-process `test-server`, and `< 16`-file batches—creating directories in topological waves
//!    and pipelining up to 64 concurrent file transfers across 1–4 multiplexed `SftpWireSession`
//!    channels without per-file `fsync` stalls.

use super::sftp::{
    ensure_posix_shell_capable, entry_from_wire_attrs, format_unix_mode, is_cancelled,
    is_posix_remote_path, join_remote_path, make_part_path, normalize_remote_path,
    stream_readdir_all_wire, PartFileGuard, SftpBatchDirection, SftpBatchItem, SftpBatchResult,
    SftpEntry, SftpTransferProgress, PROGRESS_THROTTLE, SFTP_OP_TIMEOUT,
};
use super::sftp_wire::{
    PendingWireData, PendingWireStatus, SftpWireSession, WireFileAttrs, WireSftpError, OPEN_CREATE,
    OPEN_READ, OPEN_TRUNCATE, OPEN_WRITE,
};
use super::ConnectedSshSession;
use crate::{BastionError, Result};
use base64::Engine as _;
use bytes::Bytes;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use russh::ChannelMsg;
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, UNIX_EPOCH};
use tokio::sync::{mpsc, watch, Semaphore};
use tokio::task::JoinSet;

const PURE_SFTP_FILE_CONCURRENCY: usize = 64;
const PURE_SFTP_DIR_CONCURRENCY: usize = 32;
const LARGE_FILE_STRIPE_THRESHOLD: u64 = 4 * 1024 * 1024;
const TAR_STREAM_CHUNK_BYTES: usize = 64 * 1024;
const TAR_MAX_LONG_PATH_BYTES: usize = 4096;
const TAR_MAX_PAX_BYTES: usize = 64 * 1024;
const TAR_SENTINEL_UP_GZ: &str = "__BASTION_TAR_UP_GZ1__";
const TAR_SENTINEL_UP_RAW: &str = "__BASTION_TAR_UP_RAW1__";
const TAR_SENTINEL_UP_DONE: &str = "__BASTION_TAR_UP_DONE1__";
const TAR_SENTINEL_DN_GZ: &str = "__BASTION_TAR_DN_GZ1__";
const TAR_SENTINEL_DN_RAW: &str = "__BASTION_TAR_DN_RAW1__";

#[derive(Debug, Clone)]
struct PlannedUploadFile {
    local_path: PathBuf,
    remote_path: String,
    size: u64,
    mode: u32,
    mtime: u64,
}

#[derive(Debug, Clone)]
struct PlannedUploadDir {
    remote_path: String,
    mode: u32,
    mtime: u64,
    depth: usize,
}

#[derive(Debug, Clone)]
struct PlannedUploadSymlink {
    remote_path: String,
    target: String,
    mtime: u64,
}

struct UploadPlan {
    dirs: Vec<PlannedUploadDir>,
    files: Vec<PlannedUploadFile>,
    symlinks: Vec<PlannedUploadSymlink>,
    top_entries: Vec<SftpEntry>,
    total_bytes: u64,
    has_dir: bool,
}

#[derive(Debug, Clone)]
struct PlannedDownloadFile {
    remote_path: String,
    local_path: PathBuf,
    size: u64,
    mode: u32,
}

struct DownloadPlan {
    local_dirs: Vec<(PathBuf, u32)>,
    files: Vec<PlannedDownloadFile>,
    top_entries: Vec<SftpEntry>,
    total_bytes: u64,
}

pub async fn transfer_batch<I, F>(
    session: &ConnectedSshSession,
    direction: SftpBatchDirection,
    items: I,
    transfer_id: String,
    on_progress: F,
) -> Result<SftpBatchResult>
where
    I: AsRef<[SftpBatchItem]>,
    F: FnMut(SftpTransferProgress),
{
    transfer_batch_cancellable(
        session,
        direction,
        items.as_ref(),
        transfer_id,
        None,
        on_progress,
    )
    .await
}

pub async fn transfer_batch_cancellable<I, F>(
    session: &ConnectedSshSession,
    direction: SftpBatchDirection,
    items: I,
    transfer_id: String,
    cancel: Option<watch::Receiver<bool>>,
    mut on_progress: F,
) -> Result<SftpBatchResult>
where
    I: AsRef<[SftpBatchItem]>,
    F: FnMut(SftpTransferProgress),
{
    let items = items.as_ref();
    if is_cancelled(cancel.as_ref()) {
        return Err(BastionError::Sftp("批量传输已取消".into()));
    }
    if items.is_empty() {
        return Ok(SftpBatchResult::default());
    }
    for item in items {
        let rp = item.remote_path.trim();
        if rp.is_empty() || item.remote_path.contains('\0') {
            return Err(BastionError::InvalidInput("远端路径无效或为空".into()));
        }
        if item.local_path.as_os_str().is_empty() {
            return Err(BastionError::InvalidInput("本地路径不能为空".into()));
        }
    }

    match direction {
        SftpBatchDirection::Upload => {
            execute_batch_upload(session, items, transfer_id, cancel, &mut on_progress).await
        }
        SftpBatchDirection::Download => {
            execute_batch_download(session, items, transfer_id, cancel, &mut on_progress).await
        }
    }
}

fn unix_mode_and_mtime(meta: &std::fs::Metadata, is_dir: bool) -> (u32, u64) {
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    #[cfg(unix)]
    {
        let _ = is_dir;
        use std::os::unix::fs::MetadataExt;
        (meta.mode() & 0o0777, mtime)
    }
    #[cfg(not(unix))]
    {
        let mode = if is_dir {
            0o755
        } else if meta.permissions().readonly() {
            0o444
        } else {
            0o644
        };
        (mode, mtime)
    }
}

fn remote_basename(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" {
        "/".to_string()
    } else {
        trimmed
            .rsplit('/')
            .next()
            .unwrap_or(trimmed)
            .to_string()
    }
}

fn remote_depth(path: &str) -> usize {
    path.trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .count()
}

fn build_upload_plan(items: &[SftpBatchItem], resolved_remotes: &[String]) -> Result<UploadPlan> {
    let mut dir_map: BTreeMap<String, PlannedUploadDir> = BTreeMap::new();
    let mut files = Vec::new();
    let mut symlinks = Vec::new();
    let mut top_entries = Vec::with_capacity(items.len());
    let mut total_bytes = 0u64;
    let mut has_dir = false;

    for (item, remote_root) in items.iter().zip(resolved_remotes.iter()) {
        let meta = std::fs::symlink_metadata(&item.local_path).map_err(BastionError::Io)?;
        let ft = meta.file_type();
        let name = remote_basename(remote_root);

        if ft.is_symlink() {
            return Err(BastionError::SafetyBlocked(format!(
                "拒绝直接上传顶层符号链接: {}",
                item.local_path.display()
            )));
        }

        if ft.is_dir() {
            has_dir = true;
            let canon_root = item.local_path.canonicalize().map_err(BastionError::Io)?;
            let (mode, mtime) = unix_mode_and_mtime(&meta, true);
            dir_map
                .entry(remote_root.clone())
                .or_insert(PlannedUploadDir {
                    remote_path: remote_root.clone(),
                    mode,
                    mtime,
                    depth: remote_depth(remote_root),
                });
            top_entries.push(SftpEntry {
                name,
                path: remote_root.clone(),
                is_dir: true,
                is_symlink: false,
                size: 0,
                permissions: mode,
                permissions_text: format_unix_mode(mode, true, false),
                modified_at: Some(mtime),
            });

            let mut stack: Vec<(PathBuf, String)> =
                vec![(item.local_path.clone(), remote_root.clone())];
            while let Some((cur_local, cur_remote)) = stack.pop() {
                let rd = std::fs::read_dir(&cur_local).map_err(BastionError::Io)?;
                for entry_res in rd {
                    let entry = entry_res.map_err(BastionError::Io)?;
                    let child_name = entry.file_name().to_string_lossy().into_owned();
                    if child_name.is_empty()
                        || child_name == "."
                        || child_name == ".."
                        || child_name.contains(['/', '\\', '\0'])
                    {
                        continue;
                    }
                    let child_local = entry.path();
                    let child_remote = join_remote_path(&cur_remote, &child_name);
                    let cmeta = std::fs::symlink_metadata(&child_local).map_err(BastionError::Io)?;
                    let cft = cmeta.file_type();

                    if cft.is_symlink() {
                        let link_target =
                            std::fs::read_link(&child_local).map_err(BastionError::Io)?;
                        if link_target.is_absolute() {
                            return Err(BastionError::SafetyBlocked(format!(
                                "拒绝上传指向绝对路径的符号链接: {}",
                                child_local.display()
                            )));
                        }
                        let parent_canon = cur_local.canonicalize().map_err(BastionError::Io)?;
                        if let Ok(resolved_target) = parent_canon.join(&link_target).canonicalize()
                        {
                            if !resolved_target.starts_with(&canon_root) {
                                return Err(BastionError::SafetyBlocked(format!(
                                    "拒绝上传越出根目录的符号链接: {}",
                                    child_local.display()
                                )));
                            }
                        } else {
                            // Verify lexical containment even for dangling relative links
                            let rel_parent = cur_local
                                .strip_prefix(&item.local_path)
                                .unwrap_or_else(|_| Path::new(""));
                            validate_symlink_lexical_within_root(
                                rel_parent,
                                &link_target.to_string_lossy(),
                            )?;
                        }
                        let (_, cmtime) = unix_mode_and_mtime(&cmeta, false);
                        symlinks.push(PlannedUploadSymlink {
                            remote_path: child_remote,
                            target: link_target.to_string_lossy().replace('\\', "/"),
                            mtime: cmtime,
                        });
                    } else if cft.is_dir() {
                        let (cmode, cmtime) = unix_mode_and_mtime(&cmeta, true);
                        dir_map
                            .entry(child_remote.clone())
                            .or_insert(PlannedUploadDir {
                                remote_path: child_remote.clone(),
                                mode: cmode,
                                mtime: cmtime,
                                depth: remote_depth(&child_remote),
                            });
                        stack.push((child_local, child_remote));
                    } else if cft.is_file() {
                        let (cmode, cmtime) = unix_mode_and_mtime(&cmeta, false);
                        let sz = cmeta.len();
                        total_bytes = total_bytes.saturating_add(sz);
                        files.push(PlannedUploadFile {
                            local_path: child_local,
                            remote_path: child_remote,
                            size: sz,
                            mode: cmode,
                            mtime: cmtime,
                        });
                    }
                }
            }
        } else if ft.is_file() {
            let (mode, mtime) = unix_mode_and_mtime(&meta, false);
            let sz = meta.len();
            total_bytes = total_bytes.saturating_add(sz);
            files.push(PlannedUploadFile {
                local_path: item.local_path.clone(),
                remote_path: remote_root.clone(),
                size: sz,
                mode,
                mtime,
            });
            top_entries.push(SftpEntry {
                name,
                path: remote_root.clone(),
                is_dir: false,
                is_symlink: false,
                size: sz,
                permissions: mode,
                permissions_text: format_unix_mode(mode, false, false),
                modified_at: Some(mtime),
            });
        } else {
            return Err(BastionError::SafetyBlocked(format!(
                "不支持上传特殊文件类型: {}",
                item.local_path.display()
            )));
        }
    }

    let mut dirs: Vec<PlannedUploadDir> = dir_map.into_values().collect();
    dirs.sort_by(|a, b| {
        a.depth
            .cmp(&b.depth)
            .then_with(|| a.remote_path.cmp(&b.remote_path))
    });

    Ok(UploadPlan {
        dirs,
        files,
        symlinks,
        top_entries,
        total_bytes,
        has_dir,
    })
}

fn common_posix_parent(paths: &[String]) -> Option<String> {
    if paths.is_empty() || !paths.iter().all(|p| is_posix_remote_path(p) && p != "/") {
        return None;
    }
    fn split_parent(p: &str) -> Vec<&str> {
        let trimmed = p.trim_end_matches('/');
        let parent = match trimmed.rfind('/') {
            Some(0) | None => "/",
            Some(idx) => &trimmed[..idx],
        };
        parent
            .split('/')
            .filter(|s| !s.is_empty())
            .collect()
    }

    let mut common = split_parent(&paths[0]);
    for p in &paths[1..] {
        let segs = split_parent(p);
        let shared = common
            .iter()
            .zip(segs.iter())
            .take_while(|(a, b)| a == b)
            .count();
        common.truncate(shared);
    }
    if common.is_empty() {
        Some("/".to_string())
    } else {
        Some(format!("/{}", common.join("/")))
    }
}

fn strip_posix_base<'a>(full: &'a str, base_dir: &str) -> Option<&'a str> {
    if base_dir == "/" {
        full.strip_prefix('/').filter(|s| !s.is_empty())
    } else {
        full.strip_prefix(base_dir)
            .and_then(|rest| rest.strip_prefix('/'))
            .filter(|s| !s.is_empty())
    }
}

async fn resolve_item_remote_paths(
    session: &ConnectedSshSession,
    items: &[SftpBatchItem],
) -> Result<Vec<String>> {
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(normalize_remote_path(session, &item.remote_path).await?);
    }
    Ok(out)
}

async fn execute_batch_upload<F>(
    session: &ConnectedSshSession,
    items: &[SftpBatchItem],
    transfer_id: String,
    mut cancel: Option<watch::Receiver<bool>>,
    on_progress: &mut F,
) -> Result<SftpBatchResult>
where
    F: FnMut(SftpTransferProgress),
{
    let resolved_remotes = resolve_item_remote_paths(session, items).await?;
    let items_owned = items.to_vec();
    let remotes_owned = resolved_remotes.clone();
    let plan = tokio::task::spawn_blocking(move || build_upload_plan(&items_owned, &remotes_owned))
        .await
        .map_err(|e| BastionError::Sftp(format!("扫描本地目录失败: {e}")))??;

    let summary_label = if items.len() == 1 {
        remote_basename(&resolved_remotes[0])
    } else {
        format!("{} 项", plan.files.len().max(items.len()))
    };

    let bulk_lease = session.acquire_bulk_session().await;
    let bulk_sess = bulk_lease.session();

    // Tier A: POSIX streaming `tar` (+ SIMD `gzip -1`) when `total_files >= 16` or uploading a directory tree.
    let eligible_for_tar = (plan.files.len() >= 16 || plan.has_dir)
        && (plan.files.len() + plan.dirs.len() + plan.symlinks.len() > 0);
    if eligible_for_tar {
        if let Some(base_dir) = common_posix_parent(&resolved_remotes) {
            if ensure_posix_shell_capable(session).await {
                match try_posix_tar_upload(
                    bulk_sess,
                    &base_dir,
                    &plan,
                    &transfer_id,
                    &summary_label,
                    cancel.as_mut(),
                    on_progress,
                )
                .await
                {
                    Ok(Some(res)) => return Ok(res),
                    Ok(None) => {
                        // Sentinel rejected (e.g. `tar` unavailable or mock server): fall back cleanly!
                    }
                    Err(err) => return Err(err),
                }
            }
        }
    }

    // Tier B: Pure-SFTP 64-file pipelined batch upload across up to 4 multiplexed channels.
    pure_sftp_batch_upload(
        bulk_sess,
        bulk_lease.is_isolated(),
        plan,
        transfer_id,
        summary_label,
        cancel,
        on_progress,
    )
    .await
}

async fn try_posix_tar_upload<F>(
    bulk_sess: &ConnectedSshSession,
    base_dir: &str,
    plan: &UploadPlan,
    transfer_id: &str,
    label: &str,
    mut cancel: Option<&mut watch::Receiver<bool>>,
    on_progress: &mut F,
) -> Result<Option<SftpBatchResult>>
where
    F: FnMut(SftpTransferProgress),
{
    let base_b64 = base64::engine::general_purpose::STANDARD.encode(base_dir.as_bytes());
    let cmd = format!(
        "/bin/sh -c 'export COPYFILE_DISABLE=1 COPY_EXTENDED_ATTRIBUTES_DISABLE=1; D=$(printf %s \"$1\" | (base64 -d 2>/dev/null || base64 -D 2>/dev/null || openssl base64 -d -A 2>/dev/null)); [ -n \"$D\" ] || exit 2; command -v tar >/dev/null 2>&1 || exit 95; mkdir -p -- \"$D\" && cd -- \"$D\" || exit 2; if command -v gzip >/dev/null 2>&1; then printf \"%s\\n\" {TAR_SENTINEL_UP_GZ}; gzip -dc | tar -xf - || exit 3; else printf \"%s\\n\" {TAR_SENTINEL_UP_RAW}; tar -xf - || exit 3; fi; printf \"%s\\n\" {TAR_SENTINEL_UP_DONE}' _ {base_b64}"
    );

    let Ok(Ok(mut channel)) =
        tokio::time::timeout(Duration::from_secs(10), bulk_sess.handle.channel_open_session()).await
    else {
        return Ok(None);
    };
    if tokio::time::timeout(Duration::from_secs(10), channel.exec(true, cmd.as_str()))
        .await
        .ok()
        .and_then(|r| r.ok())
        .is_none()
    {
        let _ = channel.close().await;
        return Ok(None);
    }

    // Wait for explicit `TAR_SENTINEL_UP_GZ` or `TAR_SENTINEL_UP_RAW` BEFORE streaming stdin!
    // This guarantees mock servers (e.g. `test_server.rs`) or restricted shells that echo/exit 0
    // without running `tar` immediately fall back to Pure-SFTP with 0 lost bytes.
    let mut banner_buf = Vec::with_capacity(128);
    let use_gzip = loop {
        let step = tokio::time::timeout(Duration::from_secs(6), channel.wait()).await;
        match step {
            Ok(Some(ChannelMsg::Data { data })) => {
                banner_buf.extend_from_slice(&data);
                if let Some(nl) = banner_buf.iter().position(|&b| b == b'\n') {
                    let line = String::from_utf8_lossy(&banner_buf[..nl])
                        .trim_end_matches('\r')
                        .to_string();
                    banner_buf.drain(..=nl);
                    if line == TAR_SENTINEL_UP_GZ {
                        break true;
                    } else if line == TAR_SENTINEL_UP_RAW {
                        break false;
                    } else {
                        let _ = channel.close().await;
                        return Ok(None);
                    }
                }
                if banner_buf.len() > 4096 {
                    let _ = channel.close().await;
                    return Ok(None);
                }
            }
            Ok(Some(
                ChannelMsg::Failure
                | ChannelMsg::Eof
                | ChannelMsg::Close
                | ChannelMsg::ExitStatus { .. }
                | ChannelMsg::ExitSignal { .. }
                | ChannelMsg::OpenFailure(_),
            ))
            | Ok(None)
            | Err(_) => {
                let _ = channel.close().await;
                return Ok(None);
            }
            Ok(Some(_)) => {}
        }
    };

    let (mut rx, tx) = channel.split();
    let (chunk_tx, mut chunk_rx) = mpsc::channel::<Result<Bytes>>(16);
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let raw_bytes_progress = Arc::new(AtomicU64::new(0));

    let dirs_c = plan.dirs.clone();
    let files_c = plan.files.clone();
    let syms_c = plan.symlinks.clone();
    let base_owned = base_dir.to_string();
    let cancel_c = Arc::clone(&cancel_flag);
    let prog_c = Arc::clone(&raw_bytes_progress);

    let producer = tokio::task::spawn_blocking(move || {
        let sink = ChannelBytesSink {
            tx: chunk_tx.clone(),
            buf: Vec::with_capacity(TAR_STREAM_CHUNK_BYTES),
        };
        let res = if use_gzip {
            let mut enc = GzEncoder::new(sink, Compression::fast());
            let r = write_plan_as_tar(
                &mut enc,
                &base_owned,
                &dirs_c,
                &files_c,
                &syms_c,
                &cancel_c,
                &prog_c,
            );
            match r {
                Ok(()) => enc
                    .finish()
                    .map_err(BastionError::Io)
                    .and_then(|mut s| s.flush_final()),
                Err(e) => Err(e),
            }
        } else {
            let mut s = sink;
            write_plan_as_tar(
                &mut s,
                &base_owned,
                &dirs_c,
                &files_c,
                &syms_c,
                &cancel_c,
                &prog_c,
            )
            .and_then(|()| s.flush_final())
        };
        if let Err(err) = res {
            let _ = chunk_tx.blocking_send(Err(err));
        }
    });

    let total_bytes = plan.total_bytes;
    let mut last_emit: Option<Instant> = None;

    loop {
        let maybe_chunk = if let Some(ref mut crx) = cancel {
            tokio::select! {
                biased;
                changed = crx.changed() => {
                    if changed.is_err() || *crx.borrow() {
                        cancel_flag.store(true, Ordering::Release);
                        let _ = tx.close().await;
                        return Err(BastionError::Sftp("批量上传已取消".into()));
                    }
                    chunk_rx.recv().await
                }
                item = chunk_rx.recv() => item,
            }
        } else {
            chunk_rx.recv().await
        };
        let Some(next_chunk) = maybe_chunk else {
            break;
        };
        let bytes = match next_chunk {
            Ok(b) => b,
            Err(err) => {
                cancel_flag.store(true, Ordering::Release);
                let _ = tx.close().await;
                return Err(err);
            }
        };
        if tx.data_bytes(bytes).await.is_err() {
            cancel_flag.store(true, Ordering::Release);
            return Err(BastionError::Sftp("POSIX tar 上传通道意外中断".into()));
        }
        if last_emit.is_none_or(|t| t.elapsed() >= PROGRESS_THROTTLE) {
            last_emit = Some(Instant::now());
            on_progress(SftpTransferProgress {
                transfer_id: transfer_id.to_string(),
                direction: "upload".into(),
                file_name: label.to_string(),
                transferred_bytes: raw_bytes_progress.load(Ordering::Relaxed),
                total_bytes,
                done: false,
                session_id: None,
            });
        }
    }

    let _ = producer.await;
    let _ = tx.eof().await;

    // Wait for `TAR_SENTINEL_UP_DONE` and clean exit code 0.
    let mut tail_out = banner_buf;
    let mut tail_err = Vec::new();
    let mut exit_code: Option<u32> = None;
    let finish_deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while let Ok(Some(msg)) = tokio::time::timeout_at(finish_deadline, rx.wait()).await {
        match msg {
            ChannelMsg::Data { data } => {
                if tail_out.len() < 64 * 1024 {
                    tail_out.extend_from_slice(&data);
                }
            }
            ChannelMsg::ExtendedData { data, ext: 1 } => {
                if tail_err.len() < 16 * 1024 {
                    tail_err.extend_from_slice(&data);
                }
            }
            ChannelMsg::ExitStatus { exit_status } => {
                exit_code = Some(exit_status);
                if String::from_utf8_lossy(&tail_out).contains(TAR_SENTINEL_UP_DONE) {
                    break;
                }
            }
            ChannelMsg::Close => break,
            _ => {}
        }
    }
    let _ = tx.close().await;

    let out_str = String::from_utf8_lossy(&tail_out);
    if !out_str.contains(TAR_SENTINEL_UP_DONE) || exit_code.is_some_and(|c| c != 0) {
        let stderr_str = String::from_utf8_lossy(&tail_err);
        return Err(BastionError::Sftp(format!(
            "远端 tar 解包失败 (code {:?}): {}",
            exit_code,
            stderr_str.trim()
        )));
    }

    on_progress(SftpTransferProgress {
        transfer_id: transfer_id.to_string(),
        direction: "upload".into(),
        file_name: label.to_string(),
        transferred_bytes: total_bytes,
        total_bytes,
        done: true,
        session_id: None,
    });

    Ok(Some(SftpBatchResult {
        files_transferred: plan.files.len() as u64,
        dirs_created: plan.dirs.len() as u64,
        bytes_transferred: total_bytes,
        used_posix_tar: true,
        entries: plan.top_entries.clone(),
    }))
}

struct ChannelBytesSink {
    tx: mpsc::Sender<Result<Bytes>>,
    buf: Vec<u8>,
}

impl ChannelBytesSink {
    fn flush_final(&mut self) -> Result<()> {
        if !self.buf.is_empty() {
            let chunk = Bytes::from(std::mem::take(&mut self.buf));
            self.tx
                .blocking_send(Ok(chunk))
                .map_err(|_| BastionError::Sftp("上传流已关闭".into()))?;
        }
        Ok(())
    }
}

impl Write for ChannelBytesSink {
    fn write(&mut self, mut data: &[u8]) -> std::io::Result<usize> {
        let total = data.len();
        while !data.is_empty() {
            let space = TAR_STREAM_CHUNK_BYTES.saturating_sub(self.buf.len());
            let take = space.min(data.len());
            self.buf.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.buf.len() >= TAR_STREAM_CHUNK_BYTES {
                let next = Vec::with_capacity(TAR_STREAM_CHUNK_BYTES);
                let ready = Bytes::from(std::mem::replace(&mut self.buf, next));
                if self.tx.blocking_send(Ok(ready)).is_err() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "upload channel closed",
                    ));
                }
            }
        }
        Ok(total)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn write_plan_as_tar<W: Write>(
    out: &mut W,
    base_dir: &str,
    dirs: &[PlannedUploadDir],
    files: &[PlannedUploadFile],
    symlinks: &[PlannedUploadSymlink],
    cancel_flag: &AtomicBool,
    progress_bytes: &AtomicU64,
) -> Result<()> {
    for d in dirs {
        if cancel_flag.load(Ordering::Acquire) {
            return Err(BastionError::Sftp("批量上传已取消".into()));
        }
        let Some(rel) = strip_posix_base(&d.remote_path, base_dir) else {
            continue;
        };
        let dir_rel = format!("{}/", rel.trim_end_matches('/'));
        write_ustar_entry_header(out, &dir_rel, 0, d.mode & 0o777, d.mtime, b'5', "")?;
    }

    for sym in symlinks {
        if cancel_flag.load(Ordering::Acquire) {
            return Err(BastionError::Sftp("批量上传已取消".into()));
        }
        let Some(rel) = strip_posix_base(&sym.remote_path, base_dir) else {
            continue;
        };
        write_ustar_entry_header(out, rel, 0, 0o777, sym.mtime, b'2', &sym.target)?;
    }

    let mut copy_buf = vec![0u8; TAR_STREAM_CHUNK_BYTES];
    for f in files {
        if cancel_flag.load(Ordering::Acquire) {
            return Err(BastionError::Sftp("批量上传已取消".into()));
        }
        let rel = strip_posix_base(&f.remote_path, base_dir).ok_or_else(|| {
            BastionError::InvalidInput(format!("无效归档相对路径: {}", f.remote_path))
        })?;
        let mut lf = std::fs::File::open(&f.local_path).map_err(BastionError::Io)?;
        let actual_len = lf.metadata().map_err(BastionError::Io)?.len();
        write_ustar_entry_header(out, rel, actual_len, f.mode & 0o777, f.mtime, b'0', "")?;

        let mut remaining = actual_len;
        while remaining > 0 {
            if cancel_flag.load(Ordering::Acquire) {
                return Err(BastionError::Sftp("批量上传已取消".into()));
            }
            let want = (remaining as usize).min(copy_buf.len());
            let n = lf.read(&mut copy_buf[..want]).map_err(BastionError::Io)?;
            if n == 0 {
                break;
            }
            out.write_all(&copy_buf[..n]).map_err(BastionError::Io)?;
            remaining -= n as u64;
            progress_bytes.fetch_add(n as u64, Ordering::Relaxed);
        }
        // Pad with zeros if file shrank concurrently so tar block alignment never corrupts!
        while remaining > 0 {
            let z = (remaining as usize).min(512);
            out.write_all(&[0u8; 512][..z]).map_err(BastionError::Io)?;
            remaining -= z as u64;
        }
        let pad = ((512 - (actual_len % 512)) % 512) as usize;
        if pad > 0 {
            out.write_all(&[0u8; 512][..pad]).map_err(BastionError::Io)?;
        }
    }

    // Standard 1024-byte (two 512B blocks) end-of-archive marker
    out.write_all(&[0u8; 1024]).map_err(BastionError::Io)?;
    out.flush().map_err(BastionError::Io)?;
    Ok(())
}

pub(crate) fn write_ustar_entry_header<W: Write>(
    out: &mut W,
    rel_path: &str,
    size: u64,
    mode: u32,
    mtime: u64,
    typeflag: u8,
    linkname: &str,
) -> Result<()> {
    let clean_check = rel_path.trim_end_matches('/');
    if !clean_check.is_empty() && clean_check != "././@LongLink" {
        let _ = sanitize_tar_relative_path(clean_check)?;
    }

    if linkname.len() > 100 {
        write_gnu_long_block(out, b'K', linkname.as_bytes())?;
    }

    let (name_field, prefix_field) = if rel_path.len() <= 100 {
        (rel_path, "")
    } else if let Some((pref, nm)) = split_ustar_prefix_name(rel_path) {
        (nm, pref)
    } else {
        write_gnu_long_block(out, b'L', rel_path.as_bytes())?;
        let trunc = safe_utf8_prefix(rel_path, 99);
        (trunc, "")
    };

    let mut hdr = [0u8; 512];
    let nb = name_field.as_bytes();
    hdr[..nb.len().min(100)].copy_from_slice(&nb[..nb.len().min(100)]);
    write_octal_field(&mut hdr[100..108], u64::from(mode & 0o0777));
    write_octal_field(&mut hdr[108..116], 0);
    write_octal_field(&mut hdr[116..124], 0);
    write_size_field(&mut hdr[124..136], size);
    write_octal_field(&mut hdr[136..148], mtime);
    hdr[148..156].fill(b' ');
    hdr[156] = typeflag;
    let lb = linkname.as_bytes();
    hdr[157..157 + lb.len().min(100)].copy_from_slice(&lb[..lb.len().min(100)]);
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    let pb = prefix_field.as_bytes();
    hdr[345..345 + pb.len().min(155)].copy_from_slice(&pb[..pb.len().min(155)]);

    let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
    let csum = format!("{sum:06o}\0 ");
    hdr[148..156].copy_from_slice(csum.as_bytes());

    out.write_all(&hdr).map_err(BastionError::Io)
}

fn write_gnu_long_block<W: Write>(out: &mut W, flag: u8, payload: &[u8]) -> Result<()> {
    let total = payload.len() + 1; // NUL-terminated per GNU tar spec
    let mut hdr = [0u8; 512];
    let marker = b"././@LongLink";
    hdr[..marker.len()].copy_from_slice(marker);
    write_octal_field(&mut hdr[100..108], 0);
    write_octal_field(&mut hdr[108..116], 0);
    write_octal_field(&mut hdr[116..124], 0);
    write_size_field(&mut hdr[124..136], total as u64);
    write_octal_field(&mut hdr[136..148], 0);
    hdr[148..156].fill(b' ');
    hdr[156] = flag;
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
    let csum = format!("{sum:06o}\0 ");
    hdr[148..156].copy_from_slice(csum.as_bytes());
    out.write_all(&hdr).map_err(BastionError::Io)?;

    out.write_all(payload).map_err(BastionError::Io)?;
    out.write_all(&[0u8]).map_err(BastionError::Io)?;
    let pad = (512 - (total % 512)) % 512;
    if pad > 0 {
        out.write_all(&[0u8; 512][..pad]).map_err(BastionError::Io)?;
    }
    Ok(())
}

fn split_ustar_prefix_name(path: &str) -> Option<(&str, &str)> {
    for (idx, ch) in path.char_indices() {
        if ch == '/' && idx > 0 && idx <= 155 {
            let after = &path[idx + 1..];
            if !after.is_empty() && after.len() <= 100 {
                return Some((&path[..idx], after));
            }
        }
    }
    None
}

fn safe_utf8_prefix(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn write_octal_field(dst: &mut [u8], val: u64) {
    let width = dst.len() - 1;
    let formatted = format!("{val:0width$o}\0");
    let b = formatted.as_bytes();
    let copy_len = b.len().min(dst.len());
    dst[..copy_len].copy_from_slice(&b[b.len() - copy_len..]);
}

fn write_size_field(dst: &mut [u8], size: u64) {
    if size <= 0o777_7777_7777 {
        write_octal_field(dst, size);
    } else {
        // Base-256 binary big-endian extension for files > 8 GiB
        dst.fill(0);
        dst[0] = 0x80;
        let be = size.to_be_bytes();
        let start = dst.len() - 8;
        dst[start..].copy_from_slice(&be);
    }
}

async fn pure_sftp_batch_upload<F>(
    bulk_sess: &ConnectedSshSession,
    is_isolated: bool,
    plan: UploadPlan,
    transfer_id: String,
    label: String,
    mut cancel: Option<watch::Receiver<bool>>,
    on_progress: &mut F,
) -> Result<SftpBatchResult>
where
    F: FnMut(SftpTransferProgress),
{
    let desired_ch = if plan.files.len() >= 8 || plan.total_bytes >= LARGE_FILE_STRIPE_THRESHOLD {
        4
    } else {
        1
    };
    let channels = bulk_sess
        .get_bulk_wire_channels(desired_ch, !is_isolated)
        .await?;

    // 1. Create remote directories in topological depth waves (up to 64 pipelined MKDIRs/wave).
    let mut dirs_created = 0u64;
    let mut idx = 0;
    while idx < plan.dirs.len() {
        if is_cancelled(cancel.as_ref()) {
            return Err(BastionError::Sftp("批量上传已取消".into()));
        }
        let wave_depth = plan.dirs[idx].depth;
        let mut end = idx + 1;
        while end < plan.dirs.len() && plan.dirs[end].depth == wave_depth {
            end += 1;
        }
        for chunk in plan.dirs[idx..end].chunks(PURE_SFTP_FILE_CONCURRENCY) {
            let mut pending = Vec::with_capacity(chunk.len());
            for (k, dir_item) in chunk.iter().enumerate() {
                let ch = &channels[k % channels.len()];
                let attrs = WireFileAttrs::with_permissions(dir_item.mode);
                if let Ok(p) = ch.mkdir_pipelined(&dir_item.remote_path, &attrs).await {
                    pending.push(p);
                }
            }
            for p in pending {
                if let Ok(Ok(())) = tokio::time::timeout(SFTP_OP_TIMEOUT, p).await {
                    dirs_created += 1;
                }
            }
        }
        idx = end;
    }

    // 2. Create any relative symlinks inside uploaded trees (best-effort on servers supporting symlink).
    for (k, sym) in plan.symlinks.iter().enumerate() {
        let ch = &channels[k % channels.len()];
        let _ = tokio::time::timeout(SFTP_OP_TIMEOUT, ch.symlink(&sym.remote_path, &sym.target))
            .await;
    }

    // 3. Transfer files: large files (>= 4 MiB) stripe across channels; smaller files run 64-way concurrent pipeline.
    let total_bytes = plan.total_bytes;
    let acked_total = Arc::new(AtomicU64::new(0));
    let mut files_transferred = 0u64;
    let mut last_emit: Option<Instant> = None;

    let (large_files, small_files): (Vec<_>, Vec<_>) = plan
        .files
        .into_iter()
        .partition(|f| f.size >= LARGE_FILE_STRIPE_THRESHOLD && channels.len() > 1);

    for lf in large_files {
        if is_cancelled(cancel.as_ref()) {
            return Err(BastionError::Sftp("批量上传已取消".into()));
        }
        let base_acked = acked_total.load(Ordering::Relaxed);
        let written = super::sftp::upload_single_striped_on_channels(
            &channels,
            &lf.local_path,
            &lf.remote_path,
            lf.size,
            Some(lf.mode),
            cancel.as_mut(),
            |file_acked| {
                let cur = base_acked + file_acked;
                acked_total.store(cur, Ordering::Relaxed);
                if last_emit.is_none_or(|t| t.elapsed() >= PROGRESS_THROTTLE) {
                    last_emit = Some(Instant::now());
                    on_progress(SftpTransferProgress {
                        transfer_id: transfer_id.clone(),
                        direction: "upload".into(),
                        file_name: label.clone(),
                        transferred_bytes: cur,
                        total_bytes,
                        done: false,
                        session_id: None,
                    });
                }
            },
        )
        .await?;
        acked_total.store(base_acked + written, Ordering::Relaxed);
        files_transferred += 1;
    }

    if !small_files.is_empty() {
        let sem = Arc::new(Semaphore::new(PURE_SFTP_FILE_CONCURRENCY));
        let mut join_set = JoinSet::new();
        for (i, sf) in small_files.into_iter().enumerate() {
            let permit = Arc::clone(&sem)
                .acquire_owned()
                .await
                .map_err(|_| BastionError::Sftp("并发调度异常".into()))?;
            let ch = Arc::clone(&channels[i % channels.len()]);
            let acked_c = Arc::clone(&acked_total);
            join_set.spawn(async move {
                let _permit = permit;
                upload_small_file_wire(&ch, &sf, &acked_c).await
            });

            while let Some(res) = join_set.try_join_next() {
                res.map_err(|e| BastionError::Sftp(format!("上传任务异常: {e}")))??;
                files_transferred += 1;
                if last_emit.is_none_or(|t| t.elapsed() >= PROGRESS_THROTTLE) {
                    last_emit = Some(Instant::now());
                    on_progress(SftpTransferProgress {
                        transfer_id: transfer_id.clone(),
                        direction: "upload".into(),
                        file_name: label.clone(),
                        transferred_bytes: acked_total.load(Ordering::Relaxed),
                        total_bytes,
                        done: false,
                        session_id: None,
                    });
                }
            }
        }

        loop {
            let next_res = if let Some(ref mut crx) = cancel {
                tokio::select! {
                    biased;
                    changed = crx.changed() => {
                        if changed.is_err() || *crx.borrow() {
                            join_set.abort_all();
                            return Err(BastionError::Sftp("批量上传已取消".into()));
                        }
                        join_set.join_next().await
                    }
                    r = join_set.join_next() => r,
                }
            } else {
                join_set.join_next().await
            };
            let Some(res) = next_res else {
                break;
            };
            res.map_err(|e| BastionError::Sftp(format!("上传任务异常: {e}")))??;
            files_transferred += 1;
            if last_emit.is_none_or(|t| t.elapsed() >= PROGRESS_THROTTLE) {
                last_emit = Some(Instant::now());
                on_progress(SftpTransferProgress {
                    transfer_id: transfer_id.clone(),
                    direction: "upload".into(),
                    file_name: label.clone(),
                    transferred_bytes: acked_total.load(Ordering::Relaxed),
                    total_bytes,
                    done: false,
                    session_id: None,
                });
            }
        }
    }

    on_progress(SftpTransferProgress {
        transfer_id,
        direction: "upload".into(),
        file_name: label,
        transferred_bytes: acked_total.load(Ordering::Relaxed),
        total_bytes,
        done: true,
        session_id: None,
    });

    Ok(SftpBatchResult {
        files_transferred,
        dirs_created,
        bytes_transferred: acked_total.load(Ordering::Relaxed),
        used_posix_tar: false,
        entries: plan.top_entries,
    })
}

async fn upload_small_file_wire(
    wire: &Arc<SftpWireSession>,
    file: &PlannedUploadFile,
    acked_total: &AtomicU64,
) -> Result<()> {
    let attrs = WireFileAttrs::with_permissions(file.mode);
    let handle = tokio::time::timeout(
        SFTP_OP_TIMEOUT,
        wire.open(
            &file.remote_path,
            OPEN_CREATE | OPEN_TRUNCATE | OPEN_WRITE,
            &attrs,
        ),
    )
    .await
    .map_err(|_| BastionError::Sftp(format!("打开远端文件超时 ({})", file.remote_path)))?
    .map_err(|e| BastionError::Sftp(format!("打开远端文件失败 ({}): {e}", file.remote_path)))?;

    // Fast path for <= 256 KiB files: read in 1 blocking call and pipeline writes + close!
    if file.size <= 256 * 1024 {
        let lp = file.local_path.clone();
        let data = tokio::task::spawn_blocking(move || std::fs::read(&lp))
            .await
            .map_err(|e| BastionError::Sftp(format!("读取本地文件失败: {e}")))?
            .map_err(BastionError::Io)?;
        let mut pending: Vec<PendingWireStatus> = Vec::new();
        let mut offset = 0usize;
        while offset < data.len() {
            let chunk_len = wire.write_chunk_len(data.len() - offset, handle.len());
            let p = wire
                .write_chunk_pipelined(&handle, offset as u64, &data[offset..offset + chunk_len])
                .await
                .map_err(|e| BastionError::Sftp(format!("写入远端文件失败: {e}")))?;
            pending.push(p);
            offset += chunk_len;
        }
        let close_p = wire
            .close_pipelined(&handle)
            .await
            .map_err(|e| BastionError::Sftp(format!("关闭远端文件失败: {e}")))?;

        for p in pending {
            tokio::time::timeout(SFTP_OP_TIMEOUT, p)
                .await
                .map_err(|_| BastionError::Sftp("写入远端文件超时".into()))?
                .map_err(|e| BastionError::Sftp(format!("写入远端文件失败: {e}")))?;
        }
        tokio::time::timeout(SFTP_OP_TIMEOUT, close_p)
            .await
            .map_err(|_| BastionError::Sftp("关闭远端文件超时".into()))?
            .map_err(|e| BastionError::Sftp(format!("关闭远端文件失败: {e}")))?;
        acked_total.fetch_add(data.len() as u64, Ordering::Relaxed);
        return Ok(());
    }

    // Medium file (256 KiB .. 4 MiB): 1 MiB buffered reader + 16-deep zero-copy prepared packets.
    let lp = file.local_path.clone();
    let total = file.size as usize;
    let data = tokio::task::spawn_blocking(move || {
        let mut buf = Vec::with_capacity(total);
        let mut r = BufReader::with_capacity(1024 * 1024, std::fs::File::open(&lp)?);
        r.read_to_end(&mut buf)?;
        Ok::<Vec<u8>, std::io::Error>(buf)
    })
    .await
    .map_err(|e| BastionError::Sftp(format!("读取本地文件异常: {e}")))?
    .map_err(BastionError::Io)?;

    let mut in_flight: VecDeque<(u64, PendingWireStatus)> = VecDeque::with_capacity(16);
    let mut offset = 0usize;
    loop {
        while offset < data.len() && in_flight.len() < 16 {
            let chunk_len = wire.write_chunk_len(data.len() - offset, handle.len());
            let p = wire
                .write_chunk_pipelined(&handle, offset as u64, &data[offset..offset + chunk_len])
                .await
                .map_err(|e| {
                    wire.close_nowait(handle.clone());
                    BastionError::Sftp(format!("写入远端文件失败: {e}"))
                })?;
            in_flight.push_back((chunk_len as u64, p));
            offset += chunk_len;
        }
        let Some((clen, p)) = in_flight.pop_front() else {
            break;
        };
        if let Err(e) = tokio::time::timeout(SFTP_OP_TIMEOUT, p).await {
            wire.close_nowait(handle);
            return Err(BastionError::Sftp(format!("写入远端文件超时: {e}")));
        }
        acked_total.fetch_add(clen, Ordering::Relaxed);
    }

    tokio::time::timeout(SFTP_OP_TIMEOUT, wire.close(&handle))
        .await
        .map_err(|_| BastionError::Sftp("关闭远端文件超时".into()))?
        .map_err(|e| BastionError::Sftp(format!("关闭远端文件失败: {e}")))?;
    Ok(())
}

async fn execute_batch_download<F>(
    session: &ConnectedSshSession,
    items: &[SftpBatchItem],
    transfer_id: String,
    mut cancel: Option<watch::Receiver<bool>>,
    on_progress: &mut F,
) -> Result<SftpBatchResult>
where
    F: FnMut(SftpTransferProgress),
{
    let resolved_remotes = resolve_item_remote_paths(session, items).await?;
    let label = if items.len() == 1 {
        remote_basename(&resolved_remotes[0])
    } else {
        format!("{} 项", items.len())
    };

    let bulk_lease = session.acquire_bulk_session().await;
    let bulk_sess = bulk_lease.session();
    let control_wire = bulk_sess.get_or_open_wire_sftp().await?;

    // Inspect top-level items concurrently in 1 pipelined RTT so we know exact types & sizes!
    let mut top_pending = Vec::with_capacity(resolved_remotes.len());
    for rp in &resolved_remotes {
        top_pending.push(
            control_wire
                .stat_pipelined(rp)
                .await
                .map_err(|e| BastionError::Sftp(format!("查询远端路径失败 ({rp}): {e}")))?,
        );
    }
    let mut top_attrs = Vec::with_capacity(top_pending.len());
    let mut any_dir = false;
    let mut top_total_bytes = 0u64;
    for (idx, p) in top_pending.into_iter().enumerate() {
        let attrs = tokio::time::timeout(SFTP_OP_TIMEOUT, p)
            .await
            .map_err(|_| BastionError::Sftp("查询远端属性超时".into()))?
            .map_err(|e| {
                BastionError::Sftp(format!("远端路径不存在 ({}): {e}", resolved_remotes[idx]))
            })?;
        if attrs.is_dir() {
            any_dir = true;
        } else {
            top_total_bytes = top_total_bytes.saturating_add(attrs.size.unwrap_or(0));
        }
        top_attrs.push(attrs);
    }

    // Tier A: POSIX streaming `tar` (+ `gzip -1`) when downloading a directory tree or >= 16 files
    // whose local destinations share a consistent mapping under a local parent directory!
    let eligible_for_tar = (items.len() >= 16 || any_dir)
        && resolved_remotes.iter().all(|p| is_posix_remote_path(p));
    if eligible_for_tar && ensure_posix_shell_capable(session).await {
        if let Some(tar_spec) = build_posix_tar_download_spec(items, &resolved_remotes, &top_attrs)
        {
            match try_posix_tar_download(
                bulk_sess,
                &tar_spec,
                &top_attrs,
                &resolved_remotes,
                top_total_bytes,
                &transfer_id,
                &label,
                cancel.as_mut(),
                on_progress,
            )
            .await
            {
                Ok(Some(res)) => return Ok(res),
                Ok(None) => {
                    // Remote tar unavailable or sentinel rejected: fall back cleanly to Pure-SFTP!
                }
                Err(err) => return Err(err),
            }
        }
    }

    // Tier B: Pure-SFTP 64-file pipelined batch download across 1–4 multiplexed channels.
    pure_sftp_batch_download(
        bulk_sess,
        bulk_lease.is_isolated(),
        items,
        &resolved_remotes,
        &top_attrs,
        transfer_id,
        label,
        cancel,
        on_progress,
    )
    .await
}

struct PosixTarDownloadSpec {
    remote_base_dir: String,
    remote_rel_names: Vec<String>,
    local_extract_root: PathBuf,
}

fn build_posix_tar_download_spec(
    items: &[SftpBatchItem],
    resolved_remotes: &[String],
    top_attrs: &[WireFileAttrs],
) -> Option<PosixTarDownloadSpec> {
    // Case 1: Single directory download (`remote = /a/b/dir` -> `local = /x/y/target_dir`):
    // `cd /a/b/dir && tar -cf - .` extracts directly into `/x/y/target_dir`!
    if items.len() == 1 && top_attrs[0].is_dir() {
        return Some(PosixTarDownloadSpec {
            remote_base_dir: resolved_remotes[0].clone(),
            remote_rel_names: vec![".".to_string()],
            local_extract_root: items[0].local_path.clone(),
        });
    }

    // Case 2: Multi-item download where every item's `local_path` is `local_parent.join(remote_basename)`
    // and all remote items reside directly in `remote_parent`.
    let base_dir = common_posix_parent(resolved_remotes)?;
    let local_parent = items[0].local_path.parent()?.to_path_buf();
    if local_parent.as_os_str().is_empty() {
        return None;
    }
    let mut rel_names = Vec::with_capacity(items.len());
    for (item, rp) in items.iter().zip(resolved_remotes.iter()) {
        let rel = strip_posix_base(rp, &base_dir)?;
        if rel.contains('/') {
            return None;
        }
        if item.local_path != local_parent.join(rel) {
            return None;
        }
        rel_names.push(rel.to_string());
    }

    Some(PosixTarDownloadSpec {
        remote_base_dir: base_dir,
        remote_rel_names: rel_names,
        local_extract_root: local_parent,
    })
}

#[allow(clippy::too_many_arguments)]
async fn try_posix_tar_download<F>(
    bulk_sess: &ConnectedSshSession,
    spec: &PosixTarDownloadSpec,
    top_attrs: &[WireFileAttrs],
    resolved_remotes: &[String],
    known_bytes_hint: u64,
    transfer_id: &str,
    label: &str,
    mut cancel: Option<&mut watch::Receiver<bool>>,
    on_progress: &mut F,
) -> Result<Option<SftpBatchResult>>
where
    F: FnMut(SftpTransferProgress),
{
    let base_b64 =
        base64::engine::general_purpose::STANDARD.encode(spec.remote_base_dir.as_bytes());
    let feed_via_stdin = spec.remote_rel_names.len() > 24;

    let cmd = if !feed_via_stdin && spec.remote_rel_names.len() == 1 && spec.remote_rel_names[0] == "." {
        format!(
            "/bin/sh -c 'export COPYFILE_DISABLE=1 COPY_EXTENDED_ATTRIBUTES_DISABLE=1; D=$(printf %s \"$1\" | (base64 -d 2>/dev/null || base64 -D 2>/dev/null || openssl base64 -d -A 2>/dev/null)); [ -n \"$D\" ] && [ -d \"$D\" ] && [ -r \"$D\" ] || exit 2; command -v tar >/dev/null 2>&1 || exit 95; cd -- \"$D\" || exit 2; if command -v gzip >/dev/null 2>&1; then printf \"%s\\n\" {TAR_SENTINEL_DN_GZ}; tar -cf - . | gzip -1c; else printf \"%s\\n\" {TAR_SENTINEL_DN_RAW}; tar -cf - .; fi' _ {base_b64}"
        )
    } else if !feed_via_stdin {
        let mut arg_list = String::new();
        for name in &spec.remote_rel_names {
            arg_list.push(' ');
            arg_list.push_str(&base64::engine::general_purpose::STANDARD.encode(name.as_bytes()));
        }
        format!(
            "/bin/sh -c 'export COPYFILE_DISABLE=1 COPY_EXTENDED_ATTRIBUTES_DISABLE=1; dec() {{ printf %s \"$1\" | (base64 -d 2>/dev/null || base64 -D 2>/dev/null || openssl base64 -d -A 2>/dev/null); }}; D=$(dec \"$1\"); shift; [ -n \"$D\" ] && [ -d \"$D\" ] || exit 2; command -v tar >/dev/null 2>&1 || exit 95; cd -- \"$D\" || exit 2; N=$#; i=0; while [ $i -lt $N ]; do V=$(dec \"$1\"); shift; set -- \"$@\" \"$V\"; i=$((i + 1)); done; if command -v gzip >/dev/null 2>&1; then printf \"%s\\n\" {TAR_SENTINEL_DN_GZ}; tar -cf - -- \"$@\" | gzip -1c; else printf \"%s\\n\" {TAR_SENTINEL_DN_RAW}; tar -cf - -- \"$@\"; fi' _ {base_b64}{arg_list}"
        )
    } else {
        // > 24 selected items: stream base64 tokens over stdin (0 argv length limit, 0 injection)
        format!(
            "/bin/sh -c 'export COPYFILE_DISABLE=1 COPY_EXTENDED_ATTRIBUTES_DISABLE=1; dec() {{ printf %s \"$1\" | (base64 -d 2>/dev/null || base64 -D 2>/dev/null || openssl base64 -d -A 2>/dev/null); }}; D=$(dec \"$1\"); [ -n \"$D\" ] && [ -d \"$D\" ] || exit 2; command -v tar >/dev/null 2>&1 || exit 95; cd -- \"$D\" || exit 2; set --; while IFS= read -r B; do [ -n \"$B\" ] || continue; V=$(dec \"$B\"); [ -n \"$V\" ] && set -- \"$@\" \"$V\"; done; [ $# -gt 0 ] || exit 2; if command -v gzip >/dev/null 2>&1; then printf \"%s\\n\" {TAR_SENTINEL_DN_GZ}; tar -cf - -- \"$@\" | gzip -1c; else printf \"%s\\n\" {TAR_SENTINEL_DN_RAW}; tar -cf - -- \"$@\"; fi' _ {base_b64}"
        )
    };

    let Ok(Ok(channel)) =
        tokio::time::timeout(Duration::from_secs(10), bulk_sess.handle.channel_open_session()).await
    else {
        return Ok(None);
    };
    if tokio::time::timeout(Duration::from_secs(10), channel.exec(true, cmd.as_str()))
        .await
        .ok()
        .and_then(|r| r.ok())
        .is_none()
    {
        let _ = channel.close().await;
        return Ok(None);
    }

    let (mut rx, tx) = channel.split();
    if feed_via_stdin {
        let mut lines = String::new();
        for name in &spec.remote_rel_names {
            lines.push_str(&base64::engine::general_purpose::STANDARD.encode(name.as_bytes()));
            lines.push('\n');
        }
        if tx.data_bytes(Bytes::from(lines)).await.is_err() {
            let _ = tx.close().await;
            return Ok(None);
        }
        let _ = tx.eof().await;
    }

    // Read startup sentinel (`TAR_SENTINEL_DN_GZ` or `TAR_SENTINEL_DN_RAW`) before touching disk!
    let mut lead_buf = Vec::with_capacity(8192);
    let (use_gzip, initial_stream_bytes) = loop {
        match tokio::time::timeout(Duration::from_secs(8), rx.wait()).await {
            Ok(Some(ChannelMsg::Data { data })) => {
                lead_buf.extend_from_slice(&data);
                if let Some(nl) = lead_buf.iter().position(|&b| b == b'\n') {
                    let line = String::from_utf8_lossy(&lead_buf[..nl])
                        .trim_end_matches('\r')
                        .to_string();
                    let rem = Bytes::copy_from_slice(&lead_buf[nl + 1..]);
                    if line == TAR_SENTINEL_DN_GZ {
                        break (true, rem);
                    } else if line == TAR_SENTINEL_DN_RAW {
                        break (false, rem);
                    } else {
                        let _ = tx.close().await;
                        return Ok(None);
                    }
                }
                if lead_buf.len() > 4096 {
                    let _ = tx.close().await;
                    return Ok(None);
                }
            }
            Ok(Some(
                ChannelMsg::Failure
                | ChannelMsg::Eof
                | ChannelMsg::Close
                | ChannelMsg::ExitStatus { .. }
                | ChannelMsg::ExitSignal { .. }
                | ChannelMsg::OpenFailure(_),
            ))
            | Ok(None)
            | Err(_) => {
                let _ = tx.close().await;
                return Ok(None);
            }
            Ok(Some(_)) => {}
        }
    };

    let (in_tx, in_rx) = std::sync::mpsc::sync_channel::<Bytes>(32);
    if !initial_stream_bytes.is_empty() {
        let _ = in_tx.send(initial_stream_bytes);
    }

    let dest_root = spec.local_extract_root.clone();
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let extracted_bytes = Arc::new(AtomicU64::new(0));
    let cancel_e = Arc::clone(&cancel_flag);
    let prog_e = Arc::clone(&extracted_bytes);

    let extractor = tokio::task::spawn_blocking(move || {
        let bridge = SyncChannelReader {
            rx: in_rx,
            cur: Bytes::new(),
        };
        if use_gzip {
            let gz = GzDecoder::new(bridge);
            extract_sanitized_tar_reader(gz, &dest_root, &cancel_e, &prog_e)
        } else {
            extract_sanitized_tar_reader(bridge, &dest_root, &cancel_e, &prog_e)
        }
    });

    let mut exit_code: Option<u32> = None;
    let mut stderr_buf = Vec::new();
    let mut last_emit: Option<Instant> = None;

    loop {
        let next_msg = if let Some(ref mut crx) = cancel {
            tokio::select! {
                biased;
                changed = crx.changed() => {
                    if changed.is_err() || *crx.borrow() {
                        cancel_flag.store(true, Ordering::Release);
                        drop(in_tx);
                        let _ = tx.close().await;
                        let _ = extractor.await;
                        return Err(BastionError::Sftp("批量下载已取消".into()));
                    }
                    tokio::time::timeout(Duration::from_secs(30), rx.wait()).await
                }
                m = tokio::time::timeout(Duration::from_secs(30), rx.wait()) => m,
            }
        } else {
            tokio::time::timeout(Duration::from_secs(30), rx.wait()).await
        };

        match next_msg {
            Ok(Some(ChannelMsg::Data { data })) => {
                // Use spawn_blocking-safe send without blocking Tokio forever if extractor errored
                let tx_c = in_tx.clone();
                let send_ok = tokio::task::spawn_blocking(move || tx_c.send(data).is_ok())
                    .await
                    .unwrap_or(false);
                if !send_ok {
                    break;
                }
                if last_emit.is_none_or(|t| t.elapsed() >= PROGRESS_THROTTLE) {
                    last_emit = Some(Instant::now());
                    let cur = extracted_bytes.load(Ordering::Relaxed);
                    on_progress(SftpTransferProgress {
                        transfer_id: transfer_id.to_string(),
                        direction: "download".into(),
                        file_name: label.to_string(),
                        transferred_bytes: cur,
                        total_bytes: known_bytes_hint.max(cur),
                        done: false,
                        session_id: None,
                    });
                }
            }
            Ok(Some(ChannelMsg::ExtendedData { data, ext: 1 })) => {
                if stderr_buf.len() < 16 * 1024 {
                    stderr_buf.extend_from_slice(&data);
                }
            }
            Ok(Some(ChannelMsg::ExitStatus { exit_status })) => {
                exit_code = Some(exit_status);
            }
            Ok(Some(ChannelMsg::Eof)) => {}
            Ok(Some(ChannelMsg::Close)) | Ok(None) => break,
            Ok(Some(_)) => {}
            Err(_) => {
                cancel_flag.store(true, Ordering::Release);
                drop(in_tx);
                let _ = tx.close().await;
                let _ = extractor.await;
                return Err(BastionError::Sftp("远端 tar 下载数据流超时".into()));
            }
        }
    }

    drop(in_tx);
    let _ = tx.close().await;

    let (files_transferred, dirs_created, bytes_transferred) = extractor
        .await
        .map_err(|e| BastionError::Sftp(format!("本地 tar 提取线程异常: {e}")))??;

    if exit_code.is_some_and(|c| c != 0) {
        let err_msg = String::from_utf8_lossy(&stderr_buf);
        return Err(BastionError::Sftp(format!(
            "远端 tar 打包退出异常 (code {:?}): {}",
            exit_code,
            err_msg.trim()
        )));
    }

    let top_entries: Vec<SftpEntry> = resolved_remotes
        .iter()
        .zip(top_attrs.iter())
        .map(|(rp, attrs)| entry_from_wire_attrs(rp.clone(), remote_basename(rp), attrs, None))
        .collect();

    on_progress(SftpTransferProgress {
        transfer_id: transfer_id.to_string(),
        direction: "download".into(),
        file_name: label.to_string(),
        transferred_bytes: bytes_transferred,
        total_bytes: bytes_transferred,
        done: true,
        session_id: None,
    });

    Ok(Some(SftpBatchResult {
        files_transferred,
        dirs_created,
        bytes_transferred,
        used_posix_tar: true,
        entries: top_entries,
    }))
}

struct SyncChannelReader {
    rx: std::sync::mpsc::Receiver<Bytes>,
    cur: Bytes,
}

impl Read for SyncChannelReader {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        while self.cur.is_empty() {
            match self.rx.recv() {
                Ok(next) => self.cur = next,
                Err(_) => return Ok(0),
            }
        }
        let n = out.len().min(self.cur.len());
        out[..n].copy_from_slice(&self.cur[..n]);
        self.cur = self.cur.slice(n..);
        Ok(n)
    }
}

/// Validates a relative tar entry path, rejecting `\0`, leading `/` or `\`, Windows prefixes,
/// and any `..` (`ParentDir`) traversal component with `BastionError::SafetyBlocked`.
pub(crate) fn sanitize_tar_relative_path(raw: &str) -> Result<PathBuf> {
    if raw.contains('\0') {
        return Err(BastionError::SafetyBlocked(
            "tar 条目路径包含非法空字节".into(),
        ));
    }
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "." {
        return Ok(PathBuf::new());
    }
    if trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return Err(BastionError::SafetyBlocked(format!(
            "拒绝提取绝对路径 tar 条目: {raw}"
        )));
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(BastionError::SafetyBlocked(format!(
            "拒绝提取带盘符前缀的 tar 条目: {raw}"
        )));
    }
    if trimmed.contains('\\') {
        return Err(BastionError::SafetyBlocked(format!(
            "拒绝提取包含反斜杠路径分隔符的 tar 条目: {raw}"
        )));
    }

    let mut clean = PathBuf::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                if seg == ".." {
                    return Err(BastionError::SafetyBlocked(format!(
                        "拒绝提取越界相对路径 tar 条目: {raw}"
                    )));
                }
                clean.push(seg);
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(BastionError::SafetyBlocked(format!(
                    "拒绝提取越界路径 tar 条目: {raw}"
                )));
            }
        }
    }
    Ok(clean)
}

fn validate_symlink_lexical_within_root(entry_parent_rel: &Path, link_target: &str) -> Result<PathBuf> {
    if link_target.is_empty() || link_target.contains('\0') {
        return Err(BastionError::SafetyBlocked(
            "符号链接目标为空或包含非法字节".into(),
        ));
    }
    if link_target.starts_with('/') || link_target.starts_with('\\') || link_target.contains('\\') {
        return Err(BastionError::SafetyBlocked(format!(
            "拒绝提取指向绝对路径的符号链接: {link_target}"
        )));
    }
    let lb = link_target.as_bytes();
    if lb.len() >= 2 && lb[0].is_ascii_alphabetic() && lb[1] == b':' {
        return Err(BastionError::SafetyBlocked(format!(
            "拒绝提取带盘符的符号链接: {link_target}"
        )));
    }

    let mut stack: Vec<std::ffi::OsString> = entry_parent_rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_os_string()),
            _ => None,
        })
        .collect();

    for comp in Path::new(link_target).components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => stack.push(seg.to_os_string()),
            Component::ParentDir => {
                if stack.pop().is_none() {
                    return Err(BastionError::SafetyBlocked(format!(
                        "拒绝提取越出目标根目录的符号链接: {link_target}"
                    )));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(BastionError::SafetyBlocked(format!(
                    "拒绝提取越界符号链接: {link_target}"
                )));
            }
        }
    }

    let mut resolved = PathBuf::new();
    for s in stack {
        resolved.push(s);
    }
    Ok(resolved)
}

fn ensure_safe_real_parent_dirs(dest_root: &Path, rel_path: &Path) -> Result<u64> {
    let mut created = 0u64;
    let Some(parent) = rel_path.parent() else {
        return Ok(0);
    };
    let mut cur = dest_root.to_path_buf();
    for comp in parent.components() {
        let Component::Normal(seg) = comp else {
            continue;
        };
        cur.push(seg);
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(BastionError::SafetyBlocked(format!(
                        "检测到符号链接父目录越界写入风险 ({})，已阻断提取",
                        cur.display()
                    )));
                }
                if !meta.is_dir() {
                    return Err(BastionError::Sftp(format!(
                        "目标父路径不是目录: {}",
                        cur.display()
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&cur).map_err(BastionError::Io)?;
                created += 1;
            }
            Err(e) => return Err(BastionError::Io(e)),
        }
    }
    Ok(created)
}

fn read_exact_or_eof<R: Read>(r: &mut R, buf: &mut [u8]) -> std::io::Result<bool> {
    let mut read_total = 0usize;
    while read_total < buf.len() {
        match r.read(&mut buf[read_total..])? {
            0 if read_total == 0 => return Ok(false),
            0 => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "truncated tar block",
                ));
            }
            n => read_total += n,
        }
    }
    Ok(true)
}

fn skip_exact<R: Read>(r: &mut R, mut count: u64) -> std::io::Result<()> {
    let mut sink = [0u8; 4096];
    while count > 0 {
        let want = (count as usize).min(sink.len());
        let n = r.read(&mut sink[..want])?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "truncated tar payload",
            ));
        }
        count -= n as u64;
    }
    Ok(())
}

fn parse_tar_octal_or_binary(field: &[u8]) -> Result<u64> {
    if field.is_empty() {
        return Ok(0);
    }
    if (field[0] & 0x80) != 0 {
        // Base-256 binary big-endian
        let mut acc = 0u64;
        for (idx, &b) in field.iter().enumerate() {
            let v = if idx == 0 { b & 0x7f } else { b };
            acc = acc
                .checked_shl(8)
                .and_then(|x| x.checked_add(u64::from(v)))
                .ok_or_else(|| BastionError::Sftp("tar 字段数值溢出".into()))?;
        }
        return Ok(acc);
    }
    let trimmed: Vec<u8> = field
        .iter()
        .copied()
        .take_while(|&b| b != 0)
        .filter(|&b| b != b' ')
        .collect();
    if trimmed.is_empty() {
        return Ok(0);
    }
    let s = std::str::from_utf8(&trimmed)
        .map_err(|_| BastionError::Sftp("非法 tar 八进制头部".into()))?;
    u64::from_str_radix(s, 8).map_err(|_| BastionError::Sftp("非法 tar 八进制数值".into()))
}

fn verify_tar_checksum(hdr: &[u8; 512]) -> bool {
    let Ok(expected) = parse_tar_octal_or_binary(&hdr[148..156]) else {
        return false;
    };
    let mut unsigned_sum = 0u64;
    let mut signed_sum = 0i64;
    for (i, &b) in hdr.iter().enumerate() {
        let v = if (148..156).contains(&i) { b' ' } else { b };
        unsigned_sum += u64::from(v);
        signed_sum += i64::from(v as i8);
    }
    unsigned_sum == expected || (signed_sum >= 0 && (signed_sum as u64) == expected)
}

fn cstr_from_field(field: &[u8]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).into_owned()
}

fn parse_pax_records(
    raw: &[u8],
    pax_path: &mut Option<String>,
    pax_link: &mut Option<String>,
    pax_size: &mut Option<u64>,
) {
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(sp_rel) = raw[pos..].iter().position(|&b| b == b' ') else {
            break;
        };
        let Ok(len_str) = std::str::from_utf8(&raw[pos..pos + sp_rel]) else {
            break;
        };
        let Ok(rec_len) = len_str.parse::<usize>() else {
            break;
        };
        if rec_len <= sp_rel + 1 || pos + rec_len > raw.len() {
            break;
        }
        let body = &raw[pos + sp_rel + 1..pos + rec_len - 1]; // strip trailing '\n'
        if let Some(eq) = body.iter().position(|&b| b == b'=') {
            let key = &body[..eq];
            let val = &body[eq + 1..];
            match key {
                b"path" => *pax_path = Some(String::from_utf8_lossy(val).into_owned()),
                b"linkpath" => *pax_link = Some(String::from_utf8_lossy(val).into_owned()),
                b"size" => {
                    if let Ok(s) = std::str::from_utf8(val) {
                        if let Ok(sz) = s.trim().parse::<u64>() {
                            *pax_size = Some(sz);
                        }
                    }
                }
                _ => {}
            }
        }
        pos += rec_len;
    }
}

/// Pure-Rust path-sanitized tar stream extractor enforcing Bastion's symlink, path-traversal,
/// special-file, setuid/setgid, and `.bastion-part` atomic rename security invariants.
pub(crate) fn extract_sanitized_tar_reader<R: Read>(
    mut reader: R,
    dest_root: &Path,
    cancel_flag: &AtomicBool,
    progress_bytes: &AtomicU64,
) -> Result<(u64, u64, u64)> {
    if let Ok(existing_meta) = std::fs::symlink_metadata(dest_root) {
        if existing_meta.file_type().is_symlink() {
            return Err(BastionError::SafetyBlocked(
                "本地提取目标根目录不能是符号链接".into(),
            ));
        }
    }
    std::fs::create_dir_all(dest_root).map_err(BastionError::Io)?;

    let mut files_extracted = 0u64;
    let mut dirs_created = 0u64;
    let mut bytes_extracted = 0u64;
    let mut deferred_dir_perms: Vec<(PathBuf, u32)> = Vec::new();

    let mut next_long_name: Option<String> = None;
    let mut next_long_link: Option<String> = None;
    let mut pax_path: Option<String> = None;
    let mut pax_link: Option<String> = None;
    let mut pax_size: Option<u64> = None;

    let mut hdr = [0u8; 512];
    let mut copy_buf = vec![0u8; TAR_STREAM_CHUNK_BYTES];

    while read_exact_or_eof(&mut reader, &mut hdr).map_err(BastionError::Io)? {
        if cancel_flag.load(Ordering::Acquire) {
            return Err(BastionError::Sftp("批量下载已取消".into()));
        }
        if hdr.iter().all(|&b| b == 0) {
            continue;
        }
        if !verify_tar_checksum(&hdr) {
            return Err(BastionError::Sftp("tar 归档头部校验和无效".into()));
        }

        let typeflag = hdr[156];
        let raw_mode = parse_tar_octal_or_binary(&hdr[100..108])? as u32;
        let hdr_size = parse_tar_octal_or_binary(&hdr[124..136])?;

        // Metadata extension blocks ('L', 'K', 'x', 'g')
        match typeflag {
            b'L' | b'K' => {
                if hdr_size as usize > TAR_MAX_LONG_PATH_BYTES {
                    return Err(BastionError::SafetyBlocked(
                        "tar LongLink 路径超出安全长度上限".into(),
                    ));
                }
                let mut raw = vec![0u8; hdr_size as usize];
                reader.read_exact(&mut raw).map_err(BastionError::Io)?;
                let pad = (512 - (hdr_size % 512)) % 512;
                skip_exact(&mut reader, pad).map_err(BastionError::Io)?;
                if raw.last() == Some(&0) {
                    raw.pop();
                }
                if raw.contains(&0) {
                    return Err(BastionError::SafetyBlocked(
                        "tar LongLink 包含内嵌空字节".into(),
                    ));
                }
                let s = String::from_utf8_lossy(&raw).into_owned();
                if typeflag == b'L' {
                    next_long_name = Some(s);
                } else {
                    next_long_link = Some(s);
                }
                continue;
            }
            b'x' => {
                if hdr_size as usize > TAR_MAX_PAX_BYTES {
                    return Err(BastionError::SafetyBlocked(
                        "tar PAX 扩展头部超出安全上限".into(),
                    ));
                }
                let mut raw = vec![0u8; hdr_size as usize];
                reader.read_exact(&mut raw).map_err(BastionError::Io)?;
                let pad = (512 - (hdr_size % 512)) % 512;
                skip_exact(&mut reader, pad).map_err(BastionError::Io)?;
                parse_pax_records(&raw, &mut pax_path, &mut pax_link, &mut pax_size);
                continue;
            }
            b'g' => {
                let padded = hdr_size.saturating_add((512 - (hdr_size % 512)) % 512);
                skip_exact(&mut reader, padded).map_err(BastionError::Io)?;
                continue;
            }
            _ => {}
        }

        let entry_size = pax_size.take().unwrap_or(hdr_size);
        let raw_path = if let Some(p) = pax_path.take().or_else(|| next_long_name.take()) {
            p
        } else {
            let name = cstr_from_field(&hdr[0..100]);
            let prefix = if &hdr[257..262] == b"ustar" {
                cstr_from_field(&hdr[345..500])
            } else {
                String::new()
            };
            if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            }
        };
        let raw_link = pax_link
            .take()
            .or_else(|| next_long_link.take())
            .unwrap_or_else(|| cstr_from_field(&hdr[157..257]));

        // Block dangerous special file types (char/block devices & FIFOs) immediately!
        if matches!(typeflag, b'3' | b'4' | b'6') {
            return Err(BastionError::SafetyBlocked(format!(
                "拒绝提取 tar 设备或管道特殊文件 ({raw_path})"
            )));
        }
        // Reject setuid/setgid bits on extracted files (and setuid on directories).
        if (typeflag != b'5' && (raw_mode & 0o6000) != 0) || (raw_mode & 0o4000) != 0 {
            return Err(BastionError::SafetyBlocked(format!(
                "拒绝提取带 setuid/setgid 特权位的文件 ({raw_path})"
            )));
        }

        let clean_rel = sanitize_tar_relative_path(&raw_path)?;
        if clean_rel.as_os_str().is_empty() {
            // Root `./` directory header from `tar -cf - .`
            let padded = entry_size.saturating_add((512 - (entry_size % 512)) % 512);
            skip_exact(&mut reader, padded).map_err(BastionError::Io)?;
            continue;
        }

        dirs_created += ensure_safe_real_parent_dirs(dest_root, &clean_rel)?;
        let target_path = dest_root.join(&clean_rel);
        let safe_mode = raw_mode & 0o0777;

        match typeflag {
            b'5' => {
                match std::fs::symlink_metadata(&target_path) {
                    Ok(m) if m.file_type().is_symlink() => {
                        return Err(BastionError::SafetyBlocked(format!(
                            "拒绝覆盖已存在的符号链接为目录: {}",
                            target_path.display()
                        )));
                    }
                    Ok(m) if m.is_dir() => {}
                    Ok(_) => {
                        let _ = std::fs::remove_file(&target_path);
                        std::fs::create_dir(&target_path).map_err(BastionError::Io)?;
                        dirs_created += 1;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        std::fs::create_dir(&target_path).map_err(BastionError::Io)?;
                        dirs_created += 1;
                    }
                    Err(e) => return Err(BastionError::Io(e)),
                }
                if safe_mode != 0 {
                    deferred_dir_perms.push((target_path, safe_mode));
                }
                let padded = entry_size.saturating_add((512 - (entry_size % 512)) % 512);
                skip_exact(&mut reader, padded).map_err(BastionError::Io)?;
            }
            b'0' | 0 | b'7' => {
                let part_path = make_part_path(&target_path)?;
                let part_file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&part_path)
                    .map_err(BastionError::Io)?;
                let mut part_guard = PartFileGuard {
                    path: part_path.clone(),
                    active: true,
                };
                let mut writer = BufWriter::with_capacity(256 * 1024, part_file);
                let mut rem = entry_size;
                while rem > 0 {
                    if cancel_flag.load(Ordering::Acquire) {
                        return Err(BastionError::Sftp("批量下载已取消".into()));
                    }
                    let want = (rem as usize).min(copy_buf.len());
                    let n = reader
                        .read(&mut copy_buf[..want])
                        .map_err(BastionError::Io)?;
                    if n == 0 {
                        return Err(BastionError::Sftp("tar 文件内容意外截断".into()));
                    }
                    writer
                        .write_all(&copy_buf[..n])
                        .map_err(BastionError::Io)?;
                    rem -= n as u64;
                    bytes_extracted += n as u64;
                    progress_bytes.store(bytes_extracted, Ordering::Relaxed);
                }
                let pad = (512 - (entry_size % 512)) % 512;
                skip_exact(&mut reader, pad).map_err(BastionError::Io)?;

                let inner_file = writer
                    .into_inner()
                    .map_err(|e| BastionError::Io(e.into_error()))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let applied = if safe_mode == 0 { 0o644 } else { safe_mode };
                    let _ = inner_file.set_permissions(std::fs::Permissions::from_mode(applied));
                }
                drop(inner_file);

                std::fs::rename(&part_path, &target_path).map_err(BastionError::Io)?;
                part_guard.active = false;
                files_extracted += 1;
            }
            b'2' => {
                let parent_rel = clean_rel.parent().unwrap_or_else(|| Path::new(""));
                let resolved_rel = validate_symlink_lexical_within_root(parent_rel, &raw_link)?;
                // Verify no intermediate component of `resolved_rel` inside `dest_root` is an existing symlink
                if let Some(rp_parent) = resolved_rel.parent() {
                    let mut probe = dest_root.to_path_buf();
                    for comp in rp_parent.components() {
                        if let Component::Normal(seg) = comp {
                            probe.push(seg);
                            if let Ok(m) = std::fs::symlink_metadata(&probe) {
                                if m.file_type().is_symlink() {
                                    return Err(BastionError::SafetyBlocked(
                                        "拒绝提取多跳符号链接链".into(),
                                    ));
                                }
                            }
                        }
                    }
                }
                let _ = std::fs::remove_file(&target_path);
                #[cfg(unix)]
                std::os::unix::fs::symlink(&raw_link, &target_path).map_err(BastionError::Io)?;
                let padded = entry_size.saturating_add((512 - (entry_size % 512)) % 512);
                skip_exact(&mut reader, padded).map_err(BastionError::Io)?;
            }
            b'1' => {
                let clean_link_target = sanitize_tar_relative_path(&raw_link)?;
                if clean_link_target.as_os_str().is_empty() {
                    return Err(BastionError::SafetyBlocked(
                        "拒绝提取空目标硬链接".into(),
                    ));
                }
                let _ = ensure_safe_real_parent_dirs(dest_root, &clean_link_target)?;
                let src_full = dest_root.join(&clean_link_target);
                let src_meta = std::fs::symlink_metadata(&src_full).map_err(|_| {
                    BastionError::SafetyBlocked("tar 硬链接源目标不存在或越界".into())
                })?;
                if src_meta.file_type().is_symlink() || !src_meta.is_file() {
                    return Err(BastionError::SafetyBlocked(
                        "tar 硬链接仅允许指向已提取的普通文件".into(),
                    ));
                }
                let _ = std::fs::remove_file(&target_path);
                std::fs::hard_link(&src_full, &target_path).map_err(BastionError::Io)?;
                files_extracted += 1;
                let padded = entry_size.saturating_add((512 - (entry_size % 512)) % 512);
                skip_exact(&mut reader, padded).map_err(BastionError::Io)?;
            }
            _ => {
                // Unknown vendor extension entry: safely skip payload
                let padded = entry_size.saturating_add((512 - (entry_size % 512)) % 512);
                skip_exact(&mut reader, padded).map_err(BastionError::Io)?;
            }
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Apply directory permissions bottom-up after children are extracted
        deferred_dir_perms.sort_by_key(|a| std::cmp::Reverse(a.0.as_os_str().len()));
        for (dir_path, mode) in deferred_dir_perms {
            let _ = std::fs::set_permissions(&dir_path, std::fs::Permissions::from_mode(mode));
        }
    }

    Ok((files_extracted, dirs_created, bytes_extracted))
}

#[allow(clippy::too_many_arguments)]
async fn pure_sftp_batch_download<F>(
    bulk_sess: &ConnectedSshSession,
    is_isolated: bool,
    items: &[SftpBatchItem],
    resolved_remotes: &[String],
    top_attrs: &[WireFileAttrs],
    transfer_id: String,
    label: String,
    mut cancel: Option<watch::Receiver<bool>>,
    on_progress: &mut F,
) -> Result<SftpBatchResult>
where
    F: FnMut(SftpTransferProgress),
{
    let channels = bulk_sess.get_bulk_wire_channels(4, !is_isolated).await?;
    let plan = build_remote_download_plan(&channels, items, resolved_remotes, top_attrs).await?;

    // 1. Create local directories safely (blocking any symlink parent traversal).
    let local_dirs = plan.local_dirs.clone();
    let dirs_created = tokio::task::spawn_blocking(move || -> Result<u64> {
        let mut count = 0u64;
        for (dir_path, _mode) in &local_dirs {
            if let Ok(meta) = std::fs::symlink_metadata(dir_path) {
                if meta.file_type().is_symlink() {
                    return Err(BastionError::SafetyBlocked(format!(
                        "拒绝写入本地符号链接目录: {}",
                        dir_path.display()
                    )));
                }
            } else {
                std::fs::create_dir_all(dir_path).map_err(BastionError::Io)?;
                count += 1;
            }
        }
        Ok(count)
    })
    .await
    .map_err(|e| BastionError::Sftp(format!("创建本地目录异常: {e}")))??;

    // 2. Pipeline up to 64 concurrent file downloads across the multiplexed SFTP channels.
    let total_bytes = plan.total_bytes;
    let downloaded_total = Arc::new(AtomicU64::new(0));
    let mut files_transferred = 0u64;
    let mut last_emit: Option<Instant> = None;

    let sem = Arc::new(Semaphore::new(PURE_SFTP_FILE_CONCURRENCY));
    let mut join_set = JoinSet::new();

    for (i, df) in plan.files.into_iter().enumerate() {
        if is_cancelled(cancel.as_ref()) {
            join_set.abort_all();
            return Err(BastionError::Sftp("批量下载已取消".into()));
        }
        let permit = Arc::clone(&sem)
            .acquire_owned()
            .await
            .map_err(|_| BastionError::Sftp("并发下载调度异常".into()))?;
        let ch = Arc::clone(&channels[i % channels.len()]);
        let prog_c = Arc::clone(&downloaded_total);
        join_set.spawn(async move {
            let _permit = permit;
            download_file_known_wire(&ch, &df, &prog_c).await
        });

        while let Some(res) = join_set.try_join_next() {
            res.map_err(|e| BastionError::Sftp(format!("下载任务异常: {e}")))??;
            files_transferred += 1;
            if last_emit.is_none_or(|t| t.elapsed() >= PROGRESS_THROTTLE) {
                last_emit = Some(Instant::now());
                let cur = downloaded_total.load(Ordering::Relaxed);
                on_progress(SftpTransferProgress {
                    transfer_id: transfer_id.clone(),
                    direction: "download".into(),
                    file_name: label.clone(),
                    transferred_bytes: cur,
                    total_bytes: total_bytes.max(cur),
                    done: false,
                    session_id: None,
                });
            }
        }
    }

    loop {
        let next_res = if let Some(ref mut crx) = cancel {
            tokio::select! {
                biased;
                changed = crx.changed() => {
                    if changed.is_err() || *crx.borrow() {
                        join_set.abort_all();
                        return Err(BastionError::Sftp("批量下载已取消".into()));
                    }
                    join_set.join_next().await
                }
                r = join_set.join_next() => r,
            }
        } else {
            join_set.join_next().await
        };
        let Some(res) = next_res else {
            break;
        };
        res.map_err(|e| BastionError::Sftp(format!("下载任务异常: {e}")))??;
        files_transferred += 1;
        if last_emit.is_none_or(|t| t.elapsed() >= PROGRESS_THROTTLE) {
            last_emit = Some(Instant::now());
            let cur = downloaded_total.load(Ordering::Relaxed);
            on_progress(SftpTransferProgress {
                transfer_id: transfer_id.clone(),
                direction: "download".into(),
                file_name: label.clone(),
                transferred_bytes: cur,
                total_bytes: total_bytes.max(cur),
                done: false,
                session_id: None,
            });
        }
    }

    let final_bytes = downloaded_total.load(Ordering::Relaxed);
    on_progress(SftpTransferProgress {
        transfer_id,
        direction: "download".into(),
        file_name: label,
        transferred_bytes: final_bytes,
        total_bytes: total_bytes.max(final_bytes),
        done: true,
        session_id: None,
    });

    Ok(SftpBatchResult {
        files_transferred,
        dirs_created,
        bytes_transferred: final_bytes,
        used_posix_tar: false,
        entries: plan.top_entries,
    })
}

async fn build_remote_download_plan(
    channels: &[Arc<SftpWireSession>],
    items: &[SftpBatchItem],
    resolved_remotes: &[String],
    top_attrs: &[WireFileAttrs],
) -> Result<DownloadPlan> {
    let mut local_dirs: Vec<(PathBuf, u32)> = Vec::new();
    let mut seen_local_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    let mut files = Vec::new();
    let mut top_entries = Vec::with_capacity(items.len());
    let mut total_bytes = 0u64;
    let mut dir_queue: VecDeque<(String, PathBuf)> = VecDeque::new();
    let mut visited_remote_dirs: HashSet<String> = HashSet::new();

    for ((item, rp), attrs) in items
        .iter()
        .zip(resolved_remotes.iter())
        .zip(top_attrs.iter())
    {
        let name = remote_basename(rp);
        top_entries.push(entry_from_wire_attrs(rp.clone(), name, attrs, None));
        if attrs.is_dir() {
            if seen_local_dirs.insert(item.local_path.clone()) {
                local_dirs.push((
                    item.local_path.clone(),
                    attrs.permissions.unwrap_or(0o755) & 0o777,
                ));
            }
            if visited_remote_dirs.insert(rp.clone()) {
                dir_queue.push_back((rp.clone(), item.local_path.clone()));
            }
        } else {
            if let Some(parent) = item.local_path.parent() {
                if !parent.as_os_str().is_empty() && seen_local_dirs.insert(parent.to_path_buf()) {
                    local_dirs.push((parent.to_path_buf(), 0o755));
                }
            }
            let sz = attrs.size.unwrap_or(0);
            total_bytes = total_bytes.saturating_add(sz);
            files.push(PlannedDownloadFile {
                remote_path: rp.clone(),
                local_path: item.local_path.clone(),
                size: sz,
                mode: attrs.permissions.unwrap_or(0o644) & 0o777,
            });
        }
    }

    // Concurrent BFS remote directory discovery (up to 32 directories in flight, each using 12-way READDIR).
    const MAX_BATCH_ENTRIES: usize = 200_000;
    let mut dispatch_idx = 0usize;
    while !dir_queue.is_empty() {
        let wave_len = dir_queue.len().min(PURE_SFTP_DIR_CONCURRENCY);
        let mut join_set = JoinSet::new();
        for _ in 0..wave_len {
            let (rdir, ldir) = dir_queue.pop_front().unwrap();
            let ch = Arc::clone(&channels[dispatch_idx % channels.len()]);
            dispatch_idx += 1;
            join_set.spawn(async move {
                let entries = stream_readdir_all_wire(&ch, &rdir, MAX_BATCH_ENTRIES).await?;
                Ok::<(String, PathBuf, Vec<SftpEntry>), BastionError>((rdir, ldir, entries))
            });
        }

        while let Some(res) = join_set.join_next().await {
            let (_rdir, ldir, entries) =
                res.map_err(|e| BastionError::Sftp(format!("目录遍历异常: {e}")))??;
            for entry in entries {
                if entry.name.is_empty()
                    || entry.name == "."
                    || entry.name == ".."
                    || entry.name.contains(['/', '\\', '\0'])
                {
                    return Err(BastionError::SafetyBlocked(format!(
                        "远端返回非法文件名条目，已拒绝下载: {}",
                        entry.name
                    )));
                }
                if entry.is_symlink {
                    // Skip remote symlinks in pure-SFTP recursive tree mode to prevent infinite
                    // directory symlink loops and external target exfiltration.
                    continue;
                }
                let child_local = ldir.join(&entry.name);
                if entry.is_dir {
                    if seen_local_dirs.insert(child_local.clone()) {
                        local_dirs.push((child_local.clone(), entry.permissions & 0o777));
                    }
                    if visited_remote_dirs.len() < MAX_BATCH_ENTRIES
                        && visited_remote_dirs.insert(entry.path.clone())
                    {
                        dir_queue.push_back((entry.path, child_local));
                    }
                } else {
                    total_bytes = total_bytes.saturating_add(entry.size);
                    files.push(PlannedDownloadFile {
                        remote_path: entry.path,
                        local_path: child_local,
                        size: entry.size,
                        mode: entry.permissions & 0o777,
                    });
                }
            }
        }
    }

    Ok(DownloadPlan {
        local_dirs,
        files,
        top_entries,
        total_bytes,
    })
}

async fn download_file_known_wire(
    wire: &Arc<SftpWireSession>,
    df: &PlannedDownloadFile,
    downloaded_total: &AtomicU64,
) -> Result<()> {
    // `size` is ALREADY known from `READDIR` / top-level `STAT` -> 0 `STAT` RTTs!
    let handle = tokio::time::timeout(
        SFTP_OP_TIMEOUT,
        wire.open(&df.remote_path, OPEN_READ, &WireFileAttrs::empty()),
    )
    .await
    .map_err(|_| BastionError::Sftp(format!("打开远端文件超时 ({})", df.remote_path)))?
    .map_err(|e| BastionError::Sftp(format!("打开远端文件失败 ({}): {e}", df.remote_path)))?;

    let max_read = wire.max_read_len();

    // Fast path for files fitting in 1 SFTP read (<= 255 KiB): 1 `READ` + non-blocking `close_nowait`!
    if df.size <= u64::from(max_read) {
        let mut collected = Vec::with_capacity(df.size as usize);
        if df.size > 0 {
            let mut off = 0u64;
            while off < df.size {
                let want = ((df.size - off) as u32).min(max_read);
                match tokio::time::timeout(SFTP_OP_TIMEOUT, wire.read(&handle, off, want)).await {
                    Ok(Ok(bytes)) => {
                        if bytes.is_empty() {
                            break;
                        }
                        off += bytes.len() as u64;
                        collected.extend_from_slice(&bytes);
                    }
                    Ok(Err(e)) if e.is_eof() => break,
                    Ok(Err(e)) => {
                        wire.close_nowait(handle);
                        return Err(BastionError::Sftp(format!(
                            "读取远端文件失败 ({}): {e}",
                            df.remote_path
                        )));
                    }
                    Err(_) => {
                        wire.close_nowait(handle);
                        return Err(BastionError::Sftp(format!(
                            "读取远端文件超时 ({})",
                            df.remote_path
                        )));
                    }
                }
            }
        }
        wire.close_nowait(handle);

        let local_path = df.local_path.clone();
        let mode = df.mode;
        let len = collected.len() as u64;
        tokio::task::spawn_blocking(move || -> Result<()> {
            let part_path = make_part_path(&local_path)?;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&part_path)
                .map_err(BastionError::Io)?;
            let mut guard = PartFileGuard {
                path: part_path.clone(),
                active: true,
            };
            f.write_all(&collected).map_err(BastionError::Io)?;
            #[cfg(unix)]
            if mode != 0 {
                use std::os::unix::fs::PermissionsExt;
                let _ = f.set_permissions(std::fs::Permissions::from_mode(mode & 0o777));
            }
            #[cfg(not(unix))]
            let _ = mode;
            drop(f);
            std::fs::rename(&part_path, &local_path).map_err(BastionError::Io)?;
            guard.active = false;
            Ok(())
        })
        .await
        .map_err(|e| BastionError::Sftp(format!("写入本地文件异常: {e}")))??;

        downloaded_total.fetch_add(len, Ordering::Relaxed);
        return Ok(());
    }

    // Larger file inside batch (> 255 KiB): 16-deep pipelined reads + 1 MiB buffered atomic `.part` write.
    let (write_tx, mut write_rx) = mpsc::channel::<Bytes>(16);
    let local_path = df.local_path.clone();
    let mode = df.mode;
    let writer_handle = tokio::task::spawn_blocking(move || -> Result<()> {
        let part_path = make_part_path(&local_path)?;
        let f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&part_path)
            .map_err(BastionError::Io)?;
        let mut guard = PartFileGuard {
            path: part_path.clone(),
            active: true,
        };
        let mut bw = BufWriter::with_capacity(1024 * 1024, f);
        while let Some(chunk) = write_rx.blocking_recv() {
            bw.write_all(&chunk).map_err(BastionError::Io)?;
        }
        let inner = bw
            .into_inner()
            .map_err(|e| BastionError::Io(e.into_error()))?;
        #[cfg(unix)]
        if mode != 0 {
            use std::os::unix::fs::PermissionsExt;
            let _ = inner.set_permissions(std::fs::Permissions::from_mode(mode & 0o777));
        }
        drop(inner);
        std::fs::rename(&part_path, &local_path).map_err(BastionError::Io)?;
        guard.active = false;
        Ok(())
    });

    let mut in_flight: VecDeque<(u64, u32, PendingWireData)> = VecDeque::with_capacity(16);
    let mut retries: VecDeque<(u64, u32)> = VecDeque::new();
    let mut next_off = 0u64;
    let mut eof_hit = false;

    loop {
        while in_flight.len() < 16 && !eof_hit {
            let req = if let Some(r) = retries.pop_front() {
                Some(r)
            } else if next_off < df.size {
                let len = ((df.size - next_off).min(u64::from(max_read))) as u32;
                let off = next_off;
                next_off += u64::from(len);
                Some((off, len))
            } else {
                None
            };
            let Some((off, len)) = req else { break };
            let p = wire
                .read_pipelined(&handle, off, len)
                .await
                .map_err(|e| {
                    wire.close_nowait(handle.clone());
                    BastionError::Sftp(format!("读取远端文件失败: {e}"))
                })?;
            in_flight.push_back((off, len, p));
        }
        let Some((off, req_len, p)) = in_flight.pop_front() else {
            break;
        };
        match tokio::time::timeout(SFTP_OP_TIMEOUT, p).await {
            Ok(Ok(bytes)) => {
                if bytes.is_empty() {
                    eof_hit = true;
                    continue;
                }
                let got = bytes.len() as u32;
                if got < req_len && !eof_hit {
                    // Short read: drain ordered queue and retry gap in strict offset order
                    retries.push_front((off + u64::from(got), req_len - got));
                    while let Some((later_off, later_len, _)) = in_flight.pop_front() {
                        retries.push_back((later_off, later_len));
                    }
                }
                downloaded_total.fetch_add(u64::from(got), Ordering::Relaxed);
                if write_tx.send(bytes).await.is_err() {
                    wire.close_nowait(handle);
                    return Err(BastionError::Sftp("写入本地磁盘管道失败".into()));
                }
            }
            Ok(Err(WireSftpError::Status { .. })) if eof_hit => {}
            Ok(Err(e)) if e.is_eof() => {
                eof_hit = true;
            }
            Ok(Err(e)) => {
                wire.close_nowait(handle);
                drop(write_tx);
                return Err(BastionError::Sftp(format!("读取远端文件失败: {e}")));
            }
            Err(_) => {
                wire.close_nowait(handle);
                drop(write_tx);
                return Err(BastionError::Sftp("读取远端文件超时".into()));
            }
        }
    }

    wire.close_nowait(handle);
    drop(write_tx);
    writer_handle
        .await
        .map_err(|e| BastionError::Sftp(format!("本地落盘任务异常: {e}")))??;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_malicious_tar_single(
        path: &str,
        mode: u32,
        typeflag: u8,
        linkname: &str,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        let mut hdr = [0u8; 512];
        let pb = path.as_bytes();
        hdr[..pb.len().min(100)].copy_from_slice(&pb[..pb.len().min(100)]);
        write_octal_field(&mut hdr[100..108], u64::from(mode));
        write_octal_field(&mut hdr[108..116], 0);
        write_octal_field(&mut hdr[116..124], 0);
        write_size_field(&mut hdr[124..136], payload.len() as u64);
        write_octal_field(&mut hdr[136..148], 1_700_000_000);
        hdr[148..156].fill(b' ');
        hdr[156] = typeflag;
        let lb = linkname.as_bytes();
        hdr[157..157 + lb.len().min(100)].copy_from_slice(&lb[..lb.len().min(100)]);
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        hdr[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        out.extend_from_slice(&hdr);
        if !payload.is_empty() {
            out.extend_from_slice(payload);
            let pad = (512 - (payload.len() % 512)) % 512;
            if pad > 0 {
                out.extend_from_slice(&vec![0u8; pad]);
            }
        }
        out.extend_from_slice(&[0u8; 1024]);
        out
    }

    #[test]
    fn tar_extractor_rejects_parent_escape_absolute_devices_setuid_and_symlink_escape() {
        let base = std::env::temp_dir().join(format!("bastion-tar-sec-{}", uuid::Uuid::new_v4()));
        let dest = base.join("dest");
        let outside = base.join("escaped.txt");
        std::fs::create_dir_all(&dest).unwrap();

        let cancel = AtomicBool::new(false);
        let prog = AtomicU64::new(0);

        // 1. `../escaped.txt` traversal MUST fail with SafetyBlocked and write 0 outside files
        let t_parent = build_malicious_tar_single("../escaped.txt", 0o644, b'0', "", b"pwn");
        let err =
            extract_sanitized_tar_reader(&t_parent[..], &dest, &cancel, &prog).unwrap_err();
        assert!(matches!(err, BastionError::SafetyBlocked(_)), "got {err:?}");
        assert!(!outside.exists());

        // 2. Absolute `/tmp/...` path MUST fail with SafetyBlocked
        let abs_target = base.join("abs_pwn.txt");
        let t_abs = build_malicious_tar_single(
            abs_target.to_str().unwrap(),
            0o644,
            b'0',
            "",
            b"pwn",
        );
        let err = extract_sanitized_tar_reader(&t_abs[..], &dest, &cancel, &prog).unwrap_err();
        assert!(matches!(err, BastionError::SafetyBlocked(_)));
        assert!(!abs_target.exists());

        // 3. Symlink escaping destination root (`sub/link -> ../../outside`) MUST fail with SafetyBlocked
        let t_sym = build_malicious_tar_single("sub/link", 0o777, b'2', "../../escaped.txt", b"");
        let err = extract_sanitized_tar_reader(&t_sym[..], &dest, &cancel, &prog).unwrap_err();
        assert!(matches!(err, BastionError::SafetyBlocked(_)));

        // 4. Device / FIFO (`'3'`, `'6'`) and setuid (`0o4755`) MUST fail with SafetyBlocked
        let t_fifo = build_malicious_tar_single("pipe", 0o644, b'6', "", b"");
        assert!(matches!(
            extract_sanitized_tar_reader(&t_fifo[..], &dest, &cancel, &prog),
            Err(BastionError::SafetyBlocked(_))
        ));
        let t_suid = build_malicious_tar_single("suid_bin", 0o4755, b'0', "", b"bin");
        assert!(matches!(
            extract_sanitized_tar_reader(&t_suid[..], &dest, &cancel, &prog),
            Err(BastionError::SafetyBlocked(_))
        ));

        // 5. Two-stage tar-slip (`dir_link -> ..` even if pre-existing symlink inside dest, followed by `dir_link/escaped.txt`)
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&base, dest.join("planted_link")).unwrap();
            let t_slip =
                build_malicious_tar_single("planted_link/escaped.txt", 0o644, b'0', "", b"pwn");
            let err =
                extract_sanitized_tar_reader(&t_slip[..], &dest, &cancel, &prog).unwrap_err();
            assert!(matches!(err, BastionError::SafetyBlocked(_)));
            assert!(!outside.exists(), "two-stage symlink tar-slip MUST NOT escape dest");
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn pure_rust_tar_writer_and_extractor_roundtrip_long_utf8_paths_and_permissions() {
        let base = std::env::temp_dir().join(format!("bastion-tar-rt-{}", uuid::Uuid::new_v4()));
        let dest = base.join("out");
        std::fs::create_dir_all(&dest).unwrap();

        let long_dir = format!("nested/{}/中文子目录", "a".repeat(130));
        let long_file = format!("{long_dir}/{}", "secret_config_".repeat(12) + ".env");
        let payload = b"API_SECRET=ultra_confidential_0600\n";

        let mut archive = Vec::new();
        write_ustar_entry_header(
            &mut archive,
            &format!("{long_dir}/"),
            0,
            0o750,
            1_700_000_100,
            b'5',
            "",
        )
        .unwrap();
        write_ustar_entry_header(
            &mut archive,
            &long_file,
            payload.len() as u64,
            0o600,
            1_700_000_200,
            b'0',
            "",
        )
        .unwrap();
        archive.extend_from_slice(payload);
        let pad = (512 - (payload.len() % 512)) % 512;
        archive.extend_from_slice(&vec![0u8; pad]);
        archive.extend_from_slice(&[0u8; 1024]);

        let cancel = AtomicBool::new(false);
        let prog = AtomicU64::new(0);
        let (files, _dirs, bytes) =
            extract_sanitized_tar_reader(&archive[..], &dest, &cancel, &prog).unwrap();
        assert_eq!(files, 1);
        assert_eq!(bytes, payload.len() as u64);

        let extracted_file = dest.join(&long_file);
        assert_eq!(std::fs::read(&extracted_file).unwrap(), payload);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&extracted_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let _ = std::fs::remove_dir_all(&base);
    }
}
