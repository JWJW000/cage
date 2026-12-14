use super::ConnectedSshSession;
use crate::{BastionError, Result};
use russh_sftp::client::error::Error as SftpClientError;
use russh_sftp::client::RawSftpSession;
use russh_sftp::protocol::{FileAttributes, OpenFlags, StatusCode};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

const SFTP_OP_TIMEOUT: Duration = Duration::from_secs(20);
const SFTP_DIR_FIRST_BATCH_TIMEOUT: Duration = Duration::from_secs(20);
const SFTP_DIR_NEXT_BATCH_TIMEOUT: Duration = Duration::from_secs(8);
const SFTP_DIR_DEFAULT_BUDGET: Duration = Duration::from_secs(6);
const SFTP_DIR_EXTENDED_BUDGET: Duration = Duration::from_secs(12);
const SFTP_SEARCH_EXEC_TIMEOUT_SECS: u64 = 15;
const SFTP_SEARCH_FALLBACK_BUDGET: Duration = Duration::from_secs(12);
const SFTP_SEARCH_FALLBACK_MAX_SCANNED: usize = 50_000;
const SFTP_STAT_CONCURRENCY: usize = 16;
const SFTP_SEARCH_SENTINEL: &str = "__BASTION_SFTP_SEARCH_V1__";
const TRANSFER_CHUNK_BYTES: usize = 128 * 1024;
const PROGRESS_THROTTLE: Duration = Duration::from_millis(80);

pub const DEFAULT_DIR_LIMIT: usize = 2_000;
pub const MAX_DIR_LIMIT: usize = 20_000;
pub const DEFAULT_SEARCH_LIMIT: usize = 300;
pub const MAX_SEARCH_LIMIT: usize = 1_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SftpEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub size: u64,
    pub permissions: u32,
    pub permissions_text: String,
    pub modified_at: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SftpDirListing {
    pub cwd: String,
    pub entries: Vec<SftpEntry>,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub has_more: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search_query: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SftpTransferProgress {
    pub transfer_id: String,
    pub direction: String, // "upload" | "download"
    pub file_name: String,
    pub transferred_bytes: u64,
    pub total_bytes: u64,
    pub done: bool,
}

fn is_transport_reset_error(msg: &str) -> bool {
    let low = msg.to_ascii_lowercase();
    low.contains("eof")
        || low.contains("closed")
        || low.contains("timeout")
        || low.contains("broken pipe")
        || low.contains("connection lost")
}

pub fn format_unix_mode(mode: u32, is_dir: bool, is_symlink: bool) -> String {
    let prefix = if is_symlink {
        'l'
    } else if is_dir {
        'd'
    } else {
        '-'
    };
    let bits = [
        (0o400, 'r'),
        (0o200, 'w'),
        (0o100, 'x'),
        (0o040, 'r'),
        (0o020, 'w'),
        (0o010, 'x'),
        (0o004, 'r'),
        (0o002, 'w'),
        (0o001, 'x'),
    ];
    let mut s = String::with_capacity(10);
    s.push(prefix);
    for (mask, ch) in bits {
        s.push(if (mode & mask) != 0 { ch } else { '-' });
    }
    s
}

fn join_remote_path(dir: &str, name: &str) -> String {
    if dir == "/" {
        format!("/{name}")
    } else {
        format!("{}/{name}", dir.trim_end_matches('/'))
    }
}

fn entry_from_attrs(path: String, name: String, attrs: &FileAttributes, is_dir_override: Option<bool>) -> SftpEntry {
    let ft = attrs.file_type();
    let is_symlink = ft.is_symlink();
    let is_dir = is_dir_override.unwrap_or_else(|| ft.is_dir());
    let perms = attrs.permissions.unwrap_or(0);
    SftpEntry {
        path,
        name,
        is_dir,
        is_symlink,
        size: attrs.size.unwrap_or(0),
        permissions: perms & 0o7777,
        permissions_text: format_unix_mode(perms, is_dir, is_symlink),
        modified_at: attrs.mtime.map(u64::from),
    }
}

fn sort_entries(entries: &mut [SftpEntry]) {
    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
}

fn posix_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn build_remote_search_command(cwd: &str, query: &str, max_lines: usize) -> String {
    let q_cwd = posix_single_quote(cwd);
    let q_query = posix_single_quote(query);
    format!(
        "if [ -d {q_cwd} ] && [ -r {q_cwd} ]; then printf '{SFTP_SEARCH_SENTINEL}\\n'; (LC_ALL=C ls -1 -f -- {q_cwd} 2>/dev/null || LC_ALL=C ls -1 -a -- {q_cwd} 2>/dev/null) | grep -F -i -- {q_query} | head -n {max_lines}; else exit 2; fi"
    )
}

fn parse_remote_search_output(stdout: &str, limit: usize) -> Option<(Vec<String>, bool)> {
    let mut lines = stdout.lines();
    let first = lines.next()?;
    if first.trim_end_matches('\r') != SFTP_SEARCH_SENTINEL {
        return None;
    }
    let mut names = Vec::new();
    let mut truncated = false;
    for raw in lines {
        let name = raw.trim_end_matches('\r');
        if name.is_empty() || name == "." || name == ".." {
            continue;
        }
        if names.len() >= limit {
            truncated = true;
            break;
        }
        names.push(name.to_string());
    }
    Some((names, truncated))
}

async fn resolve_remote_path(raw: &RawSftpSession, path: &str) -> Result<String> {
    let target = if path.trim().is_empty() { "." } else { path.trim() };
    let resolved = tokio::time::timeout(SFTP_OP_TIMEOUT, raw.realpath(target))
        .await
        .map_err(|_| BastionError::Sftp("SFTP 路径解析超时".into()))?;
    match resolved {
        Ok(name) => Ok(name
            .files
            .into_iter()
            .next()
            .map(|f| f.filename)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| target.to_string())),
        Err(_) => Ok(target.to_string()),
    }
}

async fn stat_one_raw(raw: &RawSftpSession, full_path: String, name: String) -> Option<SftpEntry> {
    let lstat_attrs = tokio::time::timeout(Duration::from_secs(5), raw.lstat(full_path.as_str()))
        .await
        .ok()?
        .ok()?
        .attrs;
    let is_symlink = lstat_attrs.file_type().is_symlink();
    let mut is_dir_override = None;
    if is_symlink {
        if let Ok(Ok(target_attrs)) =
            tokio::time::timeout(Duration::from_secs(3), raw.stat(full_path.as_str())).await
        {
            is_dir_override = Some(target_attrs.attrs.file_type().is_dir());
        }
    }
    Some(entry_from_attrs(full_path, name, &lstat_attrs, is_dir_override))
}

async fn list_dir_limited_once(
    session: &ConnectedSshSession,
    path: &str,
    limit: usize,
) -> Result<SftpDirListing> {
    let effective_limit = limit.clamp(1, MAX_DIR_LIMIT);
    let raw = session.get_or_open_raw_sftp().await?;
    let cwd = resolve_remote_path(&raw, path).await?;

    let handle = tokio::time::timeout(SFTP_OP_TIMEOUT, raw.opendir(cwd.as_str()))
        .await
        .map_err(|_| BastionError::Sftp(format!("打开目录超时 ({cwd})")))?
        .map_err(|e| BastionError::Sftp(format!("读取目录失败 ({cwd}): {e}")))?
        .handle;

    let time_budget = if effective_limit > DEFAULT_DIR_LIMIT {
        SFTP_DIR_EXTENDED_BUDGET
    } else {
        SFTP_DIR_DEFAULT_BUDGET
    };
    let started = Instant::now();
    let mut entries = Vec::with_capacity(effective_limit.min(512));
    let mut truncated = false;
    let mut read_error: Option<BastionError> = None;

    loop {
        let has_some = !entries.is_empty();
        if has_some && started.elapsed() >= time_budget {
            truncated = true;
            break;
        }
        let batch_timeout = if has_some {
            SFTP_DIR_NEXT_BATCH_TIMEOUT
        } else {
            SFTP_DIR_FIRST_BATCH_TIMEOUT
        };

        match tokio::time::timeout(batch_timeout, raw.readdir(handle.clone())).await {
            Ok(Ok(name_pkt)) => {
                if name_pkt.files.is_empty() {
                    break;
                }
                for file in name_pkt.files {
                    let fname = file.filename;
                    if fname == "." || fname == ".." {
                        continue;
                    }
                    if entries.len() >= effective_limit {
                        truncated = true;
                        break;
                    }
                    let full_path = join_remote_path(&cwd, &fname);
                    entries.push(entry_from_attrs(full_path, fname, &file.attrs, None));
                }
                if truncated {
                    break;
                }
            }
            Ok(Err(SftpClientError::Status(status))) if status.status_code == StatusCode::Eof => {
                break;
            }
            Ok(Err(err)) => {
                if has_some && !is_transport_reset_error(&err.to_string()) {
                    truncated = true;
                } else {
                    read_error = Some(BastionError::Sftp(format!("读取目录失败 ({cwd}): {err}")));
                }
                break;
            }
            Err(_) => {
                if has_some {
                    truncated = true;
                } else {
                    read_error = Some(BastionError::Sftp(format!("读取目录超时 ({cwd})")));
                }
                break;
            }
        }
    }

    let _ = tokio::time::timeout(Duration::from_secs(5), raw.close(handle)).await;

    if let Some(err) = read_error {
        return Err(err);
    }

    sort_entries(&mut entries);

    Ok(SftpDirListing {
        cwd,
        entries,
        truncated,
        has_more: truncated,
        search_query: None,
    })
}

pub async fn list_dir_limited(
    session: &ConnectedSshSession,
    path: &str,
    limit: usize,
) -> Result<SftpDirListing> {
    match list_dir_limited_once(session, path, limit).await {
        Ok(listing) => Ok(listing),
        Err(err) if is_transport_reset_error(&err.to_string()) => {
            session.invalidate_sftp().await;
            list_dir_limited_once(session, path, limit).await
        }
        Err(err) => Err(err),
    }
}

pub async fn list_dir(session: &ConnectedSshSession, path: &str) -> Result<SftpDirListing> {
    list_dir_limited(session, path, DEFAULT_DIR_LIMIT).await
}

async fn stat_entry_once(session: &ConnectedSshSession, remote_path: &str) -> Result<SftpEntry> {
    let trimmed = remote_path.trim();
    if trimmed.is_empty() {
        return Err(BastionError::InvalidInput("远端路径不能为空".into()));
    }
    let raw = session.get_or_open_raw_sftp().await?;
    let resolved = resolve_remote_path(&raw, trimmed).await?;
    let lstat_attrs = tokio::time::timeout(SFTP_OP_TIMEOUT, raw.lstat(resolved.as_str()))
        .await
        .map_err(|_| BastionError::Sftp("读取路径属性超时".into()))?
        .map_err(|e| BastionError::Sftp(format!("读取路径失败 ({resolved}): {e}")))?
        .attrs;
    let is_symlink = lstat_attrs.file_type().is_symlink();
    let mut is_dir_override = None;
    if is_symlink {
        if let Ok(Ok(target_attrs)) =
            tokio::time::timeout(Duration::from_secs(5), raw.stat(resolved.as_str())).await
        {
            is_dir_override = Some(target_attrs.attrs.file_type().is_dir());
        }
    }
    let name = if resolved == "/" {
        "/".to_string()
    } else {
        resolved
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or(&resolved)
            .to_string()
    };
    Ok(entry_from_attrs(resolved, name, &lstat_attrs, is_dir_override))
}

pub async fn stat_entry(session: &ConnectedSshSession, remote_path: &str) -> Result<SftpEntry> {
    match stat_entry_once(session, remote_path).await {
        Ok(entry) => Ok(entry),
        Err(err) if is_transport_reset_error(&err.to_string()) => {
            session.invalidate_sftp().await;
            stat_entry_once(session, remote_path).await
        }
        Err(err) => Err(err),
    }
}

async fn hydrate_search_matches(
    raw: Arc<RawSftpSession>,
    cwd: &str,
    names: Vec<String>,
) -> Vec<SftpEntry> {
    let sem = Arc::new(Semaphore::new(SFTP_STAT_CONCURRENCY));
    let mut join_set = JoinSet::new();
    for name in names {
        let raw_c = Arc::clone(&raw);
        let sem_c = Arc::clone(&sem);
        let full_path = join_remote_path(cwd, &name);
        join_set.spawn(async move {
            let _permit = sem_c.acquire_owned().await.ok()?;
            stat_one_raw(&raw_c, full_path, name).await
        });
    }
    let mut entries = Vec::new();
    while let Some(res) = join_set.join_next().await {
        if let Ok(Some(entry)) = res {
            entries.push(entry);
        }
    }
    sort_entries(&mut entries);
    entries
}

async fn search_dir_via_sftp_stream(
    raw: &RawSftpSession,
    cwd: &str,
    query: &str,
    limit: usize,
) -> Result<SftpDirListing> {
    let query_lower = query.to_lowercase();
    let handle = tokio::time::timeout(SFTP_OP_TIMEOUT, raw.opendir(cwd))
        .await
        .map_err(|_| BastionError::Sftp(format!("打开目录超时 ({cwd})")))?
        .map_err(|e| BastionError::Sftp(format!("读取目录失败 ({cwd}): {e}")))?
        .handle;

    let started = Instant::now();
    let mut scanned = 0usize;
    let mut entries = Vec::new();
    let mut truncated = false;
    let mut read_error: Option<BastionError> = None;

    loop {
        if scanned > 0 && started.elapsed() >= SFTP_SEARCH_FALLBACK_BUDGET {
            truncated = true;
            break;
        }
        let batch_timeout = if scanned > 0 {
            SFTP_DIR_NEXT_BATCH_TIMEOUT
        } else {
            SFTP_DIR_FIRST_BATCH_TIMEOUT
        };

        match tokio::time::timeout(batch_timeout, raw.readdir(handle.clone())).await {
            Ok(Ok(name_pkt)) => {
                if name_pkt.files.is_empty() {
                    break;
                }
                for file in name_pkt.files {
                    let fname = file.filename;
                    if fname == "." || fname == ".." {
                        continue;
                    }
                    scanned += 1;
                    if fname.to_lowercase().contains(&query_lower) {
                        if entries.len() >= limit {
                            truncated = true;
                            break;
                        }
                        let full_path = join_remote_path(cwd, &fname);
                        entries.push(entry_from_attrs(full_path, fname, &file.attrs, None));
                    }
                    if scanned >= SFTP_SEARCH_FALLBACK_MAX_SCANNED {
                        truncated = true;
                        break;
                    }
                }
                if truncated {
                    break;
                }
            }
            Ok(Err(SftpClientError::Status(status))) if status.status_code == StatusCode::Eof => {
                break;
            }
            Ok(Err(err)) => {
                if scanned > 0 && !is_transport_reset_error(&err.to_string()) {
                    truncated = true;
                } else {
                    read_error = Some(BastionError::Sftp(format!("搜索目录失败 ({cwd}): {err}")));
                }
                break;
            }
            Err(_) => {
                if scanned > 0 {
                    truncated = true;
                } else {
                    read_error = Some(BastionError::Sftp(format!("搜索目录超时 ({cwd})")));
                }
                break;
            }
        }
    }

    let _ = tokio::time::timeout(Duration::from_secs(5), raw.close(handle)).await;

    if let Some(err) = read_error {
        return Err(err);
    }

    sort_entries(&mut entries);
    Ok(SftpDirListing {
        cwd: cwd.to_string(),
        entries,
        truncated,
        has_more: truncated,
        search_query: Some(query.to_string()),
    })
}

async fn search_dir_once(
    session: &ConnectedSshSession,
    path: &str,
    query: &str,
    limit: usize,
) -> Result<SftpDirListing> {
    let clean_query = query.trim();
    if clean_query.is_empty() {
        return Err(BastionError::InvalidInput("搜索关键词不能为空".into()));
    }
    if clean_query.contains(['\0', '\r', '\n']) {
        return Err(BastionError::InvalidInput("搜索关键词不能包含换行或空字符".into()));
    }

    let effective_limit = limit.clamp(1, MAX_SEARCH_LIMIT);
    let raw = session.get_or_open_raw_sftp().await?;
    let cwd = resolve_remote_path(&raw, path).await?;

    // Fast path: POSIX shell unsorted directory scan (`ls -1 -f` avoids per-file lstat on huge HDD dirs)
    // followed by pipelined SFTP lstat only for the matched filenames.
    if !cwd.contains(['\0', '\r', '\n']) {
        // +3 absorbs "." / ".." plus 1 extra line to detect truncation accurately.
        let cmd = build_remote_search_command(&cwd, clean_query, effective_limit + 3);
        if let Ok((code, stdout, _stderr)) =
            session.exec_command(&cmd, SFTP_SEARCH_EXEC_TIMEOUT_SECS).await
        {
            if code == 0 {
                if let Some((names, truncated)) = parse_remote_search_output(&stdout, effective_limit) {
                    let entries = hydrate_search_matches(raw, &cwd, names).await;
                    return Ok(SftpDirListing {
                        cwd,
                        entries,
                        truncated,
                        has_more: truncated,
                        search_query: Some(clean_query.to_string()),
                    });
                }
            }
        }
    }

    // Fallback for Windows OpenSSH, SFTP-only accounts, chrooted subsystems, or in-process test servers.
    search_dir_via_sftp_stream(&raw, &cwd, clean_query, effective_limit).await
}

pub async fn search_dir(
    session: &ConnectedSshSession,
    path: &str,
    query: &str,
    limit: usize,
) -> Result<SftpDirListing> {
    match search_dir_once(session, path, query, limit).await {
        Ok(listing) => Ok(listing),
        Err(err) if is_transport_reset_error(&err.to_string()) => {
            session.invalidate_sftp().await;
            search_dir_once(session, path, query, limit).await
        }
        Err(err) => Err(err),
    }
}

pub async fn read_text_file(
    session: &ConnectedSshSession,
    remote_path: &str,
    max_bytes: usize,
) -> Result<String> {
    let sftp = session.get_or_open_sftp().await?;
    let meta = tokio::time::timeout(SFTP_OP_TIMEOUT, sftp.metadata(remote_path))
        .await
        .map_err(|_| BastionError::Sftp("读取文件属性超时".into()))?
        .map_err(|e| BastionError::Sftp(format!("读取文件属性失败: {e}")))?;
    let size = meta.size.unwrap_or(0) as usize;
    if size > max_bytes {
        return Err(BastionError::InvalidInput(format!(
            "文件过大 ({} KB)，超过在线编辑上限 ({} KB)",
            size / 1024,
            max_bytes / 1024
        )));
    }
    let mut file = tokio::time::timeout(SFTP_OP_TIMEOUT, sftp.open(remote_path))
        .await
        .map_err(|_| BastionError::Sftp("打开远端文件超时".into()))?
        .map_err(|e| BastionError::Sftp(format!("打开远端文件失败: {e}")))?;
    let mut buf = Vec::with_capacity(size.min(max_bytes));
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        let n = tokio::time::timeout(SFTP_OP_TIMEOUT, file.read(&mut chunk))
            .await
            .map_err(|_| BastionError::Sftp("读取远端文件超时".into()))?
            .map_err(|e| BastionError::Sftp(format!("读取远端文件失败: {e}")))?;
        if n == 0 {
            break;
        }
        if buf.len() + n > max_bytes {
            return Err(BastionError::InvalidInput("文件内容超出在线编辑大小限制".into()));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    String::from_utf8(buf)
        .map_err(|_| BastionError::InvalidInput("该文件为二进制内容，无法文本编辑".into()))
}

pub async fn write_text_file(
    session: &ConnectedSshSession,
    remote_path: &str,
    content: &str,
) -> Result<()> {
    let sftp = session.get_or_open_sftp().await?;
    let mut file = tokio::time::timeout(
        SFTP_OP_TIMEOUT,
        sftp.open_with_flags(
            remote_path,
            OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
        ),
    )
    .await
    .map_err(|_| BastionError::Sftp("打开远端文件超时".into()))?
    .map_err(|e| BastionError::Sftp(format!("写入远端文件失败: {e}")))?;
    tokio::time::timeout(SFTP_OP_TIMEOUT, file.write_all(content.as_bytes()))
        .await
        .map_err(|_| BastionError::Sftp("写入远端内容超时".into()))?
        .map_err(|e| BastionError::Sftp(format!("写入远端内容失败: {e}")))?;
    tokio::time::timeout(SFTP_OP_TIMEOUT, file.flush())
        .await
        .map_err(|_| BastionError::Sftp("刷新远端文件超时".into()))?
        .map_err(|e| BastionError::Sftp(format!("刷新远端文件失败: {e}")))?;
    let _ = file.shutdown().await;
    Ok(())
}

pub async fn upload_file<F>(
    session: &ConnectedSshSession,
    local_path: &Path,
    remote_path: &str,
    transfer_id: String,
    mut on_progress: F,
) -> Result<u64>
where
    F: FnMut(SftpTransferProgress),
{
    let sftp = session.get_or_open_sftp().await?;
    let mut local = tokio::fs::File::open(local_path).await?;
    let total_bytes = local.metadata().await?.len();
    let file_name = local_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file")
        .to_string();

    let mut remote = tokio::time::timeout(
        SFTP_OP_TIMEOUT,
        sftp.open_with_flags(
            remote_path,
            OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
        ),
    )
    .await
    .map_err(|_| BastionError::Sftp("创建远端文件超时".into()))?
    .map_err(|e| BastionError::Sftp(format!("创建远端文件失败: {e}")))?;

    let mut buf = vec![0u8; TRANSFER_CHUNK_BYTES];
    let mut transferred = 0u64;
    let mut last_emit = Instant::now() - PROGRESS_THROTTLE;
    loop {
        let n = local.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        tokio::time::timeout(SFTP_OP_TIMEOUT, remote.write_all(&buf[..n]))
            .await
            .map_err(|_| BastionError::Sftp("上传数据超时".into()))?
            .map_err(|e| BastionError::Sftp(format!("上传数据失败: {e}")))?;
        transferred += n as u64;
        if last_emit.elapsed() >= PROGRESS_THROTTLE {
            last_emit = Instant::now();
            on_progress(SftpTransferProgress {
                transfer_id: transfer_id.clone(),
                direction: "upload".into(),
                file_name: file_name.clone(),
                transferred_bytes: transferred,
                total_bytes,
                done: false,
            });
        }
    }
    remote
        .flush()
        .await
        .map_err(|e| BastionError::Sftp(format!("完成上传失败: {e}")))?;
    let _ = remote.shutdown().await;
    on_progress(SftpTransferProgress {
        transfer_id,
        direction: "upload".into(),
        file_name,
        transferred_bytes: transferred,
        total_bytes,
        done: true,
    });
    Ok(transferred)
}

pub async fn download_file<F>(
    session: &ConnectedSshSession,
    remote_path: &str,
    local_path: &Path,
    transfer_id: String,
    mut on_progress: F,
) -> Result<u64>
where
    F: FnMut(SftpTransferProgress),
{
    let sftp = session.get_or_open_sftp().await?;
    let meta = tokio::time::timeout(SFTP_OP_TIMEOUT, sftp.metadata(remote_path))
        .await
        .map_err(|_| BastionError::Sftp("读取远端文件属性超时".into()))?
        .map_err(|e| BastionError::Sftp(format!("读取远端文件属性失败: {e}")))?;
    let total_bytes = meta.size.unwrap_or(0);
    let file_name = remote_path
        .rsplit('/')
        .next()
        .unwrap_or("file")
        .to_string();

    let mut remote = tokio::time::timeout(SFTP_OP_TIMEOUT, sftp.open(remote_path))
        .await
        .map_err(|_| BastionError::Sftp("打开远端文件超时".into()))?
        .map_err(|e| BastionError::Sftp(format!("打开远端文件失败: {e}")))?;
    let mut local = tokio::fs::File::create(local_path).await?;

    let mut buf = vec![0u8; TRANSFER_CHUNK_BYTES];
    let mut transferred = 0u64;
    let mut last_emit = Instant::now() - PROGRESS_THROTTLE;
    loop {
        let n = tokio::time::timeout(SFTP_OP_TIMEOUT, remote.read(&mut buf))
            .await
            .map_err(|_| BastionError::Sftp("下载数据超时".into()))?
            .map_err(|e| BastionError::Sftp(format!("下载数据失败: {e}")))?;
        if n == 0 {
            break;
        }
        local.write_all(&buf[..n]).await?;
        transferred += n as u64;
        if last_emit.elapsed() >= PROGRESS_THROTTLE {
            last_emit = Instant::now();
            on_progress(SftpTransferProgress {
                transfer_id: transfer_id.clone(),
                direction: "download".into(),
                file_name: file_name.clone(),
                transferred_bytes: transferred,
                total_bytes,
                done: false,
            });
        }
    }
    local.flush().await?;
    on_progress(SftpTransferProgress {
        transfer_id,
        direction: "download".into(),
        file_name,
        transferred_bytes: transferred,
        total_bytes,
        done: true,
    });
    Ok(transferred)
}

pub async fn mkdir(session: &ConnectedSshSession, remote_path: &str) -> Result<()> {
    let sftp = session.get_or_open_sftp().await?;
    tokio::time::timeout(SFTP_OP_TIMEOUT, sftp.create_dir(remote_path))
        .await
        .map_err(|_| BastionError::Sftp("创建目录超时".into()))?
        .map_err(|e| BastionError::Sftp(format!("创建目录失败: {e}")))
}

pub async fn rename(session: &ConnectedSshSession, old_path: &str, new_path: &str) -> Result<()> {
    let sftp = session.get_or_open_sftp().await?;
    tokio::time::timeout(SFTP_OP_TIMEOUT, sftp.rename(old_path, new_path))
        .await
        .map_err(|_| BastionError::Sftp("重命名超时".into()))?
        .map_err(|e| BastionError::Sftp(format!("重命名失败: {e}")))
}

pub async fn remove_entry(
    session: &ConnectedSshSession,
    remote_path: &str,
    is_dir: bool,
) -> Result<()> {
    let sftp = session.get_or_open_sftp().await?;
    if is_dir {
        tokio::time::timeout(SFTP_OP_TIMEOUT, sftp.remove_dir(remote_path))
            .await
            .map_err(|_| BastionError::Sftp("删除目录超时".into()))?
            .map_err(|e| BastionError::Sftp(format!("删除目录失败（需为空目录）: {e}")))
    } else {
        tokio::time::timeout(SFTP_OP_TIMEOUT, sftp.remove_file(remote_path))
            .await
            .map_err(|_| BastionError::Sftp("删除文件超时".into()))?
            .map_err(|e| BastionError::Sftp(format!("删除文件失败: {e}")))
    }
}

pub async fn chmod(session: &ConnectedSshSession, remote_path: &str, mode: u32) -> Result<()> {
    let sftp = session.get_or_open_sftp().await?;
    let attrs = FileAttributes {
        permissions: Some(mode & 0o7777),
        ..Default::default()
    };
    tokio::time::timeout(SFTP_OP_TIMEOUT, sftp.set_metadata(remote_path, attrs))
        .await
        .map_err(|_| BastionError::Sftp("修改权限超时".into()))?
        .map_err(|e| BastionError::Sftp(format!("修改权限失败: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn posix_single_quote_escapes_shell_metacharacters() {
        assert_eq!(posix_single_quote("/data/hdd16t/ready_pdfs"), "'/data/hdd16t/ready_pdfs'");
        assert_eq!(
            posix_single_quote("it's $(rm -rf /) `id`; &&"),
            "'it'\\''s $(rm -rf /) `id`; &&'"
        );
    }

    #[test]
    fn parse_remote_search_output_requires_sentinel_and_detects_truncation() {
        assert!(parse_remote_search_output("exec:something\nfoo.pdf\n", 10).is_none());
        let out = format!("{SFTP_SEARCH_SENTINEL}\n.\n..\na.pdf\nb.pdf\nc.pdf\n");
        let (names, truncated) = parse_remote_search_output(&out, 2).unwrap();
        assert_eq!(names, vec!["a.pdf", "b.pdf"]);
        assert!(truncated);

        let (all_names, not_truncated) = parse_remote_search_output(&out, 3).unwrap();
        assert_eq!(all_names, vec!["a.pdf", "b.pdf", "c.pdf"]);
        assert!(!not_truncated);
    }

    #[test]
    fn build_remote_search_command_quotes_args_safely() {
        let cmd = build_remote_search_command("/data/a'b", "-foo.pdf", 303);
        assert!(cmd.contains("'/data/a'\\''b'"));
        assert!(cmd.contains("grep -F -i -- '-foo.pdf'"));
        assert!(cmd.contains("head -n 303"));
    }
}
