use super::client::RemoteShellKind;
use super::ConnectedSshSession;
use crate::{BastionError, Result};
use base64::Engine as _;
use russh_sftp::client::error::Error as SftpClientError;
use russh_sftp::client::RawSftpSession;
use russh_sftp::protocol::{FileAttributes, OpenFlags, StatusCode};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::atomic::Ordering;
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
const SFTP_POSIX_PROBE_TIMEOUT_SECS: u64 = 5;
const SFTP_SEARCH_FALLBACK_BUDGET: Duration = Duration::from_secs(12);
const SFTP_SEARCH_FALLBACK_MAX_SCANNED: usize = 50_000;
const SFTP_STAT_CONCURRENCY: usize = 16;
const SFTP_POSIX_PROBE_SENTINEL: &str = "__BASTION_POSIX_OK__";
const SFTP_POSIX_PROBE_CMD: &str = "/bin/sh -c 'echo __BASTION_POSIX_OK__'";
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
    entries.sort_by_cached_key(|e| (!e.is_dir, e.name.to_lowercase()));
}

/// Returns true only for POSIX-style absolute paths without control characters, backslashes,
/// or Windows drive prefixes (e.g. `/C:/Users`).
fn is_posix_remote_path(cwd: &str) -> bool {
    if cwd.is_empty() || !cwd.starts_with('/') || cwd.contains(['\0', '\r', '\n', '\\']) {
        return false;
    }
    let bytes = cwd.as_bytes();
    if bytes.len() >= 3
        && bytes[0] == b'/'
        && bytes[1].is_ascii_alphabetic()
        && bytes[2] == b':'
    {
        return false;
    }
    true
}

/// Builds a remote POSIX `/bin/sh` search command passing `cwd` and `query` strictly as
/// base64-encoded positional arguments (`[A-Za-z0-9+/=]`), eliminating shell metacharacter
/// injection across `cmd.exe`, `fish`, `csh`/`tcsh`, and POSIX shells.
fn build_remote_search_command(cwd: &str, query: &str, max_lines: usize) -> String {
    let cwd_b64 = base64::engine::general_purpose::STANDARD.encode(cwd.as_bytes());
    let query_b64 = base64::engine::general_purpose::STANDARD.encode(query.as_bytes());
    format!(
        "/bin/sh -c 'D=$(printf %s \"$1\" | (base64 -d 2>/dev/null || base64 -D 2>/dev/null || openssl base64 -d -A 2>/dev/null)); Q=$(printf %s \"$2\" | (base64 -d 2>/dev/null || base64 -D 2>/dev/null || openssl base64 -d -A 2>/dev/null)); if [ -n \"$D\" ] && [ -n \"$Q\" ] && [ -d \"$D\" ] && [ -r \"$D\" ]; then echo {SFTP_SEARCH_SENTINEL}; (LC_ALL=C ls -1 -f -- \"$D\" 2>/dev/null || LC_ALL=C ls -1 -a -- \"$D\" 2>/dev/null) | grep -F -i -- \"$Q\" | head -n {max_lines}; else exit 2; fi' _ {cwd_b64} {query_b64}"
    )
}

async fn ensure_posix_shell_capable(session: &ConnectedSshSession) -> bool {
    if session.is_windows_remote.load(Ordering::Relaxed) {
        session.set_remote_shell_kind(RemoteShellKind::Windows);
        return false;
    }
    match session.remote_shell_kind() {
        RemoteShellKind::Posix => return true,
        RemoteShellKind::Windows | RemoteShellKind::Unsupported => return false,
        RemoteShellKind::Unknown => {}
    }
    // Probe `/bin/sh` with zero user-supplied input before ever attempting the shell fast-path.
    match session
        .exec_command(SFTP_POSIX_PROBE_CMD, SFTP_POSIX_PROBE_TIMEOUT_SECS)
        .await
    {
        Ok((0, stdout, _stderr)) if stdout.trim() == SFTP_POSIX_PROBE_SENTINEL => {
            session.set_remote_shell_kind(RemoteShellKind::Posix);
            true
        }
        _ => {
            session.set_remote_shell_kind(RemoteShellKind::Unsupported);
            false
        }
    }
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

    // Fast path: verified POSIX `/bin/sh` unsorted directory scan (`ls -1 -f` avoids per-file
    // lstat on huge HDD dirs), passing `cwd` and `query` base64-encoded so Windows cmd.exe /
    // non-POSIX shells can never interpret user metacharacters.
    if is_posix_remote_path(&cwd) && ensure_posix_shell_capable(session).await {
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

async fn read_text_file_once(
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

pub async fn read_text_file(
    session: &ConnectedSshSession,
    remote_path: &str,
    max_bytes: usize,
) -> Result<String> {
    match read_text_file_once(session, remote_path, max_bytes).await {
        Ok(text) => Ok(text),
        Err(err) if is_transport_reset_error(&err.to_string()) => {
            session.invalidate_sftp().await;
            read_text_file_once(session, remote_path, max_bytes).await
        }
        Err(err) => Err(err),
    }
}

async fn write_text_file_once(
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
    let _ = tokio::time::timeout(SFTP_OP_TIMEOUT, file.shutdown()).await;
    Ok(())
}

pub async fn write_text_file(
    session: &ConnectedSshSession,
    remote_path: &str,
    content: &str,
) -> Result<()> {
    match write_text_file_once(session, remote_path, content).await {
        Ok(()) => Ok(()),
        Err(err) if is_transport_reset_error(&err.to_string()) => {
            session.invalidate_sftp().await;
            write_text_file_once(session, remote_path, content).await
        }
        Err(err) => Err(err),
    }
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
    let mut last_emit: Option<Instant> = None;
    loop {
        let n = local.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        if let Err(err) = tokio::time::timeout(SFTP_OP_TIMEOUT, remote.write_all(&buf[..n]))
            .await
            .map_err(|_| BastionError::Sftp("上传数据超时".into()))
            .and_then(|r| r.map_err(|e| BastionError::Sftp(format!("上传数据失败: {e}"))))
        {
            if is_transport_reset_error(&err.to_string()) {
                session.invalidate_sftp().await;
            }
            return Err(err);
        }
        transferred += n as u64;
        if last_emit.is_none_or(|t| t.elapsed() >= PROGRESS_THROTTLE) {
            last_emit = Some(Instant::now());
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
    tokio::time::timeout(SFTP_OP_TIMEOUT, remote.flush())
        .await
        .map_err(|_| BastionError::Sftp("完成上传超时".into()))?
        .map_err(|e| BastionError::Sftp(format!("完成上传失败: {e}")))?;
    let _ = tokio::time::timeout(SFTP_OP_TIMEOUT, remote.shutdown()).await;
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
    let mut last_emit: Option<Instant> = None;
    loop {
        let n = match tokio::time::timeout(SFTP_OP_TIMEOUT, remote.read(&mut buf))
            .await
            .map_err(|_| BastionError::Sftp("下载数据超时".into()))
            .and_then(|r| r.map_err(|e| BastionError::Sftp(format!("下载数据失败: {e}"))))
        {
            Ok(n) => n,
            Err(err) => {
                if is_transport_reset_error(&err.to_string()) {
                    session.invalidate_sftp().await;
                }
                return Err(err);
            }
        };
        if n == 0 {
            break;
        }
        local.write_all(&buf[..n]).await?;
        transferred += n as u64;
        if last_emit.is_none_or(|t| t.elapsed() >= PROGRESS_THROTTLE) {
            last_emit = Some(Instant::now());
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

async fn mkdir_once(session: &ConnectedSshSession, remote_path: &str) -> Result<()> {
    let sftp = session.get_or_open_sftp().await?;
    tokio::time::timeout(SFTP_OP_TIMEOUT, sftp.create_dir(remote_path))
        .await
        .map_err(|_| BastionError::Sftp("创建目录超时".into()))?
        .map_err(|e| BastionError::Sftp(format!("创建目录失败: {e}")))
}

pub async fn mkdir(session: &ConnectedSshSession, remote_path: &str) -> Result<()> {
    match mkdir_once(session, remote_path).await {
        Ok(()) => Ok(()),
        Err(err) if is_transport_reset_error(&err.to_string()) => {
            session.invalidate_sftp().await;
            mkdir_once(session, remote_path).await
        }
        Err(err) => Err(err),
    }
}

async fn rename_once(session: &ConnectedSshSession, old_path: &str, new_path: &str) -> Result<()> {
    let sftp = session.get_or_open_sftp().await?;
    tokio::time::timeout(SFTP_OP_TIMEOUT, sftp.rename(old_path, new_path))
        .await
        .map_err(|_| BastionError::Sftp("重命名超时".into()))?
        .map_err(|e| BastionError::Sftp(format!("重命名失败: {e}")))
}

pub async fn rename(session: &ConnectedSshSession, old_path: &str, new_path: &str) -> Result<()> {
    match rename_once(session, old_path, new_path).await {
        Ok(()) => Ok(()),
        Err(err) if is_transport_reset_error(&err.to_string()) => {
            session.invalidate_sftp().await;
            rename_once(session, old_path, new_path).await
        }
        Err(err) => Err(err),
    }
}

async fn remove_entry_once(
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

pub async fn remove_entry(
    session: &ConnectedSshSession,
    remote_path: &str,
    is_dir: bool,
) -> Result<()> {
    match remove_entry_once(session, remote_path, is_dir).await {
        Ok(()) => Ok(()),
        Err(err) if is_transport_reset_error(&err.to_string()) => {
            session.invalidate_sftp().await;
            remove_entry_once(session, remote_path, is_dir).await
        }
        Err(err) => Err(err),
    }
}

async fn chmod_once(session: &ConnectedSshSession, remote_path: &str, mode: u32) -> Result<()> {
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

pub async fn chmod(session: &ConnectedSshSession, remote_path: &str, mode: u32) -> Result<()> {
    match chmod_once(session, remote_path, mode).await {
        Ok(()) => Ok(()),
        Err(err) if is_transport_reset_error(&err.to_string()) => {
            session.invalidate_sftp().await;
            chmod_once(session, remote_path, mode).await
        }
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn posix_remote_path_guard_blocks_windows_and_control_paths() {
        assert!(is_posix_remote_path("/data/hdd16t/ready_pdfs"));
        assert!(is_posix_remote_path("/"));
        assert!(!is_posix_remote_path(""));
        assert!(!is_posix_remote_path("relative/path"));
        assert!(!is_posix_remote_path("C:\\Users\\admin"));
        assert!(!is_posix_remote_path("/C:/Users/admin"));
        assert!(!is_posix_remote_path("/data/foo\\bar"));
        assert!(!is_posix_remote_path("/data/foo\nbar"));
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
    fn build_remote_search_command_uses_base64_only_for_user_inputs() {
        let evil_cwd = "/data/a'b & calc.exe | $(id) `uname` ! %PATH% \\";
        let evil_query = "-foo' & whoami | echo PWNED \\";
        let cmd = build_remote_search_command(evil_cwd, evil_query, 303);

        // Raw user payloads MUST NOT appear anywhere in the command string.
        assert!(!cmd.contains("calc.exe"));
        assert!(!cmd.contains("PWNED"));
        assert!(!cmd.contains("whoami"));
        assert!(!cmd.contains("%PATH%"));
        assert!(!cmd.contains("$(id)"));

        let cwd_b64 = base64::engine::general_purpose::STANDARD.encode(evil_cwd.as_bytes());
        let query_b64 = base64::engine::general_purpose::STANDARD.encode(evil_query.as_bytes());
        assert!(cmd.ends_with(&format!(" _ {cwd_b64} {query_b64}")));
        assert!(cmd.contains("head -n 303"));
    }

    #[cfg(unix)]
    #[test]
    fn build_remote_search_command_executes_safely_in_posix_sh_with_metacharacters() {
        let base = std::env::temp_dir().join(format!("bastion-sftp-cmd-{}", uuid::Uuid::new_v4()));
        let dir = base.join("dir with 'quote' & spaces");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("-flag'&|test.pdf"), b"ok").unwrap();
        std::fs::write(dir.join("other.txt"), b"no").unwrap();

        let pwn_marker = base.join("pwned");
        let query = "-flag'&|test";
        let cmd = build_remote_search_command(dir.to_str().unwrap(), query, 10);
        let out = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(&cmd)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let (names, truncated) = parse_remote_search_output(&stdout, 10).unwrap();
        assert_eq!(names, vec!["-flag'&|test.pdf"]);
        assert!(!truncated);

        // Even an explicit command-injection query must not create `pwn_marker`.
        let inject_q = format!("x' && touch {} && echo '", pwn_marker.display());
        let inject_cmd = build_remote_search_command(dir.to_str().unwrap(), &inject_q, 10);
        let _ = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(&inject_cmd)
            .output()
            .unwrap();
        assert!(!pwn_marker.exists(), "command injection marker must NOT be created");

        let _ = std::fs::remove_dir_all(&base);
    }
}
