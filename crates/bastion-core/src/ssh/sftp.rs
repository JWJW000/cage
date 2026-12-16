use super::client::RemoteShellKind;
use super::ConnectedSshSession;
use crate::{BastionError, Result};
use base64::Engine as _;
use russh_sftp::client::error::Error as SftpClientError;
use russh_sftp::client::rawsession::PendingWrite;
use russh_sftp::client::RawSftpSession;
use russh_sftp::protocol::{FileAttributes, OpenFlags, StatusCode};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;

const SFTP_OP_TIMEOUT: Duration = Duration::from_secs(20);
const SFTP_CLOSE_TIMEOUT: Duration = Duration::from_secs(10);
const SFTP_DIR_FIRST_BATCH_TIMEOUT: Duration = Duration::from_secs(20);
const SFTP_DIR_NEXT_BATCH_TIMEOUT: Duration = Duration::from_secs(8);
const SFTP_DIR_DEFAULT_BUDGET: Duration = Duration::from_secs(6);
const SFTP_DIR_EXTENDED_BUDGET: Duration = Duration::from_secs(12);
const SFTP_SEARCH_EXEC_TIMEOUT_SECS: u64 = 15;
const SFTP_POSIX_PROBE_TIMEOUT_SECS: u64 = 5;
const SFTP_SEARCH_FALLBACK_BUDGET: Duration = Duration::from_secs(12);
const SFTP_SEARCH_FALLBACK_MAX_SCANNED: usize = 50_000;
const SFTP_STAT_CONCURRENCY: usize = 16;
const SFTP_SYMLINK_RESOLVE_CAP: usize = 512;
const SFTP_SYMLINK_RESOLVE_BUDGET: Duration = Duration::from_secs(4);
const SFTP_POSIX_PROBE_SENTINEL: &str = "__BASTION_POSIX_OK__";
const SFTP_POSIX_PROBE_CMD: &str = "/bin/sh -c 'echo __BASTION_POSIX_OK__'";
const SFTP_SEARCH_SENTINEL: &str = "__BASTION_SFTP_SEARCH_V1__";
const SFTP_PIPELINE_DEPTH: usize = 16;
const SFTP_WRITE_CHUNK_BYTES: usize = 32 * 1024;
const SFTP_READ_CHUNK_BYTES: usize = 64 * 1024;
const PROGRESS_THROTTLE: Duration = Duration::from_millis(80);

static DOWNLOAD_PART_SEQ: AtomicU64 = AtomicU64::new(1);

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

fn entry_from_attrs(
    path: String,
    name: String,
    attrs: &FileAttributes,
    is_dir_override: Option<bool>,
) -> SftpEntry {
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

/// Resolves symlink entries in parallel (bounded concurrency & budget) so symlinks pointing
/// to directories consistently report `is_dir = true` in `list_dir` and stream searches.
async fn resolve_symlink_dirs(raw: &Arc<RawSftpSession>, entries: &mut [SftpEntry]) {
    let symlink_indices: Vec<(usize, String)> = entries
        .iter()
        .enumerate()
        .filter(|(_, e)| e.is_symlink && !e.is_dir)
        .take(SFTP_SYMLINK_RESOLVE_CAP)
        .map(|(idx, e)| (idx, e.path.clone()))
        .collect();
    if symlink_indices.is_empty() {
        return;
    }

    let sem = Arc::new(Semaphore::new(SFTP_STAT_CONCURRENCY));
    let mut join_set = JoinSet::new();
    for (idx, path) in symlink_indices {
        let raw_c = Arc::clone(raw);
        let sem_c = Arc::clone(&sem);
        join_set.spawn(async move {
            let _permit = sem_c.acquire_owned().await.ok()?;
            let target = tokio::time::timeout(Duration::from_secs(3), raw_c.stat(path.as_str()))
                .await
                .ok()?
                .ok()?;
            Some((idx, target.attrs.file_type().is_dir()))
        });
    }

    let deadline = tokio::time::Instant::now() + SFTP_SYMLINK_RESOLVE_BUDGET;
    loop {
        match tokio::time::timeout_at(deadline, join_set.join_next()).await {
            Ok(Some(Ok(Some((idx, is_dir))))) => {
                if is_dir {
                    entries[idx].is_dir = true;
                }
            }
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(_) => {
                join_set.abort_all();
                break;
            }
        }
    }
}

/// Shared streaming `opendir` + `readdir` + `close` helper used by both `list_dir_limited_once`
/// and `search_dir_via_sftp_stream`, avoiding duplicated timeout/budget/EOF handling.
async fn stream_readdir_entries<F>(
    raw: &Arc<RawSftpSession>,
    cwd: &str,
    time_budget: Duration,
    max_entries: usize,
    max_scanned: Option<usize>,
    error_verb: &str,
    mut matches: F,
) -> Result<(Vec<SftpEntry>, bool)>
where
    F: FnMut(&str) -> bool,
{
    let handle = tokio::time::timeout(SFTP_OP_TIMEOUT, raw.opendir(cwd))
        .await
        .map_err(|_| BastionError::Sftp(format!("打开目录超时 ({cwd})")))?
        .map_err(|e| BastionError::Sftp(format!("读取目录失败 ({cwd}): {e}")))?
        .handle;

    let started = Instant::now();
    let mut scanned = 0usize;
    let mut entries = Vec::with_capacity(max_entries.min(512));
    let mut truncated = false;
    let mut read_error: Option<BastionError> = None;

    loop {
        let has_progress = scanned > 0;
        if has_progress && started.elapsed() >= time_budget {
            truncated = true;
            break;
        }
        let batch_timeout = if has_progress {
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
                    if matches(&fname) {
                        if entries.len() >= max_entries {
                            truncated = true;
                            break;
                        }
                        let full_path = join_remote_path(cwd, &fname);
                        entries.push(entry_from_attrs(full_path, fname, &file.attrs, None));
                    }
                    if max_scanned.is_some_and(|cap| scanned >= cap) {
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
                if has_progress && !is_transport_reset_error(&err.to_string()) {
                    truncated = true;
                } else {
                    read_error = Some(BastionError::Sftp(format!("{error_verb}失败 ({cwd}): {err}")));
                }
                break;
            }
            Err(_) => {
                if has_progress {
                    truncated = true;
                } else {
                    read_error = Some(BastionError::Sftp(format!("{error_verb}超时 ({cwd})")));
                }
                break;
            }
        }
    }

    let _ = tokio::time::timeout(Duration::from_secs(5), raw.close(handle)).await;

    if let Some(err) = read_error {
        return Err(err);
    }

    resolve_symlink_dirs(raw, &mut entries).await;
    sort_entries(&mut entries);
    Ok((entries, truncated))
}

async fn list_dir_limited_once(
    session: &ConnectedSshSession,
    path: &str,
    limit: usize,
) -> Result<SftpDirListing> {
    let effective_limit = limit.clamp(1, MAX_DIR_LIMIT);
    let raw = session.get_or_open_raw_sftp().await?;
    let cwd = resolve_remote_path(&raw, path).await?;
    let time_budget = if effective_limit > DEFAULT_DIR_LIMIT {
        SFTP_DIR_EXTENDED_BUDGET
    } else {
        SFTP_DIR_DEFAULT_BUDGET
    };

    let (entries, truncated) = stream_readdir_entries(
        &raw,
        &cwd,
        time_budget,
        effective_limit,
        None,
        "读取目录",
        |_| true,
    )
    .await?;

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
    raw: &Arc<RawSftpSession>,
    cwd: &str,
    query: &str,
    limit: usize,
) -> Result<SftpDirListing> {
    let query_lower = query.to_lowercase();
    let (entries, truncated) = stream_readdir_entries(
        raw,
        cwd,
        SFTP_SEARCH_FALLBACK_BUDGET,
        limit,
        Some(SFTP_SEARCH_FALLBACK_MAX_SCANNED),
        "搜索目录",
        |fname| fname.to_lowercase().contains(&query_lower),
    )
    .await?;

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
        return Err(BastionError::InvalidInput(
            "搜索关键词不能包含换行或空字符".into(),
        ));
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
                if let Some((names, truncated)) =
                    parse_remote_search_output(&stdout, effective_limit)
                {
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

/// Writes an in-memory byte slice to a remote path using sliding-window pipelined `RawSftpSession`
/// writes (up to 16 concurrent 32 KB packets) with explicit timeouts on open, write, and close.
pub(crate) async fn write_bytes_raw(
    raw: &RawSftpSession,
    remote_path: &str,
    data: &[u8],
) -> Result<()> {
    let handle = tokio::time::timeout(
        SFTP_OP_TIMEOUT,
        raw.open(
            remote_path,
            OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
            FileAttributes::empty(),
        ),
    )
    .await
    .map_err(|_| BastionError::Sftp("打开远端文件超时".into()))?
    .map_err(|e| BastionError::Sftp(format!("写入远端文件失败: {e}")))?
    .handle;

    let mut in_flight: VecDeque<PendingWrite> = VecDeque::with_capacity(SFTP_PIPELINE_DEPTH);
    let mut offset = 0usize;
    let total = data.len();

    loop {
        while offset < total && in_flight.len() < SFTP_PIPELINE_DEPTH {
            let end = (offset + SFTP_WRITE_CHUNK_BYTES).min(total);
            match raw.write_nowait(&handle, offset as u64, &data[offset..end]) {
                Ok(pending) => {
                    in_flight.push_back(pending);
                    offset = end;
                }
                Err(e) => {
                    drop(in_flight);
                    let _ = tokio::time::timeout(Duration::from_secs(5), raw.close(handle)).await;
                    return Err(BastionError::Sftp(format!("写入远端内容失败: {e}")));
                }
            }
        }

        let Some(pending) = in_flight.pop_front() else {
            break;
        };

        match tokio::time::timeout(SFTP_OP_TIMEOUT, pending).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                drop(in_flight);
                let _ = tokio::time::timeout(Duration::from_secs(5), raw.close(handle)).await;
                return Err(BastionError::Sftp(format!("写入远端内容失败: {e}")));
            }
            Err(_) => {
                drop(in_flight);
                let _ = tokio::time::timeout(Duration::from_secs(5), raw.close(handle)).await;
                return Err(BastionError::Sftp("写入远端内容超时".into()));
            }
        }
    }

    tokio::time::timeout(SFTP_CLOSE_TIMEOUT, raw.close(handle))
        .await
        .map_err(|_| BastionError::Sftp("关闭远端文件超时".into()))?
        .map_err(|e| BastionError::Sftp(format!("关闭远端文件失败: {e}")))?;
    Ok(())
}

async fn read_text_file_once(
    session: &ConnectedSshSession,
    remote_path: &str,
    max_bytes: usize,
) -> Result<String> {
    let raw = session.get_or_open_raw_sftp().await?;
    let meta = tokio::time::timeout(SFTP_OP_TIMEOUT, raw.stat(remote_path))
        .await
        .map_err(|_| BastionError::Sftp("读取文件属性超时".into()))?
        .map_err(|e| BastionError::Sftp(format!("读取文件属性失败: {e}")))?
        .attrs;
    let size = meta.size.unwrap_or(0) as usize;
    if size > max_bytes {
        return Err(BastionError::InvalidInput(format!(
            "文件过大 ({} KB)，超过在线编辑上限 ({} KB)",
            size / 1024,
            max_bytes / 1024
        )));
    }
    let handle = tokio::time::timeout(
        SFTP_OP_TIMEOUT,
        raw.open(remote_path, OpenFlags::READ, FileAttributes::empty()),
    )
    .await
    .map_err(|_| BastionError::Sftp("打开远端文件超时".into()))?
    .map_err(|e| BastionError::Sftp(format!("打开远端文件失败: {e}")))?
    .handle;

    let mut buf = Vec::with_capacity(size.min(max_bytes));
    let mut offset = 0u64;
    let mut read_err: Option<BastionError> = None;

    loop {
        match tokio::time::timeout(
            SFTP_OP_TIMEOUT,
            raw.read(handle.clone(), offset, SFTP_READ_CHUNK_BYTES as u32),
        )
        .await
        {
            Ok(Ok(pkt)) => {
                if pkt.data.is_empty() {
                    break;
                }
                if buf.len() + pkt.data.len() > max_bytes {
                    read_err = Some(BastionError::InvalidInput(
                        "文件内容超出在线编辑大小限制".into(),
                    ));
                    break;
                }
                offset += pkt.data.len() as u64;
                buf.extend_from_slice(&pkt.data);
            }
            Ok(Err(SftpClientError::Status(st))) if st.status_code == StatusCode::Eof => break,
            Ok(Err(e)) => {
                read_err = Some(BastionError::Sftp(format!("读取远端文件失败: {e}")));
                break;
            }
            Err(_) => {
                read_err = Some(BastionError::Sftp("读取远端文件超时".into()));
                break;
            }
        }
    }

    let _ = tokio::time::timeout(Duration::from_secs(5), raw.close(handle)).await;
    if let Some(err) = read_err {
        return Err(err);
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
    let raw = session.get_or_open_raw_sftp().await?;
    write_bytes_raw(&raw, remote_path, content.as_bytes()).await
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

fn is_cancelled(cancel: Option<&watch::Receiver<bool>>) -> bool {
    cancel.is_some_and(|rx| *rx.borrow())
}

enum AwaitOutcome<T> {
    Ready(T),
    TimedOut,
    Cancelled,
}

async fn await_with_cancel_and_timeout<F, T>(
    fut: F,
    timeout: Duration,
    cancel: Option<&mut watch::Receiver<bool>>,
) -> AwaitOutcome<T>
where
    F: Future<Output = T>,
{
    let Some(rx) = cancel else {
        return match tokio::time::timeout(timeout, fut).await {
            Ok(v) => AwaitOutcome::Ready(v),
            Err(_) => AwaitOutcome::TimedOut,
        };
    };
    if *rx.borrow() {
        return AwaitOutcome::Cancelled;
    }
    let sleep = tokio::time::sleep(timeout);
    tokio::pin!(fut);
    tokio::pin!(sleep);
    loop {
        tokio::select! {
            biased;
            changed = rx.changed() => {
                if changed.is_err() || *rx.borrow() {
                    return AwaitOutcome::Cancelled;
                }
            }
            v = &mut fut => return AwaitOutcome::Ready(v),
            _ = &mut sleep => return AwaitOutcome::TimedOut,
        }
    }
}

async fn open_remote_for_write(
    session: &ConnectedSshSession,
    remote_path: &str,
) -> Result<(Arc<RawSftpSession>, russh_sftp::protocol::SftpHandle)> {
    let try_open = || async {
        let raw = session.get_or_open_raw_sftp().await?;
        let handle = tokio::time::timeout(
            SFTP_OP_TIMEOUT,
            raw.open(
                remote_path,
                OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
                FileAttributes::empty(),
            ),
        )
        .await
        .map_err(|_| BastionError::Sftp("创建远端文件超时".into()))?
        .map_err(|e| BastionError::Sftp(format!("创建远端文件失败: {e}")))?
        .handle;
        Ok::<_, BastionError>((raw, handle))
    };

    match try_open().await {
        Ok(pair) => Ok(pair),
        Err(err) if is_transport_reset_error(&err.to_string()) => {
            session.invalidate_sftp().await;
            try_open().await
        }
        Err(err) => Err(err),
    }
}

pub async fn upload_file<F>(
    session: &ConnectedSshSession,
    local_path: &Path,
    remote_path: &str,
    transfer_id: String,
    on_progress: F,
) -> Result<u64>
where
    F: FnMut(SftpTransferProgress),
{
    upload_file_cancellable(session, local_path, remote_path, transfer_id, None, on_progress).await
}

pub async fn upload_file_cancellable<F>(
    session: &ConnectedSshSession,
    local_path: &Path,
    remote_path: &str,
    transfer_id: String,
    mut cancel: Option<watch::Receiver<bool>>,
    mut on_progress: F,
) -> Result<u64>
where
    F: FnMut(SftpTransferProgress),
{
    if is_cancelled(cancel.as_ref()) {
        return Err(BastionError::Sftp("上传已取消".into()));
    }

    let mut local = tokio::fs::File::open(local_path).await?;
    let total_bytes = local.metadata().await?.len();
    let file_name = local_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file")
        .to_string();

    let (raw, handle) = open_remote_for_write(session, remote_path).await?;

    let mut buf = vec![0u8; SFTP_WRITE_CHUNK_BYTES];
    let mut offset = 0u64;
    let mut acked = 0u64;
    let mut eof = false;
    let mut in_flight: VecDeque<(u64, PendingWrite)> =
        VecDeque::with_capacity(SFTP_PIPELINE_DEPTH);
    let mut last_emit: Option<Instant> = None;

    loop {
        if is_cancelled(cancel.as_ref()) {
            drop(in_flight);
            let _ = tokio::time::timeout(Duration::from_secs(5), raw.close(handle)).await;
            return Err(BastionError::Sftp("上传已取消".into()));
        }

        while !eof && in_flight.len() < SFTP_PIPELINE_DEPTH {
            let n = local.read(&mut buf).await?;
            if n == 0 {
                eof = true;
                break;
            }
            match raw.write_nowait(&handle, offset, &buf[..n]) {
                Ok(pending) => {
                    offset += n as u64;
                    in_flight.push_back((n as u64, pending));
                }
                Err(e) => {
                    drop(in_flight);
                    let err = BastionError::Sftp(format!("上传数据失败: {e}"));
                    let _ = tokio::time::timeout(Duration::from_secs(5), raw.close(handle)).await;
                    if is_transport_reset_error(&err.to_string()) {
                        session.invalidate_sftp().await;
                    }
                    return Err(err);
                }
            }
        }

        let Some((chunk_len, pending)) = in_flight.pop_front() else {
            break;
        };

        match await_with_cancel_and_timeout(pending, SFTP_OP_TIMEOUT, cancel.as_mut()).await {
            AwaitOutcome::Cancelled => {
                drop(in_flight);
                let _ = tokio::time::timeout(Duration::from_secs(5), raw.close(handle)).await;
                return Err(BastionError::Sftp("上传已取消".into()));
            }
            AwaitOutcome::TimedOut => {
                drop(in_flight);
                let _ = tokio::time::timeout(Duration::from_secs(5), raw.close(handle)).await;
                session.invalidate_sftp().await;
                return Err(BastionError::Sftp("上传数据超时".into()));
            }
            AwaitOutcome::Ready(Err(e)) => {
                drop(in_flight);
                let err = BastionError::Sftp(format!("上传数据失败: {e}"));
                let _ = tokio::time::timeout(Duration::from_secs(5), raw.close(handle)).await;
                if is_transport_reset_error(&err.to_string()) {
                    session.invalidate_sftp().await;
                }
                return Err(err);
            }
            AwaitOutcome::Ready(Ok(_)) => {
                acked += chunk_len;
                if last_emit.is_none_or(|t| t.elapsed() >= PROGRESS_THROTTLE) {
                    last_emit = Some(Instant::now());
                    on_progress(SftpTransferProgress {
                        transfer_id: transfer_id.clone(),
                        direction: "upload".into(),
                        file_name: file_name.clone(),
                        transferred_bytes: acked,
                        total_bytes,
                        done: false,
                    });
                }
            }
        }
    }

    tokio::time::timeout(SFTP_CLOSE_TIMEOUT, raw.close(handle))
        .await
        .map_err(|_| BastionError::Sftp("完成上传超时".into()))?
        .map_err(|e| BastionError::Sftp(format!("完成上传失败: {e}")))?;

    on_progress(SftpTransferProgress {
        transfer_id,
        direction: "upload".into(),
        file_name,
        transferred_bytes: acked,
        total_bytes,
        done: true,
    });
    Ok(acked)
}

struct PartFileGuard {
    path: PathBuf,
    active: bool,
}

impl Drop for PartFileGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

fn make_part_path(local_path: &Path) -> Result<PathBuf> {
    let file_name = local_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| BastionError::InvalidInput("无效本地目标文件路径".into()))?;
    let parent = local_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let seq = DOWNLOAD_PART_SEQ.fetch_add(1, Ordering::Relaxed);
    Ok(parent.join(format!(
        ".{file_name}.bastion-{}-{seq}.part",
        std::process::id()
    )))
}

async fn open_remote_for_read(
    session: &ConnectedSshSession,
    remote_path: &str,
) -> Result<(Arc<RawSftpSession>, russh_sftp::protocol::SftpHandle, Option<u64>)> {
    let try_open = || async {
        let raw = session.get_or_open_raw_sftp().await?;
        let meta = tokio::time::timeout(SFTP_OP_TIMEOUT, raw.stat(remote_path))
            .await
            .map_err(|_| BastionError::Sftp("读取远端文件属性超时".into()))?
            .map_err(|e| BastionError::Sftp(format!("读取远端文件属性失败: {e}")))?
            .attrs;
        let handle = tokio::time::timeout(
            SFTP_OP_TIMEOUT,
            raw.open(remote_path, OpenFlags::READ, FileAttributes::empty()),
        )
        .await
        .map_err(|_| BastionError::Sftp("打开远端文件超时".into()))?
        .map_err(|e| BastionError::Sftp(format!("打开远端文件失败: {e}")))?
        .handle;
        Ok::<_, BastionError>((raw, handle, meta.size))
    };

    match try_open().await {
        Ok(triple) => Ok(triple),
        Err(err) if is_transport_reset_error(&err.to_string()) => {
            session.invalidate_sftp().await;
            try_open().await
        }
        Err(err) => Err(err),
    }
}

pub async fn download_file<F>(
    session: &ConnectedSshSession,
    remote_path: &str,
    local_path: &Path,
    transfer_id: String,
    on_progress: F,
) -> Result<u64>
where
    F: FnMut(SftpTransferProgress),
{
    download_file_cancellable(session, remote_path, local_path, transfer_id, None, on_progress)
        .await
}

pub async fn download_file_cancellable<F>(
    session: &ConnectedSshSession,
    remote_path: &str,
    local_path: &Path,
    transfer_id: String,
    mut cancel: Option<watch::Receiver<bool>>,
    mut on_progress: F,
) -> Result<u64>
where
    F: FnMut(SftpTransferProgress),
{
    if is_cancelled(cancel.as_ref()) {
        return Err(BastionError::Sftp("下载已取消".into()));
    }

    let file_name = remote_path
        .rsplit('/')
        .next()
        .unwrap_or("file")
        .to_string();

    let (raw, handle, mut known_size) = open_remote_for_read(session, remote_path).await?;
    let total_bytes = known_size.unwrap_or(0);

    let part_path = make_part_path(local_path)?;
    let mut local = match tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&part_path)
        .await
    {
        Ok(f) => f,
        Err(e) => {
            let _ = tokio::time::timeout(Duration::from_secs(5), raw.close(handle)).await;
            return Err(BastionError::Io(e));
        }
    };
    let mut part_guard = PartFileGuard {
        path: part_path.clone(),
        active: true,
    };

    let mut pending_retries: VecDeque<(u64, u32)> = VecDeque::new();
    let mut in_flight: JoinSet<(
        u64,
        u32,
        std::result::Result<russh_sftp::protocol::Data, SftpClientError>,
    )> = JoinSet::new();
    let mut reorder: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let mut next_offset = 0u64;
    let mut write_cursor = 0u64;
    let mut eof_offset: Option<u64> = None;
    let mut probed_zero = false;
    let mut last_emit: Option<Instant> = None;

    loop {
        if is_cancelled(cancel.as_ref()) {
            in_flight.abort_all();
            let _ = tokio::time::timeout(Duration::from_secs(5), raw.close(handle)).await;
            return Err(BastionError::Sftp("下载已取消".into()));
        }

        // Fill up to SFTP_PIPELINE_DEPTH concurrent read requests
        while in_flight.len() < SFTP_PIPELINE_DEPTH {
            let next_req: Option<(u64, u32)> = loop {
                if let Some((off, len)) = pending_retries.pop_front() {
                    if eof_offset.is_some_and(|eof| off >= eof) {
                        continue;
                    }
                    break Some((off, len));
                }
                if eof_offset.is_some() {
                    break None;
                }
                match known_size {
                    Some(sz) if sz > 0 => {
                        if next_offset >= sz {
                            break None;
                        }
                        let len = (sz - next_offset).min(SFTP_READ_CHUNK_BYTES as u64) as u32;
                        let off = next_offset;
                        next_offset += u64::from(len);
                        break Some((off, len));
                    }
                    Some(_) => {
                        if probed_zero {
                            break None;
                        }
                        probed_zero = true;
                        let off = next_offset;
                        let len = SFTP_READ_CHUNK_BYTES as u32;
                        next_offset += u64::from(len);
                        break Some((off, len));
                    }
                    None => {
                        let off = next_offset;
                        let len = SFTP_READ_CHUNK_BYTES as u32;
                        next_offset += u64::from(len);
                        break Some((off, len));
                    }
                }
            };

            let Some((off, len)) = next_req else {
                break;
            };
            let raw_c = Arc::clone(&raw);
            let h_c = handle.clone();
            in_flight.spawn(async move {
                let res = raw_c.read(h_c, off, len).await;
                (off, len, res)
            });
        }

        if in_flight.is_empty() {
            break;
        }

        match await_with_cancel_and_timeout(in_flight.join_next(), SFTP_OP_TIMEOUT, cancel.as_mut())
            .await
        {
            AwaitOutcome::Cancelled => {
                in_flight.abort_all();
                let _ = tokio::time::timeout(Duration::from_secs(5), raw.close(handle)).await;
                return Err(BastionError::Sftp("下载已取消".into()));
            }
            AwaitOutcome::TimedOut => {
                in_flight.abort_all();
                let _ = tokio::time::timeout(Duration::from_secs(5), raw.close(handle)).await;
                session.invalidate_sftp().await;
                return Err(BastionError::Sftp("下载数据超时".into()));
            }
            AwaitOutcome::Ready(None) => break,
            AwaitOutcome::Ready(Some(Err(join_err))) => {
                in_flight.abort_all();
                let _ = tokio::time::timeout(Duration::from_secs(5), raw.close(handle)).await;
                return Err(BastionError::Sftp(format!("下载任务异常: {join_err}")));
            }
            AwaitOutcome::Ready(Some(Ok((off, req_len, res)))) => match res {
                Ok(pkt) => {
                    let bytes = pkt.data;
                    if bytes.is_empty() {
                        eof_offset = Some(eof_offset.map_or(off, |cur| cur.min(off)));
                        continue;
                    }
                    if known_size == Some(0) {
                        known_size = None;
                    }
                    let got = bytes.len();
                    if got < req_len as usize {
                        let tail_off = off + got as u64;
                        let tail_len = req_len - got as u32;
                        if eof_offset.is_none_or(|eof| tail_off < eof) {
                            pending_retries.push_back((tail_off, tail_len));
                        }
                    }
                    reorder.insert(off, bytes);
                    while let Some(chunk) = reorder.remove(&write_cursor) {
                        if let Err(io_err) = local.write_all(&chunk).await {
                            in_flight.abort_all();
                            let _ =
                                tokio::time::timeout(Duration::from_secs(5), raw.close(handle))
                                    .await;
                            return Err(BastionError::Io(io_err));
                        }
                        write_cursor += chunk.len() as u64;
                    }
                    if last_emit.is_none_or(|t| t.elapsed() >= PROGRESS_THROTTLE) {
                        last_emit = Some(Instant::now());
                        on_progress(SftpTransferProgress {
                            transfer_id: transfer_id.clone(),
                            direction: "download".into(),
                            file_name: file_name.clone(),
                            transferred_bytes: write_cursor,
                            total_bytes: total_bytes.max(write_cursor),
                            done: false,
                        });
                    }
                }
                Err(SftpClientError::Status(st)) if st.status_code == StatusCode::Eof => {
                    eof_offset = Some(eof_offset.map_or(off, |cur| cur.min(off)));
                }
                Err(e) => {
                    in_flight.abort_all();
                    let err = BastionError::Sftp(format!("下载数据失败: {e}"));
                    let _ = tokio::time::timeout(Duration::from_secs(5), raw.close(handle)).await;
                    if is_transport_reset_error(&err.to_string()) {
                        session.invalidate_sftp().await;
                    }
                    return Err(err);
                }
            },
        }
    }

    // Drain any final contiguous chunks below `eof_offset`.
    while let Some(chunk) = reorder.remove(&write_cursor) {
        if eof_offset.is_some_and(|eof| write_cursor >= eof) {
            break;
        }
        local.write_all(&chunk).await?;
        write_cursor += chunk.len() as u64;
    }

    tokio::time::timeout(SFTP_OP_TIMEOUT, local.flush())
        .await
        .map_err(|_| BastionError::Sftp("刷新下载文件超时".into()))??;
    tokio::time::timeout(SFTP_OP_TIMEOUT, local.sync_data())
        .await
        .map_err(|_| BastionError::Sftp("落盘下载文件超时".into()))??;
    tokio::time::timeout(SFTP_OP_TIMEOUT, local.shutdown())
        .await
        .map_err(|_| BastionError::Sftp("关闭下载文件超时".into()))??;
    drop(local);

    let _ = tokio::time::timeout(SFTP_CLOSE_TIMEOUT, raw.close(handle)).await;

    // Atomic rename from sibling `.part` into final target so partial transfers never corrupt target files.
    tokio::fs::rename(&part_path, local_path).await?;
    part_guard.active = false;

    on_progress(SftpTransferProgress {
        transfer_id,
        direction: "download".into(),
        file_name,
        transferred_bytes: write_cursor,
        total_bytes: total_bytes.max(write_cursor),
        done: true,
    });
    Ok(write_cursor)
}

async fn mkdir_once(session: &ConnectedSshSession, remote_path: &str) -> Result<()> {
    let raw = session.get_or_open_raw_sftp().await?;
    tokio::time::timeout(
        SFTP_OP_TIMEOUT,
        raw.mkdir(remote_path, FileAttributes::empty()),
    )
    .await
    .map_err(|_| BastionError::Sftp("创建目录超时".into()))?
    .map_err(|e| BastionError::Sftp(format!("创建目录失败: {e}")))?;
    Ok(())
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
    let raw = session.get_or_open_raw_sftp().await?;
    tokio::time::timeout(SFTP_OP_TIMEOUT, raw.rename(old_path, new_path))
        .await
        .map_err(|_| BastionError::Sftp("重命名超时".into()))?
        .map_err(|e| BastionError::Sftp(format!("重命名失败: {e}")))?;
    Ok(())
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
    let raw = session.get_or_open_raw_sftp().await?;
    if is_dir {
        tokio::time::timeout(SFTP_OP_TIMEOUT, raw.rmdir(remote_path))
            .await
            .map_err(|_| BastionError::Sftp("删除目录超时".into()))?
            .map_err(|e| BastionError::Sftp(format!("删除目录失败（需为空目录）: {e}")))?;
    } else {
        tokio::time::timeout(SFTP_OP_TIMEOUT, raw.remove(remote_path))
            .await
            .map_err(|_| BastionError::Sftp("删除文件超时".into()))?
            .map_err(|e| BastionError::Sftp(format!("删除文件失败: {e}")))?;
    }
    Ok(())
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
    let raw = session.get_or_open_raw_sftp().await?;
    let attrs = FileAttributes {
        permissions: Some(mode & 0o7777),
        ..Default::default()
    };
    tokio::time::timeout(SFTP_OP_TIMEOUT, raw.setstat(remote_path, attrs))
        .await
        .map_err(|_| BastionError::Sftp("修改权限超时".into()))?
        .map_err(|e| BastionError::Sftp(format!("修改权限失败: {e}")))?;
    Ok(())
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
        assert!(
            !pwn_marker.exists(),
            "command injection marker must NOT be created"
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
