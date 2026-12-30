use super::client::RemoteShellKind;
use super::sftp_wire::{
    PendingWireAttrs, PendingWireData, PendingWireName, PendingWireStatus, SftpWireSession,
    WireFileAttrs, WireSftpError, OPEN_CREATE, OPEN_EXCL, OPEN_READ, OPEN_TRUNCATE, OPEN_WRITE,
};
use super::ConnectedSshSession;
use crate::{BastionError, Result};
use base64::Engine as _;
use bytes::Bytes;
use russh_sftp::client::rawsession::PendingWrite;
use russh_sftp::client::RawSftpSession;
use russh_sftp::protocol::{FileAttributes as LegacyFileAttributes, OpenFlags as LegacyOpenFlags};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;

pub use super::sftp_batch::{transfer_batch, transfer_batch_cancellable};

pub(crate) const SFTP_OP_TIMEOUT: Duration = Duration::from_secs(20);
const SFTP_CLOSE_TIMEOUT: Duration = Duration::from_secs(10);
const SFTP_DIR_FIRST_BATCH_TIMEOUT: Duration = Duration::from_secs(20);
const SFTP_DIR_NEXT_BATCH_TIMEOUT: Duration = Duration::from_secs(8);
const SFTP_DIR_DEFAULT_BUDGET: Duration = Duration::from_secs(6);
const SFTP_DIR_EXTENDED_BUDGET: Duration = Duration::from_secs(12);
const SFTP_SEARCH_EXEC_TIMEOUT_SECS: u64 = 15;
const SFTP_POSIX_PROBE_TIMEOUT_SECS: u64 = 5;
const SFTP_SEARCH_FALLBACK_BUDGET: Duration = Duration::from_secs(12);
const SFTP_SEARCH_FALLBACK_MAX_SCANNED: usize = 50_000;

/// Raised from 16 -> 128/256 so 200–500 tiny 40-byte `STAT`/`LSTAT` packets complete in 1–2 RTTs.
const SFTP_STAT_CONCURRENCY: usize = 128;
const SFTP_SYMLINK_WAVE_CONCURRENCY: usize = 256;
const SFTP_SYMLINK_RESOLVE_CAP: usize = 512;
const SFTP_SYMLINK_RESOLVE_BUDGET: Duration = Duration::from_secs(4);

/// 12 pipelined `SSH_FXP_READDIR`s per wave (~1,200 entries/RTT on OpenSSH & `test-server`).
const SFTP_READDIR_PIPELINE_WAVE: usize = 12;
const MAX_CACHED_DIR_CURSORS: usize = 8;
const DIR_CURSOR_TTL: Duration = Duration::from_secs(60);

const SFTP_POSIX_PROBE_SENTINEL: &str = "__BASTION_POSIX_OK__";
const SFTP_POSIX_PROBE_CMD: &str = "/bin/sh -c 'echo __BASTION_POSIX_OK__'";
const SFTP_SEARCH_SENTINEL: &str = "__BASTION_SFTP_SEARCH_V1__";
const SFTP_SEARCH_V2_SENTINEL: &str = "__BASTION_SFTP_SEARCH_V2__";

/// Legacy raw write chunk / pipeline constants (kept only for `SftpClient::write` legacy raw compat).
const LEGACY_SFTP_PIPELINE_DEPTH: usize = 16;
const LEGACY_SFTP_WRITE_CHUNK_BYTES: usize = 32_739;

/// Single-channel upload/download BDP windows & bulk isolation thresholds.
const SINGLE_CHANNEL_WRITE_PIPELINE: usize = 64;
const STRIPE_CHANNEL_WRITE_PIPELINE: usize = 16;
const DOWNLOAD_READ_PIPELINE: usize = 64;
const TEXT_READ_PIPELINE: usize = 16;
const TEXT_READ_CHUNK_BYTES: u32 = 64 * 1024;
const BULK_UPLOAD_STRIPE_THRESHOLD: u64 = 4 * 1024 * 1024;
const BULK_DOWNLOAD_ISOLATE_THRESHOLD: u64 = 16 * 1024 * 1024;
const DISK_IO_BUF_BYTES: usize = 1024 * 1024;
pub(crate) const PROGRESS_THROTTLE: Duration = Duration::from_millis(80);

static DOWNLOAD_PART_SEQ: AtomicU64 = AtomicU64::new(1);
static DIR_CURSOR_SEQ: AtomicU64 = AtomicU64::new(1);
static REMOTE_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SftpTransferProgress {
    pub transfer_id: String,
    pub direction: String, // "upload" | "download"
    pub file_name: String,
    pub transferred_bytes: u64,
    pub total_bytes: u64,
    pub done: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SftpBatchDirection {
    Upload,
    Download,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SftpBatchItem {
    #[serde(alias = "localPath")]
    pub local_path: PathBuf,
    #[serde(alias = "remotePath")]
    pub remote_path: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SftpBatchResult {
    pub files_transferred: u64,
    pub dirs_created: u64,
    pub bytes_transferred: u64,
    pub used_posix_tar: bool,
    pub entries: Vec<SftpEntry>,
}

pub(crate) struct StoredDirCursor {
    pub(crate) cwd: String,
    pub(crate) wire: Arc<SftpWireSession>,
    pub(crate) handle: Option<Bytes>,
    pub(crate) buffered: VecDeque<SftpEntry>,
    pub(crate) eof: bool,
    pub(crate) last_used: Instant,
}

impl Drop for StoredDirCursor {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            self.wire.close_nowait(h);
        }
    }
}

/// Returns true ONLY for dead transport / closed SSH channel errors—NEVER for single-op timeouts,
/// so a single slow operation never destroys a live shared `SftpWireSession` channel.
fn is_transport_reset_error(msg: &str) -> bool {
    let low = msg.to_ascii_lowercase();
    low.contains("session closed")
        || low.contains("channel closed")
        || low.contains("unexpected eof")
        || low.contains("broken pipe")
        || low.contains("connection lost")
        || low.contains("connection reset")
        || low.contains("disconnected")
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

pub(crate) fn join_remote_path(dir: &str, name: &str) -> String {
    if dir == "/" {
        format!("/{name}")
    } else {
        format!("{}/{name}", dir.trim_end_matches('/'))
    }
}

pub(crate) fn entry_from_wire_attrs(
    path: String,
    name: String,
    attrs: &WireFileAttrs,
    is_dir_override: Option<bool>,
) -> SftpEntry {
    let is_symlink = attrs.is_symlink();
    let is_dir = is_dir_override.unwrap_or_else(|| attrs.is_dir());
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
pub(crate) fn is_posix_remote_path(cwd: &str) -> bool {
    if cwd.is_empty() || !cwd.starts_with('/') || cwd.contains(['\0', '\r', '\n', '\\']) {
        return false;
    }
    let bytes = cwd.as_bytes();
    !(bytes.len() >= 3
        && bytes[0] == b'/'
        && bytes[1].is_ascii_alphabetic()
        && bytes[2] == b':')
}

/// Returns true when `path` is already an absolute POSIX path without `.`, `..`, or `//` segments,
/// allowing `FXP_REALPATH` to be skipped in 0 RTTs.
fn is_canonical_posix_path(path: &str) -> bool {
    if !is_posix_remote_path(path) {
        return false;
    }
    if path == "/" {
        return true;
    }
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() || trimmed.contains("//") {
        return false;
    }
    for seg in trimmed.split('/').skip(1) {
        if seg.is_empty() || seg == "." || seg == ".." {
            return false;
        }
    }
    true
}

fn canonicalize_posix_slash(path: &str) -> String {
    if path == "/" {
        "/".to_string()
    } else {
        let t = path.trim_end_matches('/');
        if t.is_empty() {
            "/".to_string()
        } else {
            t.to_string()
        }
    }
}

/// Builds a remote POSIX `/bin/sh` search command passing `cwd` and `query` strictly as
/// base64-encoded positional arguments (`[A-Za-z0-9+/=]`), eliminating shell metacharacter
/// injection across `cmd.exe`, `fish`, `csh`/`tcsh`, and POSIX shells.
#[allow(dead_code)]
fn build_remote_search_command(cwd: &str, query: &str, max_lines: usize) -> String {
    let cwd_b64 = base64::engine::general_purpose::STANDARD.encode(cwd.as_bytes());
    let query_b64 = base64::engine::general_purpose::STANDARD.encode(query.as_bytes());
    format!(
        "/bin/sh -c 'D=$(printf %s \"$1\" | (base64 -d 2>/dev/null || base64 -D 2>/dev/null || openssl base64 -d -A 2>/dev/null)); Q=$(printf %s \"$2\" | (base64 -d 2>/dev/null || base64 -D 2>/dev/null || openssl base64 -d -A 2>/dev/null)); if [ -n \"$D\" ] && [ -n \"$Q\" ] && [ -d \"$D\" ] && [ -r \"$D\" ]; then echo {SFTP_SEARCH_SENTINEL}; (LC_ALL=C ls -1 -f -- \"$D\" 2>/dev/null || LC_ALL=C ls -1 -a -- \"$D\" 2>/dev/null) | grep -F -i -- \"$Q\" | head -n {max_lines}; else exit 2; fi' _ {cwd_b64} {query_b64}"
    )
}

/// Builds an inline-metadata POSIX search command (`V2` via single-process core `perl` `opendir`+`lstat`,
/// falling back automatically inside `/bin/sh` to `V1` `ls -1 -f | grep` when `perl` is absent).
/// User inputs `cwd` and `query` remain 100% base64-encoded positional argv (`$1`, `$2`).
fn build_remote_search_v2_command(cwd: &str, query: &str, limit: usize) -> String {
    let cwd_b64 = base64::engine::general_purpose::STANDARD.encode(cwd.as_bytes());
    let query_b64 = base64::engine::general_purpose::STANDARD.encode(query.as_bytes());
    let v1_max = limit + 3;
    let v2_cap = limit + 1;
    format!(
        "/bin/sh -c 'D=$(printf %s \"$1\" | (base64 -d 2>/dev/null || base64 -D 2>/dev/null || openssl base64 -d -A 2>/dev/null)); Q=$(printf %s \"$2\" | (base64 -d 2>/dev/null || base64 -D 2>/dev/null || openssl base64 -d -A 2>/dev/null)); if [ -n \"$D\" ] && [ -n \"$Q\" ] && [ -d \"$D\" ] && [ -r \"$D\" ]; then if command -v perl >/dev/null 2>&1; then perl -e '\\''my ($d,$q,$cap)=@ARGV; opendir(my $dh,$d) or exit 2; print \"{SFTP_SEARCH_V2_SENTINEL}\\n\"; my $ql=lc($q); my $n=0; while(defined(my $f=readdir($dh))){{ next if $f eq \".\" || $f eq \"..\"; next if index(lc($f),$ql)<0; $n++; if($n>$cap){{ print \"TRUNC\\n\"; last; }} my $p=$d eq \"/\" ? \"/$f\" : \"$d/$f\"; my @st=lstat($p); next unless @st; my $sd=(-l _ && -d $p)?1:0; printf \"%u\\t%s\\t%u\\t%d\\t%s\\n\",$st[2],$st[7],$st[9],$sd,unpack(\"H*\",$f); }}'\\'' -- \"$D\" \"$Q\" {v2_cap}; else echo {SFTP_SEARCH_SENTINEL}; (LC_ALL=C ls -1 -f -- \"$D\" 2>/dev/null || LC_ALL=C ls -1 -a -- \"$D\" 2>/dev/null) | grep -F -i -- \"$Q\" | head -n {v1_max}; fi; else exit 2; fi' _ {cwd_b64} {query_b64}"
    )
}

pub(crate) async fn ensure_posix_shell_capable(session: &ConnectedSshSession) -> bool {
    if session.is_windows_remote.load(Ordering::Relaxed) {
        session.set_remote_shell_kind(RemoteShellKind::Windows);
        return false;
    }
    match session.remote_shell_kind() {
        RemoteShellKind::Posix => return true,
        RemoteShellKind::Windows | RemoteShellKind::Unsupported => return false,
        RemoteShellKind::Unknown => {}
    }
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

fn decode_hex_filename(hex: &str) -> Option<String> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    let raw = hex.as_bytes();
    let mut i = 0;
    while i < raw.len() {
        let hi = (raw[i] as char).to_digit(16)?;
        let lo = (raw[i + 1] as char).to_digit(16)?;
        bytes.push(((hi << 4) | lo) as u8);
        i += 2;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn parse_remote_search_v2_output(
    cwd: &str,
    stdout: &str,
    limit: usize,
) -> Option<(Vec<SftpEntry>, bool)> {
    let mut lines = stdout.lines();
    let first = lines.next()?.trim_end_matches('\r');
    if first != SFTP_SEARCH_V2_SENTINEL {
        return None;
    }
    let mut entries = Vec::new();
    let mut truncated = false;
    for raw_line in lines {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if line == "TRUNC" {
            truncated = true;
            break;
        }
        let mut parts = line.splitn(5, '\t');
        let mode: u32 = parts.next()?.parse().ok()?;
        let size: u64 = parts.next()?.parse().ok()?;
        let mtime: u32 = parts.next()?.parse().ok()?;
        let is_sym_dir: u8 = parts.next()?.parse().ok()?;
        let name = decode_hex_filename(parts.next()?)?;
        if name.is_empty() || name == "." || name == ".." {
            continue;
        }
        if entries.len() >= limit {
            truncated = true;
            break;
        }
        let attrs = WireFileAttrs {
            size: Some(size),
            permissions: Some(mode),
            mtime: Some(mtime),
            ..Default::default()
        };
        let is_dir_override = if attrs.is_symlink() {
            Some(is_sym_dir != 0)
        } else {
            None
        };
        let full_path = join_remote_path(cwd, &name);
        entries.push(entry_from_wire_attrs(full_path, name, &attrs, is_dir_override));
    }
    sort_entries(&mut entries);
    Some((entries, truncated))
}

async fn get_or_resolve_home_dir(
    session: &ConnectedSshSession,
    wire: &SftpWireSession,
) -> Result<String> {
    if let Some(cached) = session.remote_home_dir.get() {
        return Ok(cached.clone());
    }
    let resolved = tokio::time::timeout(SFTP_OP_TIMEOUT, wire.realpath("."))
        .await
        .map_err(|_| BastionError::Sftp("SFTP 路径解析超时".into()))?
        .unwrap_or_else(|_| "/".to_string());
    let _ = session.remote_home_dir.set(resolved.clone());
    Ok(resolved)
}

/// Resolves `path` for directory operations (`list_dir`, `search_dir`), caching remote home dir
/// (`OnceLock`) and skipping `FXP_REALPATH` completely (0 RTTs) on canonical POSIX `/...` paths.
async fn resolve_dir_remote_path(
    session: &ConnectedSshSession,
    wire: &SftpWireSession,
    path: &str,
) -> Result<String> {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed == "." {
        return get_or_resolve_home_dir(session, wire).await;
    }
    if trimmed == "~" {
        return get_or_resolve_home_dir(session, wire).await;
    }
    if let Some(rest) = trimmed.strip_prefix("~/") {
        let home = get_or_resolve_home_dir(session, wire).await?;
        let candidate = join_remote_path(&home, rest);
        if is_canonical_posix_path(&candidate) {
            return Ok(canonicalize_posix_slash(&candidate));
        }
        return Ok(
            tokio::time::timeout(SFTP_OP_TIMEOUT, wire.realpath(&candidate))
                .await
                .map_err(|_| BastionError::Sftp("SFTP 路径解析超时".into()))?
                .unwrap_or(candidate),
        );
    }
    if is_canonical_posix_path(trimmed) {
        return Ok(canonicalize_posix_slash(trimmed));
    }
    if trimmed.starts_with('~') && wire.supports_expand_path() {
        if let Ok(Ok(expanded)) =
            tokio::time::timeout(SFTP_OP_TIMEOUT, wire.expand_path(trimmed)).await
        {
            return Ok(expanded);
        }
    }
    match tokio::time::timeout(SFTP_OP_TIMEOUT, wire.realpath(trimmed)).await {
        Ok(Ok(resolved)) => Ok(resolved),
        Ok(Err(_)) => Ok(trimmed.to_string()),
        Err(_) => Err(BastionError::Sftp("SFTP 路径解析超时".into())),
    }
}

/// Normalizes a target path without calling `FXP_REALPATH` on existing leaf symlinks!
pub(crate) async fn normalize_remote_path(
    session: &ConnectedSshSession,
    path: &str,
) -> Result<String> {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == "~" {
        let wire = session.get_or_open_wire_sftp().await?;
        return get_or_resolve_home_dir(session, &wire).await;
    }
    if let Some(rest) = trimmed.strip_prefix("~/") {
        let wire = session.get_or_open_wire_sftp().await?;
        let home = get_or_resolve_home_dir(session, &wire).await?;
        return Ok(canonicalize_posix_slash(&join_remote_path(&home, rest)));
    }
    if is_canonical_posix_path(trimmed) {
        return Ok(canonicalize_posix_slash(trimmed));
    }
    if !trimmed.starts_with('/') && !trimmed.contains(':') && !trimmed.contains('\\') {
        let wire = session.get_or_open_wire_sftp().await?;
        let home = get_or_resolve_home_dir(session, &wire).await?;
        let joined = join_remote_path(&home, trimmed);
        if is_canonical_posix_path(&joined) {
            return Ok(canonicalize_posix_slash(&joined));
        }
    }
    Ok(trimmed.to_string())
}

/// Resolves symlink directory targets in wide 256-request pipelined waves WITHOUT `JoinSet` spawns,
/// collapsing 200–512 symlink checks from 13–32 RTTs down to 1–2 RTTs.
async fn resolve_symlink_dirs_wire(wire: &SftpWireSession, entries: &mut [SftpEntry]) {
    let symlink_indices: Vec<usize> = entries
        .iter()
        .enumerate()
        .filter(|(_, e)| e.is_symlink && !e.is_dir)
        .take(SFTP_SYMLINK_RESOLVE_CAP)
        .map(|(idx, _)| idx)
        .collect();
    if symlink_indices.is_empty() {
        return;
    }

    let deadline = tokio::time::Instant::now() + SFTP_SYMLINK_RESOLVE_BUDGET;
    for wave in symlink_indices.chunks(SFTP_SYMLINK_WAVE_CONCURRENCY) {
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        let mut pending: Vec<(usize, PendingWireAttrs)> = Vec::with_capacity(wave.len());
        for &idx in wave {
            if let Ok(p) = wire.stat_pipelined(&entries[idx].path).await {
                pending.push((idx, p));
            }
        }
        for (idx, p) in pending {
            match tokio::time::timeout_at(deadline, p).await {
                Ok(Ok(target_attrs)) => {
                    if target_attrs.is_dir() {
                        entries[idx].is_dir = true;
                    }
                }
                Ok(Err(_)) => {}
                Err(_) => return,
            }
        }
    }
}

/// Streams all directory entries using 12-way pipelined `SSH_FXP_READDIR` + `close_nowait`
/// (used by recursive pure-SFTP batch downloads).
pub(crate) async fn stream_readdir_all_wire(
    wire: &SftpWireSession,
    cwd: &str,
    max_entries: usize,
) -> Result<Vec<SftpEntry>> {
    let handle = tokio::time::timeout(SFTP_OP_TIMEOUT, wire.opendir(cwd))
        .await
        .map_err(|_| BastionError::Sftp(format!("打开目录超时 ({cwd})")))?
        .map_err(|e| BastionError::Sftp(format!("读取目录失败 ({cwd}): {e}")))?;

    let mut entries = Vec::with_capacity(256);
    let mut hit_eof = false;
    let mut fatal_err: Option<BastionError> = None;

    while !hit_eof && entries.len() < max_entries {
        let mut wave: Vec<PendingWireName> = Vec::with_capacity(SFTP_READDIR_PIPELINE_WAVE);
        for _ in 0..SFTP_READDIR_PIPELINE_WAVE {
            match wire.readdir_pipelined(&handle).await {
                Ok(p) => wave.push(p),
                Err(e) => {
                    fatal_err = Some(BastionError::Sftp(format!("读取目录失败 ({cwd}): {e}")));
                    break;
                }
            }
        }
        if fatal_err.is_some() {
            break;
        }
        for p in wave {
            match tokio::time::timeout(SFTP_DIR_FIRST_BATCH_TIMEOUT, p).await {
                Ok(Ok(batch)) => {
                    if batch.is_empty() {
                        hit_eof = true;
                        break;
                    }
                    for item in batch {
                        if item.filename == "." || item.filename == ".." {
                            continue;
                        }
                        let full = join_remote_path(cwd, &item.filename);
                        entries.push(entry_from_wire_attrs(full, item.filename, &item.attrs, None));
                        if entries.len() >= max_entries {
                            break;
                        }
                    }
                }
                Ok(Err(e)) if e.is_eof() => {
                    hit_eof = true;
                    break;
                }
                Ok(Err(e)) => {
                    fatal_err = Some(BastionError::Sftp(format!("读取目录失败 ({cwd}): {e}")));
                    break;
                }
                Err(_) => {
                    fatal_err = Some(BastionError::Sftp(format!("读取目录超时 ({cwd})")));
                    break;
                }
            }
            if entries.len() >= max_entries {
                break;
            }
        }
        if fatal_err.is_some() {
            break;
        }
    }

    wire.close_nowait(handle);
    if let Some(err) = fatal_err {
        return Err(err);
    }
    Ok(entries)
}

#[allow(clippy::too_many_arguments)]
async fn pull_cursor_page<F>(
    cursor: &mut StoredDirCursor,
    page_limit: usize,
    time_budget: Duration,
    max_scanned: Option<usize>,
    error_verb: &str,
    mut matches: F,
) -> Result<(Vec<SftpEntry>, bool)>
where
    F: FnMut(&str) -> bool,
{
    let started = Instant::now();
    let mut page = Vec::with_capacity(page_limit.min(512));
    let mut scanned = 0usize;
    let mut budget_cutoff = false;

    while page.len() < page_limit {
        if let Some(buffered_entry) = cursor.buffered.pop_front() {
            page.push(buffered_entry);
            continue;
        }
        if cursor.eof {
            break;
        }
        let Some(ref handle) = cursor.handle else {
            cursor.eof = true;
            break;
        };

        let has_progress = !page.is_empty() || scanned > 0;
        if has_progress && started.elapsed() >= time_budget {
            budget_cutoff = true;
            break;
        }
        let batch_timeout = if has_progress {
            SFTP_DIR_NEXT_BATCH_TIMEOUT
        } else {
            SFTP_DIR_FIRST_BATCH_TIMEOUT
        };

        let mut wave: Vec<PendingWireName> = Vec::with_capacity(SFTP_READDIR_PIPELINE_WAVE);
        for _ in 0..SFTP_READDIR_PIPELINE_WAVE {
            match cursor.wire.readdir_pipelined(handle).await {
                Ok(p) => wave.push(p),
                Err(e) => {
                    if has_progress && !e.is_transport() {
                        budget_cutoff = true;
                        break;
                    }
                    return Err(BastionError::Sftp(format!(
                        "{error_verb}失败 ({}): {e}",
                        cursor.cwd
                    )));
                }
            }
        }
        if wave.is_empty() {
            break;
        }

        let mut read_error: Option<BastionError> = None;
        for p in wave {
            match tokio::time::timeout(batch_timeout, p).await {
                Ok(Ok(batch)) => {
                    if batch.is_empty() {
                        cursor.eof = true;
                        break;
                    }
                    for file in batch {
                        let fname = file.filename;
                        if fname == "." || fname == ".." {
                            continue;
                        }
                        scanned += 1;
                        if matches(&fname) {
                            let full_path = join_remote_path(&cursor.cwd, &fname);
                            let entry =
                                entry_from_wire_attrs(full_path, fname, &file.attrs, None);
                            if page.len() < page_limit {
                                page.push(entry);
                            } else {
                                cursor.buffered.push_back(entry);
                            }
                        }
                        if let Some(cap) = max_scanned {
                            if scanned >= cap {
                                budget_cutoff = true;
                                break;
                            }
                        }
                    }
                    if budget_cutoff {
                        break;
                    }
                }
                Ok(Err(e)) if e.is_eof() => {
                    cursor.eof = true;
                    break;
                }
                Ok(Err(e)) => {
                    if (!page.is_empty() || scanned > 0) && !e.is_transport() {
                        budget_cutoff = true;
                    } else {
                        read_error = Some(BastionError::Sftp(format!(
                            "{error_verb}失败 ({}): {e}",
                            cursor.cwd
                        )));
                    }
                    break;
                }
                Err(_) => {
                    if !page.is_empty() || scanned > 0 {
                        budget_cutoff = true;
                    } else {
                        read_error = Some(BastionError::Sftp(format!(
                            "{error_verb}超时 ({})",
                            cursor.cwd
                        )));
                    }
                    break;
                }
            }
        }

        if let Some(err) = read_error {
            return Err(err);
        }
        if budget_cutoff {
            break;
        }
    }

    if cursor.eof {
        if let Some(h) = cursor.handle.take() {
            cursor.wire.close_nowait(h);
        }
    }

    resolve_symlink_dirs_wire(&cursor.wire, &mut page).await;
    sort_entries(&mut page);

    let has_more = !cursor.buffered.is_empty() || (!cursor.eof && (page.len() >= page_limit || budget_cutoff));
    Ok((page, has_more))
}

fn gc_and_store_dir_cursor(
    session: &ConnectedSshSession,
    cursor: StoredDirCursor,
) -> String {
    let now = Instant::now();
    let cid = format!(
        "cur-{}",
        DIR_CURSOR_SEQ.fetch_add(1, Ordering::Relaxed)
    );
    let mut map = session
        .dir_cursors
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    map.retain(|_, c| now.duration_since(c.last_used) < DIR_CURSOR_TTL);
    while map.len() >= MAX_CACHED_DIR_CURSORS {
        let oldest_key = map
            .iter()
            .min_by_key(|(_, c)| c.last_used)
            .map(|(k, _)| k.clone());
        let Some(k) = oldest_key else { break };
        map.remove(&k);
    }
    map.insert(cid.clone(), cursor);
    cid
}

fn take_dir_cursor(session: &ConnectedSshSession, cursor_id: &str) -> Option<StoredDirCursor> {
    let now = Instant::now();
    let mut map = session
        .dir_cursors
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    map.retain(|_, c| now.duration_since(c.last_used) < DIR_CURSOR_TTL);
    map.remove(cursor_id)
}

async fn list_dir_page_once(
    session: &ConnectedSshSession,
    path: &str,
    cursor_id: Option<&str>,
    limit: usize,
    retain_cursor: bool,
) -> Result<SftpDirListing> {
    let effective_limit = limit.clamp(1, MAX_DIR_LIMIT);
    let time_budget = if effective_limit > DEFAULT_DIR_LIMIT {
        SFTP_DIR_EXTENDED_BUDGET
    } else {
        SFTP_DIR_DEFAULT_BUDGET
    };

    let mut cursor = if let Some(cid) = cursor_id.map(str::trim).filter(|s| !s.is_empty()) {
        let mut existing = take_dir_cursor(session, cid)
            .ok_or_else(|| BastionError::NotFound("目录分页游标已过期，请刷新目录".into()))?;
        existing.last_used = Instant::now();
        existing
    } else {
        let wire = session.get_or_open_wire_sftp().await?;
        let cwd = resolve_dir_remote_path(session, &wire, path).await?;
        let handle = tokio::time::timeout(SFTP_OP_TIMEOUT, wire.opendir(&cwd))
            .await
            .map_err(|_| BastionError::Sftp(format!("打开目录超时 ({cwd})")))?
            .map_err(|e| BastionError::Sftp(format!("读取目录失败 ({cwd}): {e}")))?;
        StoredDirCursor {
            cwd,
            wire,
            handle: Some(handle),
            buffered: VecDeque::new(),
            eof: false,
            last_used: Instant::now(),
        }
    };

    let (entries, has_more) = pull_cursor_page(
        &mut cursor,
        effective_limit,
        time_budget,
        None,
        "读取目录",
        |_| true,
    )
    .await?;

    let cwd = cursor.cwd.clone();
    let next_cursor_id = if retain_cursor && has_more {
        cursor.last_used = Instant::now();
        Some(gc_and_store_dir_cursor(session, cursor))
    } else {
        drop(cursor); // Drop automatically fires `close_nowait` if handle is still open!
        None
    };

    Ok(SftpDirListing {
        cwd,
        entries,
        truncated: has_more,
        has_more,
        search_query: None,
        cursor_id: next_cursor_id,
    })
}

/// Stateful `O(N)` cursor-paginated directory listing (`12`-way pipelined `FXP_READDIR` +
/// `256`-way pipelined symlink `FXP_STAT` + non-blocking `FXP_CLOSE`).
pub async fn list_dir_page(
    session: &ConnectedSshSession,
    path: &str,
    cursor_id: Option<&str>,
    limit: usize,
) -> Result<SftpDirListing> {
    match list_dir_page_once(session, path, cursor_id, limit, true).await {
        Ok(listing) => Ok(listing),
        Err(err) if cursor_id.is_none() && is_transport_reset_error(&err.to_string()) => {
            session.invalidate_sftp().await;
            list_dir_page_once(session, path, None, limit, true).await
        }
        Err(err) => Err(err),
    }
}

pub async fn list_dir_limited(
    session: &ConnectedSshSession,
    path: &str,
    limit: usize,
) -> Result<SftpDirListing> {
    match list_dir_page_once(session, path, None, limit, false).await {
        Ok(listing) => Ok(listing),
        Err(err) if is_transport_reset_error(&err.to_string()) => {
            session.invalidate_sftp().await;
            list_dir_page_once(session, path, None, limit, false).await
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
    let wire = session.get_or_open_wire_sftp().await?;
    // CRITICAL FIX: Never run `FXP_REALPATH` before `FXP_LSTAT`! `realpath` follows symlinks on
    // the server, which previously erased `is_symlink = true` and overwrote `name`.
    let target = normalize_remote_path(session, trimmed).await?;
    let lstat_attrs = tokio::time::timeout(SFTP_OP_TIMEOUT, wire.lstat(&target))
        .await
        .map_err(|_| BastionError::Sftp("读取路径属性超时".into()))?
        .map_err(|e| BastionError::Sftp(format!("读取路径失败 ({target}): {e}")))?;

    let is_symlink = lstat_attrs.is_symlink();
    let mut is_dir_override = None;
    if is_symlink {
        if let Ok(Ok(target_attrs)) =
            tokio::time::timeout(Duration::from_secs(5), wire.stat(&target)).await
        {
            is_dir_override = Some(target_attrs.is_dir());
        }
    }
    let name = if target == "/" {
        "/".to_string()
    } else {
        target
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or(&target)
            .to_string()
    };
    Ok(entry_from_wire_attrs(
        target,
        name,
        &lstat_attrs,
        is_dir_override,
    ))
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

/// 128-way pipelined `LSTAT` hydration fallback (when remote POSIX host lacks `perl`).
async fn hydrate_search_matches_wire(
    wire: &SftpWireSession,
    cwd: &str,
    names: Vec<String>,
) -> Vec<SftpEntry> {
    let mut entries = Vec::with_capacity(names.len());
    for wave in names.chunks(SFTP_STAT_CONCURRENCY) {
        let mut pending: Vec<(String, String, PendingWireAttrs)> = Vec::with_capacity(wave.len());
        for name in wave {
            let full_path = join_remote_path(cwd, name);
            if let Ok(p) = wire.lstat_pipelined(&full_path).await {
                pending.push((full_path, name.clone(), p));
            }
        }
        for (full_path, name, p) in pending {
            if let Ok(Ok(attrs)) = tokio::time::timeout(Duration::from_secs(5), p).await {
                entries.push(entry_from_wire_attrs(full_path, name, &attrs, None));
            }
        }
    }
    resolve_symlink_dirs_wire(wire, &mut entries).await;
    sort_entries(&mut entries);
    entries
}

async fn search_dir_via_sftp_stream(
    wire: Arc<SftpWireSession>,
    cwd: &str,
    query: &str,
    limit: usize,
) -> Result<SftpDirListing> {
    let handle = tokio::time::timeout(SFTP_OP_TIMEOUT, wire.opendir(cwd))
        .await
        .map_err(|_| BastionError::Sftp(format!("打开目录超时 ({cwd})")))?
        .map_err(|e| BastionError::Sftp(format!("搜索目录失败 ({cwd}): {e}")))?;

    let mut cursor = StoredDirCursor {
        cwd: cwd.to_string(),
        wire,
        handle: Some(handle),
        buffered: VecDeque::new(),
        eof: false,
        last_used: Instant::now(),
    };
    let query_lower = query.to_lowercase();
    let (entries, truncated) = pull_cursor_page(
        &mut cursor,
        limit,
        SFTP_SEARCH_FALLBACK_BUDGET,
        Some(SFTP_SEARCH_FALLBACK_MAX_SCANNED),
        "搜索目录",
        |fname| fname.to_lowercase().contains(&query_lower),
    )
    .await?;
    drop(cursor);

    Ok(SftpDirListing {
        cwd: cwd.to_string(),
        entries,
        truncated,
        has_more: truncated,
        search_query: Some(query.to_string()),
        cursor_id: None,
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
    let wire = session.get_or_open_wire_sftp().await?;
    let cwd = resolve_dir_remote_path(session, &wire, path).await?;

    if is_posix_remote_path(&cwd) && ensure_posix_shell_capable(session).await {
        let cmd = build_remote_search_v2_command(&cwd, clean_query, effective_limit);
        if let Ok((0, stdout, _stderr)) =
            session.exec_command(&cmd, SFTP_SEARCH_EXEC_TIMEOUT_SECS).await
        {
            if let Some((entries, truncated)) =
                parse_remote_search_v2_output(&cwd, &stdout, effective_limit)
            {
                return Ok(SftpDirListing {
                    cwd,
                    entries,
                    truncated,
                    has_more: truncated,
                    search_query: Some(clean_query.to_string()),
                    cursor_id: None,
                });
            }
            if let Some((names, truncated)) = parse_remote_search_output(&stdout, effective_limit) {
                let entries = hydrate_search_matches_wire(&wire, &cwd, names).await;
                return Ok(SftpDirListing {
                    cwd,
                    entries,
                    truncated,
                    has_more: truncated,
                    search_query: Some(clean_query.to_string()),
                    cursor_id: None,
                });
            }
        }
    }

    search_dir_via_sftp_stream(wire, &cwd, clean_query, effective_limit).await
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

/// Legacy `RawSftpSession` byte writer preserved solely for `SftpClient::write` compatibility.
pub(crate) async fn write_bytes_raw(
    raw: &RawSftpSession,
    remote_path: &str,
    data: &[u8],
) -> Result<()> {
    let handle = tokio::time::timeout(
        SFTP_OP_TIMEOUT,
        raw.open(
            remote_path,
            LegacyOpenFlags::CREATE | LegacyOpenFlags::TRUNCATE | LegacyOpenFlags::WRITE,
            LegacyFileAttributes::empty(),
        ),
    )
    .await
    .map_err(|_| BastionError::Sftp("打开远端文件超时".into()))?
    .map_err(|e| BastionError::Sftp(format!("写入远端文件失败: {e}")))?
    .handle;

    let mut in_flight: VecDeque<PendingWrite> =
        VecDeque::with_capacity(LEGACY_SFTP_PIPELINE_DEPTH);
    let mut offset = 0usize;
    let total = data.len();

    loop {
        while offset < total && in_flight.len() < LEGACY_SFTP_PIPELINE_DEPTH {
            let end = (offset + LEGACY_SFTP_WRITE_CHUNK_BYTES).min(total);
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

async fn write_bytes_wire_handle(
    wire: &SftpWireSession,
    handle: &Bytes,
    data: &[u8],
    preserve_mode: Option<u32>,
) -> std::result::Result<(), WireSftpError> {
    let mut in_flight: VecDeque<PendingWireStatus> =
        VecDeque::with_capacity(SINGLE_CHANNEL_WRITE_PIPELINE);
    let mut offset = 0usize;
    let total = data.len();

    loop {
        while offset < total && in_flight.len() < SINGLE_CHANNEL_WRITE_PIPELINE {
            let chunk_len = wire.write_chunk_len(total - offset, handle.len());
            let pending = wire
                .write_chunk_pipelined(handle, offset as u64, &data[offset..offset + chunk_len])
                .await?;
            in_flight.push_back(pending);
            offset += chunk_len;
        }

        let Some(pending) = in_flight.pop_front() else {
            break;
        };

        match tokio::time::timeout(SFTP_OP_TIMEOUT, pending).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(e),
            Err(_) => return Err(WireSftpError::TimedOut),
        }
    }

    // Pipeline `fsetstat` + `close` together in 1 RTT so server umask never strips preserved modes!
    let mode_pending = match preserve_mode {
        Some(m) => Some(
            wire.fsetstat_pipelined(handle, &WireFileAttrs::with_permissions(m))
                .await?,
        ),
        None => None,
    };
    let close_pending = wire.close_pipelined(handle).await?;
    if let Some(mp) = mode_pending {
        let _ = tokio::time::timeout(Duration::from_secs(5), mp).await;
    }
    match tokio::time::timeout(SFTP_CLOSE_TIMEOUT, close_pending).await {
        Ok(res) => res,
        Err(_) => Err(WireSftpError::TimedOut),
    }
}

async fn write_bytes_wire_inplace(
    wire: &SftpWireSession,
    remote_path: &str,
    data: &[u8],
    mode: Option<u32>,
) -> Result<()> {
    let attrs = match mode {
        Some(m) => WireFileAttrs::with_permissions(m),
        None => WireFileAttrs::empty(),
    };
    let handle = tokio::time::timeout(
        SFTP_OP_TIMEOUT,
        wire.open(remote_path, OPEN_CREATE | OPEN_TRUNCATE | OPEN_WRITE, &attrs),
    )
    .await
    .map_err(|_| BastionError::Sftp("打开远端文件超时".into()))?
    .map_err(|e| BastionError::Sftp(format!("写入远端文件失败: {e}")))?;

    if let Err(e) = write_bytes_wire_handle(wire, &handle, data, mode).await {
        wire.close_nowait(handle);
        return Err(BastionError::Sftp(format!("写入远端内容失败: {e}")));
    }
    Ok(())
}

fn make_remote_sibling_tmp(remote_path: &str) -> String {
    let seq = REMOTE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let trimmed = remote_path.trim_end_matches('/');
    match trimmed.rfind('/') {
        Some(0) => format!("/.{}.bastion-tmp-{pid}-{seq}", &trimmed[1..]),
        Some(idx) => format!(
            "{}/.{}.bastion-tmp-{pid}-{seq}",
            &trimmed[..idx],
            &trimmed[idx + 1..]
        ),
        None => format!(".{trimmed}.bastion-tmp-{pid}-{seq}"),
    }
}

async fn read_text_bytes_once(
    session: &ConnectedSshSession,
    remote_path: &str,
    max_bytes: usize,
    size_hint: Option<u64>,
) -> Result<Vec<u8>> {
    if let Some(hint) = size_hint {
        if hint as usize > max_bytes {
            return Err(BastionError::InvalidInput(format!(
                "文件过大 ({} KB)，超过在线编辑上限 ({} KB)",
                hint / 1024,
                max_bytes / 1024
            )));
        }
    }

    let wire = session.get_or_open_wire_sftp().await?;
    let (handle, known_size) = if let Some(sz) = size_hint {
        let h = tokio::time::timeout(
            SFTP_OP_TIMEOUT,
            wire.open(remote_path, OPEN_READ, &WireFileAttrs::empty()),
        )
        .await
        .map_err(|_| BastionError::Sftp("打开远端文件超时".into()))?
        .map_err(|e| BastionError::Sftp(format!("打开远端文件失败: {e}")))?;
        (h, Some(sz))
    } else {
        // Pipeline `STAT` and `OPEN` concurrently in 1 single RTT!
        let stat_p = wire
            .stat_pipelined(remote_path)
            .await
            .map_err(|e| BastionError::Sftp(format!("读取文件属性失败: {e}")))?;
        let open_res = tokio::time::timeout(
            SFTP_OP_TIMEOUT,
            wire.open(remote_path, OPEN_READ, &WireFileAttrs::empty()),
        )
        .await
        .map_err(|_| BastionError::Sftp("打开远端文件超时".into()))?
        .map_err(|e| BastionError::Sftp(format!("打开远端文件失败: {e}")))?;
        let meta = tokio::time::timeout(SFTP_OP_TIMEOUT, stat_p)
            .await
            .map_err(|_| {
                wire.close_nowait(open_res.clone());
                BastionError::Sftp("读取文件属性超时".into())
            })?
            .map_err(|e| {
                wire.close_nowait(open_res.clone());
                BastionError::Sftp(format!("读取文件属性失败: {e}"))
            })?;
        if let Some(sz) = meta.size {
            if sz as usize > max_bytes {
                wire.close_nowait(open_res);
                return Err(BastionError::InvalidInput(format!(
                    "文件过大 ({} KB)，超过在线编辑上限 ({} KB)",
                    sz / 1024,
                    max_bytes / 1024
                )));
            }
        }
        (open_res, meta.size)
    };

    let max_read = wire.max_read_len();
    let mut buf: Vec<u8>;

    match known_size {
        Some(sz) if sz > 0 && sz <= u64::from(max_read) => {
            // Single-RTT read for <= 255 KiB text files (no trailing EOF read RTT, non-blocking CLOSE!).
            let target = sz as usize;
            buf = Vec::with_capacity(target);
            while buf.len() < target {
                let want = ((target - buf.len()) as u32).min(max_read);
                match tokio::time::timeout(
                    SFTP_OP_TIMEOUT,
                    wire.read(&handle, buf.len() as u64, want),
                )
                .await
                {
                    Ok(Ok(bytes)) => {
                        if bytes.is_empty() {
                            break;
                        }
                        buf.extend_from_slice(&bytes);
                    }
                    Ok(Err(e)) if e.is_eof() => break,
                    Ok(Err(e)) => {
                        wire.close_nowait(handle);
                        return Err(BastionError::Sftp(format!("读取远端文件失败: {e}")));
                    }
                    Err(_) => {
                        wire.close_nowait(handle);
                        return Err(BastionError::Sftp("读取远端文件超时".into()));
                    }
                }
            }
        }
        Some(sz) if sz > 0 => {
            // 16 x 64 KiB+ pipelined reads for large config/log files (e.g. 1.5 MiB in 1–2 RTTs!).
            let target = (sz as usize).min(max_bytes);
            let chunk_size = TEXT_READ_CHUNK_BYTES.max(max_read.min(128 * 1024));
            buf = Vec::with_capacity(target);
            let mut in_flight: VecDeque<(u64, u32, PendingWireData)> =
                VecDeque::with_capacity(TEXT_READ_PIPELINE);
            let mut retries: VecDeque<(u64, u32)> = VecDeque::new();
            let mut next_off = 0u64;
            let mut eof_hit = false;

            loop {
                while in_flight.len() < TEXT_READ_PIPELINE && !eof_hit {
                    let req = if let Some(r) = retries.pop_front() {
                        Some(r)
                    } else if next_off < sz {
                        let len = ((sz - next_off).min(u64::from(chunk_size))) as u32;
                        let off = next_off;
                        next_off += u64::from(len);
                        Some((off, len))
                    } else {
                        None
                    };
                    let Some((off, len)) = req else { break };
                    let p = wire.read_pipelined(&handle, off, len).await.map_err(|e| {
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
                        if buf.len() + bytes.len() > max_bytes {
                            wire.close_nowait(handle);
                            return Err(BastionError::InvalidInput(
                                "文件内容超出在线编辑大小限制".into(),
                            ));
                        }
                        let got = bytes.len() as u32;
                        if got < req_len && !eof_hit {
                            retries.push_front((off + u64::from(got), req_len - got));
                            while let Some((lo, ll, _)) = in_flight.pop_front() {
                                retries.push_back((lo, ll));
                            }
                        }
                        buf.extend_from_slice(&bytes);
                    }
                    Ok(Err(e)) if e.is_eof() => {
                        eof_hit = true;
                    }
                    Ok(Err(e)) => {
                        wire.close_nowait(handle);
                        return Err(BastionError::Sftp(format!("读取远端文件失败: {e}")));
                    }
                    Err(_) => {
                        wire.close_nowait(handle);
                        return Err(BastionError::Sftp("读取远端文件超时".into()));
                    }
                }
            }
        }
        _ => {
            // 0-byte or unknown-size virtual file (`/proc/...`): stream until EOF up to `max_bytes + 1`.
            buf = Vec::new();
            let mut off = 0u64;
            loop {
                match tokio::time::timeout(
                    SFTP_OP_TIMEOUT,
                    wire.read(&handle, off, TEXT_READ_CHUNK_BYTES),
                )
                .await
                {
                    Ok(Ok(bytes)) => {
                        if bytes.is_empty() {
                            break;
                        }
                        if buf.len() + bytes.len() > max_bytes {
                            wire.close_nowait(handle);
                            return Err(BastionError::InvalidInput(
                                "文件内容超出在线编辑大小限制".into(),
                            ));
                        }
                        off += bytes.len() as u64;
                        buf.extend_from_slice(&bytes);
                    }
                    Ok(Err(e)) if e.is_eof() => break,
                    Ok(Err(e)) => {
                        wire.close_nowait(handle);
                        return Err(BastionError::Sftp(format!("读取远端文件失败: {e}")));
                    }
                    Err(_) => {
                        wire.close_nowait(handle);
                        return Err(BastionError::Sftp("读取远端文件超时".into()));
                    }
                }
            }
        }
    }

    wire.close_nowait(handle);

    std::str::from_utf8(&buf)
        .map_err(|_| BastionError::InvalidInput("该文件为二进制内容，无法文本编辑".into()))?;
    Ok(buf)
}

/// Reads a UTF-8 remote text file as raw bytes (`Vec<u8>`) for zero-JSON-escaping IPC delivery,
/// using `size_hint` when known to skip `FXP_STAT` and pipelining reads in 2 RTTs total.
pub async fn read_text_bytes_with_hint(
    session: &ConnectedSshSession,
    remote_path: &str,
    max_bytes: usize,
    size_hint: Option<u64>,
) -> Result<Vec<u8>> {
    match read_text_bytes_once(session, remote_path, max_bytes, size_hint).await {
        Ok(bytes) => Ok(bytes),
        Err(err) if is_transport_reset_error(&err.to_string()) => {
            session.invalidate_sftp().await;
            read_text_bytes_once(session, remote_path, max_bytes, size_hint).await
        }
        Err(err) => Err(err),
    }
}

pub async fn read_text_file(
    session: &ConnectedSshSession,
    remote_path: &str,
    max_bytes: usize,
) -> Result<String> {
    let bytes = read_text_bytes_with_hint(session, remote_path, max_bytes, None).await?;
    String::from_utf8(bytes)
        .map_err(|_| BastionError::InvalidInput("该文件为二进制内容，无法文本编辑".into()))
}

async fn write_text_file_once(
    session: &ConnectedSshSession,
    remote_path: &str,
    content: &str,
) -> Result<()> {
    let wire = session.get_or_open_wire_sftp().await?;
    let data = content.as_bytes();

    // Inspect target via `lstat` first to preserve symlinks and `0600` secret file permissions!
    let (is_symlink, preserve_mode, can_atomic) =
        match tokio::time::timeout(SFTP_OP_TIMEOUT, wire.lstat(remote_path)).await {
            Ok(Ok(attrs)) => {
                if attrs.is_symlink() {
                    (true, None, false)
                } else {
                    let mode = attrs.permissions.map(|p| p & 0o7777).unwrap_or(0o644);
                    (false, Some(mode), wire.supports_posix_rename())
                }
            }
            Ok(Err(e)) if e.is_no_such_file() => (false, Some(0o644), wire.supports_posix_rename()),
            Ok(Err(e)) if e.is_transport() => {
                return Err(BastionError::Sftp(format!("读取远端目标状态失败: {e}")));
            }
            _ => (false, None, false),
        };

    if !is_symlink && can_atomic {
        let tmp_path = make_remote_sibling_tmp(remote_path);
        let mode = preserve_mode.unwrap_or(0o644);
        let attrs = WireFileAttrs::with_permissions(mode);

        match tokio::time::timeout(
            SFTP_OP_TIMEOUT,
            wire.open(&tmp_path, OPEN_CREATE | OPEN_EXCL | OPEN_WRITE, &attrs),
        )
        .await
        {
            Ok(Ok(tmp_handle)) => {
                match write_bytes_wire_handle(&wire, &tmp_handle, data, Some(mode)).await {
                    Ok(()) => {
                        match tokio::time::timeout(
                            SFTP_OP_TIMEOUT,
                            wire.posix_rename(&tmp_path, remote_path),
                        )
                        .await
                        {
                            Ok(Ok(())) => return Ok(()),
                            Ok(Err(e)) if e.is_transport() => {
                                return Err(BastionError::Sftp(format!(
                                    "原子替换远端文件失败: {e}"
                                )));
                            }
                            _ => {
                                let _ =
                                    tokio::time::timeout(Duration::from_secs(3), wire.remove(&tmp_path))
                                        .await;
                                // Fall back to in-place write (e.g. directory disallows rename)
                            }
                        }
                    }
                    Err(e) if e.is_transport() => {
                        wire.close_nowait(tmp_handle);
                        return Err(BastionError::Sftp(format!("写入远端临时文件失败: {e}")));
                    }
                    Err(_) => {
                        wire.close_nowait(tmp_handle);
                        let _ =
                            tokio::time::timeout(Duration::from_secs(3), wire.remove(&tmp_path))
                                .await;
                    }
                }
            }
            Ok(Err(e)) if e.is_transport() => {
                return Err(BastionError::Sftp(format!("创建远端临时文件失败: {e}")));
            }
            _ => {
                // e.g. `PermissionDenied` creating sibling file in `0755` root-owned dir while
                // user owns target file -> fall back seamlessly to in-place write!
            }
        }
    }

    write_bytes_wire_inplace(&wire, remote_path, data, preserve_mode).await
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

pub(crate) fn is_cancelled(cancel: Option<&watch::Receiver<bool>>) -> bool {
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

/// Striped 1–4 channel `pwrite` upload engine over multiplexed `SftpWireSession` handles:
/// - `channels[0]` opens `OPEN_CREATE | OPEN_TRUNCATE | OPEN_WRITE` first.
/// - `channels[1..K]` open `OPEN_WRITE` (without `OPEN_TRUNCATE`) on disjoint byte ranges.
/// - Each stripe streams from an independent `1 MiB` buffered reader directly into zero-copy
///   pre-framed `SSH_FXP_WRITE` buffers (`0` intermediate copies, `0` 29-byte runt packets),
///   awaiting all write ACKs + `CLOSE` ACK on every handle.
pub(crate) async fn upload_single_striped_on_channels<P>(
    channels: &[Arc<SftpWireSession>],
    local_path: &Path,
    remote_path: &str,
    total_bytes: u64,
    mode: Option<u32>,
    mut cancel: Option<&mut watch::Receiver<bool>>,
    mut on_acked: P,
) -> Result<u64>
where
    P: FnMut(u64),
{
    let attrs = match mode {
        Some(m) => WireFileAttrs::with_permissions(m),
        None => WireFileAttrs::empty(),
    };
    let h0 = tokio::time::timeout(
        SFTP_OP_TIMEOUT,
        channels[0].open(remote_path, OPEN_CREATE | OPEN_TRUNCATE | OPEN_WRITE, &attrs),
    )
    .await
    .map_err(|_| BastionError::Sftp("创建远端文件超时".into()))?
    .map_err(|e| BastionError::Sftp(format!("创建远端文件失败: {e}")))?;

    if total_bytes == 0 {
        tokio::time::timeout(SFTP_CLOSE_TIMEOUT, channels[0].close(&h0))
            .await
            .map_err(|_| BastionError::Sftp("关闭远端文件超时".into()))?
            .map_err(|e| BastionError::Sftp(format!("关闭远端文件失败: {e}")))?;
        return Ok(0);
    }

    let desired_stripes = if total_bytes >= BULK_UPLOAD_STRIPE_THRESHOLD {
        ((total_bytes / (2 * 1024 * 1024)) as usize).clamp(2, channels.len().max(1))
    } else {
        1
    }
    .min(channels.len());

    let mut stripe_handles: Vec<(Arc<SftpWireSession>, Bytes)> = Vec::with_capacity(desired_stripes);
    stripe_handles.push((Arc::clone(&channels[0]), h0));

    if desired_stripes > 1 {
        let mut extra_ok = true;
        let mut opened_extra = Vec::with_capacity(desired_stripes - 1);
        let mut open_set = JoinSet::new();
        for (idx, ch) in channels.iter().enumerate().take(desired_stripes).skip(1) {
            let ch_c = Arc::clone(ch);
            let rp = remote_path.to_string();
            open_set.spawn(async move {
                let res = tokio::time::timeout(
                    SFTP_OP_TIMEOUT,
                    ch_c.open(&rp, OPEN_WRITE, &WireFileAttrs::empty()),
                )
                .await;
                (idx, ch_c, res)
            });
        }
        let mut ordered_extra: Vec<(usize, Arc<SftpWireSession>, Bytes)> = Vec::new();
        while let Some(joined) = open_set.join_next().await {
            match joined {
                Ok((idx, ch_c, Ok(Ok(h)))) => ordered_extra.push((idx, ch_c, h)),
                Ok((_, ch_c, Ok(Err(_)))) | Ok((_, ch_c, Err(_))) => {
                    let _ = ch_c;
                    extra_ok = false;
                }
                Err(_) => extra_ok = false,
            }
        }
        if extra_ok && ordered_extra.len() == desired_stripes - 1 {
            ordered_extra.sort_by_key(|(idx, _, _)| *idx);
            for (_, ch_c, h) in ordered_extra {
                opened_extra.push((ch_c, h));
            }
            stripe_handles.extend(opened_extra);
        } else {
            // Server refused concurrent write handles: close partial extras and use 1-channel pipeline.
            for (_, ch_c, h) in ordered_extra {
                ch_c.close_nowait(h);
            }
        }
    }

    let num_stripes = stripe_handles.len();
    let per_stripe_depth = if num_stripes > 1 {
        STRIPE_CHANNEL_WRITE_PIPELINE
    } else {
        SINGLE_CHANNEL_WRITE_PIPELINE
    };
    let raw_slice = total_bytes.div_ceil(num_stripes as u64);
    // Align stripe boundaries to 32 KiB blocks for clean filesystem page alignment
    let stripe_span = ((raw_slice + 32_767) & !32_767).max(32_768);

    let acked_bytes = Arc::new(AtomicU64::new(0));
    let cancel_readers = Arc::new(AtomicBool::new(false));
    let mut workers = JoinSet::new();

    for (i, (wire_ch, handle)) in stripe_handles.into_iter().enumerate() {
        let start = (i as u64).saturating_mul(stripe_span).min(total_bytes);
        let end = if i + 1 == num_stripes {
            total_bytes
        } else {
            ((i as u64 + 1).saturating_mul(stripe_span)).min(total_bytes)
        };
        if start >= end {
            workers.spawn(async move {
                tokio::time::timeout(SFTP_CLOSE_TIMEOUT, wire_ch.close(&handle))
                    .await
                    .map_err(|_| BastionError::Sftp("关闭远端文件超时".into()))?
                    .map_err(|e| BastionError::Sftp(format!("关闭远端文件失败: {e}")))
            });
            continue;
        }

        let lp = local_path.to_path_buf();
        let acked_c = Arc::clone(&acked_bytes);
        let cancel_r = Arc::clone(&cancel_readers);

        workers.spawn(async move {
            let (pkt_tx, mut pkt_rx) =
                mpsc::channel::<Result<(u32, u64, Bytes)>>(per_stripe_depth.min(16));
            let wire_for_reader = Arc::clone(&wire_ch);
            let handle_for_reader = handle.clone();

            let reader_task = tokio::task::spawn_blocking(move || {
                let mut f = match std::fs::File::open(&lp) {
                    Ok(f) => f,
                    Err(e) => {
                        let _ = pkt_tx.blocking_send(Err(BastionError::Io(e)));
                        return;
                    }
                };
                if start > 0 {
                    if let Err(e) = f.seek(SeekFrom::Start(start)) {
                        let _ = pkt_tx.blocking_send(Err(BastionError::Io(e)));
                        return;
                    }
                }
                let mut reader = BufReader::with_capacity(DISK_IO_BUF_BYTES, f);
                let mut cur_off = start;
                while cur_off < end && !cancel_r.load(Ordering::Acquire) {
                    let rem = (end - cur_off) as usize;
                    let want = wire_for_reader.write_chunk_len(rem, handle_for_reader.len());
                    let req_id = wire_for_reader.alloc_id();
                    let (mut pkt_buf, hdr_len) = wire_for_reader.prepare_write_buffer(
                        req_id,
                        &handle_for_reader,
                        cur_off,
                        want,
                    );
                    let mut filled = 0usize;
                    while filled < want {
                        match reader.read(&mut pkt_buf[hdr_len + filled..hdr_len + want]) {
                            Ok(0) => break,
                            Ok(n) => filled += n,
                            Err(e) => {
                                let _ = pkt_tx.blocking_send(Err(BastionError::Io(e)));
                                return;
                            }
                        }
                    }
                    if filled == 0 {
                        break;
                    }
                    if filled < want {
                        // File shrank mid-read: patch `body_len` and `data_len` in place
                        let actual_total = hdr_len + filled;
                        pkt_buf.truncate(actual_total);
                        let body_len = (actual_total - 4) as u32;
                        pkt_buf[0..4].copy_from_slice(&body_len.to_be_bytes());
                        let dlen_pos = hdr_len - 4;
                        pkt_buf[dlen_pos..hdr_len]
                            .copy_from_slice(&(filled as u32).to_be_bytes());
                    }
                    if pkt_tx
                        .blocking_send(Ok((req_id, filled as u64, pkt_buf.freeze())))
                        .is_err()
                    {
                        return;
                    }
                    cur_off += filled as u64;
                }
            });

            let mut in_flight: VecDeque<(u64, PendingWireStatus)> =
                VecDeque::with_capacity(per_stripe_depth);
            let mut reader_done = false;

            loop {
                while !reader_done && in_flight.len() < per_stripe_depth {
                    if in_flight.is_empty() {
                        match pkt_rx.recv().await {
                            Some(Ok((id, clen, pkt))) => {
                                let pending =
                                    wire_ch.send_prepared_write(id, pkt).await.map_err(|e| {
                                        wire_ch.close_nowait(handle.clone());
                                        BastionError::Sftp(format!("上传数据失败: {e}"))
                                    })?;
                                in_flight.push_back((clen, pending));
                            }
                            Some(Err(err)) => {
                                wire_ch.close_nowait(handle);
                                return Err(err);
                            }
                            None => {
                                reader_done = true;
                                break;
                            }
                        }
                    } else {
                        match pkt_rx.try_recv() {
                            Ok(Ok((id, clen, pkt))) => {
                                let pending =
                                    wire_ch.send_prepared_write(id, pkt).await.map_err(|e| {
                                        wire_ch.close_nowait(handle.clone());
                                        BastionError::Sftp(format!("上传数据失败: {e}"))
                                    })?;
                                in_flight.push_back((clen, pending));
                            }
                            Ok(Err(err)) => {
                                wire_ch.close_nowait(handle);
                                return Err(err);
                            }
                            Err(mpsc::error::TryRecvError::Empty) => break,
                            Err(mpsc::error::TryRecvError::Disconnected) => {
                                reader_done = true;
                                break;
                            }
                        }
                    }
                }

                let Some((chunk_len, pending)) = in_flight.pop_front() else {
                    if reader_done {
                        break;
                    }
                    continue;
                };

                match tokio::time::timeout(SFTP_OP_TIMEOUT, pending).await {
                    Ok(Ok(())) => {
                        acked_c.fetch_add(chunk_len, Ordering::Relaxed);
                    }
                    Ok(Err(e)) => {
                        wire_ch.close_nowait(handle);
                        return Err(BastionError::Sftp(format!("上传数据失败: {e}")));
                    }
                    Err(_) => {
                        wire_ch.close_nowait(handle);
                        return Err(BastionError::Sftp("上传数据超时".into()));
                    }
                }
            }

            let _ = reader_task.await;
            tokio::time::timeout(SFTP_CLOSE_TIMEOUT, wire_ch.close(&handle))
                .await
                .map_err(|_| BastionError::Sftp("完成上传超时".into()))?
                .map_err(|e| BastionError::Sftp(format!("完成上传失败: {e}")))
        });
    }

    let mut tick = tokio::time::interval(PROGRESS_THROTTLE);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        if workers.is_empty() {
            break;
        }
        if let Some(ref mut crx) = cancel {
            tokio::select! {
                biased;
                changed = crx.changed() => {
                    if changed.is_err() || *crx.borrow() {
                        cancel_readers.store(true, Ordering::Release);
                        workers.abort_all();
                        return Err(BastionError::Sftp("上传已取消".into()));
                    }
                }
                _ = tick.tick() => {
                    on_acked(acked_bytes.load(Ordering::Relaxed));
                }
                joined = workers.join_next() => {
                    match joined {
                        Some(Ok(Ok(()))) => {}
                        Some(Ok(Err(err))) => {
                            cancel_readers.store(true, Ordering::Release);
                            workers.abort_all();
                            return Err(err);
                        }
                        Some(Err(join_err)) => {
                            cancel_readers.store(true, Ordering::Release);
                            workers.abort_all();
                            return Err(BastionError::Sftp(format!("上传工作协程异常: {join_err}")));
                        }
                        None => break,
                    }
                }
            }
        } else {
            tokio::select! {
                _ = tick.tick() => {
                    on_acked(acked_bytes.load(Ordering::Relaxed));
                }
                joined = workers.join_next() => {
                    match joined {
                        Some(Ok(Ok(()))) => {}
                        Some(Ok(Err(err))) => {
                            cancel_readers.store(true, Ordering::Release);
                            workers.abort_all();
                            return Err(err);
                        }
                        Some(Err(join_err)) => {
                            cancel_readers.store(true, Ordering::Release);
                            workers.abort_all();
                            return Err(BastionError::Sftp(format!("上传工作协程异常: {join_err}")));
                        }
                        None => break,
                    }
                }
            }
        }
    }

    Ok(acked_bytes.load(Ordering::Relaxed))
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

#[allow(clippy::too_many_arguments)]
async fn upload_single_file_once<F>(
    sess: &ConnectedSshSession,
    local_path: &Path,
    remote_path: &str,
    total_bytes: u64,
    transfer_id: &str,
    file_name: &str,
    cancel_rx: Option<&mut watch::Receiver<bool>>,
    progress_cb: &mut F,
    last_rep: &mut u64,
) -> Result<u64>
where
    F: FnMut(SftpTransferProgress),
{
    if total_bytes >= BULK_UPLOAD_STRIPE_THRESHOLD {
        let bulk_lease = sess.acquire_bulk_session().await;
        let channels = bulk_lease
            .session()
            .get_bulk_wire_channels(4, !bulk_lease.is_isolated())
            .await?;
        upload_single_striped_on_channels(
            &channels,
            local_path,
            remote_path,
            total_bytes,
            None,
            cancel_rx,
            |acked| {
                if acked > *last_rep {
                    *last_rep = acked;
                    progress_cb(SftpTransferProgress {
                        transfer_id: transfer_id.to_string(),
                        direction: "upload".into(),
                        file_name: file_name.to_string(),
                        transferred_bytes: acked,
                        total_bytes,
                        done: false,
                        session_id: None,
                    });
                }
            },
        )
        .await
    } else {
        let wire = sess.get_or_open_wire_sftp().await?;
        upload_single_striped_on_channels(
            &[wire],
            local_path,
            remote_path,
            total_bytes,
            None,
            cancel_rx,
            |acked| {
                if acked > *last_rep {
                    *last_rep = acked;
                    progress_cb(SftpTransferProgress {
                        transfer_id: transfer_id.to_string(),
                        direction: "upload".into(),
                        file_name: file_name.to_string(),
                        transferred_bytes: acked,
                        total_bytes,
                        done: false,
                        session_id: None,
                    });
                }
            },
        )
        .await
    }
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

    let meta = tokio::fs::metadata(local_path).await?;
    if meta.is_dir() {
        let item = SftpBatchItem {
            local_path: local_path.to_path_buf(),
            remote_path: remote_path.to_string(),
        };
        let res = transfer_batch_cancellable(
            session,
            SftpBatchDirection::Upload,
            &[item],
            transfer_id,
            cancel,
            on_progress,
        )
        .await?;
        return Ok(res.bytes_transferred);
    }

    let total_bytes = meta.len();
    let file_name = local_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file")
        .to_string();

    let mut last_reported = 0u64;
    let acked = match upload_single_file_once(
        session,
        local_path,
        remote_path,
        total_bytes,
        &transfer_id,
        &file_name,
        cancel.as_mut(),
        &mut on_progress,
        &mut last_reported,
    )
    .await
    {
        Ok(n) => n,
        Err(err) if is_transport_reset_error(&err.to_string()) && !is_cancelled(cancel.as_ref()) => {
            session.invalidate_sftp().await;
            upload_single_file_once(
                session,
                local_path,
                remote_path,
                total_bytes,
                &transfer_id,
                &file_name,
                cancel.as_mut(),
                &mut on_progress,
                &mut last_reported,
            )
            .await?
        }
        Err(err) => return Err(err),
    };

    on_progress(SftpTransferProgress {
        transfer_id,
        direction: "upload".into(),
        file_name,
        transferred_bytes: acked,
        total_bytes,
        done: true,
        session_id: None,
    });
    Ok(acked)
}

pub(crate) struct PartFileGuard {
    pub(crate) path: PathBuf,
    pub(crate) active: bool,
}

impl Drop for PartFileGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

pub(crate) fn make_part_path(local_path: &Path) -> Result<PathBuf> {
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

async fn open_wire_for_read_pipelined(
    wire: &SftpWireSession,
    remote_path: &str,
) -> Result<(Bytes, WireFileAttrs)> {
    // Pipeline `STAT` and `OPEN` concurrently in 1 single RTT!
    let stat_p = wire
        .stat_pipelined(remote_path)
        .await
        .map_err(|e| BastionError::Sftp(format!("读取远端文件属性失败: {e}")))?;
    let open_res = tokio::time::timeout(
        SFTP_OP_TIMEOUT,
        wire.open(remote_path, OPEN_READ, &WireFileAttrs::empty()),
    )
    .await
    .map_err(|_| BastionError::Sftp("打开远端文件超时".into()))?;

    let meta = tokio::time::timeout(SFTP_OP_TIMEOUT, stat_p)
        .await
        .map_err(|_| {
            if let Ok(ref h) = open_res {
                wire.close_nowait(h.clone());
            }
            BastionError::Sftp("读取远端文件属性超时".into())
        })?
        .map_err(|e| {
            if let Ok(ref h) = open_res {
                wire.close_nowait(h.clone());
            }
            BastionError::Sftp(format!("读取远端文件属性失败: {e}"))
        })?;

    if meta.is_dir() {
        if let Ok(h) = open_res {
            wire.close_nowait(h);
        }
        return Ok((Bytes::new(), meta));
    }

    let handle = open_res.map_err(|e| BastionError::Sftp(format!("打开远端文件失败: {e}")))?;
    Ok((handle, meta))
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

    let control_wire = session.get_or_open_wire_sftp().await?;
    let (init_handle, meta) = match open_wire_for_read_pipelined(&control_wire, remote_path).await {
        Ok(pair) => pair,
        Err(err) if is_transport_reset_error(&err.to_string()) => {
            session.invalidate_sftp().await;
            let w = session.get_or_open_wire_sftp().await?;
            open_wire_for_read_pipelined(&w, remote_path).await?
        }
        Err(err) => return Err(err),
    };

    if meta.is_dir() {
        let item = SftpBatchItem {
            local_path: local_path.to_path_buf(),
            remote_path: remote_path.to_string(),
        };
        let res = transfer_batch_cancellable(
            session,
            SftpBatchDirection::Download,
            &[item],
            transfer_id,
            cancel,
            on_progress,
        )
        .await?;
        return Ok(res.bytes_transferred);
    }

    let mut known_size = meta.size;
    let total_bytes = known_size.unwrap_or(0);

    // For bulk downloads >= 16 MiB, isolate data stream onto the lazy 30s-TTL secondary bulk
    // session so the primary session's SSH channel buffer & interactive PTY never stall!
    let mut _bulk_lease = None;
    let (active_wire, handle) = if total_bytes >= BULK_DOWNLOAD_ISOLATE_THRESHOLD {
        let lease = session.acquire_bulk_session().await;
        if lease.is_isolated() {
            if let Ok(bulk_w) = lease.session().get_or_open_wire_sftp().await {
                if let Ok(Ok(bh)) = tokio::time::timeout(
                    SFTP_OP_TIMEOUT,
                    bulk_w.open(remote_path, OPEN_READ, &WireFileAttrs::empty()),
                )
                .await
                {
                    control_wire.close_nowait(init_handle);
                    _bulk_lease = Some(lease);
                    (bulk_w, bh)
                } else {
                    (session.get_or_open_wire_sftp().await?, init_handle)
                }
            } else {
                (session.get_or_open_wire_sftp().await?, init_handle)
            }
        } else {
            (session.get_or_open_wire_sftp().await?, init_handle)
        }
    } else {
        (session.get_or_open_wire_sftp().await?, init_handle)
    };

    // Spawn dedicated 1 MiB buffered disk writer completely decoupled from the SSH channel receive loop!
    let part_path = make_part_path(local_path)?;
    let part_file = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&part_path)
    {
        Ok(f) => f,
        Err(e) => {
            active_wire.close_nowait(handle);
            return Err(BastionError::Io(e));
        }
    };
    let (disk_tx, mut disk_rx) = mpsc::channel::<Bytes>(32);
    let part_for_writer = part_path.clone();
    let final_local = local_path.to_path_buf();
    let commit_flag = Arc::new(AtomicBool::new(false));
    let commit_for_writer = Arc::clone(&commit_flag);

    let disk_writer = tokio::task::spawn_blocking(move || -> Result<()> {
        let mut part_guard = PartFileGuard {
            path: part_for_writer.clone(),
            active: true,
        };
        let mut bw = BufWriter::with_capacity(DISK_IO_BUF_BYTES, part_file);
        while let Some(chunk) = disk_rx.blocking_recv() {
            bw.write_all(&chunk).map_err(BastionError::Io)?;
        }
        if !commit_for_writer.load(Ordering::Acquire) {
            return Ok(());
        }
        let inner = bw
            .into_inner()
            .map_err(|e| BastionError::Io(e.into_error()))?;
        inner.sync_data().map_err(BastionError::Io)?;
        drop(inner);
        std::fs::rename(&part_for_writer, &final_local).map_err(BastionError::Io)?;
        part_guard.active = false;
        Ok(())
    });

    let max_read = active_wire.max_read_len();
    let mut pending_retries: VecDeque<(u64, u32)> = VecDeque::new();
    let mut in_flight: VecDeque<(u64, u32, PendingWireData)> =
        VecDeque::with_capacity(DOWNLOAD_READ_PIPELINE);
    let mut reorder: BTreeMap<u64, Bytes> = BTreeMap::new();
    let mut next_offset = 0u64;
    let mut write_cursor = 0u64;
    let mut eof_offset: Option<u64> = None;
    let mut last_emit: Option<Instant> = None;

    loop {
        if is_cancelled(cancel.as_ref()) {
            active_wire.close_nowait(handle);
            drop(disk_tx);
            let _ = disk_writer.await;
            return Err(BastionError::Sftp("下载已取消".into()));
        }

        while in_flight.len() < DOWNLOAD_READ_PIPELINE {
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
                        let len = (sz - next_offset).min(u64::from(max_read)) as u32;
                        let off = next_offset;
                        next_offset += u64::from(len);
                        break Some((off, len));
                    }
                    Some(_) => {
                        // 0-byte regular file: 0 extra probe RTT! (Only unknown-size `None` probes.)
                        break None;
                    }
                    None => {
                        let off = next_offset;
                        let len = max_read;
                        next_offset += u64::from(len);
                        break Some((off, len));
                    }
                }
            };

            let Some((off, len)) = next_req else {
                break;
            };
            let pending = match active_wire.read_pipelined(&handle, off, len).await {
                Ok(p) => p,
                Err(e) => {
                    active_wire.close_nowait(handle);
                    drop(disk_tx);
                    let _ = disk_writer.await;
                    return Err(BastionError::Sftp(format!("下载数据失败: {e}")));
                }
            };
            in_flight.push_back((off, len, pending));
        }

        let Some((off, req_len, pending)) = in_flight.pop_front() else {
            break;
        };

        match await_with_cancel_and_timeout(pending, SFTP_OP_TIMEOUT, cancel.as_mut()).await {
            AwaitOutcome::Cancelled => {
                active_wire.close_nowait(handle);
                drop(disk_tx);
                let _ = disk_writer.await;
                return Err(BastionError::Sftp("下载已取消".into()));
            }
            AwaitOutcome::TimedOut => {
                active_wire.close_nowait(handle);
                drop(disk_tx);
                let _ = disk_writer.await;
                return Err(BastionError::Sftp("下载数据超时".into()));
            }
            AwaitOutcome::Ready(Ok(bytes)) => {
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
                        pending_retries.push_front((tail_off, tail_len));
                    }
                }
                reorder.insert(off, bytes);
                while let Some(chunk) = reorder.remove(&write_cursor) {
                    let clen = chunk.len() as u64;
                    if disk_tx.send(chunk).await.is_err() {
                        active_wire.close_nowait(handle);
                        drop(disk_tx);
                        return match disk_writer.await {
                            Ok(Err(io_err)) => Err(io_err),
                            _ => Err(BastionError::Sftp("本地磁盘写入管道关闭".into())),
                        };
                    }
                    write_cursor += clen;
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
                        session_id: None,
                    });
                }
            }
            AwaitOutcome::Ready(Err(e)) if e.is_eof() => {
                eof_offset = Some(eof_offset.map_or(off, |cur| cur.min(off)));
            }
            AwaitOutcome::Ready(Err(e)) => {
                active_wire.close_nowait(handle);
                drop(disk_tx);
                let _ = disk_writer.await;
                if e.is_transport() {
                    session.invalidate_sftp().await;
                }
                return Err(BastionError::Sftp(format!("下载数据失败: {e}")));
            }
        }
    }

    // Fire `SSH_FXP_CLOSE` immediately without blocking a WAN RTT on read-only handle!
    active_wire.close_nowait(handle);

    while let Some(chunk) = reorder.remove(&write_cursor) {
        if eof_offset.is_some_and(|eof| write_cursor >= eof) {
            break;
        }
        let clen = chunk.len() as u64;
        disk_tx
            .send(chunk)
            .await
            .map_err(|_| BastionError::Sftp("本地磁盘写入失败".into()))?;
        write_cursor += clen;
    }

    commit_flag.store(true, Ordering::Release);
    drop(disk_tx);
    disk_writer
        .await
        .map_err(|e| BastionError::Sftp(format!("本地文件落盘异常: {e}")))??;

    on_progress(SftpTransferProgress {
        transfer_id,
        direction: "download".into(),
        file_name,
        transferred_bytes: write_cursor,
        total_bytes: total_bytes.max(write_cursor),
        done: true,
        session_id: None,
    });
    Ok(write_cursor)
}

async fn mkdir_once(session: &ConnectedSshSession, remote_path: &str) -> Result<()> {
    let wire = session.get_or_open_wire_sftp().await?;
    tokio::time::timeout(
        SFTP_OP_TIMEOUT,
        wire.mkdir(remote_path, &WireFileAttrs::empty()),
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
    let wire = session.get_or_open_wire_sftp().await?;
    tokio::time::timeout(SFTP_OP_TIMEOUT, wire.rename(old_path, new_path))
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
    let wire = session.get_or_open_wire_sftp().await?;
    if is_dir {
        tokio::time::timeout(SFTP_OP_TIMEOUT, wire.rmdir(remote_path))
            .await
            .map_err(|_| BastionError::Sftp("删除目录超时".into()))?
            .map_err(|e| BastionError::Sftp(format!("删除目录失败（需为空目录）: {e}")))?;
    } else {
        tokio::time::timeout(SFTP_OP_TIMEOUT, wire.remove(remote_path))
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
    let wire = session.get_or_open_wire_sftp().await?;
    let attrs = WireFileAttrs::with_permissions(mode);
    tokio::time::timeout(SFTP_OP_TIMEOUT, wire.setstat(remote_path, &attrs))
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
        assert!(is_canonical_posix_path("/data/hdd16t/ready_pdfs"));
        assert!(is_canonical_posix_path("/"));
        assert!(!is_canonical_posix_path("/data/../etc"));
        assert!(!is_canonical_posix_path("/data/./a"));
        assert!(!is_posix_remote_path(""));
        assert!(!is_posix_remote_path("relative/path"));
        assert!(!is_posix_remote_path("C:\\Users\\admin"));
        assert!(!is_posix_remote_path("/C:/Users/admin"));
        assert!(!is_posix_remote_path("/data/foo\\bar"));
        assert!(!is_posix_remote_path("/data/foo\nbar"));
    }

    #[test]
    fn timeout_does_not_trigger_transport_reset_session_destruction() {
        assert!(!is_transport_reset_error("上传数据超时"));
        assert!(!is_transport_reset_error("SFTP request timed out"));
        assert!(!is_transport_reset_error("operation timeout after 20s"));
        assert!(is_transport_reset_error("SFTP channel closed"));
        assert!(is_transport_reset_error("broken pipe"));
        assert!(is_transport_reset_error("unexpected eof"));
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
        for cmd in [
            build_remote_search_command(evil_cwd, evil_query, 303),
            build_remote_search_v2_command(evil_cwd, evil_query, 300),
        ] {
            assert!(!cmd.contains("calc.exe"));
            assert!(!cmd.contains("PWNED"));
            assert!(!cmd.contains("whoami"));
            assert!(!cmd.contains("%PATH%"));
            assert!(!cmd.contains("$(id)"));

            let cwd_b64 = base64::engine::general_purpose::STANDARD.encode(evil_cwd.as_bytes());
            let query_b64 =
                base64::engine::general_purpose::STANDARD.encode(evil_query.as_bytes());
            assert!(cmd.ends_with(&format!(" _ {cwd_b64} {query_b64}")));
            assert!(cmd.contains("head -n 303"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn build_remote_search_v1_and_v2_execute_safely_in_posix_sh_with_metacharacters() {
        let base = std::env::temp_dir().join(format!("bastion-sftp-cmd-{}", uuid::Uuid::new_v4()));
        let dir = base.join("dir with 'quote' & spaces");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("-flag'&|test.pdf"), b"ok-five").unwrap();
        std::fs::write(dir.join("other.txt"), b"no").unwrap();

        let pwn_marker = base.join("pwned");
        let query = "-flag'&|test";

        // Test V1
        let cmd = build_remote_search_command(dir.to_str().unwrap(), query, 10);
        let out = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(&cmd)
            .output()
            .unwrap();
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        let (names, truncated) = parse_remote_search_output(&stdout, 10).unwrap();
        assert_eq!(names, vec!["-flag'&|test.pdf"]);
        assert!(!truncated);

        // Test V2 inline metadata
        let cmd_v2 = build_remote_search_v2_command(dir.to_str().unwrap(), query, 10);
        let out_v2 = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(&cmd_v2)
            .output()
            .unwrap();
        assert!(out_v2.status.success());
        let stdout_v2 = String::from_utf8_lossy(&out_v2.stdout);
        if let Some((entries, trunc_v2)) =
            parse_remote_search_v2_output(dir.to_str().unwrap(), &stdout_v2, 10)
        {
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].name, "-flag'&|test.pdf");
            assert_eq!(entries[0].size, 7);
            assert!(!trunc_v2);
        }

        // Explicit command-injection query MUST NOT create `pwn_marker`
        let inject_q = format!("x' && touch {} && echo '", pwn_marker.display());
        let inject_cmd = build_remote_search_v2_command(dir.to_str().unwrap(), &inject_q, 10);
        let _ = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(&inject_cmd)
            .output()
            .unwrap();
        assert!(!pwn_marker.exists());

        let _ = std::fs::remove_dir_all(&base);
    }
}
