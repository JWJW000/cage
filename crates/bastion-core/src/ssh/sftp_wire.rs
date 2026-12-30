//! Native zero-copy SFTP v3 (`draft-ietf-secsh-filexfer-02`) + `@openssh.com` client wire codec.
//!
//! Drives `russh::Channel::split() -> (ChannelReadHalf, ChannelWriteHalf)` directly via
//! `ChannelWriteHalf::data_bytes(Bytes)` and `ChannelReadHalf::wait()`, eliminating:
//! - `ChannelStream` / `ChannelTx` per-write `Box::pin` futures & `Bytes::copy_from_slice`
//! - `russh-sftp` 0-capacity `BytesMut` reallocations, `.copy_to_bytes().to_vec()` duplicate copies,
//!   `DashMap`, double `oneshot`s, per-packet `Box::pin` timers, and unused `longname` allocations
//! - 29-byte runt SSH frames caused by unaligned 32 KiB `SSH_FXP_WRITE` packets
//! - Sequential blocking on `limits@openssh.com` (pipelined deterministically ahead of first op)

use super::client::BastionClientHandler;
use crate::{BastionError, Result};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use russh::client::Handle;
use russh::{ChannelMsg, ChannelReadHalf, ChannelWriteHalf};
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

const SFTP_PROTOCOL_VERSION: u32 = 3;
const MAX_INBOUND_FRAME_BYTES: usize = 1024 * 1024;
const DEFAULT_MAX_READ_LEN: u32 = 64 * 1024;
const DEFAULT_MAX_WRITE_LEN: u32 = 32 * 1024;
const OPENSSH_MAX_RW_CAP: u32 = 261_120;
const OUTBOUND_QUEUE_CAP: usize = 512;
const RUNT_AVOID_MIN_TAIL: usize = 512;

const SSH_FXP_INIT: u8 = 1;
const SSH_FXP_VERSION: u8 = 2;
const SSH_FXP_OPEN: u8 = 3;
const SSH_FXP_CLOSE: u8 = 4;
const SSH_FXP_READ: u8 = 5;
const SSH_FXP_WRITE: u8 = 6;
const SSH_FXP_LSTAT: u8 = 7;
const SSH_FXP_FSTAT: u8 = 8;
const SSH_FXP_SETSTAT: u8 = 9;
const SSH_FXP_FSETSTAT: u8 = 10;
const SSH_FXP_OPENDIR: u8 = 11;
const SSH_FXP_READDIR: u8 = 12;
const SSH_FXP_REMOVE: u8 = 13;
const SSH_FXP_MKDIR: u8 = 14;
const SSH_FXP_RMDIR: u8 = 15;
const SSH_FXP_REALPATH: u8 = 16;
const SSH_FXP_STAT: u8 = 17;
const SSH_FXP_RENAME: u8 = 18;
const SSH_FXP_READLINK: u8 = 19;
const SSH_FXP_SYMLINK: u8 = 20;

const SSH_FXP_STATUS: u8 = 101;
const SSH_FXP_HANDLE: u8 = 102;
const SSH_FXP_DATA: u8 = 103;
const SSH_FXP_NAME: u8 = 104;
const SSH_FXP_ATTRS: u8 = 105;

const SSH_FXP_EXTENDED: u8 = 200;
const SSH_FXP_EXTENDED_REPLY: u8 = 201;

pub const OPEN_READ: u32 = 0x0000_0001;
pub const OPEN_WRITE: u32 = 0x0000_0002;
pub const OPEN_APPEND: u32 = 0x0000_0004;
pub const OPEN_CREATE: u32 = 0x0000_0008;
pub const OPEN_TRUNCATE: u32 = 0x0000_0010;
pub const OPEN_EXCL: u32 = 0x0000_0020;

pub const STATUS_OK: u32 = 0;
pub const STATUS_EOF: u32 = 1;
pub const STATUS_NO_SUCH_FILE: u32 = 2;
pub const STATUS_PERMISSION_DENIED: u32 = 3;
pub const STATUS_FAILURE: u32 = 4;

const ATTR_SIZE: u32 = 0x0000_0001;
const ATTR_UIDGID: u32 = 0x0000_0002;
const ATTR_PERMISSIONS: u32 = 0x0000_0004;
const ATTR_ACMODTIME: u32 = 0x0000_0008;
const ATTR_EXTENDED: u32 = 0x8000_0000;

const FILE_TYPE_MASK: u32 = 0o170000;
const FILE_TYPE_DIR: u32 = 0o040000;
const FILE_TYPE_REG: u32 = 0o100000;
const FILE_TYPE_LNK: u32 = 0o120000;

const EXT_LIMITS: &str = "limits@openssh.com";
const EXT_POSIX_RENAME: &str = "posix-rename@openssh.com";
const EXT_FSYNC: &str = "fsync@openssh.com";
const EXT_STATVFS: &str = "statvfs@openssh.com";
const EXT_EXPAND_PATH: &str = "expand-path@openssh.com";

#[derive(Debug, Clone)]
pub enum WireSftpError {
    Status { code: u32, message: String },
    Transport(String),
    Protocol(String),
    TimedOut,
}

impl std::fmt::Display for WireSftpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Status { code, message } => {
                if message.is_empty() {
                    write!(f, "SFTP status code {code}")
                } else {
                    write!(f, "{message} (code {code})")
                }
            }
            Self::Transport(msg) => write!(f, "{msg}"),
            Self::Protocol(msg) => write!(f, "{msg}"),
            Self::TimedOut => write!(f, "SFTP request timed out"),
        }
    }
}

impl std::error::Error for WireSftpError {}

impl WireSftpError {
    pub fn is_eof(&self) -> bool {
        matches!(self, Self::Status { code: STATUS_EOF, .. })
    }

    pub fn is_no_such_file(&self) -> bool {
        matches!(
            self,
            Self::Status {
                code: STATUS_NO_SUCH_FILE,
                ..
            }
        )
    }

    pub fn is_permission_denied(&self) -> bool {
        matches!(
            self,
            Self::Status {
                code: STATUS_PERMISSION_DENIED,
                ..
            }
        )
    }

    pub fn is_transport(&self) -> bool {
        matches!(self, Self::Transport(_))
    }
}

#[derive(Debug, Clone, Default)]
pub struct WireFileAttrs {
    pub size: Option<u64>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub permissions: Option<u32>,
    pub atime: Option<u32>,
    pub mtime: Option<u32>,
}

impl WireFileAttrs {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn with_permissions(mode: u32) -> Self {
        Self {
            permissions: Some(mode & 0o7777),
            ..Self::default()
        }
    }

    pub fn is_dir(&self) -> bool {
        self.permissions
            .is_some_and(|p| (p & FILE_TYPE_MASK) == FILE_TYPE_DIR)
    }

    pub fn is_regular(&self) -> bool {
        self.permissions
            .is_some_and(|p| (p & FILE_TYPE_MASK) == FILE_TYPE_REG)
    }

    pub fn is_symlink(&self) -> bool {
        self.permissions
            .is_some_and(|p| (p & FILE_TYPE_MASK) == FILE_TYPE_LNK)
    }

    fn encoded_len(&self) -> usize {
        let mut n = 4; // flags
        if self.size.is_some() {
            n += 8;
        }
        if self.uid.is_some() || self.gid.is_some() {
            n += 8;
        }
        if self.permissions.is_some() {
            n += 4;
        }
        if self.atime.is_some() || self.mtime.is_some() {
            n += 8;
        }
        n
    }

    fn encode(&self, out: &mut BytesMut) {
        let mut flags = 0u32;
        if self.size.is_some() {
            flags |= ATTR_SIZE;
        }
        if self.uid.is_some() || self.gid.is_some() {
            flags |= ATTR_UIDGID;
        }
        if self.permissions.is_some() {
            flags |= ATTR_PERMISSIONS;
        }
        if self.atime.is_some() || self.mtime.is_some() {
            flags |= ATTR_ACMODTIME;
        }
        out.put_u32(flags);
        if let Some(sz) = self.size {
            out.put_u64(sz);
        }
        if self.uid.is_some() || self.gid.is_some() {
            out.put_u32(self.uid.unwrap_or(0));
            out.put_u32(self.gid.unwrap_or(0));
        }
        if let Some(perms) = self.permissions {
            out.put_u32(perms);
        }
        if self.atime.is_some() || self.mtime.is_some() {
            out.put_u32(self.atime.unwrap_or(0));
            out.put_u32(self.mtime.unwrap_or(0));
        }
    }

    fn decode(buf: &mut Bytes) -> std::result::Result<Self, WireSftpError> {
        if buf.remaining() < 4 {
            return Err(WireSftpError::Protocol("truncated attrs flags".into()));
        }
        let flags = buf.get_u32();
        let size = if (flags & ATTR_SIZE) != 0 {
            if buf.remaining() < 8 {
                return Err(WireSftpError::Protocol("truncated attrs size".into()));
            }
            Some(buf.get_u64())
        } else {
            None
        };
        let (uid, gid) = if (flags & ATTR_UIDGID) != 0 {
            if buf.remaining() < 8 {
                return Err(WireSftpError::Protocol("truncated attrs uid/gid".into()));
            }
            (Some(buf.get_u32()), Some(buf.get_u32()))
        } else {
            (None, None)
        };
        let permissions = if (flags & ATTR_PERMISSIONS) != 0 {
            if buf.remaining() < 4 {
                return Err(WireSftpError::Protocol("truncated attrs perms".into()));
            }
            Some(buf.get_u32())
        } else {
            None
        };
        let (atime, mtime) = if (flags & ATTR_ACMODTIME) != 0 {
            if buf.remaining() < 8 {
                return Err(WireSftpError::Protocol("truncated attrs times".into()));
            }
            (Some(buf.get_u32()), Some(buf.get_u32()))
        } else {
            (None, None)
        };
        if (flags & ATTR_EXTENDED) != 0 {
            if buf.remaining() < 4 {
                return Err(WireSftpError::Protocol("truncated attrs ext count".into()));
            }
            let count = buf.get_u32();
            for _ in 0..count {
                skip_wire_bytes(buf)?;
                skip_wire_bytes(buf)?;
            }
        }
        Ok(Self {
            size,
            uid,
            gid,
            permissions,
            atime,
            mtime,
        })
    }
}

#[derive(Debug, Clone)]
pub struct WireNameEntry {
    pub filename: String,
    pub attrs: WireFileAttrs,
}

#[derive(Debug)]
pub enum WireReply {
    Version(HashMap<String, String>),
    Status { code: u32, message: String },
    Handle(Bytes),
    Data(Bytes),
    Name(Vec<WireNameEntry>),
    Attrs(WireFileAttrs),
    ExtendedReply(Bytes),
}

type ReplyResult = std::result::Result<WireReply, WireSftpError>;
type PendingMap = StdMutex<HashMap<u32, oneshot::Sender<ReplyResult>>>;

pub struct PendingWireReply {
    id: u32,
    pending: Arc<PendingMap>,
    rx: oneshot::Receiver<ReplyResult>,
    done: bool,
}

impl Future for PendingWireReply {
    type Output = ReplyResult;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match Pin::new(&mut self.rx).poll(cx) {
            Poll::Ready(Ok(res)) => {
                self.done = true;
                Poll::Ready(res)
            }
            Poll::Ready(Err(_)) => {
                self.done = true;
                Poll::Ready(Err(WireSftpError::Transport(
                    "SFTP channel closed".into(),
                )))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for PendingWireReply {
    fn drop(&mut self) {
        if !self.done {
            if let Ok(mut map) = self.pending.lock() {
                map.remove(&self.id);
            }
        }
    }
}

pub struct PendingWireStatus(PendingWireReply);

impl Future for PendingWireStatus {
    type Output = std::result::Result<(), WireSftpError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match Pin::new(&mut self.0).poll(cx) {
            Poll::Ready(Ok(WireReply::Status {
                code: STATUS_OK, ..
            })) => Poll::Ready(Ok(())),
            Poll::Ready(Ok(WireReply::Status { code, message })) => {
                Poll::Ready(Err(WireSftpError::Status { code, message }))
            }
            Poll::Ready(Ok(_)) => Poll::Ready(Err(WireSftpError::Protocol(
                "unexpected reply for status request".into(),
            ))),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

pub struct PendingWireData(PendingWireReply);

impl Future for PendingWireData {
    type Output = std::result::Result<Bytes, WireSftpError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match Pin::new(&mut self.0).poll(cx) {
            Poll::Ready(Ok(WireReply::Data(bytes))) => Poll::Ready(Ok(bytes)),
            Poll::Ready(Ok(WireReply::Status { code, message })) => {
                Poll::Ready(Err(WireSftpError::Status { code, message }))
            }
            Poll::Ready(Ok(_)) => Poll::Ready(Err(WireSftpError::Protocol(
                "unexpected reply for read request".into(),
            ))),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

pub struct PendingWireName(PendingWireReply);

impl Future for PendingWireName {
    type Output = std::result::Result<Vec<WireNameEntry>, WireSftpError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match Pin::new(&mut self.0).poll(cx) {
            Poll::Ready(Ok(WireReply::Name(entries))) => Poll::Ready(Ok(entries)),
            Poll::Ready(Ok(WireReply::Status { code, message })) => {
                Poll::Ready(Err(WireSftpError::Status { code, message }))
            }
            Poll::Ready(Ok(_)) => Poll::Ready(Err(WireSftpError::Protocol(
                "unexpected reply for name request".into(),
            ))),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

pub struct PendingWireAttrs(PendingWireReply);

impl Future for PendingWireAttrs {
    type Output = std::result::Result<WireFileAttrs, WireSftpError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match Pin::new(&mut self.0).poll(cx) {
            Poll::Ready(Ok(WireReply::Attrs(attrs))) => Poll::Ready(Ok(attrs)),
            Poll::Ready(Ok(WireReply::Status { code, message })) => {
                Poll::Ready(Err(WireSftpError::Status { code, message }))
            }
            Poll::Ready(Ok(_)) => Poll::Ready(Err(WireSftpError::Protocol(
                "unexpected reply for attrs request".into(),
            ))),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[derive(Debug, Clone)]
pub struct WireStatvfs {
    pub block_size: u64,
    pub fragment_size: u64,
    pub blocks: u64,
    pub blocks_free: u64,
    pub blocks_avail: u64,
}

/// Computes the exact payload chunk size for `SSH_FXP_WRITE` so `[25 + handle_len + payload]`
/// aligns cleanly to `peer_max_packet_size`, completely eliminating 29-byte runt SSH frames.
pub fn optimal_write_chunk_len(
    remaining: usize,
    handle_len: usize,
    negotiated_max_write: u32,
    peer_max_packet_size: u32,
) -> usize {
    if remaining == 0 {
        return 0;
    }
    let overhead = 25usize.saturating_add(handle_len);
    let mps = (peer_max_packet_size as usize).clamp(16_384, 65_535);
    let max_write = (negotiated_max_write as usize).clamp(4_096, OPENSSH_MAX_RW_CAP as usize);
    let max_framed = max_write.saturating_add(overhead);

    let full_framed = if max_framed >= mps {
        let multiples = max_framed / mps;
        (multiples * mps).max(overhead + 1024)
    } else {
        max_framed.max(overhead + 1024)
    };
    let full_chunk = full_framed.saturating_sub(overhead).min(max_write).max(1024);

    if remaining >= full_chunk {
        return full_chunk;
    }

    // For a tail chunk spanning > 1 SSH packet whose final SSH sub-packet would be a tiny runt
    // (< 512 B), peel off an exact `(k - 1) * mps` aligned prefix (when `k >= 2`) or split a
    // 2-packet boundary chunk into two balanced single-packet frames (when `k == 1`) so zero
    // runt SSH frames ever hit the wire.
    let tail_framed = overhead + remaining;
    if tail_framed > mps {
        let k = tail_framed / mps;
        let rem_in_last = tail_framed % mps;
        if rem_in_last > 0 && rem_in_last < RUNT_AVOID_MIN_TAIL {
            if k >= 2 {
                let aligned = (k - 1) * mps;
                if aligned > overhead {
                    return aligned - overhead;
                }
            }
            if remaining >= 2 * RUNT_AVOID_MIN_TAIL {
                return remaining / 2;
            }
        }
    }
    remaining
}

pub struct SftpWireSession {
    out_tx: mpsc::Sender<Bytes>,
    pending: Arc<PendingMap>,
    closed: Arc<AtomicBool>,
    next_id: AtomicU32,
    peer_max_packet_size: u32,
    max_read_len: Arc<AtomicU32>,
    max_write_len: Arc<AtomicU32>,
    has_posix_rename: bool,
    has_fsync: bool,
    has_statvfs: bool,
    has_expand_path: bool,
}

impl SftpWireSession {
    pub async fn open_on_handle(
        handle: &Handle<BastionClientHandler>,
        open_timeout: Duration,
    ) -> Result<Arc<Self>> {
        let channel = tokio::time::timeout(open_timeout, handle.channel_open_session())
            .await
            .map_err(|_| BastionError::Sftp("打开 SFTP 通道超时".into()))?
            .map_err(|e| BastionError::Sftp(format!("打开 SFTP 通道失败: {e}")))?;

        tokio::time::timeout(open_timeout, channel.request_subsystem(true, "sftp"))
            .await
            .map_err(|_| BastionError::Sftp("请求 SFTP 子系统超时".into()))?
            .map_err(|e| BastionError::Sftp(format!("请求 SFTP 子系统失败: {e}")))?;

        let probed_mps = channel.writable_packet_size().await as u32;
        let peer_max_packet_size = if probed_mps >= 16_384 {
            probed_mps.min(65_535)
        } else {
            32_768
        };

        let (rx, tx) = channel.split();
        Self::from_split_channel(rx, tx, peer_max_packet_size, open_timeout).await
    }

    pub(crate) async fn from_split_channel<S>(
        mut rx: ChannelReadHalf,
        tx: ChannelWriteHalf<S>,
        peer_max_packet_size: u32,
        open_timeout: Duration,
    ) -> Result<Arc<Self>>
    where
        S: From<(russh::ChannelId, ChannelMsg)> + Send + Sync + 'static,
    {
        let (out_tx, mut out_rx) = mpsc::channel::<Bytes>(OUTBOUND_QUEUE_CAP);
        let pending: Arc<PendingMap> = Arc::new(StdMutex::new(HashMap::with_capacity(128)));
        let closed = Arc::new(AtomicBool::new(false));
        let max_read_len = Arc::new(AtomicU32::new(DEFAULT_MAX_READ_LEN));
        let max_write_len = Arc::new(AtomicU32::new(DEFAULT_MAX_WRITE_LEN));
        let limits_intercept_id = Arc::new(AtomicU32::new(0));

        // Dedicated serialized packet writer: guarantees multi-packet SFTP writes never interleave.
        let closed_w = Arc::clone(&closed);
        tokio::spawn(async move {
            while let Some(pkt) = out_rx.recv().await {
                if pkt.is_empty() {
                    let _ = tx.eof().await;
                    let _ = tx.close().await;
                    break;
                }
                if tx.data_bytes(pkt).await.is_err() {
                    break;
                }
            }
            closed_w.store(true, Ordering::Release);
        });

        // Dedicated zero-copy packet reader & request-id demuxer.
        let pending_r = Arc::clone(&pending);
        let closed_r = Arc::clone(&closed);
        let max_read_r = Arc::clone(&max_read_len);
        let max_write_r = Arc::clone(&max_write_len);
        let limits_id_r = Arc::clone(&limits_intercept_id);
        tokio::spawn(async move {
            let mut acc = BytesMut::with_capacity(512 * 1024);
            while let Some(msg) = rx.wait().await {
                match msg {
                    ChannelMsg::Data { data } => {
                        acc.extend_from_slice(&data);
                        let mut fatal = false;
                        while acc.len() >= 4 {
                            let body_len =
                                u32::from_be_bytes([acc[0], acc[1], acc[2], acc[3]]) as usize;
                            if body_len == 0 || body_len > MAX_INBOUND_FRAME_BYTES {
                                fatal = true;
                                break;
                            }
                            if acc.len() < 4 + body_len {
                                acc.reserve(4 + body_len - acc.len());
                                break;
                            }
                            let mut frame = acc.split_to(4 + body_len).freeze();
                            frame.advance(4);
                            if let Ok((id, reply)) = decode_inbound_frame(frame) {
                                let lim_id = limits_id_r.load(Ordering::Acquire);
                                if lim_id != 0 && id == lim_id {
                                    limits_id_r.store(0, Ordering::Release);
                                    if let WireReply::ExtendedReply(mut ext_bytes) = reply {
                                        if ext_bytes.remaining() >= 32 {
                                            let _max_pkt = ext_bytes.get_u64();
                                            let mr = ext_bytes.get_u64();
                                            let mw = ext_bytes.get_u64();
                                            if mr >= 4096 {
                                                let clamped_r =
                                                    (mr.min(u64::from(OPENSSH_MAX_RW_CAP))) as u32;
                                                max_read_r.store(clamped_r, Ordering::Release);
                                            }
                                            if mw >= 4096 {
                                                let clamped_w =
                                                    (mw.min(u64::from(OPENSSH_MAX_RW_CAP))) as u32;
                                                max_write_r.store(clamped_w, Ordering::Release);
                                            }
                                        }
                                    }
                                    continue;
                                }
                                let waiter = pending_r
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .remove(&id);
                                if let Some(tx_reply) = waiter {
                                    let _ = tx_reply.send(Ok(reply));
                                }
                            } else {
                                fatal = true;
                                break;
                            }
                        }
                        if fatal {
                            break;
                        }
                    }
                    ChannelMsg::Eof | ChannelMsg::Close => break,
                    _ => {}
                }
            }
            closed_r.store(true, Ordering::Release);
            let mut map = pending_r.lock().unwrap_or_else(|e| e.into_inner());
            for (_, waiter) in map.drain() {
                let _ = waiter.send(Err(WireSftpError::Transport(
                    "SFTP channel closed".into(),
                )));
            }
        });

        // Send SSH_FXP_INIT (id slot 0 represents SSH_FXP_VERSION)
        let (ver_tx, ver_rx) = oneshot::channel();
        pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(0, ver_tx);

        let mut init_pkt = BytesMut::with_capacity(9);
        init_pkt.put_u32(5);
        init_pkt.put_u8(SSH_FXP_INIT);
        init_pkt.put_u32(SFTP_PROTOCOL_VERSION);
        out_tx
            .send(init_pkt.freeze())
            .await
            .map_err(|_| BastionError::Sftp("发送 SFTP INIT 失败".into()))?;

        let exts = match tokio::time::timeout(open_timeout, ver_rx).await {
            Ok(Ok(Ok(WireReply::Version(exts)))) => exts,
            Ok(Ok(Err(e))) => {
                return Err(BastionError::Sftp(format!("初始化 SFTP 会话失败: {e}")));
            }
            _ => return Err(BastionError::Sftp("初始化 SFTP 会话超时".into())),
        };

        let has_ext = |k: &str, v: &str| exts.get(k).is_some_and(|val| val == v);
        let has_limits = has_ext(EXT_LIMITS, "1");
        let has_posix_rename = has_ext(EXT_POSIX_RENAME, "1");
        let has_fsync = has_ext(EXT_FSYNC, "1");
        let has_statvfs = has_ext(EXT_STATVFS, "2");
        let has_expand_path = has_ext(EXT_EXPAND_PATH, "1");

        // Pipeline `limits@openssh.com` deterministically as request #1 WITHOUT waiting an extra RTT!
        // Because the SSH channel and remote `sftp-server` are strictly FIFO, the reader task
        // intercepts reply #1 and updates `max_read_len`/`max_write_len` BEFORE any subsequent
        // `OPEN` (#2) handle reply is delivered to the caller!
        let first_next_id = if has_limits {
            limits_intercept_id.store(1, Ordering::Release);
            let ext_bytes = EXT_LIMITS.as_bytes();
            let body_len = 1 + 4 + 4 + ext_bytes.len();
            let mut pkt = BytesMut::with_capacity(4 + body_len);
            pkt.put_u32(body_len as u32);
            pkt.put_u8(SSH_FXP_EXTENDED);
            pkt.put_u32(1);
            pkt.put_u32(ext_bytes.len() as u32);
            pkt.put_slice(ext_bytes);
            if out_tx.try_send(pkt.freeze()).is_err() {
                limits_intercept_id.store(0, Ordering::Release);
            }
            2
        } else {
            1
        };

        Ok(Arc::new(Self {
            out_tx,
            pending,
            closed,
            next_id: AtomicU32::new(first_next_id),
            peer_max_packet_size,
            max_read_len,
            max_write_len,
            has_posix_rename,
            has_fsync,
            has_statvfs,
            has_expand_path,
        }))
    }

    #[inline]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.out_tx.is_closed()
    }

    #[inline]
    pub fn max_read_len(&self) -> u32 {
        self.max_read_len.load(Ordering::Acquire)
    }

    #[inline]
    pub fn max_write_len(&self) -> u32 {
        self.max_write_len.load(Ordering::Acquire)
    }

    #[inline]
    pub fn peer_max_packet_size(&self) -> u32 {
        self.peer_max_packet_size
    }

    #[inline]
    pub fn supports_posix_rename(&self) -> bool {
        self.has_posix_rename
    }

    #[inline]
    pub fn supports_fsync(&self) -> bool {
        self.has_fsync
    }

    #[inline]
    pub fn supports_statvfs(&self) -> bool {
        self.has_statvfs
    }

    #[inline]
    pub fn supports_expand_path(&self) -> bool {
        self.has_expand_path
    }

    #[inline]
    pub fn write_chunk_len(&self, remaining: usize, handle_len: usize) -> usize {
        optimal_write_chunk_len(
            remaining,
            handle_len,
            self.max_write_len(),
            self.peer_max_packet_size,
        )
    }

    pub fn close_session(&self) {
        self.closed.store(true, Ordering::Release);
        let _ = self.out_tx.try_send(Bytes::new());
    }

    #[inline]
    pub fn alloc_id(&self) -> u32 {
        loop {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                return id;
            }
        }
    }

    fn register_pending(
        &self,
        id: u32,
    ) -> std::result::Result<PendingWireReply, WireSftpError> {
        let (tx, rx) = oneshot::channel();
        {
            let mut map = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            if self.closed.load(Ordering::Acquire) {
                return Err(WireSftpError::Transport("SFTP session closed".into()));
            }
            map.insert(id, tx);
        }
        Ok(PendingWireReply {
            id,
            pending: Arc::clone(&self.pending),
            rx,
            done: false,
        })
    }

    async fn enqueue_request(
        &self,
        id: u32,
        pkt: Bytes,
    ) -> std::result::Result<PendingWireReply, WireSftpError> {
        let pending = self.register_pending(id)?;
        if self.out_tx.send(pkt).await.is_err() {
            if let Ok(mut map) = self.pending.lock() {
                map.remove(&id);
            }
            return Err(WireSftpError::Transport("SFTP channel closed".into()));
        }
        Ok(pending)
    }

    /// Pre-allocates an `SSH_FXP_WRITE` packet buffer (`[len | type | id | handle | offset | data_len | payload]`)
    /// so callers can read local file bytes directly into `&mut buf[header_len..]` with ZERO intermediate copy.
    pub fn prepare_write_buffer(
        &self,
        id: u32,
        handle: &[u8],
        offset: u64,
        payload_len: usize,
    ) -> (BytesMut, usize) {
        let header_len = 4 + 1 + 4 + 4 + handle.len() + 8 + 4;
        let body_len = header_len - 4 + payload_len;
        let mut buf = BytesMut::with_capacity(header_len + payload_len);
        buf.put_u32(body_len as u32);
        buf.put_u8(SSH_FXP_WRITE);
        buf.put_u32(id);
        buf.put_u32(handle.len() as u32);
        buf.put_slice(handle);
        buf.put_u64(offset);
        buf.put_u32(payload_len as u32);
        buf.resize(header_len + payload_len, 0);
        (buf, header_len)
    }

    pub async fn send_prepared_write(
        &self,
        id: u32,
        pkt: Bytes,
    ) -> std::result::Result<PendingWireStatus, WireSftpError> {
        Ok(PendingWireStatus(self.enqueue_request(id, pkt).await?))
    }

    pub async fn write_chunk_pipelined(
        &self,
        handle: &[u8],
        offset: u64,
        data: &[u8],
    ) -> std::result::Result<PendingWireStatus, WireSftpError> {
        let id = self.alloc_id();
        let body_len = 1 + 4 + 4 + handle.len() + 8 + 4 + data.len();
        let mut buf = BytesMut::with_capacity(4 + body_len);
        buf.put_u32(body_len as u32);
        buf.put_u8(SSH_FXP_WRITE);
        buf.put_u32(id);
        buf.put_u32(handle.len() as u32);
        buf.put_slice(handle);
        buf.put_u64(offset);
        buf.put_u32(data.len() as u32);
        buf.put_slice(data);
        Ok(PendingWireStatus(
            self.enqueue_request(id, buf.freeze()).await?,
        ))
    }

    pub async fn read_pipelined(
        &self,
        handle: &[u8],
        offset: u64,
        len: u32,
    ) -> std::result::Result<PendingWireData, WireSftpError> {
        let id = self.alloc_id();
        let body_len = 1 + 4 + 4 + handle.len() + 8 + 4;
        let mut buf = BytesMut::with_capacity(4 + body_len);
        buf.put_u32(body_len as u32);
        buf.put_u8(SSH_FXP_READ);
        buf.put_u32(id);
        buf.put_u32(handle.len() as u32);
        buf.put_slice(handle);
        buf.put_u64(offset);
        buf.put_u32(len);
        Ok(PendingWireData(
            self.enqueue_request(id, buf.freeze()).await?,
        ))
    }

    pub async fn read(
        &self,
        handle: &[u8],
        offset: u64,
        len: u32,
    ) -> std::result::Result<Bytes, WireSftpError> {
        self.read_pipelined(handle, offset, len).await?.await
    }

    pub async fn open(
        &self,
        filename: &str,
        pflags: u32,
        attrs: &WireFileAttrs,
    ) -> std::result::Result<Bytes, WireSftpError> {
        let id = self.alloc_id();
        let fb = filename.as_bytes();
        let body_len = 1 + 4 + 4 + fb.len() + 4 + attrs.encoded_len();
        let mut buf = BytesMut::with_capacity(4 + body_len);
        buf.put_u32(body_len as u32);
        buf.put_u8(SSH_FXP_OPEN);
        buf.put_u32(id);
        buf.put_u32(fb.len() as u32);
        buf.put_slice(fb);
        buf.put_u32(pflags);
        attrs.encode(&mut buf);
        match self.enqueue_request(id, buf.freeze()).await?.await? {
            WireReply::Handle(h) => Ok(h),
            WireReply::Status { code, message } => Err(WireSftpError::Status { code, message }),
            _ => Err(WireSftpError::Protocol("expected SSH_FXP_HANDLE".into())),
        }
    }

    pub async fn close(&self, handle: &[u8]) -> std::result::Result<(), WireSftpError> {
        self.close_pipelined(handle).await?.await
    }

    pub async fn close_pipelined(
        &self,
        handle: &[u8],
    ) -> std::result::Result<PendingWireStatus, WireSftpError> {
        let id = self.alloc_id();
        let pkt = encode_handle_req(SSH_FXP_CLOSE, id, handle);
        Ok(PendingWireStatus(self.enqueue_request(id, pkt).await?))
    }

    /// Fires `SSH_FXP_CLOSE` without awaiting the server's `SSH_FXP_STATUS` reply.
    /// Safe for read-only file and directory handles (`opendir`, `read_text_file`, `download_file`).
    pub fn close_nowait(&self, handle: Bytes) {
        if self.is_closed() {
            return;
        }
        let id = self.alloc_id();
        let pkt = encode_handle_req(SSH_FXP_CLOSE, id, &handle);
        if let Err(mpsc::error::TrySendError::Full(pkt)) = self.out_tx.try_send(pkt) {
            let tx = self.out_tx.clone();
            tokio::spawn(async move {
                let _ = tx.send(pkt).await;
            });
        }
    }

    pub async fn opendir(&self, path: &str) -> std::result::Result<Bytes, WireSftpError> {
        let id = self.alloc_id();
        let pkt = encode_path_req(SSH_FXP_OPENDIR, id, path);
        match self.enqueue_request(id, pkt).await?.await? {
            WireReply::Handle(h) => Ok(h),
            WireReply::Status { code, message } => Err(WireSftpError::Status { code, message }),
            _ => Err(WireSftpError::Protocol("expected SSH_FXP_HANDLE".into())),
        }
    }

    pub async fn readdir_pipelined(
        &self,
        handle: &[u8],
    ) -> std::result::Result<PendingWireName, WireSftpError> {
        let id = self.alloc_id();
        let pkt = encode_handle_req(SSH_FXP_READDIR, id, handle);
        Ok(PendingWireName(self.enqueue_request(id, pkt).await?))
    }

    pub async fn readdir(
        &self,
        handle: &[u8],
    ) -> std::result::Result<Vec<WireNameEntry>, WireSftpError> {
        self.readdir_pipelined(handle).await?.await
    }

    pub async fn stat_pipelined(
        &self,
        path: &str,
    ) -> std::result::Result<PendingWireAttrs, WireSftpError> {
        let id = self.alloc_id();
        let pkt = encode_path_req(SSH_FXP_STAT, id, path);
        Ok(PendingWireAttrs(self.enqueue_request(id, pkt).await?))
    }

    pub async fn stat(&self, path: &str) -> std::result::Result<WireFileAttrs, WireSftpError> {
        self.stat_pipelined(path).await?.await
    }

    pub async fn lstat_pipelined(
        &self,
        path: &str,
    ) -> std::result::Result<PendingWireAttrs, WireSftpError> {
        let id = self.alloc_id();
        let pkt = encode_path_req(SSH_FXP_LSTAT, id, path);
        Ok(PendingWireAttrs(self.enqueue_request(id, pkt).await?))
    }

    pub async fn lstat(&self, path: &str) -> std::result::Result<WireFileAttrs, WireSftpError> {
        self.lstat_pipelined(path).await?.await
    }

    pub async fn fstat(&self, handle: &[u8]) -> std::result::Result<WireFileAttrs, WireSftpError> {
        let id = self.alloc_id();
        let pkt = encode_handle_req(SSH_FXP_FSTAT, id, handle);
        PendingWireAttrs(self.enqueue_request(id, pkt).await?).await
    }

    pub async fn setstat(
        &self,
        path: &str,
        attrs: &WireFileAttrs,
    ) -> std::result::Result<(), WireSftpError> {
        let id = self.alloc_id();
        let pb = path.as_bytes();
        let body_len = 1 + 4 + 4 + pb.len() + attrs.encoded_len();
        let mut buf = BytesMut::with_capacity(4 + body_len);
        buf.put_u32(body_len as u32);
        buf.put_u8(SSH_FXP_SETSTAT);
        buf.put_u32(id);
        buf.put_u32(pb.len() as u32);
        buf.put_slice(pb);
        attrs.encode(&mut buf);
        PendingWireStatus(self.enqueue_request(id, buf.freeze()).await?).await
    }

    pub async fn fsetstat_pipelined(
        &self,
        handle: &[u8],
        attrs: &WireFileAttrs,
    ) -> std::result::Result<PendingWireStatus, WireSftpError> {
        let id = self.alloc_id();
        let body_len = 1 + 4 + 4 + handle.len() + attrs.encoded_len();
        let mut buf = BytesMut::with_capacity(4 + body_len);
        buf.put_u32(body_len as u32);
        buf.put_u8(SSH_FXP_FSETSTAT);
        buf.put_u32(id);
        buf.put_u32(handle.len() as u32);
        buf.put_slice(handle);
        attrs.encode(&mut buf);
        Ok(PendingWireStatus(
            self.enqueue_request(id, buf.freeze()).await?,
        ))
    }

    pub async fn realpath(&self, path: &str) -> std::result::Result<String, WireSftpError> {
        let id = self.alloc_id();
        let pkt = encode_path_req(SSH_FXP_REALPATH, id, path);
        let names = PendingWireName(self.enqueue_request(id, pkt).await?).await?;
        names
            .into_iter()
            .next()
            .map(|e| e.filename)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| WireSftpError::Protocol("empty realpath reply".into()))
    }

    pub async fn expand_path(&self, path: &str) -> std::result::Result<String, WireSftpError> {
        if !self.has_expand_path {
            return self.realpath(path).await;
        }
        let id = self.alloc_id();
        let ext = EXT_EXPAND_PATH.as_bytes();
        let pb = path.as_bytes();
        let body_len = 1 + 4 + 4 + ext.len() + 4 + pb.len();
        let mut buf = BytesMut::with_capacity(4 + body_len);
        buf.put_u32(body_len as u32);
        buf.put_u8(SSH_FXP_EXTENDED);
        buf.put_u32(id);
        buf.put_u32(ext.len() as u32);
        buf.put_slice(ext);
        buf.put_u32(pb.len() as u32);
        buf.put_slice(pb);
        let names = PendingWireName(self.enqueue_request(id, buf.freeze()).await?).await?;
        names
            .into_iter()
            .next()
            .map(|e| e.filename)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| WireSftpError::Protocol("empty expand-path reply".into()))
    }

    pub async fn mkdir_pipelined(
        &self,
        path: &str,
        attrs: &WireFileAttrs,
    ) -> std::result::Result<PendingWireStatus, WireSftpError> {
        let id = self.alloc_id();
        let pb = path.as_bytes();
        let body_len = 1 + 4 + 4 + pb.len() + attrs.encoded_len();
        let mut buf = BytesMut::with_capacity(4 + body_len);
        buf.put_u32(body_len as u32);
        buf.put_u8(SSH_FXP_MKDIR);
        buf.put_u32(id);
        buf.put_u32(pb.len() as u32);
        buf.put_slice(pb);
        attrs.encode(&mut buf);
        Ok(PendingWireStatus(
            self.enqueue_request(id, buf.freeze()).await?,
        ))
    }

    pub async fn mkdir(
        &self,
        path: &str,
        attrs: &WireFileAttrs,
    ) -> std::result::Result<(), WireSftpError> {
        self.mkdir_pipelined(path, attrs).await?.await
    }

    pub async fn rmdir(&self, path: &str) -> std::result::Result<(), WireSftpError> {
        let id = self.alloc_id();
        let pkt = encode_path_req(SSH_FXP_RMDIR, id, path);
        PendingWireStatus(self.enqueue_request(id, pkt).await?).await
    }

    pub async fn remove(&self, path: &str) -> std::result::Result<(), WireSftpError> {
        let id = self.alloc_id();
        let pkt = encode_path_req(SSH_FXP_REMOVE, id, path);
        PendingWireStatus(self.enqueue_request(id, pkt).await?).await
    }

    pub async fn rename(
        &self,
        old_path: &str,
        new_path: &str,
    ) -> std::result::Result<(), WireSftpError> {
        let id = self.alloc_id();
        let ob = old_path.as_bytes();
        let nb = new_path.as_bytes();
        let body_len = 1 + 4 + 4 + ob.len() + 4 + nb.len();
        let mut buf = BytesMut::with_capacity(4 + body_len);
        buf.put_u32(body_len as u32);
        buf.put_u8(SSH_FXP_RENAME);
        buf.put_u32(id);
        buf.put_u32(ob.len() as u32);
        buf.put_slice(ob);
        buf.put_u32(nb.len() as u32);
        buf.put_slice(nb);
        PendingWireStatus(self.enqueue_request(id, buf.freeze()).await?).await
    }

    pub async fn posix_rename(
        &self,
        old_path: &str,
        new_path: &str,
    ) -> std::result::Result<(), WireSftpError> {
        if !self.has_posix_rename {
            return Err(WireSftpError::Status {
                code: 8,
                message: "posix-rename unsupported".into(),
            });
        }
        let id = self.alloc_id();
        let ext = EXT_POSIX_RENAME.as_bytes();
        let ob = old_path.as_bytes();
        let nb = new_path.as_bytes();
        let body_len = 1 + 4 + 4 + ext.len() + 4 + ob.len() + 4 + nb.len();
        let mut buf = BytesMut::with_capacity(4 + body_len);
        buf.put_u32(body_len as u32);
        buf.put_u8(SSH_FXP_EXTENDED);
        buf.put_u32(id);
        buf.put_u32(ext.len() as u32);
        buf.put_slice(ext);
        buf.put_u32(ob.len() as u32);
        buf.put_slice(ob);
        buf.put_u32(nb.len() as u32);
        buf.put_slice(nb);
        PendingWireStatus(self.enqueue_request(id, buf.freeze()).await?).await
    }

    pub async fn readlink(&self, path: &str) -> std::result::Result<String, WireSftpError> {
        let id = self.alloc_id();
        let pkt = encode_path_req(SSH_FXP_READLINK, id, path);
        let names = PendingWireName(self.enqueue_request(id, pkt).await?).await?;
        names
            .into_iter()
            .next()
            .map(|e| e.filename)
            .ok_or_else(|| WireSftpError::Protocol("empty readlink reply".into()))
    }

    pub async fn symlink(
        &self,
        link_path: &str,
        target_path: &str,
    ) -> std::result::Result<(), WireSftpError> {
        let id = self.alloc_id();
        let lb = link_path.as_bytes();
        let tb = target_path.as_bytes();
        let body_len = 1 + 4 + 4 + lb.len() + 4 + tb.len();
        let mut buf = BytesMut::with_capacity(4 + body_len);
        buf.put_u32(body_len as u32);
        buf.put_u8(SSH_FXP_SYMLINK);
        buf.put_u32(id);
        buf.put_u32(lb.len() as u32);
        buf.put_slice(lb);
        buf.put_u32(tb.len() as u32);
        buf.put_slice(tb);
        PendingWireStatus(self.enqueue_request(id, buf.freeze()).await?).await
    }

    pub async fn fsync(&self, handle: &[u8]) -> std::result::Result<(), WireSftpError> {
        if !self.has_fsync {
            return Ok(());
        }
        let id = self.alloc_id();
        let ext = EXT_FSYNC.as_bytes();
        let body_len = 1 + 4 + 4 + ext.len() + 4 + handle.len();
        let mut buf = BytesMut::with_capacity(4 + body_len);
        buf.put_u32(body_len as u32);
        buf.put_u8(SSH_FXP_EXTENDED);
        buf.put_u32(id);
        buf.put_u32(ext.len() as u32);
        buf.put_slice(ext);
        buf.put_u32(handle.len() as u32);
        buf.put_slice(handle);
        PendingWireStatus(self.enqueue_request(id, buf.freeze()).await?).await
    }

    pub async fn statvfs(
        &self,
        path: &str,
    ) -> std::result::Result<Option<WireStatvfs>, WireSftpError> {
        if !self.has_statvfs {
            return Ok(None);
        }
        let id = self.alloc_id();
        let ext = EXT_STATVFS.as_bytes();
        let pb = path.as_bytes();
        let body_len = 1 + 4 + 4 + ext.len() + 4 + pb.len();
        let mut buf = BytesMut::with_capacity(4 + body_len);
        buf.put_u32(body_len as u32);
        buf.put_u8(SSH_FXP_EXTENDED);
        buf.put_u32(id);
        buf.put_u32(ext.len() as u32);
        buf.put_slice(ext);
        buf.put_u32(pb.len() as u32);
        buf.put_slice(pb);
        match self.enqueue_request(id, buf.freeze()).await?.await? {
            WireReply::ExtendedReply(mut b) if b.remaining() >= 40 => Ok(Some(WireStatvfs {
                block_size: b.get_u64(),
                fragment_size: b.get_u64(),
                blocks: b.get_u64(),
                blocks_free: b.get_u64(),
                blocks_avail: b.get_u64(),
            })),
            WireReply::Status { code, message } => Err(WireSftpError::Status { code, message }),
            _ => Err(WireSftpError::Protocol("invalid statvfs reply".into())),
        }
    }
}

impl Drop for SftpWireSession {
    fn drop(&mut self) {
        self.close_session();
    }
}

fn encode_path_req(pkt_type: u8, id: u32, path: &str) -> Bytes {
    let pb = path.as_bytes();
    let body_len = 1 + 4 + 4 + pb.len();
    let mut buf = BytesMut::with_capacity(4 + body_len);
    buf.put_u32(body_len as u32);
    buf.put_u8(pkt_type);
    buf.put_u32(id);
    buf.put_u32(pb.len() as u32);
    buf.put_slice(pb);
    buf.freeze()
}

fn encode_handle_req(pkt_type: u8, id: u32, handle: &[u8]) -> Bytes {
    let body_len = 1 + 4 + 4 + handle.len();
    let mut buf = BytesMut::with_capacity(4 + body_len);
    buf.put_u32(body_len as u32);
    buf.put_u8(pkt_type);
    buf.put_u32(id);
    buf.put_u32(handle.len() as u32);
    buf.put_slice(handle);
    buf.freeze()
}

fn read_wire_bytes(buf: &mut Bytes) -> std::result::Result<Bytes, WireSftpError> {
    if buf.remaining() < 4 {
        return Err(WireSftpError::Protocol("truncated byte length".into()));
    }
    let len = buf.get_u32() as usize;
    if buf.remaining() < len {
        return Err(WireSftpError::Protocol("truncated byte slice".into()));
    }
    Ok(buf.split_to(len))
}

fn read_wire_string(buf: &mut Bytes) -> std::result::Result<String, WireSftpError> {
    let raw = read_wire_bytes(buf)?;
    Ok(match std::str::from_utf8(&raw) {
        Ok(s) => s.to_owned(),
        Err(_) => String::from_utf8_lossy(&raw).into_owned(),
    })
}

fn skip_wire_bytes(buf: &mut Bytes) -> std::result::Result<(), WireSftpError> {
    if buf.remaining() < 4 {
        return Err(WireSftpError::Protocol("truncated skip length".into()));
    }
    let len = buf.get_u32() as usize;
    if buf.remaining() < len {
        return Err(WireSftpError::Protocol("truncated skip payload".into()));
    }
    buf.advance(len);
    Ok(())
}

fn decode_inbound_frame(mut buf: Bytes) -> std::result::Result<(u32, WireReply), WireSftpError> {
    if buf.is_empty() {
        return Err(WireSftpError::Protocol("empty frame".into()));
    }
    let pkt_type = buf.get_u8();
    if pkt_type == SSH_FXP_VERSION {
        if buf.remaining() < 4 {
            return Err(WireSftpError::Protocol("truncated version".into()));
        }
        let _ver = buf.get_u32();
        let mut exts = HashMap::new();
        while buf.has_remaining() {
            let k = read_wire_string(&mut buf)?;
            let v = read_wire_string(&mut buf)?;
            exts.insert(k, v);
        }
        return Ok((0, WireReply::Version(exts)));
    }

    if buf.remaining() < 4 {
        return Err(WireSftpError::Protocol("truncated request id".into()));
    }
    let id = buf.get_u32();

    match pkt_type {
        SSH_FXP_STATUS => {
            if buf.remaining() < 4 {
                return Err(WireSftpError::Protocol("truncated status code".into()));
            }
            let code = buf.get_u32();
            let message = if buf.remaining() >= 4 {
                read_wire_string(&mut buf).unwrap_or_default()
            } else {
                String::new()
            };
            Ok((id, WireReply::Status { code, message }))
        }
        SSH_FXP_HANDLE => {
            let handle = read_wire_bytes(&mut buf)?;
            Ok((id, WireReply::Handle(handle)))
        }
        SSH_FXP_DATA => {
            // Zero-copy O(1) `Bytes::split_to` slice directly from the reassembled inbound buffer!
            let payload = read_wire_bytes(&mut buf)?;
            Ok((id, WireReply::Data(payload)))
        }
        SSH_FXP_NAME => {
            if buf.remaining() < 4 {
                return Err(WireSftpError::Protocol("truncated name count".into()));
            }
            let count = buf.get_u32() as usize;
            let mut entries = Vec::with_capacity(count.min(1024));
            for _ in 0..count {
                let filename = read_wire_string(&mut buf)?;
                // Skip unused human-readable `longname` in O(1) without String allocation!
                skip_wire_bytes(&mut buf)?;
                let attrs = WireFileAttrs::decode(&mut buf)?;
                entries.push(WireNameEntry { filename, attrs });
            }
            Ok((id, WireReply::Name(entries)))
        }
        SSH_FXP_ATTRS => {
            let attrs = WireFileAttrs::decode(&mut buf)?;
            Ok((id, WireReply::Attrs(attrs)))
        }
        SSH_FXP_EXTENDED_REPLY => Ok((id, WireReply::ExtendedReply(buf))),
        other => Err(WireSftpError::Protocol(format!(
            "unknown SFTP packet type {other}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn optimal_write_chunk_eliminates_29_byte_runt_frames_across_all_sizes() {
        for handle_len in [4usize, 6, 8, 16] {
            let overhead = 25 + handle_len;
            for &(max_write, mps) in &[
                (32_768u32, 32_768u32),
                (261_120u32, 32_768u32),
                (261_120u32, 65_535u32),
            ] {
                // Full chunk must NEVER produce a runt SSH packet (< 512 bytes)
                let chunk = optimal_write_chunk_len(16 * 1024 * 1024, handle_len, max_write, mps);
                assert!(chunk <= max_write as usize);
                let framed = overhead + chunk;
                let rem = framed % (mps as usize);
                assert_eq!(
                    rem, 0,
                    "full chunk framed={framed} must align cleanly to mps={mps} (handle_len={handle_len})"
                );

                // Even awkward file sizes around packet boundaries (e.g. 32,768 B, 65,536 B, 1 MiB)
                // must produce zero runt SSH sub-frames (< 512 B)!
                for total_file in [
                    32_768usize,
                    32_769,
                    65_536,
                    229_347,
                    229_360,
                    1_048_576,
                    4 * 1024 * 1024 + 13,
                ] {
                    let mut left = total_file;
                    while left > 0 {
                        let c = optimal_write_chunk_len(left, handle_len, max_write, mps);
                        assert!(c > 0 && c <= left);
                        let f = overhead + c;
                        if f > mps as usize {
                            let tail = f % (mps as usize);
                            assert!(
                                tail == 0 || tail >= RUNT_AVOID_MIN_TAIL,
                                "runt SSH sub-frame tail={tail} bytes produced for file={total_file}, left={left}, c={c}, mps={mps}"
                            );
                        }
                        left -= c;
                    }
                }
            }
        }
    }

    #[test]
    fn zero_copy_data_decode_preserves_backing_pointer_and_skips_longname() {
        // 1. SSH_FXP_DATA zero-copy check
        let raw_payload = b"zero-copy-sftp-payload-0123456789";
        let mut frame = BytesMut::new();
        frame.put_u8(SSH_FXP_DATA);
        frame.put_u32(42);
        frame.put_u32(raw_payload.len() as u32);
        frame.put_slice(raw_payload);
        let frozen = frame.freeze();
        let expected_ptr = unsafe { frozen.as_ptr().add(9) };

        let (id, reply) = decode_inbound_frame(frozen).unwrap();
        assert_eq!(id, 42);
        match reply {
            WireReply::Data(slice) => {
                assert_eq!(slice.as_ref(), raw_payload);
                assert_eq!(
                    slice.as_ptr(),
                    expected_ptr,
                    "SSH_FXP_DATA must slice zero-copy without allocating a new Vec"
                );
            }
            other => panic!("expected Data, got {other:?}"),
        }

        // 2. SSH_FXP_NAME skips longname cleanly and decodes symlink/dir attributes
        let mut nframe = BytesMut::new();
        nframe.put_u8(SSH_FXP_NAME);
        nframe.put_u32(7);
        nframe.put_u32(1);
        nframe.put_u32(4);
        nframe.put_slice(b"link");
        nframe.put_u32(42);
        nframe.put_slice(&[b'x'; 42]); // ignored longname
        let attrs = WireFileAttrs {
            size: Some(12),
            permissions: Some(FILE_TYPE_LNK | 0o777),
            mtime: Some(1_700_000_000),
            ..Default::default()
        };
        attrs.encode(&mut nframe);

        let (nid, nreply) = decode_inbound_frame(nframe.freeze()).unwrap();
        assert_eq!(nid, 7);
        match nreply {
            WireReply::Name(entries) => {
                assert_eq!(entries.len(), 1);
                assert_eq!(entries[0].filename, "link");
                assert!(entries[0].attrs.is_symlink());
                assert!(!entries[0].attrs.is_dir());
                assert_eq!(entries[0].attrs.size, Some(12));
            }
            other => panic!("expected Name, got {other:?}"),
        }
    }
}
