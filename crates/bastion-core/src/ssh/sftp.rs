use super::ConnectedSshSession;
use crate::{BastionError, Result};
use russh_sftp::protocol::{FileAttributes, OpenFlags};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const SFTP_OP_TIMEOUT: Duration = Duration::from_secs(20);
const TRANSFER_CHUNK_BYTES: usize = 128 * 1024;
const PROGRESS_THROTTLE: Duration = Duration::from_millis(80);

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

async fn list_dir_once(session: &ConnectedSshSession, path: &str) -> Result<SftpDirListing> {
    let sftp = session.get_or_open_sftp().await?;
    let target = if path.trim().is_empty() { "." } else { path.trim() };
    let cwd = tokio::time::timeout(SFTP_OP_TIMEOUT, sftp.canonicalize(target))
        .await
        .map_err(|_| BastionError::Sftp("SFTP 路径解析超时".into()))?
        .unwrap_or_else(|_| target.to_string());
    let read_dir = tokio::time::timeout(SFTP_OP_TIMEOUT, sftp.read_dir(&cwd))
        .await
        .map_err(|_| BastionError::Sftp(format!("读取目录超时 ({cwd})")))?
        .map_err(|e| BastionError::Sftp(format!("读取目录失败 ({cwd}): {e}")))?;

    let mut entries = Vec::new();
    for entry in read_dir {
        let name = entry.file_name();
        if name == "." || name == ".." {
            continue;
        }
        let meta = entry.metadata();
        let ft = entry.file_type();
        let is_dir = ft.is_dir();
        let is_symlink = ft.is_symlink();
        let perms = meta.permissions.unwrap_or(0);
        entries.push(SftpEntry {
            path: join_remote_path(&cwd, &name),
            name,
            is_dir,
            is_symlink,
            size: meta.size.unwrap_or(0),
            permissions: perms & 0o7777,
            permissions_text: format_unix_mode(perms, is_dir, is_symlink),
            modified_at: meta.mtime.map(u64::from),
        });
    }

    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    Ok(SftpDirListing { cwd, entries })
}

pub async fn list_dir(session: &ConnectedSshSession, path: &str) -> Result<SftpDirListing> {
    match list_dir_once(session, path).await {
        Ok(listing) => Ok(listing),
        Err(err) if is_transport_reset_error(&err.to_string()) => {
            session.invalidate_sftp().await;
            list_dir_once(session, path).await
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
