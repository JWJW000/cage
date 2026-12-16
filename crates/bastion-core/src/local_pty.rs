use crate::ssh::{SessionSummary, TerminalExitEvent, TerminalOutputChunk};
use crate::{BastionError, Result};
use base64::Engine as _;
use chrono::Utc;
use portable_pty::{native_pty_system, Child, ChildKiller, CommandBuilder, MasterPty, PtySize};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::mpsc as std_mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, RwLock};

const PTY_OUTPUT_COALESCE_WINDOW: Duration = Duration::from_millis(4);
const PTY_OUTPUT_COALESCE_MAX: usize = 32 * 1024;
const PTY_WRITE_COALESCE_MAX: usize = 32 * 1024;

struct ManagedLocalPty {
    summary: SessionSummary,
    master: Mutex<Box<dyn MasterPty + Send>>,
    write_tx: std_mpsc::SyncSender<Vec<u8>>,
    killer: Mutex<Box<dyn ChildKiller + Send + Sync>>,
    child_pid: Option<u32>,
}

struct SpawnedLocalPty {
    shell_name: String,
    master: Box<dyn MasterPty + Send>,
    child: Box<dyn Child + Send + Sync>,
    child_pid: Option<u32>,
    killer: Box<dyn ChildKiller + Send + Sync>,
    reader: Box<dyn Read + Send>,
    writer: Box<dyn Write + Send>,
}

#[cfg(unix)]
fn kill_process_group(pid: u32) {
    extern "C" {
        fn getpgid(pid: i32) -> i32;
        fn kill(pid: i32, sig: i32) -> i32;
    }
    const SIGHUP: i32 = 1;
    const SIGKILL: i32 = 9;
    const SIGTERM: i32 = 15;

    let Ok(pid_i32) = i32::try_from(pid) else {
        return;
    };
    if pid_i32 <= 1 {
        return;
    }
    unsafe {
        let my_pgid = getpgid(0);
        let child_pgid = getpgid(pid_i32);
        if child_pgid > 1 && child_pgid != my_pgid {
            let _ = kill(-child_pgid, SIGHUP);
            let _ = kill(-child_pgid, SIGTERM);
            let _ = kill(-child_pgid, SIGKILL);
        }
    }
}

fn terminate_pty_child(pid: Option<u32>, killer: &Mutex<Box<dyn ChildKiller + Send + Sync>>) {
    #[cfg(unix)]
    if let Some(p) = pid {
        kill_process_group(p);
    }
    #[cfg(not(unix))]
    let _ = pid;
    if let Ok(mut k) = killer.lock() {
        let _ = k.kill();
    }
}

fn supports_login_flag(shell_name: &str) -> bool {
    matches!(
        shell_name.to_ascii_lowercase().as_str(),
        "sh" | "bash" | "zsh" | "fish" | "ksh" | "mksh" | "dash" | "ash" | "csh" | "tcsh"
    )
}

fn flush_pty_output(
    out_buf: &mut Vec<u8>,
    flush_deadline: &mut Option<tokio::time::Instant>,
    session_id: &str,
    output_tx: &mpsc::UnboundedSender<TerminalOutputChunk>,
) -> bool {
    *flush_deadline = None;
    if out_buf.is_empty() {
        return true;
    }
    let encoded = base64::engine::general_purpose::STANDARD.encode(&out_buf);
    out_buf.clear();
    output_tx
        .send(TerminalOutputChunk {
            session_id: session_id.to_string(),
            data_b64: encoded,
        })
        .is_ok()
}

fn spawn_local_pty_blocking(
    cols: u16,
    rows: u16,
    cwd: Option<String>,
    shell_override: Option<String>,
) -> Result<SpawnedLocalPty> {
    let shell_path = resolve_shell_path(shell_override.as_deref());
    let shell_name = PathBuf::from(&shell_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("shell")
        .to_string();

    let pty_system = native_pty_system();
    let pair = pty_system
        .openpty(PtySize {
            rows: rows.max(8),
            cols: cols.max(20),
            pixel_width: 0,
            pixel_height: 0,
        })
        .map_err(|e| BastionError::Ssh(format!("创建本地 PTY 失败: {e}")))?;

    let mut cmd = CommandBuilder::new(&shell_path);
    if cfg!(unix) && supports_login_flag(&shell_name) {
        cmd.arg("-l");
    }
    cmd.env("TERM", "xterm-256color");
    cmd.env("COLORTERM", "truecolor");
    cmd.env("TERM_PROGRAM", "Bastion");
    if std::env::var_os("LANG").is_none() {
        cmd.env("LANG", "en_US.UTF-8");
    }

    let work_dir = cwd
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .or_else(dirs::home_dir);
    if let Some(dir) = work_dir {
        cmd.cwd(dir);
    }

    let child = pair
        .slave
        .spawn_command(cmd)
        .map_err(|e| BastionError::Ssh(format!("启动本地 Shell 失败 ({shell_path}): {e}")))?;
    let child_pid = child.process_id();
    let killer = child.clone_killer();
    drop(pair.slave);

    let reader = match pair.master.try_clone_reader() {
        Ok(r) => r,
        Err(e) => {
            let k_mutex = Mutex::new(killer);
            terminate_pty_child(child_pid, &k_mutex);
            return Err(BastionError::Ssh(format!("打开本地 PTY 读取端失败: {e}")));
        }
    };
    let writer = match pair.master.take_writer() {
        Ok(w) => w,
        Err(e) => {
            let k_mutex = Mutex::new(killer);
            terminate_pty_child(child_pid, &k_mutex);
            return Err(BastionError::Ssh(format!("打开本地 PTY 写入端失败: {e}")));
        }
    };

    Ok(SpawnedLocalPty {
        shell_name,
        master: pair.master,
        child,
        child_pid,
        killer,
        reader,
        writer,
    })
}

/// Manages real native local login shells (`BastionSettings::default_shell` / `$SHELL`) via
/// `portable-pty` with non-blocking FIFO writer channels, 4ms / 32 KB output coalescing,
/// offloaded blocking spawn, and automatic cleanup on shell exit or app shutdown.
#[derive(Default)]
pub struct LocalPtyRegistry {
    sessions: Arc<RwLock<HashMap<String, Arc<ManagedLocalPty>>>>,
}

impl LocalPtyRegistry {
    pub fn new() -> Self {
        Self {
            sessions: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub async fn spawn_shell(
        &self,
        cols: u16,
        rows: u16,
        cwd: Option<String>,
        output_tx: mpsc::UnboundedSender<TerminalOutputChunk>,
        exit_tx: mpsc::UnboundedSender<TerminalExitEvent>,
    ) -> Result<SessionSummary> {
        self.spawn_shell_with_shell(cols, rows, cwd, None, output_tx, exit_tx)
            .await
    }

    pub async fn spawn_shell_with_shell(
        &self,
        cols: u16,
        rows: u16,
        cwd: Option<String>,
        shell_override: Option<String>,
        output_tx: mpsc::UnboundedSender<TerminalOutputChunk>,
        exit_tx: mpsc::UnboundedSender<TerminalExitEvent>,
    ) -> Result<SessionSummary> {
        let session_id = format!("local-{}", uuid::Uuid::new_v4().simple());

        // Offload blocking vault/shell detection, openpty, and fork/exec off Tokio worker threads.
        let spawned = tokio::task::spawn_blocking(move || {
            spawn_local_pty_blocking(cols, rows, cwd, shell_override)
        })
        .await
        .map_err(|e| BastionError::Ssh(format!("本地 PTY 启动任务中断: {e}")))??;

        let SpawnedLocalPty {
            shell_name,
            master,
            mut child,
            child_pid,
            killer,
            mut reader,
            mut writer,
        } = spawned;

        let user = std::env::var("USER")
            .or_else(|_| std::env::var("USERNAME"))
            .unwrap_or_else(|_| "local".into());

        let summary = SessionSummary {
            session_id: session_id.clone(),
            host_id: None,
            label: format!("本地 · {shell_name}"),
            hostname: "localhost".into(),
            port: 0,
            username: user,
            connected_at: Utc::now(),
            kind: "local".into(),
            desktop_width: None,
            desktop_height: None,
        };

        let killer_mutex = Mutex::new(killer);

        // Dedicated bounded FIFO writer thread prevents blocking Tokio worker threads during paste bursts
        let (write_tx, write_rx) = std_mpsc::sync_channel::<Vec<u8>>(256);
        let short_id = &session_id[..12.min(session_id.len())];
        if let Err(err) = std::thread::Builder::new()
            .name(format!("bastion-pty-w-{short_id}"))
            .spawn(move || {
                while let Ok(mut bytes) = write_rx.recv() {
                    // Drain rapid consecutive keystrokes into a bounded batch (<= 32KB)
                    while bytes.len() < PTY_WRITE_COALESCE_MAX {
                        match write_rx.try_recv() {
                            Ok(more) => bytes.extend_from_slice(&more),
                            Err(_) => break,
                        }
                    }
                    if writer.write_all(&bytes).is_err() || writer.flush().is_err() {
                        break;
                    }
                }
            })
        {
            terminate_pty_child(child_pid, &killer_mutex);
            return Err(BastionError::Io(err));
        }

        // Dedicated OS reader thread forwards raw bytes into a bounded async channel so a
        // lightweight Tokio coalescer can batch output over a 4ms / 32 KB window before Base64.
        let (raw_tx, mut raw_rx) = mpsc::channel::<Vec<u8>>(64);
        let (exit_reason_tx, exit_reason_rx) = oneshot::channel::<String>();
        if let Err(err) = std::thread::Builder::new()
            .name(format!("bastion-pty-r-{short_id}"))
            .spawn(move || {
                let mut buf = [0u8; 16 * 1024];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            if raw_tx.blocking_send(buf[..n].to_vec()).is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                drop(raw_tx);
                let reason = match child.wait() {
                    Ok(status) => format!("exit {}", status.exit_code()),
                    Err(_) => "closed".into(),
                };
                let _ = exit_reason_tx.send(reason);
            })
        {
            terminate_pty_child(child_pid, &killer_mutex);
            return Err(BastionError::Io(err));
        }

        let (inserted_tx, inserted_rx) = oneshot::channel::<()>();
        let sid_coalesce = session_id.clone();
        let sessions_weak = Arc::downgrade(&self.sessions);
        tokio::spawn(async move {
            let mut out_buf: Vec<u8> = Vec::with_capacity(4096);
            let mut flush_deadline: Option<tokio::time::Instant> = None;

            loop {
                tokio::select! {
                    biased;
                    maybe_chunk = raw_rx.recv() => {
                        match maybe_chunk {
                            Some(bytes) => {
                                out_buf.extend_from_slice(&bytes);
                                if out_buf.len() >= PTY_OUTPUT_COALESCE_MAX {
                                    if !flush_pty_output(
                                        &mut out_buf,
                                        &mut flush_deadline,
                                        &sid_coalesce,
                                        &output_tx,
                                    ) {
                                        break;
                                    }
                                } else {
                                    flush_deadline.get_or_insert_with(|| {
                                        tokio::time::Instant::now() + PTY_OUTPUT_COALESCE_WINDOW
                                    });
                                }
                            }
                            None => break,
                        }
                    }
                    _ = async {
                        if let Some(deadline) = flush_deadline {
                            tokio::time::sleep_until(deadline).await;
                        }
                    }, if flush_deadline.is_some() => {
                        if !flush_pty_output(
                            &mut out_buf,
                            &mut flush_deadline,
                            &sid_coalesce,
                            &output_tx,
                        ) {
                            break;
                        }
                    }
                }
            }

            let _ = flush_pty_output(&mut out_buf, &mut flush_deadline, &sid_coalesce, &output_tx);
            drop(raw_rx);

            let reason = exit_reason_rx.await.unwrap_or_else(|_| "closed".into());
            let _ = inserted_rx.await;
            if let Some(map_arc) = sessions_weak.upgrade() {
                map_arc.write().await.remove(&sid_coalesce);
            }
            let _ = exit_tx.send(TerminalExitEvent {
                session_id: sid_coalesce,
                reason,
            });
        });

        let entry = Arc::new(ManagedLocalPty {
            summary: summary.clone(),
            master: Mutex::new(master),
            write_tx,
            killer: killer_mutex,
            child_pid,
        });
        self.sessions.write().await.insert(session_id, entry);
        let _ = inserted_tx.send(());

        Ok(summary)
    }

    pub async fn list(&self) -> Vec<SessionSummary> {
        self.sessions
            .read()
            .await
            .values()
            .map(|e| e.summary.clone())
            .collect()
    }

    pub async fn has(&self, session_id: &str) -> bool {
        self.sessions.read().await.contains_key(session_id)
    }

    pub async fn write(&self, session_id: &str, bytes: &[u8]) -> Result<()> {
        let entry = self
            .sessions
            .read()
            .await
            .get(session_id)
            .cloned()
            .ok_or_else(|| BastionError::NotFound(format!("本地终端不存在: {session_id}")))?;
        let tx = entry.write_tx.clone();
        let payload = bytes.to_vec();
        match tx.try_send(payload) {
            Ok(()) => Ok(()),
            Err(std_mpsc::TrySendError::Full(buf)) => {
                tokio::task::spawn_blocking(move || tx.send(buf))
                    .await
                    .map_err(|_| BastionError::Ssh("本地终端写入任务中断".into()))?
                    .map_err(|_| BastionError::Ssh("本地终端已关闭".into()))
            }
            Err(std_mpsc::TrySendError::Disconnected(_)) => {
                Err(BastionError::Ssh("本地终端已关闭".into()))
            }
        }
    }

    pub async fn resize(&self, session_id: &str, cols: u16, rows: u16) -> Result<()> {
        let entry = self
            .sessions
            .read()
            .await
            .get(session_id)
            .cloned()
            .ok_or_else(|| BastionError::NotFound(format!("本地终端不存在: {session_id}")))?;
        let master = entry
            .master
            .lock()
            .map_err(|_| BastionError::Ssh("本地终端尺寸锁异常".into()))?;
        master
            .resize(PtySize {
                rows: rows.max(8),
                cols: cols.max(20),
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|e| BastionError::Ssh(format!("调整本地终端尺寸失败: {e}")))?;
        Ok(())
    }

    pub async fn close(&self, session_id: &str) -> Result<()> {
        if let Some(entry) = self.sessions.write().await.remove(session_id) {
            terminate_pty_child(entry.child_pid, &entry.killer);
        }
        Ok(())
    }

    pub async fn close_all(&self) {
        let entries: Vec<Arc<ManagedLocalPty>> =
            self.sessions.write().await.drain().map(|(_, v)| v).collect();
        for entry in entries {
            terminate_pty_child(entry.child_pid, &entry.killer);
        }
    }
}

fn resolve_shell_path(shell_override: Option<&str>) -> String {
    if let Some(override_sh) = shell_override.map(str::trim).filter(|s| !s.is_empty()) {
        if PathBuf::from(override_sh).is_file() {
            return override_sh.to_string();
        }
    }
    detect_default_shell()
}

fn detect_default_shell() -> String {
    let configured = crate::vault::load_vault().settings.default_shell;
    let configured_trimmed = configured.trim();
    if !configured_trimmed.is_empty() && PathBuf::from(configured_trimmed).is_file() {
        return configured_trimmed.to_string();
    }
    if let Ok(sh) = std::env::var("SHELL") {
        if !sh.trim().is_empty() && PathBuf::from(&sh).is_file() {
            return sh;
        }
    }
    for candidate in ["/bin/zsh", "/bin/bash", "/bin/sh"] {
        if PathBuf::from(candidate).is_file() {
            return candidate.to_string();
        }
    }
    "/bin/sh".into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_flag_skipped_for_non_posix_shells() {
        assert!(supports_login_flag("zsh"));
        assert!(supports_login_flag("bash"));
        assert!(supports_login_flag("sh"));
        assert!(supports_login_flag("fish"));
        assert!(!supports_login_flag("nu"));
        assert!(!supports_login_flag("pwsh"));
        assert!(!supports_login_flag("elvish"));
        assert!(!supports_login_flag("xonsh"));
    }
}
