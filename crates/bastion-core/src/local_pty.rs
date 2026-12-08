use crate::ssh::{SessionSummary, TerminalExitEvent, TerminalOutputChunk};
use crate::{BastionError, Result};
use base64::Engine as _;
use chrono::Utc;
use portable_pty::{native_pty_system, ChildKiller, CommandBuilder, MasterPty, PtySize};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::sync::{mpsc, RwLock};

struct ManagedLocalPty {
    summary: SessionSummary,
    master: Mutex<Box<dyn MasterPty + Send>>,
    writer: Mutex<Box<dyn Write + Send>>,
    killer: Mutex<Box<dyn ChildKiller + Send + Sync>>,
}

/// Manages real native local login shells (`$SHELL`) via `portable-pty` so Bastion works
/// immediately as a fast native terminal even before connecting to remote SSH servers.
#[derive(Default)]
pub struct LocalPtyRegistry {
    sessions: RwLock<HashMap<String, Arc<ManagedLocalPty>>>,
}

impl LocalPtyRegistry {
    pub fn new() -> Self {
        Self {
            sessions: RwLock::new(HashMap::new()),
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
        let session_id = format!("local-{}", uuid::Uuid::new_v4().simple());
        let shell_path = detect_default_shell();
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
        if cfg!(unix) {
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

        let mut child = pair
            .slave
            .spawn_command(cmd)
            .map_err(|e| BastionError::Ssh(format!("启动本地 Shell 失败 ({shell_path}): {e}")))?;
        let killer = child.clone_killer();
        drop(pair.slave);

        let mut reader = pair
            .master
            .try_clone_reader()
            .map_err(|e| BastionError::Ssh(format!("打开本地 PTY 读取端失败: {e}")))?;
        let writer = pair
            .master
            .take_writer()
            .map_err(|e| BastionError::Ssh(format!("打开本地 PTY 写入端失败: {e}")))?;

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
        };

        let entry = Arc::new(ManagedLocalPty {
            summary: summary.clone(),
            master: Mutex::new(pair.master),
            writer: Mutex::new(writer),
            killer: Mutex::new(killer),
        });
        self.sessions.write().await.insert(session_id.clone(), entry);

        let sid_reader = session_id.clone();
        std::thread::Builder::new()
            .name(format!("bastion-pty-{}", &sid_reader[..12.min(sid_reader.len())]))
            .spawn(move || {
                let mut buf = [0u8; 8192];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            let encoded = base64::engine::general_purpose::STANDARD.encode(&buf[..n]);
                            if output_tx
                                .send(TerminalOutputChunk {
                                    session_id: sid_reader.clone(),
                                    data_b64: encoded,
                                })
                                .is_err()
                            {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let reason = match child.wait() {
                    Ok(status) => format!("exit {}", status.exit_code()),
                    Err(_) => "closed".into(),
                };
                let _ = exit_tx.send(TerminalExitEvent {
                    session_id: sid_reader,
                    reason,
                });
            })
            .map_err(BastionError::Io)?;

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
        let mut writer = entry
            .writer
            .lock()
            .map_err(|_| BastionError::Ssh("本地终端写入锁异常".into()))?;
        writer.write_all(bytes)?;
        writer.flush()?;
        Ok(())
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
            if let Ok(mut killer) = entry.killer.lock() {
                let _ = killer.kill();
            }
        }
        Ok(())
    }
}

fn detect_default_shell() -> String {
    if let Ok(sh) = std::env::var("SHELL") {
        if !sh.trim().is_empty() && PathBuf::from(&sh).exists() {
            return sh;
        }
    }
    for candidate in ["/bin/zsh", "/bin/bash", "/bin/sh"] {
        if PathBuf::from(candidate).exists() {
            return candidate.to_string();
        }
    }
    "/bin/sh".into()
}
