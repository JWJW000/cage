use crate::{BastionError, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);
static VAULT_MUTEX: Mutex<()> = Mutex::new(());

fn default_protocol() -> String {
    "ssh".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct HostProfile {
    pub id: String,
    pub name: String,
    /// "ssh" | "rdp" | "vnc"
    #[serde(default = "default_protocol")]
    pub protocol: String,
    pub hostname: String,
    pub port: u16,
    pub username: String,
    #[serde(default)]
    pub domain: Option<String>,
    /// "auto" | "agent" | "key" | "password"
    pub auth_kind: String,
    pub identity_file: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub identity_files: Vec<String>,
    #[serde(default)]
    pub identities_only: bool,
    pub proxy_jump: Option<String>,
    #[serde(default)]
    pub desktop_width: Option<u16>,
    #[serde(default)]
    pub desktop_height: Option<u16>,
    pub group: String,
    pub tags: Vec<String>,
    /// Optional color accent token: "blue" | "emerald" | "amber" | "coral" | "indigo" | "teal"
    pub color: String,
    pub startup_command: Option<String>,
    pub keepalive_secs: u64,
    #[serde(default)]
    pub forward_agent: bool,
    /// "vault" | "ssh_config"
    pub source: String,
    #[serde(default)]
    pub config_file: Option<String>,
    pub last_connected_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub has_saved_password: bool,
}

impl Default for HostProfile {
    fn default() -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            name: String::new(),
            protocol: "ssh".into(),
            hostname: String::new(),
            port: 22,
            username: "root".into(),
            domain: None,
            auth_kind: "auto".into(),
            identity_file: None,
            identity_files: Vec::new(),
            identities_only: false,
            proxy_jump: None,
            desktop_width: None,
            desktop_height: None,
            group: "默认".into(),
            tags: Vec::new(),
            color: "blue".into(),
            startup_command: None,
            keepalive_secs: 20,
            forward_agent: false,
            source: "vault".into(),
            config_file: None,
            last_connected_at: None,
            has_saved_password: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TunnelSpec {
    pub id: String,
    pub name: String,
    pub host_id: String,
    /// "local" (-L) | "remote" (-R) | "dynamic" (-D SOCKS5)
    pub kind: String,
    pub bind_host: String,
    pub bind_port: u16,
    pub target_host: String,
    pub target_port: u16,
    pub auto_start: bool,
}

impl Default for TunnelSpec {
    fn default() -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            name: String::new(),
            host_id: String::new(),
            kind: "local".into(),
            bind_host: "127.0.0.1".into(),
            bind_port: 8080,
            target_host: "127.0.0.1".into(),
            target_port: 80,
            auto_start: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CommandSnippet {
    pub id: String,
    pub name: String,
    pub group: String,
    pub command: String,
    #[serde(rename = "auto_enter", alias = "auto_run")]
    pub auto_run: bool,
}

impl Default for CommandSnippet {
    fn default() -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            name: String::new(),
            group: "常用".into(),
            command: String::new(),
            auto_run: false,
        }
    }
}

fn default_line_height() -> f32 {
    1.32
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BastionSettings {
    /// "dark" | "light" | "system"
    pub theme: String,
    /// "graphite" | "porcelain" | "tokyo-night" | "nord"
    pub terminal_theme: String,
    #[serde(rename = "terminal_font_family", alias = "font_family")]
    pub font_family: String,
    #[serde(rename = "terminal_font_size", alias = "font_size")]
    pub font_size: u16,
    #[serde(default = "default_line_height")]
    pub terminal_line_height: f32,
    /// "bar" | "block" | "underline"
    pub cursor_style: String,
    pub cursor_blink: bool,
    pub scrollback_lines: u32,
    pub default_shell: String,
    #[serde(rename = "default_keepalive_secs", alias = "keepalive_secs")]
    pub keepalive_secs: u64,
    pub strict_host_key: bool,
    pub telemetry_enabled: bool,
    #[serde(default)]
    pub auto_check_updates: bool,
}

impl Default for BastionSettings {
    fn default() -> Self {
        Self {
            theme: "dark".into(),
            terminal_theme: "tokyo-night".into(),
            font_family: "\"JetBrainsMono Nerd Font Mono\", \"JetBrainsMono Nerd Font\", \"JetBrains Mono\", ui-monospace, \"SF Mono\", Menlo, monospace".into(),
            font_size: 14,
            terminal_line_height: 1.32,
            cursor_style: "block".into(),
            cursor_blink: false,
            scrollback_lines: 10_000,
            default_shell: std::env::var("SHELL").unwrap_or_else(|_| "/bin/zsh".into()),
            keepalive_secs: 20,
            strict_host_key: true,
            telemetry_enabled: true,
            auto_check_updates: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct VaultData {
    pub hosts: Vec<HostProfile>,
    pub tunnels: Vec<TunnelSpec>,
    pub snippets: Vec<CommandSnippet>,
    pub settings: BastionSettings,
}

impl Default for VaultData {
    fn default() -> Self {
        Self {
            hosts: Vec::new(),
            tunnels: Vec::new(),
            snippets: default_snippets(),
            settings: BastionSettings::default(),
        }
    }
}

pub fn default_snippets() -> Vec<CommandSnippet> {
    vec![
        CommandSnippet {
            id: "snip-docker-ps".into(),
            name: "查看运行容器".into(),
            group: "Docker".into(),
            command: "docker ps --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'".into(),
            auto_run: true,
        },
        CommandSnippet {
            id: "snip-ports".into(),
            name: "监听端口".into(),
            group: "诊断".into(),
            command: "ss -tulpn 2>/dev/null || lsof -iTCP -sTCP:LISTEN -P -n".into(),
            auto_run: true,
        },
        CommandSnippet {
            id: "snip-disk".into(),
            name: "磁盘占用 Top 15".into(),
            group: "诊断".into(),
            command: "df -h && du -sh /* 2>/dev/null | sort -hr | head -n 15".into(),
            auto_run: true,
        },
        CommandSnippet {
            id: "snip-gpu".into(),
            name: "GPU 显存状态".into(),
            group: "算力".into(),
            command: "nvidia-smi".into(),
            auto_run: true,
        },
        CommandSnippet {
            id: "snip-journal".into(),
            name: "实时系统日志".into(),
            group: "诊断".into(),
            command: "journalctl -n 100 -f".into(),
            auto_run: false,
        },
    ]
}

pub fn config_dir() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".config").join("bastion"))
}

pub fn vault_path() -> Option<PathBuf> {
    config_dir().map(|d| d.join("vault.json"))
}

pub fn expand_tilde(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed == "~" {
        if let Some(h) = dirs::home_dir() {
            return h;
        }
    }
    if let Some(rest) = trimmed.strip_prefix("~/") {
        if let Some(h) = dirs::home_dir() {
            return h.join(rest);
        }
    }
    PathBuf::from(trimmed)
}

struct TempFileGuard {
    path: PathBuf,
    active: bool,
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub fn ensure_private_dir(dir: &Path) -> Result<()> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    let mut probe = dir.to_path_buf();
    let mut missing: Vec<std::ffi::OsString> = Vec::new();
    loop {
        match fs::symlink_metadata(&probe) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(BastionError::SafetyBlocked(format!(
                        "拒绝访问符号链接目录: {}",
                        probe.display()
                    )));
                }
                if !meta.is_dir() {
                    return Err(BastionError::SafetyBlocked(format!(
                        "目标目录路径不是目录: {}",
                        probe.display()
                    )));
                }
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Some(name) = probe.file_name() {
                    missing.push(name.to_os_string());
                }
                if !probe.pop() {
                    break;
                }
            }
            Err(e) => return Err(BastionError::Io(e)),
        }
    }

    if !missing.is_empty() {
        let mut cur = probe;
        for comp in missing.into_iter().rev() {
            cur.push(comp);
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&cur) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let meta = fs::symlink_metadata(&cur)?;
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return Err(BastionError::SafetyBlocked(format!(
                            "拒绝访问符号链接或非目录路径: {}",
                            cur.display()
                        )));
                    }
                }
                Err(e) => return Err(BastionError::Io(e)),
            }
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

pub fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if parent != Path::new(".") {
        ensure_private_dir(parent)?;
    }
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(BastionError::SafetyBlocked(format!(
                    "拒绝覆盖符号链接文件: {}",
                    path.display()
                )));
            }
            if meta.is_dir() {
                return Err(BastionError::SafetyBlocked(format!(
                    "拒绝覆盖目录路径: {}",
                    path.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(BastionError::Io(e)),
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| BastionError::InvalidInput("无效目标文件路径".into()))?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
    let mut guard = TempFileGuard {
        path: tmp.clone(),
        active: true,
    };
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, path)?;
    guard.active = false;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn backup_corrupt_vault(path: &Path, raw: &[u8]) -> Option<PathBuf> {
    let fname = path.file_name()?.to_str()?;
    let ts = Utc::now().timestamp_millis();
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let backup = path.with_file_name(format!("{fname}.corrupt.{ts}.{seq}"));
    if write_private_atomic(&backup, raw).is_ok() {
        Some(backup)
    } else {
        None
    }
}

/// Fail-closed vault loader for mutators: returns `Ok(VaultData::default())` ONLY when
/// the file genuinely does not exist (`NotFound`). Refuses symlinks and backs up
/// corrupt JSON files to `vault.json.corrupt.<ts>` before returning `Err`.
pub fn load_vault_strict_at(path: &Path) -> Result<VaultData> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(VaultData::default()),
        Err(e) => return Err(BastionError::Io(e)),
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(BastionError::SafetyBlocked(format!(
                    "拒绝读取符号链接 vault: {}",
                    path.display()
                )));
            }
            if !meta.is_file() {
                return Err(BastionError::SafetyBlocked(format!(
                    "vault 路径不是普通文件: {}",
                    path.display()
                )));
            }
        }
    }
    let raw = fs::read_to_string(path)?;
    match serde_json::from_str::<VaultData>(&raw) {
        Ok(data) => Ok(data),
        Err(parse_err) => {
            let detail = if let Some(backup) = backup_corrupt_vault(path, raw.as_bytes()) {
                format!(
                    "Vault 配置文件损坏（已备份至 {}），已拒绝覆盖以防数据丢失: {parse_err}",
                    backup.display()
                )
            } else {
                format!("Vault 配置文件损坏，已拒绝覆盖以防数据丢失: {parse_err}")
            };
            Err(BastionError::SafetyBlocked(detail))
        }
    }
}

pub fn load_vault_at(path: &Path) -> VaultData {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.is_file() => fs::read_to_string(path)
            .ok()
            .and_then(|raw| serde_json::from_str::<VaultData>(&raw).ok())
            .unwrap_or_default(),
        _ => VaultData::default(),
    }
}

pub fn load_vault() -> VaultData {
    vault_path()
        .map(|p| load_vault_at(&p))
        .unwrap_or_default()
}

pub fn save_vault_at(path: &Path, data: &VaultData) -> Result<()> {
    let json = serde_json::to_vec_pretty(data)?;
    write_private_atomic(path, &json)
}

pub fn save_vault(data: &VaultData) -> Result<()> {
    let path = vault_path().ok_or_else(|| BastionError::NotFound("无法定位用户目录".into()))?;
    save_vault_at(&path, data)
}

fn acquire_vault_file_lock(vault_file: &Path) -> Result<fs::File> {
    let parent = vault_file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if parent != Path::new(".") {
        ensure_private_dir(parent)?;
    }
    let lock_path = parent.join(".vault.lock");
    if let Ok(meta) = fs::symlink_metadata(&lock_path) {
        if meta.file_type().is_symlink() {
            return Err(BastionError::SafetyBlocked(format!(
                "拒绝访问符号链接锁文件: {}",
                lock_path.display()
            )));
        }
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let lock_file = opts.open(&lock_path)?;
    lock_file.lock()?;
    Ok(lock_file)
}

pub fn mutate_vault_at<T, F>(path: &Path, mutator: F) -> Result<T>
where
    F: FnOnce(&mut VaultData) -> Result<(bool, T)>,
{
    let _proc_guard = VAULT_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let _file_lock = acquire_vault_file_lock(path)?;
    let mut vault = load_vault_strict_at(path)?;
    let (dirty, res) = mutator(&mut vault)?;
    if dirty {
        save_vault_at(path, &vault)?;
    }
    Ok(res)
}

fn mutate_vault<T, F>(mutator: F) -> Result<T>
where
    F: FnOnce(&mut VaultData) -> Result<(bool, T)>,
{
    let path = vault_path().ok_or_else(|| BastionError::NotFound("无法定位用户目录".into()))?;
    mutate_vault_at(&path, mutator)
}

pub fn validate_host(host: &mut HostProfile) -> Result<()> {
    host.name = host.name.trim().to_string();
    host.hostname = host.hostname.trim().to_string();
    host.username = host.username.trim().to_string();
    host.protocol = match host.protocol.trim().to_ascii_lowercase().as_str() {
        "rdp" => "rdp".into(),
        "vnc" => "vnc".into(),
        "stream" => "stream".into(),
        _ => "ssh".into(),
    };
    host.domain = host
        .domain
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if host.hostname.is_empty() || host.hostname.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(BastionError::InvalidInput("主机地址不能为空或包含空白字符".into()));
    }
    if host.port == 0 {
        host.port = match host.protocol.as_str() {
            "rdp" => 3389,
            "vnc" => 5900,
            _ => 22,
        };
    }
    if host.name.is_empty() {
        host.name = host.hostname.clone();
    }
    if host.username.is_empty() && host.protocol != "vnc" {
        host.username = if host.protocol == "rdp" {
            "Administrator".into()
        } else {
            std::env::var("USER").unwrap_or_else(|_| "root".into())
        };
    }
    if host.id.trim().is_empty() {
        host.id = uuid::Uuid::new_v4().to_string();
    }
    if host.group.trim().is_empty() {
        host.group = "默认".into();
    }
    host.auth_kind = match host.auth_kind.trim().to_ascii_lowercase().as_str() {
        "agent" | "key" | "password" => host.auth_kind.trim().to_ascii_lowercase(),
        _ => {
            if host.protocol == "rdp" || host.protocol == "vnc" {
                "password".into()
            } else {
                "auto".into()
            }
        }
    };
    host.source = "vault".into();
    host.keepalive_secs = host.keepalive_secs.clamp(5, 300);
    Ok(())
}

pub fn upsert_host(mut host: HostProfile) -> Result<HostProfile> {
    validate_host(&mut host)?;
    mutate_vault(|vault| {
        if let Some(existing) = vault.hosts.iter_mut().find(|h| h.id == host.id) {
            *existing = host.clone();
        } else {
            vault.hosts.push(host.clone());
        }
        Ok((true, host))
    })
}

pub fn delete_host(host_id: &str) -> Result<bool> {
    let removed = mutate_vault(|vault| {
        let prev = vault.hosts.len();
        vault.hosts.retain(|h| h.id != host_id);
        vault.tunnels.retain(|t| t.host_id != host_id);
        let removed = vault.hosts.len() != prev;
        Ok((removed, removed))
    })?;
    if removed {
        let _ = crate::keychain::delete_host_password(host_id);
    }
    Ok(removed)
}

pub fn touch_host_connected(host_id: &str) {
    let _ = mutate_vault(|vault| {
        if let Some(h) = vault.hosts.iter_mut().find(|h| h.id == host_id) {
            h.last_connected_at = Some(Utc::now());
            Ok((true, ()))
        } else {
            Ok((false, ()))
        }
    });
}

pub fn upsert_tunnel(mut tunnel: TunnelSpec) -> Result<TunnelSpec> {
    tunnel.name = tunnel.name.trim().to_string();
    tunnel.bind_host = if tunnel.bind_host.trim().is_empty() {
        "127.0.0.1".into()
    } else {
        tunnel.bind_host.trim().to_string()
    };
    tunnel.target_host = if tunnel.target_host.trim().is_empty() {
        "127.0.0.1".into()
    } else {
        tunnel.target_host.trim().to_string()
    };
    tunnel.kind = match tunnel.kind.trim().to_ascii_lowercase().as_str() {
        "remote" | "r" => "remote".into(),
        "dynamic" | "socks5" | "d" => "dynamic".into(),
        _ => "local".into(),
    };
    if tunnel.bind_port == 0 {
        return Err(BastionError::InvalidInput("监听端口不能为 0".into()));
    }
    if tunnel.kind != "dynamic" && tunnel.target_port == 0 {
        return Err(BastionError::InvalidInput("目标端口不能为 0".into()));
    }
    if tunnel.id.trim().is_empty() {
        tunnel.id = uuid::Uuid::new_v4().to_string();
    }
    if tunnel.name.is_empty() {
        tunnel.name = match tunnel.kind.as_str() {
            "dynamic" => format!("SOCKS5 :{}", tunnel.bind_port),
            "remote" => format!("R :{} → {}:{}", tunnel.bind_port, tunnel.target_host, tunnel.target_port),
            _ => format!("L :{} → {}:{}", tunnel.bind_port, tunnel.target_host, tunnel.target_port),
        };
    }
    mutate_vault(|vault| {
        if let Some(existing) = vault.tunnels.iter_mut().find(|t| t.id == tunnel.id) {
            *existing = tunnel.clone();
        } else {
            vault.tunnels.push(tunnel.clone());
        }
        Ok((true, tunnel))
    })
}

pub fn delete_tunnel(tunnel_id: &str) -> Result<bool> {
    mutate_vault(|vault| {
        let prev = vault.tunnels.len();
        vault.tunnels.retain(|t| t.id != tunnel_id);
        let removed = vault.tunnels.len() != prev;
        Ok((removed, removed))
    })
}

pub fn upsert_snippet(mut snippet: CommandSnippet) -> Result<CommandSnippet> {
    snippet.name = snippet.name.trim().to_string();
    snippet.command = snippet.command.trim().to_string();
    if snippet.command.is_empty() {
        return Err(BastionError::InvalidInput("命令内容不能为空".into()));
    }
    if snippet.name.is_empty() {
        snippet.name = snippet.command.chars().take(28).collect();
    }
    if snippet.group.trim().is_empty() {
        snippet.group = "常用".into();
    }
    if snippet.id.trim().is_empty() {
        snippet.id = uuid::Uuid::new_v4().to_string();
    }
    mutate_vault(|vault| {
        if let Some(existing) = vault.snippets.iter_mut().find(|s| s.id == snippet.id) {
            *existing = snippet.clone();
        } else {
            vault.snippets.push(snippet.clone());
        }
        Ok((true, snippet))
    })
}

pub fn delete_snippet(snippet_id: &str) -> Result<bool> {
    mutate_vault(|vault| {
        let prev = vault.snippets.len();
        vault.snippets.retain(|s| s.id != snippet_id);
        let removed = vault.snippets.len() != prev;
        Ok((removed, removed))
    })
}

pub fn save_settings(mut settings: BastionSettings) -> Result<BastionSettings> {
    settings.font_size = settings.font_size.clamp(10, 24);
    if !settings.terminal_line_height.is_finite() {
        settings.terminal_line_height = default_line_height();
    }
    settings.terminal_line_height = settings.terminal_line_height.clamp(1.0, 1.8);
    settings.scrollback_lines = settings.scrollback_lines.clamp(500, 100_000);
    settings.keepalive_secs = settings.keepalive_secs.clamp(5, 300);
    mutate_vault(|vault| {
        vault.settings = settings.clone();
        Ok((true, settings))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_serde_matches_frontend_wire_schema_and_legacy_aliases() {
        let s = BastionSettings {
            font_family: "ui-monospace, Menlo".into(),
            font_size: 14,
            keepalive_secs: 30,
            ..Default::default()
        };
        let v = serde_json::to_value(&s).unwrap();
        assert_eq!(v["terminal_font_family"], "ui-monospace, Menlo");
        assert_eq!(v["terminal_font_size"], 14);
        assert_eq!(v["default_keepalive_secs"], 30);

        let legacy: BastionSettings = serde_json::from_str(
            r#"{"font_family":"SF Mono","font_size":15,"keepalive_secs":45}"#,
        )
        .unwrap();
        assert_eq!(legacy.font_family, "SF Mono");
        assert_eq!(legacy.font_size, 15);
        assert_eq!(legacy.keepalive_secs, 45);

        let wire: BastionSettings = serde_json::from_str(
            r#"{"terminal_font_family":"JetBrainsMono Nerd Font","terminal_font_size":16,"default_keepalive_secs":25}"#,
        )
        .unwrap();
        assert_eq!(wire.font_family, "JetBrainsMono Nerd Font");
        assert_eq!(wire.font_size, 16);
        assert_eq!(wire.keepalive_secs, 25);
        assert!((wire.terminal_line_height - 1.32).abs() < f32::EPSILON);
        assert!((default_line_height() - 1.32).abs() < f32::EPSILON);
    }

    #[test]
    fn corrupt_vault_fails_closed_and_creates_private_backup() {
        let dir = std::env::temp_dir().join(format!("bastion-vault-corrupt-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vault.json");
        fs::write(&path, "{ invalid json !!!").unwrap();

        let err = mutate_vault_at(&path, |v| {
            v.hosts.push(HostProfile {
                id: "new".into(),
                name: "new".into(),
                hostname: "10.0.0.1".into(),
                ..Default::default()
            });
            Ok((true, ()))
        })
        .unwrap_err();
        assert!(matches!(err, BastionError::SafetyBlocked(_)));

        // Original corrupt file must NOT be wiped.
        assert_eq!(fs::read_to_string(&path).unwrap(), "{ invalid json !!!");

        // Backup file `vault.json.corrupt.<ts>` must exist with identical content and 0600 mode.
        let backups: Vec<PathBuf> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("vault.json.corrupt."))
            })
            .collect();
        assert_eq!(backups.len(), 1, "expected exactly 1 corrupt backup");
        assert_eq!(fs::read_to_string(&backups[0]).unwrap(), "{ invalid json !!!");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&backups[0]).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_vault_mutations_are_serialized_without_lost_updates() {
        let dir = std::env::temp_dir().join(format!("bastion-vault-conc-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vault.json");

        std::thread::scope(|s| {
            for idx in 0..8usize {
                let p = path.clone();
                s.spawn(move || {
                    mutate_vault_at(&p, |v| {
                        v.hosts.push(HostProfile {
                            id: format!("h-{idx}"),
                            name: format!("host-{idx}"),
                            hostname: format!("10.0.0.{}", idx + 1),
                            ..Default::default()
                        });
                        Ok((true, ()))
                    })
                    .unwrap();
                });
            }
        });

        let final_vault = load_vault_strict_at(&path).unwrap();
        assert_eq!(final_vault.hosts.len(), 8);
        let _ = fs::remove_dir_all(&dir);
    }
}
