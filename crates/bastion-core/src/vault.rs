use crate::{BastionError, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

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

pub fn ensure_private_dir(dir: &Path) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            return Err(BastionError::SafetyBlocked(format!(
                "拒绝访问符号链接目录: {}",
                dir.display()
            )));
        }
    }
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

pub fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(BastionError::SafetyBlocked(format!(
                "拒绝覆盖符号链接文件: {}",
                path.display()
            )));
        }
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("tmp.{}.{seq}", std::process::id()));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub fn load_vault_at(path: &Path) -> VaultData {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return VaultData::default();
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return VaultData::default();
    }
    let Ok(raw) = fs::read_to_string(path) else {
        return VaultData::default();
    };
    serde_json::from_str::<VaultData>(&raw).unwrap_or_default()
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
    let mut vault = load_vault();
    if let Some(existing) = vault.hosts.iter_mut().find(|h| h.id == host.id) {
        *existing = host.clone();
    } else {
        vault.hosts.push(host.clone());
    }
    save_vault(&vault)?;
    Ok(host)
}

pub fn delete_host(host_id: &str) -> Result<bool> {
    let mut vault = load_vault();
    let prev = vault.hosts.len();
    vault.hosts.retain(|h| h.id != host_id);
    vault.tunnels.retain(|t| t.host_id != host_id);
    let removed = vault.hosts.len() != prev;
    if removed {
        save_vault(&vault)?;
        let _ = crate::keychain::delete_host_password(host_id);
    }
    Ok(removed)
}

pub fn touch_host_connected(host_id: &str) {
    let mut vault = load_vault();
    if let Some(h) = vault.hosts.iter_mut().find(|h| h.id == host_id) {
        h.last_connected_at = Some(Utc::now());
        let _ = save_vault(&vault);
    }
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
    let mut vault = load_vault();
    if let Some(existing) = vault.tunnels.iter_mut().find(|t| t.id == tunnel.id) {
        *existing = tunnel.clone();
    } else {
        vault.tunnels.push(tunnel.clone());
    }
    save_vault(&vault)?;
    Ok(tunnel)
}

pub fn delete_tunnel(tunnel_id: &str) -> Result<bool> {
    let mut vault = load_vault();
    let prev = vault.tunnels.len();
    vault.tunnels.retain(|t| t.id != tunnel_id);
    let removed = vault.tunnels.len() != prev;
    if removed {
        save_vault(&vault)?;
    }
    Ok(removed)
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
    let mut vault = load_vault();
    if let Some(existing) = vault.snippets.iter_mut().find(|s| s.id == snippet.id) {
        *existing = snippet.clone();
    } else {
        vault.snippets.push(snippet.clone());
    }
    save_vault(&vault)?;
    Ok(snippet)
}

pub fn delete_snippet(snippet_id: &str) -> Result<bool> {
    let mut vault = load_vault();
    let prev = vault.snippets.len();
    vault.snippets.retain(|s| s.id != snippet_id);
    let removed = vault.snippets.len() != prev;
    if removed {
        save_vault(&vault)?;
    }
    Ok(removed)
}

pub fn save_settings(mut settings: BastionSettings) -> Result<BastionSettings> {
    settings.font_size = settings.font_size.clamp(10, 24);
    if !settings.terminal_line_height.is_finite() {
        settings.terminal_line_height = 1.38;
    }
    settings.terminal_line_height = settings.terminal_line_height.clamp(1.0, 1.8);
    settings.scrollback_lines = settings.scrollback_lines.clamp(500, 100_000);
    settings.keepalive_secs = settings.keepalive_secs.clamp(5, 300);
    let mut vault = load_vault();
    vault.settings = settings.clone();
    save_vault(&vault)?;
    Ok(settings)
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
    }
}
