use super::keys::read_first_line_fast;
use super::parser::{default_ssh_config_path, is_wildcard_pattern, split_ssh_config_line};
use super::SshConfigHostInput;
use crate::vault::{expand_tilde, write_private_atomic};
use crate::{BastionError, Result};
use std::fs;
use std::path::{Component, Path, PathBuf};

fn validate_single_line(field_name: &str, value: &str) -> Result<String> {
    let trimmed = value.trim();
    if trimmed.chars().any(|c| matches!(c, '\n' | '\r' | '\0')) {
        return Err(BastionError::InvalidInput(format!(
            "{field_name} 不能包含换行或控制字符"
        )));
    }
    Ok(trimmed.to_string())
}

fn validate_alias(alias: &str) -> Result<String> {
    let clean = validate_single_line("别名", alias)?;
    if clean.is_empty()
        || clean.chars().any(char::is_whitespace)
        || is_wildcard_pattern(&clean)
    {
        return Err(BastionError::InvalidInput(
            "SSH Config 别名不能为空且不能包含空格或通配符".into(),
        ));
    }
    Ok(clean)
}

fn format_ssh_value(val: &str) -> String {
    if val.chars().any(char::is_whitespace) {
        format!("\"{}\"", val.replace('"', "\\\""))
    } else {
        val.to_string()
    }
}

fn atomic_write_ssh_config(path: &Path, content: &str) -> Result<()> {
    write_private_atomic(path, content.as_bytes())
}

/// Split an SSH config file into raw top-level sections:
/// Preamble lines before the first Host/Match, followed by each Host/Match section verbatim.
#[derive(Debug, Clone)]
struct ConfigSection {
    /// None for preamble/Match; Some(patterns) for Host blocks
    host_patterns: Option<Vec<String>>,
    lines: Vec<String>,
}

fn split_sections(raw: &str) -> Vec<ConfigSection> {
    let mut sections: Vec<ConfigSection> = Vec::new();
    let mut current = ConfigSection {
        host_patterns: None,
        lines: Vec::new(),
    };

    for line in raw.lines() {
        if let Some((key, val)) = split_ssh_config_line(line) {
            if key == "host" || key == "match" {
                if !current.lines.is_empty() || current.host_patterns.is_some() {
                    sections.push(current);
                }
                let patterns = if key == "host" {
                    Some(val.split_whitespace().map(str::to_string).collect())
                } else {
                    None
                };
                current = ConfigSection {
                    host_patterns: patterns,
                    lines: vec![line.to_string()],
                };
                continue;
            }
        }
        current.lines.push(line.to_string());
    }
    if !current.lines.is_empty() || current.host_patterns.is_some() {
        sections.push(current);
    }
    sections
}

fn build_new_host_lines(
    input: &SshConfigHostInput,
    alias: &str,
    hostname: &str,
    username: &str,
) -> Vec<String> {
    let mut lines = vec![format!("Host {alias}")];
    lines.push(format!("    HostName {}", format_ssh_value(hostname)));
    if !username.is_empty() {
        lines.push(format!("    User {}", format_ssh_value(username)));
    }
    if input.port > 0 && input.port != 22 {
        lines.push(format!("    Port {}", input.port));
    }
    if let Some(ref key) = input.identity_file {
        let k = key.trim();
        if !k.is_empty() {
            lines.push(format!("    IdentityFile {}", format_ssh_value(k)));
        }
    }
    if let Some(ref jump) = input.proxy_jump {
        let j = jump.trim();
        if !j.is_empty() {
            lines.push(format!("    ProxyJump {}", format_ssh_value(j)));
        }
    }
    if let Some(ka) = input.keepalive_secs {
        if ka > 0 && ka != 20 {
            lines.push(format!("    ServerAliveInterval {}", ka.clamp(5, 300)));
        }
    }
    if input.forward_agent == Some(true) {
        lines.push("    ForwardAgent yes".into());
    }
    lines
}

fn update_section_in_place(
    existing_lines: &[String],
    input: &SshConfigHostInput,
    alias: &str,
    hostname: &str,
    username: &str,
) -> Vec<String> {
    // Detect indentation style from existing directives (default 4 spaces)
    let indent = existing_lines
        .iter()
        .skip(1)
        .find_map(|l| {
            let trimmed = l.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                return None;
            }
            let ws_len = l.len() - l.trim_start().len();
            if ws_len > 0 {
                Some(l[..ws_len].to_string())
            } else {
                None
            }
        })
        .unwrap_or_else(|| "    ".to_string());

    let mut out = Vec::with_capacity(existing_lines.len() + 4);
    out.push(format!("Host {alias}"));

    let desired_id = input
        .identity_file
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(format_ssh_value);
    let desired_jump = input
        .proxy_jump
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(format_ssh_value);
    let desired_port = if input.port > 0 && input.port != 22 {
        Some(input.port.to_string())
    } else {
        None
    };
    let desired_keepalive = input
        .keepalive_secs
        .filter(|&s| s > 0)
        .map(|s| s.clamp(5, 300).to_string());

    let mut wrote_hostname = false;
    let mut wrote_user = false;
    let mut wrote_port = false;
    let mut wrote_id = false;
    let mut wrote_jump = false;
    let mut wrote_keepalive = false;
    let mut wrote_forward_agent = false;

    // Preserve trailing blank lines separately so inserted directives sit inside the block
    let mut trailing_blanks = Vec::new();
    let mut body_end = existing_lines.len();
    while body_end > 1 && existing_lines[body_end - 1].trim().is_empty() {
        trailing_blanks.push(existing_lines[body_end - 1].clone());
        body_end -= 1;
    }
    trailing_blanks.reverse();

    for line in &existing_lines[1..body_end] {
        let Some((key, _val)) = split_ssh_config_line(line) else {
            out.push(line.clone());
            continue;
        };
        match key.as_str() {
            "hostname" => {
                if !wrote_hostname {
                    out.push(format!("{indent}HostName {}", format_ssh_value(hostname)));
                    wrote_hostname = true;
                }
            }
            "user" => {
                if !wrote_user && !username.is_empty() {
                    out.push(format!("{indent}User {}", format_ssh_value(username)));
                    wrote_user = true;
                }
            }
            "port" => {
                if !wrote_port {
                    if let Some(ref p) = desired_port {
                        out.push(format!("{indent}Port {p}"));
                    }
                    wrote_port = true;
                }
            }
            "identityfile" => {
                if !wrote_id {
                    if let Some(ref idf) = desired_id {
                        out.push(format!("{indent}IdentityFile {idf}"));
                    }
                    wrote_id = true;
                }
            }
            "proxyjump" => {
                if !wrote_jump {
                    if let Some(ref pj) = desired_jump {
                        out.push(format!("{indent}ProxyJump {pj}"));
                    }
                    wrote_jump = true;
                }
            }
            "serveraliveinterval" => {
                if !wrote_keepalive {
                    if let Some(ref ka) = desired_keepalive {
                        out.push(format!("{indent}ServerAliveInterval {ka}"));
                    }
                    wrote_keepalive = true;
                }
            }
            "forwardagent" => match input.forward_agent {
                Some(true) => {
                    if !wrote_forward_agent {
                        out.push(format!("{indent}ForwardAgent yes"));
                        wrote_forward_agent = true;
                    }
                }
                Some(false) => {
                    wrote_forward_agent = true;
                }
                None => {
                    out.push(line.clone());
                    wrote_forward_agent = true;
                }
            },
            _ => {
                // Preserve any extra user directives (ControlMaster, etc.)
                out.push(line.clone());
            }
        }
    }

    if !wrote_hostname {
        out.push(format!("{indent}HostName {}", format_ssh_value(hostname)));
    }
    if !wrote_user && !username.is_empty() {
        out.push(format!("{indent}User {}", format_ssh_value(username)));
    }
    if !wrote_port {
        if let Some(ref p) = desired_port {
            out.push(format!("{indent}Port {p}"));
        }
    }
    if !wrote_id {
        if let Some(ref idf) = desired_id {
            out.push(format!("{indent}IdentityFile {idf}"));
        }
    }
    if !wrote_jump {
        if let Some(ref pj) = desired_jump {
            out.push(format!("{indent}ProxyJump {pj}"));
        }
    }
    if !wrote_keepalive {
        if let Some(ref ka) = desired_keepalive {
            if ka != "20" {
                out.push(format!("{indent}ServerAliveInterval {ka}"));
            }
        }
    }
    if !wrote_forward_agent && input.forward_agent == Some(true) {
        out.push(format!("{indent}ForwardAgent yes"));
    }

    out.extend(trailing_blanks);
    out
}

fn render_sections(sections: &[ConfigSection]) -> String {
    let mut lines: Vec<String> = Vec::new();
    for sec in sections {
        lines.extend(sec.lines.iter().cloned());
    }
    // Collapse 3+ consecutive empty lines into at most 1 blank line
    let mut normalized: Vec<String> = Vec::with_capacity(lines.len());
    let mut empty_run = 0usize;
    for l in lines {
        if l.trim().is_empty() {
            empty_run += 1;
            if empty_run <= 1 && !normalized.is_empty() {
                normalized.push(String::new());
            }
        } else {
            empty_run = 0;
            normalized.push(l);
        }
    }
    while normalized.last().is_some_and(|l| l.trim().is_empty()) {
        normalized.pop();
    }
    if normalized.is_empty() {
        String::new()
    } else {
        format!("{}\n", normalized.join("\n"))
    }
}

pub fn upsert_ssh_config_host_at(path: &Path, input: &SshConfigHostInput) -> Result<()> {
    let alias = validate_alias(&input.alias)?;
    let hostname = validate_single_line("主机地址", &input.hostname)?;
    if hostname.is_empty() {
        return Err(BastionError::InvalidInput("主机地址不能为空".into()));
    }
    let username = validate_single_line("用户名", &input.username)?;
    if let Some(ref k) = input.identity_file {
        validate_single_line("私钥路径", k)?;
    }
    if let Some(ref j) = input.proxy_jump {
        validate_single_line("跳板机", j)?;
    }

    let raw = fs::read_to_string(path).unwrap_or_default();
    let mut sections = split_sections(&raw);

    let target_match = input
        .original_alias
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    // Prevent colliding with an unrelated existing concrete alias
    let duplicate_exists = sections.iter().any(|s| {
        s.host_patterns.as_ref().is_some_and(|pats| {
            pats.iter().any(|p| {
                p == &alias && target_match.is_none_or(|orig| orig != alias)
            })
        })
    });
    if duplicate_exists {
        return Err(BastionError::InvalidInput(format!(
            "SSH Config 中已存在别名 {alias}"
        )));
    }

    if let Some(orig) = target_match {
        if let Some(sec_idx) = sections.iter().position(|s| {
            s.host_patterns
                .as_ref()
                .is_some_and(|pats| pats.iter().any(|p| p == orig))
        }) {
            let pats = sections[sec_idx].host_patterns.clone().unwrap_or_default();
            if pats.len() == 1 {
                let updated = update_section_in_place(
                    &sections[sec_idx].lines,
                    input,
                    &alias,
                    &hostname,
                    &username,
                );
                sections[sec_idx].host_patterns = Some(vec![alias]);
                sections[sec_idx].lines = updated;
            } else {
                // Multi-alias Host block: detach only `orig` and append a dedicated block for the edited alias
                let remaining: Vec<String> = pats.into_iter().filter(|p| p != orig).collect();
                sections[sec_idx].host_patterns = Some(remaining.clone());
                if !sections[sec_idx].lines.is_empty() {
                    sections[sec_idx].lines[0] = format!("Host {}", remaining.join(" "));
                }
                let mut cloned = update_section_in_place(
                    &sections[sec_idx].lines,
                    input,
                    &alias,
                    &hostname,
                    &username,
                );
                if !sections.is_empty() {
                    cloned.insert(0, String::new());
                }
                sections.push(ConfigSection {
                    host_patterns: Some(vec![alias]),
                    lines: cloned,
                });
            }
            let rendered = render_sections(&sections);
            return atomic_write_ssh_config(path, &rendered);
        }
    }

    let mut new_lines = build_new_host_lines(input, &alias, &hostname, &username);
    if !sections.is_empty() {
        new_lines.insert(0, String::new());
    }
    sections.push(ConfigSection {
        host_patterns: Some(vec![alias]),
        lines: new_lines,
    });
    let rendered = render_sections(&sections);
    atomic_write_ssh_config(path, &rendered)
}

pub fn delete_ssh_config_host_at(path: &Path, alias: &str) -> Result<bool> {
    let target = validate_alias(alias)?;
    if !path.is_file() {
        return Ok(false);
    }
    let raw = fs::read_to_string(path)?;
    let mut sections = split_sections(&raw);
    let mut modified = false;

    let mut next_sections = Vec::with_capacity(sections.len());
    for mut sec in sections.drain(..) {
        if let Some(ref pats) = sec.host_patterns {
            if pats.iter().any(|p| p == &target) {
                modified = true;
                if pats.len() == 1 {
                    continue;
                }
                let remaining: Vec<String> = pats
                    .iter()
                    .filter(|p| p.as_str() != target)
                    .cloned()
                    .collect();
                sec.host_patterns = Some(remaining.clone());
                if !sec.lines.is_empty() {
                    sec.lines[0] = format!("Host {}", remaining.join(" "));
                }
            }
        }
        next_sections.push(sec);
    }

    if modified {
        let rendered = render_sections(&next_sections);
        atomic_write_ssh_config(path, &rendered)?;
    }
    Ok(modified)
}

fn is_blocked_ssh_config_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "known_hosts"
        || lower.starts_with("known_hosts.")
        || lower == "authorized_keys"
        || lower == "authorized_keys2"
        || lower.starts_with("authorized_keys.")
        || lower == "environment"
        || lower == "rc"
        || lower == "identity"
        || lower == "identity.pub"
        || lower.starts_with("id_")
        || lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.ends_with(".pub")
        || lower.ends_with(".ppk")
        || lower.ends_with(".p12")
        || lower.ends_with(".pfx")
        || lower.ends_with(".cert")
        || lower.ends_with(".crt")
}

fn is_key_material_file(path: &Path) -> bool {
    let Some(first) = read_first_line_fast(path) else {
        return false;
    };
    first.contains("PRIVATE KEY")
        || first.starts_with("ssh-ed25519 ")
        || first.starts_with("ssh-rsa ")
        || first.starts_with("ecdsa-sha2-")
        || first.starts_with("sk-ssh-")
        || first.starts_with("PuTTY-User-Key-File")
}

fn canonicalize_deepest_existing_fail_closed(path: &Path) -> Result<PathBuf> {
    let mut probe = path.to_path_buf();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    loop {
        match fs::symlink_metadata(&probe) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(BastionError::SafetyBlocked(format!(
                        "拒绝访问符号链接路径: {}",
                        probe.display()
                    )));
                }
                let mut resolved = fs::canonicalize(&probe).map_err(|e| {
                    BastionError::SafetyBlocked(format!(
                        "无法解析路径 {}: {e}",
                        probe.display()
                    ))
                })?;
                for seg in tail.into_iter().rev() {
                    resolved.push(seg);
                }
                return Ok(resolved);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let Some(name) = probe.file_name() else {
                    return Err(BastionError::SafetyBlocked(format!(
                        "无法解析有效父目录: {}",
                        path.display()
                    )));
                };
                tail.push(name.to_os_string());
                if !probe.pop() {
                    return Err(BastionError::SafetyBlocked(format!(
                        "无法解析有效父目录: {}",
                        path.display()
                    )));
                }
            }
            Err(e) => return Err(BastionError::Io(e)),
        }
    }
}

/// Validates and resolves an SSH config file path strictly within `ssh_dir`,
/// rejecting `..` traversal, symlinks, non-regular targets, and private key /
/// `authorized_keys` / `known_hosts` paths.
pub fn resolve_target_config_path_in(ssh_dir: &Path, config_file: Option<&str>) -> Result<PathBuf> {
    if let Ok(meta) = fs::symlink_metadata(ssh_dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(BastionError::SafetyBlocked(
                "拒绝访问符号链接或非法的 ~/.ssh 目录".into(),
            ));
        }
    }
    let canon_ssh = canonicalize_deepest_existing_fail_closed(ssh_dir)?;

    let Some(cf) = config_file.map(str::trim).filter(|s| !s.is_empty()) else {
        let default_cfg = canon_ssh.join("config");
        if let Ok(meta) = fs::symlink_metadata(&default_cfg) {
            if meta.file_type().is_symlink() || meta.is_dir() {
                return Err(BastionError::SafetyBlocked(
                    "拒绝访问符号链接或目录类型的 SSH 配置文件".into(),
                ));
            }
        }
        return Ok(default_cfg);
    };

    if cf.chars().any(|c| c.is_control()) {
        return Err(BastionError::InvalidInput(
            "SSH 配置文件路径包含非法控制字符".into(),
        ));
    }

    let expanded = expand_tilde(cf);
    if expanded
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(BastionError::SafetyBlocked(
            "拒绝包含路径穿越 (..) 的 SSH 配置文件路径".into(),
        ));
    }

    if let Ok(meta) = fs::symlink_metadata(&expanded) {
        if meta.file_type().is_symlink() {
            return Err(BastionError::SafetyBlocked(format!(
                "拒绝读写符号链接文件: {}",
                expanded.display()
            )));
        }
        if meta.is_dir() {
            return Err(BastionError::SafetyBlocked(
                "目标路径是目录而非 SSH 配置文件".into(),
            ));
        }
    }

    let candidate = canonicalize_deepest_existing_fail_closed(&expanded)?;
    if !candidate.starts_with(&canon_ssh) || candidate == canon_ssh {
        return Err(BastionError::SafetyBlocked(
            "仅允许编辑 ~/.ssh 目录下的配置文件".into(),
        ));
    }

    // Also verify no existing intermediate component inside `canon_ssh` is a symlink.
    if let Ok(rel) = candidate.strip_prefix(&canon_ssh) {
        let mut cur = canon_ssh.clone();
        for comp in rel.components() {
            if let Component::Normal(seg) = comp {
                cur.push(seg);
                if let Ok(meta) = fs::symlink_metadata(&cur) {
                    if meta.file_type().is_symlink() {
                        return Err(BastionError::SafetyBlocked(format!(
                            "拒绝通过符号链接访问路径: {}",
                            cur.display()
                        )));
                    }
                }
            }
        }
    }

    let file_name = candidate
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| BastionError::InvalidInput("无效 SSH 配置文件名".into()))?;
    if is_blocked_ssh_config_filename(file_name) || is_key_material_file(&candidate) {
        return Err(BastionError::SafetyBlocked(format!(
            "拒绝将密钥或认证文件作为 SSH Config 读写: {file_name}"
        )));
    }

    Ok(candidate)
}

fn resolve_target_config_path(config_file: Option<&str>) -> Result<PathBuf> {
    let default_cfg = default_ssh_config_path()?;
    let ssh_dir = default_cfg
        .parent()
        .ok_or_else(|| BastionError::InvalidInput("无效 ~/.ssh 目录".into()))?;
    resolve_target_config_path_in(ssh_dir, config_file)
}

pub fn upsert_ssh_config_host(input: &SshConfigHostInput) -> Result<()> {
    let path = resolve_target_config_path(input.config_file.as_deref())?;
    upsert_ssh_config_host_at(&path, input)
}

pub fn delete_ssh_config_host(alias: &str, config_file: Option<&str>) -> Result<bool> {
    let path = resolve_target_config_path(config_file)?;
    delete_ssh_config_host_at(&path, alias)
}

pub fn read_ssh_config_raw(config_file: Option<&str>) -> Result<(String, String)> {
    let path = resolve_target_config_path(config_file)?;
    let content = if path.is_file() {
        fs::read_to_string(&path)?
    } else {
        String::new()
    };
    Ok((path.display().to_string(), content))
}

pub fn write_ssh_config_raw(config_file: Option<&str>, content: &str) -> Result<()> {
    let path = resolve_target_config_path(config_file)?;
    atomic_write_ssh_config(&path, content)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_ed25519_pem() -> String {
        let mut rng = rand::rng();
        let key = russh::keys::PrivateKey::random(&mut rng, russh::keys::Algorithm::Ed25519)
            .expect("ed25519 keygen");
        key.to_openssh(russh::keys::ssh_key::LineEnding::LF)
            .expect("openssh pem")
            .to_string()
    }

    #[test]
    fn resolve_target_config_path_blocks_traversal_symlinks_and_sensitive_files() {
        let base = std::env::temp_dir().join(format!("bastion-sshcfg-path-{}", uuid::Uuid::new_v4()));
        let ssh_dir = base.join(".ssh");
        let outside = base.join("outside");
        fs::create_dir_all(&ssh_dir).unwrap();
        fs::create_dir_all(&outside).unwrap();

        // Legitimate paths inside ~/.ssh (including non-existent subdir conf.d)
        let ok_default = resolve_target_config_path_in(&ssh_dir, None).unwrap();
        assert!(ok_default.ends_with("config"));
        let new_inc = ssh_dir.join("conf.d").join("prod.conf");
        assert!(resolve_target_config_path_in(&ssh_dir, Some(new_inc.to_str().unwrap())).is_ok());

        // Path traversal via non-existent intermediate dir MUST be blocked!
        let traversal = ssh_dir.join("nonexistent_sub").join("..").join("..").join(".zshrc");
        assert!(matches!(
            resolve_target_config_path_in(&ssh_dir, Some(traversal.to_str().unwrap())),
            Err(BastionError::SafetyBlocked(_))
        ));

        // Outside path MUST be blocked!
        let outside_file = outside.join("config");
        assert!(matches!(
            resolve_target_config_path_in(&ssh_dir, Some(outside_file.to_str().unwrap())),
            Err(BastionError::SafetyBlocked(_))
        ));

        // Private keys, authorized_keys, known_hosts MUST be blocked!
        for blocked in [
            "id_ed25519",
            "id_rsa",
            "id_ed25519.pub",
            "aws.pem",
            "deploy.key",
            "authorized_keys",
            "known_hosts",
            "known_hosts.old",
        ] {
            let p = ssh_dir.join(blocked);
            assert!(
                matches!(
                    resolve_target_config_path_in(&ssh_dir, Some(p.to_str().unwrap())),
                    Err(BastionError::SafetyBlocked(_))
                ),
                "expected {blocked} to be blocked"
            );
        }

        // Extensionless file containing PEM private key header MUST also be blocked by content check!
        let stealth_key = ssh_dir.join("custom_secret");
        fs::write(&stealth_key, generate_ed25519_pem()).unwrap();
        assert!(matches!(
            resolve_target_config_path_in(&ssh_dir, Some(stealth_key.to_str().unwrap())),
            Err(BastionError::SafetyBlocked(_))
        ));

        // Symlink directory and symlink file escape MUST be blocked!
        #[cfg(unix)]
        {
            let sym_dir = ssh_dir.join("escape_dir");
            std::os::unix::fs::symlink(&outside, &sym_dir).unwrap();
            let via_sym = sym_dir.join("new.conf");
            assert!(matches!(
                resolve_target_config_path_in(&ssh_dir, Some(via_sym.to_str().unwrap())),
                Err(BastionError::SafetyBlocked(_))
            ));

            let sym_file = ssh_dir.join("sym.conf");
            let real_outside = outside.join("target.conf");
            fs::write(&real_outside, "").unwrap();
            std::os::unix::fs::symlink(&real_outside, &sym_file).unwrap();
            assert!(matches!(
                resolve_target_config_path_in(&ssh_dir, Some(sym_file.to_str().unwrap())),
                Err(BastionError::SafetyBlocked(_))
            ));
        }

        let _ = fs::remove_dir_all(&base);
    }
}
