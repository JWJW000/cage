use crate::vault::{expand_tilde, write_private_atomic, HostProfile};
use crate::{BastionError, Result};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalSshKeyInfo {
    pub name: String,
    pub path: String,
    pub pub_path: Option<String>,
    pub key_type: String,
    pub fingerprint: Option<String>,
    pub encrypted: bool,
    pub permissions_ok: bool,
    #[serde(default)]
    pub managed: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SshConfigHostInput {
    /// Existing alias when updating; None when appending a new Host block
    pub original_alias: Option<String>,
    /// Optional explicit file path (e.g. an Include file); defaults to ~/.ssh/config
    pub config_file: Option<String>,
    pub alias: String,
    pub hostname: String,
    pub port: u16,
    pub username: String,
    pub identity_file: Option<String>,
    pub proxy_jump: Option<String>,
    pub keepalive_secs: Option<u64>,
    #[serde(default)]
    pub forward_agent: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ProxyJumpDirective {
    None,
    Jump(String),
}

#[derive(Debug, Clone, Default)]
struct RawHostBlock {
    source_file: PathBuf,
    /// Enclosing `Host` pattern lists inherited from parent files when this block came from
    /// an in-`Host` `Include` directive (per `ssh_config(5)`).
    enclosing_groups: Vec<Vec<String>>,
    patterns: Vec<String>,
    hostname: Option<String>,
    user: Option<String>,
    port: Option<u16>,
    identity_files: Vec<String>,
    identities_only: Option<bool>,
    proxy_jump: Option<ProxyJumpDirective>,
    keepalive_secs: Option<u64>,
    forward_agent: Option<bool>,
}

impl RawHostBlock {
    fn matches_alias(&self, alias: &str) -> bool {
        self.enclosing_groups
            .iter()
            .all(|group| block_matches_alias(group, alias))
            && block_matches_alias(&self.patterns, alias)
    }
}

fn split_ssh_config_line(line: &str) -> Option<(String, String)> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let mut unquoted = String::with_capacity(trimmed.len());
    let mut in_quotes = false;
    for ch in trimmed.chars() {
        if ch == '"' {
            in_quotes = !in_quotes;
            unquoted.push(ch);
        } else if ch == '#' && !in_quotes {
            break;
        } else {
            unquoted.push(ch);
        }
    }
    let clean = unquoted.trim();
    if clean.is_empty() {
        return None;
    }
    let sep_idx = clean.find(|c: char| c.is_whitespace() || c == '=')?;
    let key = clean[..sep_idx].trim().to_ascii_lowercase();
    let val = clean[sep_idx + 1..]
        .trim()
        .trim_start_matches('=')
        .trim()
        .trim_matches('"')
        .to_string();
    if key.is_empty() || val.is_empty() {
        return None;
    }
    Some((key, val))
}

fn is_wildcard_pattern(pat: &str) -> bool {
    pat.contains('*') || pat.contains('?') || pat.starts_with('!')
}

fn simple_wildcard_match(pattern: &str, text: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi].eq_ignore_ascii_case(&t[ti])) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn block_matches_alias(patterns: &[String], alias: &str) -> bool {
    let mut positive = false;
    for pat in patterns {
        if let Some(neg) = pat.strip_prefix('!') {
            if simple_wildcard_match(neg, alias) {
                return false;
            }
        } else if simple_wildcard_match(pat, alias) {
            positive = true;
        }
    }
    positive
}

fn collect_include_paths(base_dir: &Path, spec: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for token in spec.split_whitespace() {
        let p = if token.starts_with('~') {
            expand_tilde(token)
        } else {
            let pb = PathBuf::from(token);
            if pb.is_absolute() {
                pb
            } else {
                base_dir.join(pb)
            }
        };
        let s = p.to_string_lossy();
        if s.contains('*') || s.contains('?') {
            if let (Some(parent), Some(fname)) =
                (p.parent(), p.file_name().and_then(|n| n.to_str()))
            {
                if let Ok(entries) = fs::read_dir(parent) {
                    let mut matched: Vec<PathBuf> = entries
                        .flatten()
                        .map(|e| e.path())
                        .filter(|ep| {
                            ep.is_file()
                                && ep
                                    .file_name()
                                    .and_then(|n| n.to_str())
                                    .is_some_and(|n| simple_wildcard_match(fname, n))
                        })
                        .collect();
                    matched.sort();
                    out.extend(matched);
                }
            }
        } else if p.is_file() {
            out.push(p);
        }
    }
    out
}

const MAX_SSH_CONFIG_INCLUDE_FILES: usize = 64;

fn parse_blocks_recursive(
    path: &Path,
    depth: usize,
    enclosing_groups: &[Vec<String>],
    active_stack: &mut HashSet<PathBuf>,
    total_files: &mut usize,
    out: &mut Vec<RawHostBlock>,
) {
    if depth > 4 || *total_files >= MAX_SSH_CONFIG_INCLUDE_FILES {
        return;
    }
    let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if !active_stack.insert(canon.clone()) {
        return;
    }
    *total_files += 1;

    let Ok(raw) = fs::read_to_string(&canon) else {
        active_stack.remove(&canon);
        return;
    };
    let base_dir = canon
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("/"));

    let mut current: Option<RawHostBlock> = None;
    let mut in_match = false;
    for line in raw.lines() {
        let Some((key, val)) = split_ssh_config_line(line) else {
            continue;
        };
        match key.as_str() {
            "include" => {
                // An `Include` inside an unsupported `Match` block is conditional on that `Match`
                // and must not leak globally.
                if in_match {
                    continue;
                }
                let active_patterns = current.as_ref().map(|b| b.patterns.clone());
                if let Some(blk) = current.take() {
                    out.push(blk);
                }
                let mut child_enclosing = enclosing_groups.to_vec();
                if let Some(ref pats) = active_patterns {
                    child_enclosing.push(pats.clone());
                }
                for inc in collect_include_paths(&base_dir, &val) {
                    parse_blocks_recursive(
                        &inc,
                        depth + 1,
                        &child_enclosing,
                        active_stack,
                        total_files,
                        out,
                    );
                }
                // Per ssh_config(5), directives following an in-Host `Include` continue belonging
                // to the enclosing `Host` block rather than leaking into a global `Host *` block.
                if let Some(pats) = active_patterns {
                    current = Some(RawHostBlock {
                        source_file: canon.clone(),
                        enclosing_groups: enclosing_groups.to_vec(),
                        patterns: pats,
                        ..Default::default()
                    });
                }
            }
            "host" => {
                in_match = false;
                if let Some(blk) = current.take() {
                    out.push(blk);
                }
                let patterns: Vec<String> = val.split_whitespace().map(str::to_string).collect();
                current = Some(RawHostBlock {
                    source_file: canon.clone(),
                    enclosing_groups: enclosing_groups.to_vec(),
                    patterns,
                    ..Default::default()
                });
            }
            "match" => {
                if let Some(blk) = current.take() {
                    out.push(blk);
                }
                in_match = true;
            }
            _ => {
                if in_match {
                    continue;
                }
                let blk = current.get_or_insert_with(|| RawHostBlock {
                    source_file: canon.clone(),
                    enclosing_groups: enclosing_groups.to_vec(),
                    patterns: vec!["*".into()],
                    ..Default::default()
                });
                match key.as_str() {
                    "hostname" if blk.hostname.is_none() => blk.hostname = Some(val),
                    "user" if blk.user.is_none() => blk.user = Some(val),
                    "port" if blk.port.is_none() => {
                        if let Ok(p) = val.parse::<u16>() {
                            if p > 0 {
                                blk.port = Some(p);
                            }
                        }
                    }
                    "identityfile" => {
                        let expanded = expand_tilde(&val).display().to_string();
                        if !expanded.is_empty() && !blk.identity_files.contains(&expanded) {
                            blk.identity_files.push(expanded);
                        }
                    }
                    "identitiesonly" if blk.identities_only.is_none() => {
                        if val.eq_ignore_ascii_case("yes") || val.eq_ignore_ascii_case("true") {
                            blk.identities_only = Some(true);
                        } else if val.eq_ignore_ascii_case("no")
                            || val.eq_ignore_ascii_case("false")
                        {
                            blk.identities_only = Some(false);
                        }
                    }
                    "proxyjump" if blk.proxy_jump.is_none() => {
                        if val.eq_ignore_ascii_case("none") {
                            blk.proxy_jump = Some(ProxyJumpDirective::None);
                        } else {
                            blk.proxy_jump = Some(ProxyJumpDirective::Jump(val));
                        }
                    }
                    "serveraliveinterval" if blk.keepalive_secs.is_none() => {
                        if let Ok(s) = val.parse::<u64>() {
                            if s > 0 {
                                blk.keepalive_secs = Some(s.clamp(5, 300));
                            }
                        }
                    }
                    "forwardagent" if blk.forward_agent.is_none() => {
                        if val.eq_ignore_ascii_case("yes") || val.eq_ignore_ascii_case("true") {
                            blk.forward_agent = Some(true);
                        } else if val.eq_ignore_ascii_case("no")
                            || val.eq_ignore_ascii_case("false")
                        {
                            blk.forward_agent = Some(false);
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    if let Some(blk) = current.take() {
        out.push(blk);
    }
    active_stack.remove(&canon);
}

pub fn default_ssh_config_path() -> Result<PathBuf> {
    let home = dirs::home_dir()
        .ok_or_else(|| BastionError::NotFound("无法定位用户主目录".into()))?;
    Ok(home.join(".ssh").join("config"))
}

pub fn parse_ssh_config_file(path: &Path) -> Vec<HostProfile> {
    let mut blocks = Vec::new();
    let mut active_stack = HashSet::new();
    let mut total_files = 0usize;
    parse_blocks_recursive(path, 0, &[], &mut active_stack, &mut total_files, &mut blocks);

    let default_user = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "root".into());

    let mut concrete_aliases: Vec<(String, PathBuf)> = Vec::new();
    let mut seen_alias: HashSet<String> = HashSet::new();
    for blk in &blocks {
        for pat in &blk.patterns {
            if !is_wildcard_pattern(pat)
                && blk
                    .enclosing_groups
                    .iter()
                    .all(|g| block_matches_alias(g, pat))
                && seen_alias.insert(pat.clone())
            {
                concrete_aliases.push((pat.clone(), blk.source_file.clone()));
            }
        }
    }

    let mut hosts = Vec::new();
    for (alias, origin_file) in concrete_aliases {
        let mut hostname: Option<String> = None;
        let mut user: Option<String> = None;
        let mut port: Option<u16> = None;
        let mut identity_files: Vec<String> = Vec::new();
        let mut identities_only: Option<bool> = None;
        let mut proxy_jump_dir: Option<ProxyJumpDirective> = None;
        let mut keepalive_secs: Option<u64> = None;
        let mut forward_agent: Option<bool> = None;

        for blk in &blocks {
            if !blk.matches_alias(&alias) {
                continue;
            }
            if hostname.is_none() {
                hostname = blk.hostname.clone();
            }
            if user.is_none() {
                user = blk.user.clone();
            }
            if port.is_none() {
                port = blk.port;
            }
            for idf in &blk.identity_files {
                if !identity_files.contains(idf) {
                    identity_files.push(idf.clone());
                }
            }
            if identities_only.is_none() {
                identities_only = blk.identities_only;
            }
            if proxy_jump_dir.is_none() {
                proxy_jump_dir = blk.proxy_jump.clone();
            }
            if keepalive_secs.is_none() {
                keepalive_secs = blk.keepalive_secs;
            }
            if forward_agent.is_none() {
                forward_agent = blk.forward_agent;
            }
        }

        let resolved_host = hostname.unwrap_or_else(|| alias.clone());
        let identity_file = identity_files.first().cloned();
        let proxy_jump = match proxy_jump_dir {
            Some(ProxyJumpDirective::Jump(j)) => Some(j),
            _ => None,
        };

        hosts.push(HostProfile {
            id: format!("sshcfg:{alias}"),
            name: alias.clone(),
            protocol: "ssh".into(),
            hostname: resolved_host,
            port: port.unwrap_or(22),
            username: user.unwrap_or_else(|| default_user.clone()),
            domain: None,
            // Default to "auto" so explicit IdentityFile still allows ssh-agent signing
            // (for passphrase-protected keys unlocked in agent) and lazy Keychain fallback.
            auth_kind: "auto".into(),
            identity_file,
            identity_files,
            identities_only: identities_only.unwrap_or(false),
            proxy_jump,
            desktop_width: None,
            desktop_height: None,
            group: "SSH Config".into(),
            tags: vec![],
            color: "blue".into(),
            startup_command: None,
            keepalive_secs: keepalive_secs.unwrap_or(20),
            forward_agent: forward_agent.unwrap_or(false),
            source: "ssh_config".into(),
            config_file: Some(origin_file.display().to_string()),
            last_connected_at: None,
            has_saved_password: false,
        });
    }
    hosts
}

pub fn parse_default_ssh_config() -> Vec<HostProfile> {
    let Ok(cfg_path) = default_ssh_config_path() else {
        return Vec::new();
    };
    if !cfg_path.is_file() {
        return Vec::new();
    }
    parse_ssh_config_file(&cfg_path)
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SshConfigDedupKey {
    hostname: String,
    port: u16,
    username: String,
    identity_file: Option<String>,
    identity_files: Vec<String>,
    identities_only: bool,
    proxy_jump: Option<String>,
    forward_agent: bool,
}

fn is_ip_literal(value: &str) -> bool {
    let trimmed = value.trim().trim_matches(|c| c == '[' || c == ']');
    trimmed.parse::<IpAddr>().is_ok()
}

fn primary_alias_rank(host: &HostProfile) -> u8 {
    let name = host.name.trim();
    if is_ip_literal(name) {
        2
    } else if name.eq_ignore_ascii_case(host.hostname.trim()) {
        1
    } else {
        0
    }
}

fn ssh_config_dedup_key(host: &HostProfile) -> SshConfigDedupKey {
    SshConfigDedupKey {
        hostname: host.hostname.trim().to_ascii_lowercase(),
        port: host.port,
        username: host.username.trim().to_string(),
        identity_file: host
            .identity_file
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        identity_files: host
            .identity_files
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        identities_only: host.identities_only,
        proxy_jump: host
            .proxy_jump
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        forward_agent: host.forward_agent,
    }
}

/// Collapse duplicate SSH Config aliases that resolve to the exact same effective
/// connection parameters, keeping the best human-readable alias as the primary entry
/// and preserving secondary aliases in `tags` for search and quick connect.
pub fn deduplicate_ssh_config_hosts(hosts: Vec<HostProfile>) -> Vec<HostProfile> {
    let mut group_index: HashMap<SshConfigDedupKey, usize> = HashMap::new();
    let mut groups: Vec<Vec<HostProfile>> = Vec::new();

    for host in hosts {
        let key = ssh_config_dedup_key(&host);
        if let Some(&idx) = group_index.get(&key) {
            groups[idx].push(host);
        } else {
            let idx = groups.len();
            group_index.insert(key, idx);
            groups.push(vec![host]);
        }
    }

    let mut out = Vec::with_capacity(groups.len());
    for mut group in groups {
        if group.len() == 1 {
            out.push(group.remove(0));
            continue;
        }
        let best_idx = group
            .iter()
            .enumerate()
            .min_by_key(|(idx, h)| (primary_alias_rank(h), *idx))
            .map(|(idx, _)| idx)
            .unwrap_or(0);
        let mut primary = group.remove(best_idx);

        let mut seen_aliases: HashSet<String> = HashSet::new();
        seen_aliases.insert(primary.name.trim().to_ascii_lowercase());
        for tag in &primary.tags {
            let norm = tag.trim().to_ascii_lowercase();
            if !norm.is_empty() {
                seen_aliases.insert(norm);
            }
        }

        for other in group {
            for candidate in std::iter::once(other.name).chain(other.tags) {
                let trimmed = candidate.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if seen_aliases.insert(trimmed.to_ascii_lowercase()) {
                    primary.tags.push(trimmed.to_string());
                }
            }
        }
        out.push(primary);
    }
    out
}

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

fn build_new_host_lines(input: &SshConfigHostInput, alias: &str, hostname: &str, username: &str) -> Vec<String> {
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
                let remaining: Vec<String> =
                    pats.into_iter().filter(|p| p != orig).collect();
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
                let remaining: Vec<String> =
                    pats.iter().filter(|p| p.as_str() != target).cloned().collect();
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

fn read_first_line_fast(path: &Path) -> Option<String> {
    let file = fs::File::open(path).ok()?;
    let mut reader = BufReader::new(file);
    let mut line = String::new();
    let n = reader.read_line(&mut line).ok()?;
    if n == 0 {
        None
    } else {
        Some(line.trim().to_string())
    }
}

fn is_blocked_ssh_config_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower == "known_hosts"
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
    {
        return true;
    }
    false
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
        return Err(BastionError::InvalidInput("SSH 配置文件路径包含非法控制字符".into()));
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

const MAX_PRIVATE_KEY_BYTES: u64 = 256 * 1024;

pub fn bastion_keys_dir() -> Result<PathBuf> {
    crate::vault::config_dir()
        .map(|d| d.join("keys"))
        .ok_or_else(|| BastionError::InvalidInput("无法解析用户配置目录".into()))
}

fn infer_key_type_from_header(name: &str, raw: &str) -> String {
    if raw.contains("BEGIN RSA PRIVATE KEY") || name.contains("rsa") {
        "ssh-rsa".into()
    } else if raw.contains("BEGIN EC PRIVATE KEY") || name.contains("ecdsa") {
        "ecdsa".into()
    } else if name.contains("ed25519") {
        "ssh-ed25519".into()
    } else if raw.contains("BEGIN OPENSSH PRIVATE KEY") {
        "openssh-key".into()
    } else {
        "private-key".into()
    }
}

fn inspect_private_key_file(path: &Path, managed: bool) -> Option<LocalSshKeyInfo> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_PRIVATE_KEY_BYTES {
        return None;
    }
    let name = path.file_name()?.to_str()?;
    if name.ends_with(".pub")
        || matches!(
            name,
            "config" | "known_hosts" | "known_hosts.old" | "authorized_keys" | "environment"
        )
        || name.starts_with('.')
    {
        return None;
    }
    let first_line = read_first_line_fast(path)?;
    if !first_line.contains("PRIVATE KEY") {
        return None;
    }
    let raw = fs::read_to_string(path).ok()?;
    let encrypted = is_private_key_encrypted_fast(&raw);

    let pub_candidate = PathBuf::from(format!("{}.pub", path.display()));
    let (pub_path, key_type, fingerprint) = if pub_candidate.is_file() {
        let parsed = russh::keys::load_public_key(&pub_candidate).ok();
        let kt = parsed
            .as_ref()
            .map(|pk| pk.algorithm().to_string())
            .unwrap_or_else(|| infer_key_type_from_header(name, &raw));
        let fp = parsed.map(|pk| pk.fingerprint(russh::keys::HashAlg::Sha256).to_string());
        (Some(pub_candidate.display().to_string()), kt, fp)
    } else if !encrypted {
        if let Ok(secret) = russh::keys::decode_secret_key(&raw, None) {
            let kt = secret.algorithm().to_string();
            let fp = Some(secret.fingerprint(russh::keys::HashAlg::Sha256).to_string());
            (None, kt, fp)
        } else {
            (None, infer_key_type_from_header(name, &raw), None)
        }
    } else {
        (None, infer_key_type_from_header(name, &raw), None)
    };

    #[cfg(unix)]
    let permissions_ok = {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o077) == 0
    };
    #[cfg(not(unix))]
    let permissions_ok = true;

    Some(LocalSshKeyInfo {
        name: name.to_string(),
        path: path.display().to_string(),
        pub_path,
        key_type,
        fingerprint,
        encrypted,
        permissions_ok,
        managed,
    })
}

fn scan_keys_dir(dir: &Path, managed: bool) -> Vec<LocalSshKeyInfo> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut keys = Vec::new();
    for entry in entries.flatten() {
        if let Some(info) = inspect_private_key_file(&entry.path(), managed) {
            keys.push(info);
        }
    }
    keys.sort_by(|a, b| a.name.cmp(&b.name));
    keys
}

pub fn scan_local_ssh_keys_in(ssh_dir: &Path) -> Vec<LocalSshKeyInfo> {
    scan_keys_dir(ssh_dir, false)
}

pub fn scan_local_ssh_keys() -> Vec<LocalSshKeyInfo> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();

    if let Ok(managed_dir) = bastion_keys_dir() {
        for key in scan_keys_dir(&managed_dir, true) {
            let canon = fs::canonicalize(&key.path)
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| key.path.clone());
            if seen.insert(canon) {
                out.push(key);
            }
        }
    }

    if let Some(home) = dirs::home_dir() {
        for key in scan_keys_dir(&home.join(".ssh"), false) {
            let canon = fs::canonicalize(&key.path)
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| key.path.clone());
            if seen.insert(canon) {
                out.push(key);
            }
        }
    }

    out
}

fn sanitize_key_filename(raw: &str) -> String {
    let base = Path::new(raw)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(raw)
        .trim();
    let mut clean: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    while clean.starts_with('.') {
        clean.remove(0);
    }
    if clean.ends_with(".pub") {
        clean.truncate(clean.len() - 4);
    }
    clean.truncate(64);
    let clean = clean.trim_matches('.').to_string();
    if clean.is_empty() {
        "imported_key".into()
    } else {
        clean
    }
}

fn validate_and_normalize_private_key(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(BastionError::InvalidInput("私钥内容不能为空".into()));
    }
    if trimmed.len() as u64 > MAX_PRIVATE_KEY_BYTES {
        return Err(BastionError::InvalidInput("私钥文件过大，请确认选择的是 SSH 私钥".into()));
    }
    if trimmed.starts_with("ssh-ed25519 ")
        || trimmed.starts_with("ssh-rsa ")
        || trimmed.starts_with("ecdsa-sha2-")
        || trimmed.starts_with("sk-ssh-")
    {
        return Err(BastionError::InvalidInput(
            "检测到公钥文件，请上传私钥文件（而非 .pub 公钥）".into(),
        ));
    }
    if trimmed.starts_with("PuTTY-User-Key-File") {
        return Err(BastionError::InvalidInput(
            "暂不支持 PuTTY .ppk 格式，请先转换为 OpenSSH/PEM 私钥".into(),
        ));
    }

    let normalized = format!("{}\n", trimmed.replace("\r\n", "\n").replace('\r', "\n"));
    let first_line = normalized.lines().next().unwrap_or("");
    if !(first_line.starts_with("-----BEGIN ")
        && first_line.contains("PRIVATE KEY-----")
        && normalized.contains("-----END "))
    {
        return Err(BastionError::InvalidInput(
            "无效的 SSH 私钥格式（需为 OpenSSH 或 PEM 私钥）".into(),
        ));
    }

    if !is_private_key_encrypted_fast(&normalized) {
        russh::keys::decode_secret_key(&normalized, None)
            .map_err(|e| BastionError::InvalidInput(format!("私钥解析失败: {e}")))?;
    }

    Ok(normalized)
}

pub fn import_private_key_content_in(
    keys_dir: &Path,
    name: &str,
    content: &str,
) -> Result<LocalSshKeyInfo> {
    let normalized = validate_and_normalize_private_key(content)?;
    crate::vault::ensure_private_dir(keys_dir)?;

    let base_name = sanitize_key_filename(name);
    let mut target = keys_dir.join(&base_name);
    if target.exists() {
        if fs::read_to_string(&target).ok().as_deref() == Some(normalized.as_str()) {
            return inspect_private_key_file(&target, true)
                .ok_or_else(|| BastionError::InvalidInput("无法读取已导入的私钥".into()));
        }
        let stem = Path::new(&base_name)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(&base_name);
        let ext = Path::new(&base_name).extension().and_then(|e| e.to_str());
        let mut resolved_candidate = None;
        for idx in 2..=999 {
            let candidate_name = match ext {
                Some(e) if !e.is_empty() => format!("{stem}-{idx}.{e}"),
                _ => format!("{base_name}-{idx}"),
            };
            let candidate = keys_dir.join(candidate_name);
            if !candidate.exists() {
                resolved_candidate = Some(candidate);
                break;
            }
        }
        target = resolved_candidate.ok_or_else(|| {
            BastionError::SafetyBlocked("同名私钥数量过多，请指定新的私钥名称".into())
        })?;
    }

    crate::vault::write_private_atomic(&target, normalized.as_bytes())?;
    inspect_private_key_file(&target, true)
        .ok_or_else(|| BastionError::InvalidInput("导入后无法校验私钥文件".into()))
}

pub fn import_private_key_content(name: &str, content: &str) -> Result<LocalSshKeyInfo> {
    let keys_dir = bastion_keys_dir()?;
    import_private_key_content_in(&keys_dir, name, content)
}

pub fn import_private_key_file(
    source_path: &Path,
    custom_name: Option<&str>,
) -> Result<LocalSshKeyInfo> {
    let meta = fs::metadata(source_path).map_err(|_| {
        BastionError::NotFound(format!("私钥文件不存在: {}", source_path.display()))
    })?;
    if !meta.is_file() {
        return Err(BastionError::InvalidInput("所选路径不是有效文件".into()));
    }
    if meta.len() > MAX_PRIVATE_KEY_BYTES {
        return Err(BastionError::InvalidInput("私钥文件过大，请确认选择的是 SSH 私钥".into()));
    }
    let raw = fs::read_to_string(source_path).map_err(|_| {
        BastionError::InvalidInput("无法按文本读取私钥，请确认选择的是 OpenSSH/PEM 私钥".into())
    })?;
    let _ = validate_and_normalize_private_key(&raw)?;

    let canon_src = fs::canonicalize(source_path).unwrap_or_else(|_| source_path.to_path_buf());
    if custom_name.map(str::trim).filter(|s| !s.is_empty()).is_none() {
        if let Ok(managed_dir) = bastion_keys_dir() {
            if let Ok(canon_managed) = fs::canonicalize(&managed_dir) {
                if canon_src.starts_with(&canon_managed) {
                    if let Some(info) = inspect_private_key_file(&canon_src, true) {
                        return Ok(info);
                    }
                }
            }
        }
        if let Some(home) = dirs::home_dir() {
            if let Ok(canon_ssh) = fs::canonicalize(home.join(".ssh")) {
                if canon_src.starts_with(&canon_ssh) {
                    if let Some(info) = inspect_private_key_file(&canon_src, false) {
                        if info.permissions_ok {
                            return Ok(info);
                        }
                    }
                }
            }
        }
    }

    let suggested_name = custom_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| source_path.file_name().and_then(|n| n.to_str()))
        .unwrap_or("imported_key");
    import_private_key_content(suggested_name, &raw)
}

pub fn delete_managed_ssh_key_in(keys_dir: &Path, path: &Path) -> Result<bool> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(BastionError::SafetyBlocked("拒绝删除符号链接".into()));
        }
    } else {
        return Ok(false);
    }
    let canon_dir = fs::canonicalize(keys_dir)
        .map_err(|_| BastionError::SafetyBlocked("密钥库目录不存在".into()))?;
    let canon_path = fs::canonicalize(path)
        .map_err(|_| BastionError::NotFound(format!("密钥文件不存在: {}", path.display())))?;
    if !canon_path.starts_with(&canon_dir) || canon_path == canon_dir {
        return Err(BastionError::SafetyBlocked(
            "仅允许删除导入到 Bastion 的私钥，不会删除 ~/.ssh 原文件".into(),
        ));
    }
    fs::remove_file(&canon_path)?;
    Ok(true)
}

pub fn delete_managed_ssh_key(path: &str) -> Result<bool> {
    let keys_dir = bastion_keys_dir()?;
    delete_managed_ssh_key_in(&keys_dir, Path::new(path))
}

/// Fast zero-KDF header inspection to determine if a PEM or OpenSSH private key is encrypted.
pub(crate) fn is_private_key_encrypted_fast(raw: &str) -> bool {
    let mut header_lines = raw.lines().take(6);
    if let Some(first) = header_lines.next() {
        let first_t = first.trim();
        if first_t.contains("BEGIN ENCRYPTED PRIVATE KEY") {
            return true;
        }
        for line in header_lines {
            let t = line.trim();
            if t.is_empty() {
                break;
            }
            if t.starts_with("Proc-Type:") && t.contains("ENCRYPTED") {
                return true;
            }
            if t.starts_with("DEK-Info:") {
                return true;
            }
        }
    }
    if raw.contains("BEGIN OPENSSH PRIVATE KEY") {
        use base64::Engine as _;
        let mut body = String::with_capacity(128);
        for line in raw.lines().skip(1) {
            let t = line.trim();
            if t.starts_with("-----END") {
                break;
            }
            body.push_str(t);
            if body.len() >= 120 {
                break;
            }
        }
        // Align base64 prefix to multiple of 4
        let usable = (body.len() / 4) * 4;
        if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(&body[..usable]) {
            // OpenSSH key magic "openssh-key-v1\0" (15 bytes) + u32 ciphername len + ciphername
            const MAGIC: &[u8] = b"openssh-key-v1\0";
            if decoded.starts_with(MAGIC) && decoded.len() >= MAGIC.len() + 8 {
                let off = MAGIC.len();
                let len = u32::from_be_bytes([
                    decoded[off],
                    decoded[off + 1],
                    decoded[off + 2],
                    decoded[off + 3],
                ]) as usize;
                let end = off + 4 + len;
                if end <= decoded.len() {
                    return &decoded[off + 4..end] != b"none";
                }
            }
        }
    }
    false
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
    fn imports_validates_disambiguates_and_deletes_managed_keys() {
        let base = std::env::temp_dir().join(format!("bastion-key-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&base).unwrap();
        let keys_dir = base.join("keys");
        let outside = base.join("outside_key");
        fs::write(&outside, "not-managed").unwrap();

        let pem1 = generate_ed25519_pem();
        let pem2 = generate_ed25519_pem();

        // Rejects public keys and junk
        assert!(import_private_key_content_in(&keys_dir, "bad", "ssh-ed25519 AAAAC3... user@h").is_err());
        assert!(import_private_key_content_in(&keys_dir, "junk", "hello world").is_err());

        // Imports valid Ed25519 key with strict 0600 permissions
        let info1 = import_private_key_content_in(&keys_dir, "aws-prod.pem", &pem1).unwrap();
        assert_eq!(info1.name, "aws-prod.pem");
        assert!(info1.managed);
        assert!(info1.permissions_ok);
        assert!(!info1.encrypted);
        assert_eq!(info1.key_type, "ssh-ed25519");
        assert!(info1.fingerprint.as_deref().unwrap_or("").starts_with("SHA256:"));

        // Idempotent on identical content
        let info1_again = import_private_key_content_in(&keys_dir, "aws-prod.pem", &pem1).unwrap();
        assert_eq!(info1_again.path, info1.path);

        // Collision disambiguation when different key has same name
        let info2 = import_private_key_content_in(&keys_dir, "aws-prod.pem", &pem2).unwrap();
        assert_eq!(info2.name, "aws-prod-2.pem");
        assert_ne!(info2.path, info1.path);

        // Refuses deleting outside files; allows deleting managed key
        assert!(delete_managed_ssh_key_in(&keys_dir, &outside).is_err());
        assert!(delete_managed_ssh_key_in(&keys_dir, Path::new(&info1.path)).unwrap());
        assert!(!Path::new(&info1.path).exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn deduplicates_same_target_ssh_config_aliases_and_keeps_distinct_profiles() {
        let base = std::env::temp_dir().join(format!("bastion-dedup-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&base).unwrap();
        let cfg = base.join("config");
        fs::write(
            &cfg,
            r#"
Host yan-mac yandeMac-mini 192.168.31.117
  HostName 192.168.31.117
  User yan
  IdentityFile ~/.ssh/id_ed25519

Host 192.168.31.30 ugreen-nas nas
  HostName 192.168.31.30
  User nas_admin
  IdentityFile ~/.ssh/id_ed25519

Host app-root
  HostName 10.0.0.5
  User root
  IdentityFile ~/.ssh/id_ed25519

Host app-deploy
  HostName 10.0.0.5
  User deploy
  IdentityFile ~/.ssh/id_ed25519

Host gh-personal
  HostName github.com
  User git
  IdentityFile ~/.ssh/id_personal

Host gh-work
  HostName github.com
  User git
  IdentityFile ~/.ssh/id_work

Host jump-direct
  HostName 10.0.0.8
  User ops

Host jump-via
  HostName 10.0.0.8
  User ops
  ProxyJump bastion

Host yan-mac yandeMac-mini 192.168.31.117
  ControlMaster auto
"#,
        )
        .unwrap();

        let raw = parse_ssh_config_file(&cfg);
        assert_eq!(raw.len(), 12, "raw parser must keep every concrete alias");

        let dedup = deduplicate_ssh_config_hosts(raw);
        let names: Vec<&str> = dedup.iter().map(|h| h.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "yan-mac",
                "ugreen-nas",
                "app-root",
                "app-deploy",
                "gh-personal",
                "gh-work",
                "jump-direct",
                "jump-via",
            ]
        );

        assert_eq!(dedup[0].tags, vec!["yandeMac-mini", "192.168.31.117"]);
        assert_eq!(dedup[1].tags, vec!["192.168.31.30", "nas"]);
        assert!(dedup[2].tags.is_empty());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn isolates_match_blocks_and_in_host_includes_and_supports_multi_keys_and_proxyjump_none() {
        let base = std::env::temp_dir().join(format!("bastion-sshcfg-match-{}", uuid::Uuid::new_v4()));
        let conf_d = base.join("conf.d");
        fs::create_dir_all(&conf_d).unwrap();
        fs::write(
            conf_d.join("prod_extra.conf"),
            r#"
User prod_inc_user
IdentityFile ~/.ssh/id_prod_secondary
"#,
        )
        .unwrap();

        let cfg = base.join("config");
        fs::write(
            &cfg,
            format!(
                r#"
Match host trusted-internal
    ForwardAgent yes
    User match_admin
    ProxyJump secret-jump
    Include {}/prod_extra.conf

Host prod-api
    HostName 10.10.0.1
    IdentityFile ~/.ssh/id_prod_primary
    Include {}/prod_extra.conf
    ForwardAgent yes
    IdentitiesOnly yes

Host direct-box
    HostName 10.10.0.2
    User directuser
    ProxyJump none

Host untrusted-box
    HostName 10.10.0.3

Host *
    User fallback_user
    ProxyJump default-bastion
"#,
                conf_d.display(),
                conf_d.display()
            ),
        )
        .unwrap();

        let hosts = parse_ssh_config_file(&cfg);

        // `prod-api` gets directives before Include, inside Include, and after Include,
        // defaults to auth_kind = "auto", and preserves both IdentityFiles.
        let prod = hosts.iter().find(|h| h.name == "prod-api").unwrap();
        assert_eq!(prod.auth_kind, "auto");
        assert_eq!(prod.username, "prod_inc_user");
        assert!(prod.forward_agent);
        assert!(prod.identities_only);
        assert_eq!(prod.identity_files.len(), 2);
        assert!(prod.identity_files[0].ends_with("id_prod_primary"));
        assert!(prod.identity_files[1].ends_with("id_prod_secondary"));
        assert_eq!(prod.identity_file.as_deref(), Some(prod.identity_files[0].as_str()));
        assert_eq!(prod.proxy_jump.as_deref(), Some("default-bastion"));

        // `direct-box` explicitly sets `ProxyJump none`, which MUST NOT be overridden by `Host *`.
        let direct = hosts.iter().find(|h| h.name == "direct-box").unwrap();
        assert_eq!(direct.proxy_jump, None);
        assert!(!direct.forward_agent);

        // `untrusted-box` MUST NOT inherit anything from `Match` or from `prod-api`'s in-Host `Include`!
        let untrusted = hosts.iter().find(|h| h.name == "untrusted-box").unwrap();
        assert!(!untrusted.forward_agent, "ForwardAgent leaked from Match or in-Host Include!");
        assert_eq!(untrusted.username, "fallback_user");
        assert_eq!(untrusted.proxy_jump.as_deref(), Some("default-bastion"));
        assert!(untrusted.identity_files.is_empty());

        let _ = fs::remove_dir_all(&base);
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
