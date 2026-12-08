use crate::vault::{expand_tilde, HostProfile};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalSshKeyInfo {
    pub name: String,
    pub path: String,
    pub pub_path: Option<String>,
    pub key_type: String,
    pub fingerprint: Option<String>,
    pub encrypted: bool,
    pub permissions_ok: bool,
}

#[derive(Debug, Clone, Default)]
struct RawHostBlock {
    patterns: Vec<String>,
    hostname: Option<String>,
    user: Option<String>,
    port: Option<u16>,
    identity_file: Option<String>,
    proxy_jump: Option<String>,
    keepalive_secs: Option<u64>,
}

fn split_ssh_config_line(line: &str) -> Option<(String, String)> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    // Strip trailing inline comments outside quotes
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
            if let (Some(parent), Some(fname)) = (p.parent(), p.file_name().and_then(|n| n.to_str())) {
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

fn parse_blocks_recursive(path: &Path, depth: usize, seen: &mut HashSet<PathBuf>, out: &mut Vec<RawHostBlock>) {
    if depth > 4 {
        return;
    }
    let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if !seen.insert(canon.clone()) {
        return;
    }
    let Ok(raw) = fs::read_to_string(&canon) else {
        return;
    };
    let base_dir = canon
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("/"));

    let mut current: Option<RawHostBlock> = None;
    for line in raw.lines() {
        let Some((key, val)) = split_ssh_config_line(line) else {
            continue;
        };
        match key.as_str() {
            "include" => {
                if let Some(blk) = current.take() {
                    out.push(blk);
                }
                for inc in collect_include_paths(&base_dir, &val) {
                    parse_blocks_recursive(&inc, depth + 1, seen, out);
                }
            }
            "host" => {
                if let Some(blk) = current.take() {
                    out.push(blk);
                }
                let patterns: Vec<String> = val.split_whitespace().map(str::to_string).collect();
                current = Some(RawHostBlock {
                    patterns,
                    ..Default::default()
                });
            }
            "match" => {
                if let Some(blk) = current.take() {
                    out.push(blk);
                }
                current = None;
            }
            _ => {
                let blk = current.get_or_insert_with(|| RawHostBlock {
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
                    "identityfile" if blk.identity_file.is_none() => {
                        blk.identity_file = Some(expand_tilde(&val).display().to_string());
                    }
                    "proxyjump" if blk.proxy_jump.is_none() => {
                        if !val.eq_ignore_ascii_case("none") {
                            blk.proxy_jump = Some(val);
                        }
                    }
                    "serveraliveinterval" if blk.keepalive_secs.is_none() => {
                        if let Ok(s) = val.parse::<u64>() {
                            if s > 0 {
                                blk.keepalive_secs = Some(s.clamp(5, 300));
                            }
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
}

pub fn parse_ssh_config_file(path: &Path) -> Vec<HostProfile> {
    let mut blocks = Vec::new();
    let mut seen = HashSet::new();
    parse_blocks_recursive(path, 0, &mut seen, &mut blocks);

    let default_user = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "root".into());

    let mut concrete_aliases: Vec<String> = Vec::new();
    let mut seen_alias: HashSet<String> = HashSet::new();
    for blk in &blocks {
        for pat in &blk.patterns {
            if !is_wildcard_pattern(pat) && seen_alias.insert(pat.clone()) {
                concrete_aliases.push(pat.clone());
            }
        }
    }

    let mut hosts = Vec::new();
    for alias in concrete_aliases {
        let mut hostname: Option<String> = None;
        let mut user: Option<String> = None;
        let mut port: Option<u16> = None;
        let mut identity_file: Option<String> = None;
        let mut proxy_jump: Option<String> = None;
        let mut keepalive_secs: Option<u64> = None;

        for blk in &blocks {
            if !block_matches_alias(&blk.patterns, &alias) {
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
            if identity_file.is_none() {
                identity_file = blk.identity_file.clone();
            }
            if proxy_jump.is_none() {
                proxy_jump = blk.proxy_jump.clone();
            }
            if keepalive_secs.is_none() {
                keepalive_secs = blk.keepalive_secs;
            }
        }

        let resolved_host = hostname.unwrap_or_else(|| alias.clone());
        let auth_kind = if identity_file.is_some() {
            "key".into()
        } else {
            "auto".into()
        };

        hosts.push(HostProfile {
            id: format!("sshcfg:{alias}"),
            name: alias.clone(),
            hostname: resolved_host,
            port: port.unwrap_or(22),
            username: user.unwrap_or_else(|| default_user.clone()),
            auth_kind,
            identity_file,
            proxy_jump,
            group: "SSH Config".into(),
            tags: vec!["~/.ssh/config".into()],
            color: "teal".into(),
            startup_command: None,
            keepalive_secs: keepalive_secs.unwrap_or(20),
            source: "ssh_config".into(),
            last_connected_at: None,
            has_saved_password: false,
        });
    }
    hosts
}

pub fn parse_default_ssh_config() -> Vec<HostProfile> {
    let Some(home) = dirs::home_dir() else {
        return Vec::new();
    };
    let cfg_path = home.join(".ssh").join("config");
    if !cfg_path.is_file() {
        return Vec::new();
    }
    parse_ssh_config_file(&cfg_path)
}

pub fn scan_local_ssh_keys_in(ssh_dir: &Path) -> Vec<LocalSshKeyInfo> {
    let Ok(entries) = fs::read_dir(ssh_dir) else {
        return Vec::new();
    };
    let mut keys = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.ends_with(".pub")
            || matches!(
                name,
                "config" | "known_hosts" | "known_hosts.old" | "authorized_keys" | "environment"
            )
            || name.starts_with('.')
        {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let first_line = raw.lines().next().unwrap_or("");
        if !first_line.contains("PRIVATE KEY") {
            continue;
        }
        let encrypted = raw.contains("ENCRYPTED")
            || russh::keys::load_secret_key(&path, None).is_err();

        let pub_candidate = PathBuf::from(format!("{}.pub", path.display()));
        let (pub_path, key_type, fingerprint) = if pub_candidate.is_file() {
            let parsed = russh::keys::load_public_key(&pub_candidate).ok();
            let kt = parsed
                .as_ref()
                .map(|pk| pk.algorithm().to_string())
                .unwrap_or_else(|| "unknown".into());
            let fp = parsed.map(|pk| pk.fingerprint(russh::keys::HashAlg::Sha256).to_string());
            (Some(pub_candidate.display().to_string()), kt, fp)
        } else {
            let parsed = russh::keys::load_secret_key(&path, None).ok();
            let kt = parsed
                .as_ref()
                .map(|sk| sk.algorithm().to_string())
                .unwrap_or_else(|| {
                    if name.contains("ed25519") {
                        "ssh-ed25519".into()
                    } else if name.contains("rsa") {
                        "ssh-rsa".into()
                    } else if name.contains("ecdsa") {
                        "ecdsa".into()
                    } else {
                        "private-key".into()
                    }
                });
            let fp = parsed.map(|sk| sk.fingerprint(russh::keys::HashAlg::Sha256).to_string());
            (None, kt, fp)
        };

        #[cfg(unix)]
        let permissions_ok = {
            use std::os::unix::fs::PermissionsExt;
            fs::metadata(&path)
                .map(|m| (m.permissions().mode() & 0o077) == 0)
                .unwrap_or(false)
        };
        #[cfg(not(unix))]
        let permissions_ok = true;

        keys.push(LocalSshKeyInfo {
            name: name.to_string(),
            path: path.display().to_string(),
            pub_path,
            key_type,
            fingerprint,
            encrypted,
            permissions_ok,
        });
    }
    keys.sort_by(|a, b| a.name.cmp(&b.name));
    keys
}

pub fn scan_local_ssh_keys() -> Vec<LocalSshKeyInfo> {
    let Some(home) = dirs::home_dir() else {
        return Vec::new();
    };
    scan_local_ssh_keys_in(&home.join(".ssh"))
}
