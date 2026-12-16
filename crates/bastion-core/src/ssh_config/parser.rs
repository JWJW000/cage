use crate::vault::{expand_tilde, HostProfile};
use crate::{BastionError, Result};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

const MAX_SSH_CONFIG_INCLUDE_FILES: usize = 64;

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

pub(super) fn split_ssh_config_line(line: &str) -> Option<(String, String)> {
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

pub(super) fn is_wildcard_pattern(pat: &str) -> bool {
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
