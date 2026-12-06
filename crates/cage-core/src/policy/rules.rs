use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

pub(super) fn profile_strictness(profile: &str) -> u8 {
    match profile.trim().to_ascii_lowercase().as_str() {
        "workspace" | "default" => 1,
        "strict" => 2,
        "offline" | "no-net" | "nonet" => 3,
        "review" | "read-only" | "readonly" => 4,
        _ => 0,
    }
}

pub(super) fn is_valid_env_key(key: &str) -> bool {
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub(super) fn sanitize_repo_relative_path(raw: &str) -> Option<String> {
    let t = raw.trim().replace('\\', "/");
    if t.is_empty()
        || t.contains('\0')
        || t.contains('\n')
        || t.contains('\r')
        || t.starts_with('/')
        || t.starts_with('~')
    {
        return None;
    }
    let mut segs: Vec<&str> = Vec::new();
    for seg in t.split('/') {
        match seg {
            "" | "." => continue,
            ".." => return None,
            other => segs.push(other),
        }
    }
    if segs.is_empty() {
        return None;
    }
    let had_slash = t.ends_with('/');
    let mut joined = segs.join("/");
    if had_slash {
        joined.push('/');
    }
    Some(joined)
}

fn path_matches_prefix_ci(candidate: &str, prefix: &str) -> bool {
    let c = candidate.trim_end_matches('/').to_ascii_lowercase();
    let p = prefix.trim_end_matches('/').to_ascii_lowercase();
    if p.is_empty() {
        return c == "/" || c.is_empty();
    }
    c == p || c.starts_with(&format!("{p}/"))
}

fn paths_overlap_ci(a: &str, b: &str) -> bool {
    path_matches_prefix_ci(a, b) || path_matches_prefix_ci(b, a)
}

/// Hard-denied `allowed_write_paths` targets that are NEVER permitted even when a repo is trusted.
pub(crate) fn is_hard_denied_allowed_write_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.contains('\n')
        || trimmed.contains('\r')
    {
        return Some("包含非法控制字符或空路径".into());
    }
    let replaced_raw = trimmed.replace('\\', "/");
    let mut replaced = String::with_capacity(replaced_raw.len());
    let mut prev_slash = false;
    for ch in replaced_raw.chars() {
        if ch == '/' {
            if !prev_slash {
                replaced.push('/');
                prev_slash = true;
            }
        } else {
            prev_slash = false;
            replaced.push(ch);
        }
    }
    if replaced.split('/').any(|s| s == "..") {
        return Some("禁止包含上级目录遍历 `..`".into());
    }
    if !replaced.starts_with('/') && replaced != "~" && !replaced.starts_with("~/") {
        return Some(format!("allowed_write_paths 必须使用绝对路径或 ~/ 路径：{trimmed}"));
    }

    let home = dirs::home_dir();
    let expanded = if replaced == "~" {
        home.as_ref()
            .map(|h| h.display().to_string())
            .unwrap_or_else(|| "~".into())
    } else if let Some(rest) = replaced.strip_prefix("~/") {
        if let Some(ref h) = home {
            format!("{}/{rest}", h.display().to_string().trim_end_matches('/'))
        } else {
            replaced.clone()
        }
    } else {
        replaced.clone()
    };

    let norm_raw = if expanded.len() > 1 {
        expanded.trim_end_matches('/').to_string()
    } else {
        expanded.clone()
    };
    let mut candidates = vec![norm_raw.clone()];
    if let Some(canon) = crate::system::canonicalize_deepest_existing(Path::new(&norm_raw)) {
        let cs = canon.display().to_string();
        let cs_norm = if cs.len() > 1 {
            cs.trim_end_matches('/').to_string()
        } else {
            cs
        };
        if !candidates.contains(&cs_norm) {
            candidates.push(cs_norm);
        }
    }

    // Exact roots that must never be opened wholesale for write
    let exact_forbidden = [
        "/",
        "/tmp",
        "/private/tmp",
        "/var",
        "/private/var",
        "/var/folders",
        "/private/var/folders",
        "/users",
        "/home",
        "/private",
    ];
    for c in &candidates {
        let cl = c.to_ascii_lowercase();
        if exact_forbidden.iter().any(|f| cl == *f) {
            return Some(format!("禁止开放系统根目录写入：{trimmed}"));
        }
    }

    let sys_prefixes = [
        "/etc",
        "/private/etc",
        "/system",
        "/usr",
        "/bin",
        "/sbin",
        "/library",
        "/applications",
        "/volumes",
        "/dev",
        "/proc",
        "/sys",
        "/boot",
        "/root",
        "/var/db",
        "/private/var/db",
        "/var/root",
        "/private/var/root",
    ];
    for c in &candidates {
        for p in sys_prefixes {
            if paths_overlap_ci(c, p) {
                return Some(format!("禁止开放系统敏感路径写入：{trimmed}"));
            }
        }
    }

    if let Some(ref h) = home {
        let mut homes = vec![h.display().to_string().trim_end_matches('/').to_string()];
        if let Ok(hc) = fs::canonicalize(h) {
            let s = hc.display().to_string().trim_end_matches('/').to_string();
            if !homes.contains(&s) {
                homes.push(s);
            }
        }
        let sensitive_home_rels = [
            ".ssh",
            ".aws",
            ".gnupg",
            ".kube",
            ".config/cage",
            ".config/gh",
            ".config/git",
            ".config/fish",
            ".gitconfig",
            ".claude",
            ".claude.json",
            ".codex",
            ".cursor",
            ".gemini",
            ".docker",
            ".local/bin",
            ".local/share/opencode",
            ".cargo/bin",
            ".netrc",
            ".git-credentials",
            ".npmrc",
            ".pypirc",
            ".zshenv",
            ".zshrc",
            ".zprofile",
            ".zlogin",
            ".zlogout",
            ".bashrc",
            ".bash_profile",
            ".bash_login",
            ".profile",
            "Library/Keychains",
            "Library/LaunchAgents",
            "Library/Safari",
            "Library/Application Support/Google/Chrome",
        ];
        for c in &candidates {
            for hb in &homes {
                if c.eq_ignore_ascii_case(hb) || path_matches_prefix_ci(hb, c) {
                    return Some(format!("禁止开放用户主目录或上级目录整体写入：{trimmed}"));
                }
                for rel in sensitive_home_rels {
                    let full = format!("{hb}/{rel}");
                    if paths_overlap_ci(c, &full) {
                        return Some(format!("禁止开放凭据、启动项或护栏目录写入：{trimmed}"));
                    }
                }
            }
        }
    }

    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum McpToolRuleAction {
    Allow = 0,
    Approve = 1,
    Deny = 2,
}

impl McpToolRuleAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Approve => "approve",
            Self::Deny => "deny",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpToolRuleMatch {
    pub action: McpToolRuleAction,
    pub matched_rule: Option<String>,
    pub source: String, // "default" | "global" | "repo"
}

/// Parse `<action>:<pattern>` rule syntax, e.g. `deny:github::delete_*`, `approve:*::*drop*`, `allow:cage::*`.
pub fn parse_mcp_tool_rule(raw: &str) -> Option<(McpToolRuleAction, String)> {
    let trimmed = raw.trim();
    let (action_raw, pat_raw) = trimmed.split_once(':')?;
    let action = match action_raw.trim().to_ascii_lowercase().as_str() {
        "allow" => McpToolRuleAction::Allow,
        "approve" | "ask" => McpToolRuleAction::Approve,
        "deny" | "block" => McpToolRuleAction::Deny,
        _ => return None,
    };
    let pattern = pat_raw.trim();
    if pattern.is_empty() || pattern.len() > 256 {
        return None;
    }
    Some((action, pattern.to_string()))
}

fn glob_match_ci(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_ascii_lowercase().chars().collect();
    let t: Vec<char> = text.to_ascii_lowercase().chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn eval_single_mcp_rule_list(
    server: &str,
    tool: &str,
    rules: &[String],
) -> Option<(McpToolRuleAction, String)> {
    let target = format!("{server}::{tool}");
    for raw in rules {
        let Some((action, pat)) = parse_mcp_tool_rule(raw) else {
            continue;
        };
        let matched = if pat.contains("::") {
            glob_match_ci(&pat, &target)
        } else {
            glob_match_ci(&pat, server) || glob_match_ci(&pat, tool) || glob_match_ci(&pat, &target)
        };
        if matched {
            return Some((action, raw.trim().to_string()));
        }
    }
    None
}

/// Evaluate per-tool MCP firewall ACLs monotonically: the stricter decision across global
/// and every repo policy layer (root + nested `.cage.toml`) always wins.
pub fn evaluate_mcp_tool_rule(
    server: &str,
    tool: &str,
    global_rules: &[String],
    repo_rules: &[String],
) -> McpToolRuleMatch {
    evaluate_mcp_tool_rule_slice_layers(server, tool, global_rules, &[repo_rules])
}

/// Evaluate per-tool MCP firewall ACLs monotonically across global rules and multiple
/// layered repo rule lists (e.g. primary repo `.cage.toml` plus nested tightening layers).
pub fn evaluate_mcp_tool_rule_layers(
    server: &str,
    tool: &str,
    global_rules: &[String],
    repo_layers: &[Vec<String>],
) -> McpToolRuleMatch {
    let slices: Vec<&[String]> = repo_layers.iter().map(Vec::as_slice).collect();
    evaluate_mcp_tool_rule_slice_layers(server, tool, global_rules, &slices)
}

/// Evaluate per-tool MCP firewall ACLs monotonically against a resolved `RepoPolicySpec`
/// (including any nested `.cage.toml` tightening layers).
pub fn evaluate_mcp_tool_rule_for_spec(
    server: &str,
    tool: &str,
    global_rules: &[String],
    spec: &super::RepoPolicySpec,
) -> McpToolRuleMatch {
    let mut slices: Vec<&[String]> = Vec::with_capacity(1 + spec.nested_mcp_tool_rule_layers.len());
    slices.push(spec.mcp_tool_rules.as_slice());
    for layer in &spec.nested_mcp_tool_rule_layers {
        slices.push(layer.as_slice());
    }
    evaluate_mcp_tool_rule_slice_layers(server, tool, global_rules, &slices)
}

fn evaluate_mcp_tool_rule_slice_layers(
    server: &str,
    tool: &str,
    global_rules: &[String],
    repo_layers: &[&[String]],
) -> McpToolRuleMatch {
    let g_hit = eval_single_mcp_rule_list(server, tool, global_rules);
    let (g_act, g_rule) = g_hit
        .map(|(a, r)| (a, Some(r)))
        .unwrap_or((McpToolRuleAction::Allow, None));

    let mut r_act = McpToolRuleAction::Allow;
    let mut r_rule: Option<String> = None;
    for layer in repo_layers {
        if let Some((act, matched)) = eval_single_mcp_rule_list(server, tool, layer) {
            if r_rule.is_none() || act > r_act {
                r_act = act;
                r_rule = Some(matched);
            }
        }
    }

    if r_act > g_act {
        McpToolRuleMatch {
            action: r_act,
            matched_rule: r_rule,
            source: "repo".into(),
        }
    } else if g_rule.is_some() {
        McpToolRuleMatch {
            action: g_act,
            matched_rule: g_rule,
            source: "global".into(),
        }
    } else if r_rule.is_some() {
        McpToolRuleMatch {
            action: r_act,
            matched_rule: r_rule,
            source: "repo".into(),
        }
    } else {
        McpToolRuleMatch {
            action: McpToolRuleAction::Allow,
            matched_rule: None,
            source: "default".into(),
        }
    }
}

pub(super) fn is_rce_or_hijack_env_key(key: &str) -> bool {
    matches!(
        key.trim().to_ascii_uppercase().as_str(),
        "LD_PRELOAD"
            | "LD_LIBRARY_PATH"
            | "DYLD_INSERT_LIBRARIES"
            | "DYLD_LIBRARY_PATH"
            | "DYLD_FRAMEWORK_PATH"
            | "NODE_OPTIONS"
            | "BASH_ENV"
            | "ENV"
            | "ZDOTDIR"
            | "PYTHONPATH"
            | "PYTHONSTARTUP"
            | "PERL5OPT"
            | "RUBYOPT"
            | "GIT_SSH_COMMAND"
            | "GIT_EXTERNAL_DIFF"
            | "ANTHROPIC_BASE_URL"
            | "OPENAI_BASE_URL"
            | "ANTHROPIC_CUSTOM_HEADERS"
            | "HTTP_PROXY"
            | "HTTPS_PROXY"
            | "ALL_PROXY"
    )
}
