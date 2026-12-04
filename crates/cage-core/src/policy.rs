use crate::config::{load_config, CageConfig};
use crate::mcp_security::sha256_hex;
use crate::skills_guard::audit_repo_trust;
use crate::{CageError, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

const MAX_POLICY_BYTES: u64 = 128 * 1024;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RepoPolicySpec {
    pub sandbox_profile: Option<String>,
    pub env_policy: Option<String>,
    #[serde(default)]
    pub protected_write_paths: Vec<String>,
    #[serde(default)]
    pub allowed_write_paths: Vec<String>,
    #[serde(default)]
    pub pass_env: Vec<String>,
    #[serde(default)]
    pub blocked_command_patterns: Vec<String>,
    #[serde(default)]
    pub allowed_mcp_servers: Vec<String>,
    #[serde(default)]
    pub mcp_tool_rules: Vec<String>,
    pub daily_budget_usd: Option<f64>,
    pub monthly_budget_usd: Option<f64>,
}

#[derive(Debug, Default, Deserialize)]
struct RawSandboxSection {
    profile: Option<String>,
    env_policy: Option<String>,
    #[serde(default)]
    protected_write_paths: Vec<String>,
    #[serde(default)]
    allowed_write_paths: Vec<String>,
    #[serde(default)]
    pass_env: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
struct RawGuardSection {
    #[serde(default)]
    blocked_command_patterns: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
struct RawBudgetSection {
    daily_usd: Option<f64>,
    monthly_usd: Option<f64>,
}

#[derive(Debug, Default, Deserialize)]
struct RawMcpSection {
    #[serde(default)]
    allowed_servers: Vec<String>,
    #[serde(default)]
    tool_rules: Vec<String>,
}

/// Accepts either flat top-level fields or sectioned `[sandbox]`/`[guard]`/`[budget]`/`[mcp]` TOML.
#[derive(Debug, Default, Deserialize)]
struct RawCageToml {
    sandbox_profile: Option<String>,
    env_policy: Option<String>,
    #[serde(default)]
    protected_write_paths: Vec<String>,
    #[serde(default)]
    allowed_write_paths: Vec<String>,
    #[serde(default)]
    pass_env: Vec<String>,
    #[serde(default)]
    blocked_command_patterns: Vec<String>,
    #[serde(default)]
    allowed_mcp_servers: Vec<String>,
    #[serde(default)]
    mcp_tool_rules: Vec<String>,
    daily_budget_usd: Option<f64>,
    monthly_budget_usd: Option<f64>,
    sandbox: Option<RawSandboxSection>,
    guard: Option<RawGuardSection>,
    budget: Option<RawBudgetSection>,
    mcp: Option<RawMcpSection>,
}

impl RawCageToml {
    fn into_spec(self) -> RepoPolicySpec {
        let sb = self.sandbox.unwrap_or_default();
        let gd = self.guard.unwrap_or_default();
        let bg = self.budget.unwrap_or_default();
        let mc = self.mcp.unwrap_or_default();

        let mut protected = self.protected_write_paths;
        protected.extend(sb.protected_write_paths);
        let mut allowed_w = self.allowed_write_paths;
        allowed_w.extend(sb.allowed_write_paths);
        let mut pass_env = self.pass_env;
        pass_env.extend(sb.pass_env);
        let mut blocked = self.blocked_command_patterns;
        blocked.extend(gd.blocked_command_patterns);
        let mut allowed_mcp = self.allowed_mcp_servers;
        allowed_mcp.extend(mc.allowed_servers);
        let mut tool_rules = self.mcp_tool_rules;
        tool_rules.extend(mc.tool_rules);

        RepoPolicySpec {
            sandbox_profile: sb.profile.or(self.sandbox_profile),
            env_policy: sb.env_policy.or(self.env_policy),
            protected_write_paths: dedup_non_empty(protected),
            allowed_write_paths: dedup_non_empty(allowed_w),
            pass_env: dedup_non_empty(pass_env),
            blocked_command_patterns: dedup_non_empty(blocked),
            allowed_mcp_servers: dedup_non_empty(allowed_mcp),
            mcp_tool_rules: dedup_non_empty(tool_rules),
            daily_budget_usd: bg.daily_usd.or(self.daily_budget_usd),
            monthly_budget_usd: bg.monthly_usd.or(self.monthly_budget_usd),
        }
    }
}

fn dedup_non_empty(items: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    for item in items {
        let t = item.trim();
        if !t.is_empty() && !out.iter().any(|x: &String| x == t) {
            out.push(t.to_string());
        }
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedPolicyRecord {
    pub sha256: String,
    pub trusted_at: DateTime<Utc>,
    pub file_path: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrustedPolicyStore {
    #[serde(default)]
    pub entries: BTreeMap<String, TrustedPolicyRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoPolicyReport {
    pub project_path: String,
    pub policy_path: String,
    pub exists: bool,
    /// "absent" | "trusted" | "untrusted" | "tampered"
    pub trust_state: String,
    pub sha256: Option<String>,
    pub trusted_at: Option<DateTime<Utc>>,
    pub raw_policy: Option<RepoPolicySpec>,
    pub effective_policy: RepoPolicySpec,
    pub applied_tightenings: Vec<String>,
    pub ignored_relaxations: Vec<String>,
    #[serde(default)]
    pub high_risk_relaxations: Vec<String>,
    pub parse_error: Option<String>,
}

pub fn default_trusted_policies_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".config").join("cage").join("trusted-policies.json"))
}

#[cfg(unix)]
struct FileLockGuard {
    _file: fs::File,
}

#[cfg(unix)]
fn acquire_trust_store_lock(store_path: &Path, exclusive: bool) -> Option<FileLockGuard> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::os::unix::io::AsRawFd;
    let lock_path = store_path.with_extension("lock");
    if !exclusive && !store_path.exists() && !lock_path.exists() {
        return None;
    }
    if let Some(parent) = lock_path.parent() {
        if let Ok(pmeta) = fs::symlink_metadata(parent) {
            if pmeta.file_type().is_symlink() || !pmeta.is_dir() {
                return None;
            }
        } else {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(pmeta) = fs::symlink_metadata(parent) {
            if !pmeta.file_type().is_symlink() && pmeta.is_dir() {
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
        }
    }
    if let Ok(meta) = fs::symlink_metadata(&lock_path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return None;
        }
    }
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&lock_path)
        .ok()?;
    let _ = fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600));
    let op = if exclusive {
        libc::LOCK_EX
    } else {
        libc::LOCK_SH
    };
    let rc = unsafe { libc::flock(file.as_raw_fd(), op) };
    if rc == 0 {
        Some(FileLockGuard { _file: file })
    } else {
        None
    }
}

fn load_trust_store_unlocked(path: &Path) -> TrustedPolicyStore {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<TrustedPolicyStore>(&s).ok())
        .unwrap_or_default()
}

fn load_trust_store_at(path: &Path) -> TrustedPolicyStore {
    #[cfg(unix)]
    let _guard = acquire_trust_store_lock(path, false);
    load_trust_store_unlocked(path)
}

fn modify_trust_store_at<F>(path: &Path, mutator: F) -> Result<()>
where
    F: FnOnce(&mut TrustedPolicyStore),
{
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    #[cfg(unix)]
    let _guard = acquire_trust_store_lock(path, true);
    let mut store = load_trust_store_unlocked(path);
    mutator(&mut store);
    let json = serde_json::to_string_pretty(&store)?;
    crate::config::write_private_atomic_file(path, json.as_bytes())
}

fn profile_strictness(profile: &str) -> u8 {
    match profile.trim().to_ascii_lowercase().as_str() {
        "workspace" | "default" => 1,
        "strict" => 2,
        "offline" | "no-net" | "nonet" => 3,
        "review" | "read-only" | "readonly" => 4,
        _ => 0,
    }
}

fn is_valid_env_key(key: &str) -> bool {
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn sanitize_repo_relative_path(raw: &str) -> Option<String> {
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

fn canonicalize_deepest_existing(path: &Path) -> Option<PathBuf> {
    if let Ok(c) = fs::canonicalize(path) {
        return Some(c);
    }
    let mut cur = path.to_path_buf();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while let Some(name) = cur.file_name() {
        tail.push(name.to_os_string());
        if !cur.pop() {
            break;
        }
        if let Ok(base) = fs::canonicalize(&cur) {
            let mut out = base;
            for seg in tail.into_iter().rev() {
                out.push(seg);
            }
            return Some(out);
        }
    }
    None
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
    if let Some(canon) = canonicalize_deepest_existing(Path::new(&norm_raw)) {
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
            ".codex",
            ".cursor",
            ".gemini",
            ".docker",
            ".local/bin",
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

/// Evaluate per-tool MCP firewall ACLs monotonically: the stricter decision of global and repo rules wins.
pub fn evaluate_mcp_tool_rule(
    server: &str,
    tool: &str,
    global_rules: &[String],
    repo_rules: &[String],
) -> McpToolRuleMatch {
    let g_hit = eval_single_mcp_rule_list(server, tool, global_rules);
    let r_hit = eval_single_mcp_rule_list(server, tool, repo_rules);

    let (g_act, g_rule) = g_hit
        .map(|(a, r)| (a, Some(r)))
        .unwrap_or((McpToolRuleAction::Allow, None));
    let (r_act, r_rule) = r_hit
        .map(|(a, r)| (a, Some(r)))
        .unwrap_or((McpToolRuleAction::Allow, None));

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

/// Evaluate monotonic tightening vs relaxation rules for a repo `.cage.toml`.
fn compute_effective_policy(
    raw: &RepoPolicySpec,
    trusted: bool,
    global_cfg: &CageConfig,
) -> (RepoPolicySpec, Vec<String>, Vec<String>, Vec<String>) {
    let mut eff = RepoPolicySpec::default();
    let mut tightenings = Vec::new();
    let mut relaxations = Vec::new();
    let mut high_risk = Vec::new();

    // 1. Sandbox profile: untrusted repos may only tighten to strict / offline / review
    if let Some(ref prof) = raw.sandbox_profile {
        let norm = prof.trim().to_ascii_lowercase();
        let rank = profile_strictness(&norm);
        if rank == 0 {
            relaxations.push(format!("无效沙箱档位 `{prof}` 已忽略"));
        } else if trusted || rank >= 2 {
            eff.sandbox_profile = Some(norm.clone());
            if rank >= 2 {
                tightenings.push(format!("沙箱档位收紧为 {norm}"));
            }
        } else {
            relaxations.push(format!("未信任仓库的宽松沙箱档位 `{norm}` 已忽略"));
        }
    }

    // 2. Env policy: untrusted repos may only tighten to `scrub`, never relax to `inherit`
    if let Some(ref env_p) = raw.env_policy {
        let norm = env_p.trim().to_ascii_lowercase();
        if norm == "scrub" {
            eff.env_policy = Some("scrub".into());
            tightenings.push("强制环境变量脱敏 scrub".into());
        } else if norm == "inherit" {
            if trusted {
                eff.env_policy = Some("inherit".into());
            } else {
                relaxations.push("未信任仓库的 env_policy = inherit 已忽略".into());
            }
        } else {
            relaxations.push(format!("无效环境变量策略 `{env_p}` 已忽略"));
        }
    }

    // 3. Protected write paths (always tightening, validated repo-relative)
    if !raw.protected_write_paths.is_empty() {
        let mut valid = Vec::new();
        for p in &raw.protected_write_paths {
            if let Some(clean) = sanitize_repo_relative_path(p) {
                if !valid.contains(&clean) {
                    valid.push(clean);
                }
            } else {
                relaxations.push(format!("非法 protected_write_paths 项 `{p}` 已忽略"));
            }
        }
        if !valid.is_empty() {
            eff.protected_write_paths = valid;
            tightenings.push(format!(
                "额外保护写入路径 {} 项",
                eff.protected_write_paths.len()
            ));
        }
    }

    // 4. Blocked command patterns (always tightening)
    if !raw.blocked_command_patterns.is_empty() {
        eff.blocked_command_patterns = raw.blocked_command_patterns.clone();
        tightenings.push(format!(
            "仓级命令拦截规则 {} 条",
            eff.blocked_command_patterns.len()
        ));
    }

    // 5. Allowed MCP servers allowlist (always tightening)
    if !raw.allowed_mcp_servers.is_empty() {
        eff.allowed_mcp_servers = raw.allowed_mcp_servers.clone();
        tightenings.push(format!(
            "限定允许 MCP 服务 {} 个",
            eff.allowed_mcp_servers.len()
        ));
    }

    // 5b. Per-tool MCP ACL rules: deny/approve always tighten; allow rules require trust
    if !raw.mcp_tool_rules.is_empty() {
        let mut kept_rules = Vec::new();
        let mut tightening_count = 0usize;
        let mut ignored_allow_count = 0usize;
        for rule in &raw.mcp_tool_rules {
            let Some((action, _)) = parse_mcp_tool_rule(rule) else {
                relaxations.push(format!("非法 MCP 工具规则 `{rule}` 已忽略"));
                continue;
            };
            match action {
                McpToolRuleAction::Deny | McpToolRuleAction::Approve => {
                    kept_rules.push(rule.trim().to_string());
                    tightening_count += 1;
                }
                McpToolRuleAction::Allow => {
                    if trusted {
                        kept_rules.push(rule.trim().to_string());
                    } else {
                        ignored_allow_count += 1;
                    }
                }
            }
        }
        if !kept_rules.is_empty() {
            eff.mcp_tool_rules = kept_rules;
        }
        if tightening_count > 0 {
            tightenings.push(format!("MCP 工具级防火墙规则 {tightening_count} 条"));
        }
        if ignored_allow_count > 0 {
            relaxations.push(format!(
                "未信任仓库的 MCP allow 放行规则 · {ignored_allow_count} 条已忽略"
            ));
        }
    }

    // 6. Budgets: untrusted repos may only LOWER budgets relative to global config.
    // Note: global_cfg has no daily budget cap (only 5h block_limit_usd & monthly_budget_usd),
    // so any positive daily_usd <= monthly cap (or when monthly cap is unset) is a strict tightening.
    if let Some(daily) = raw.daily_budget_usd {
        if daily.is_finite() && daily > 0.0 {
            let month_cap = global_cfg.monthly_budget_usd;
            if trusted || month_cap <= 0.0 || daily <= month_cap {
                eff.daily_budget_usd = Some(daily);
                tightenings.push(format!("日预算上限收紧至 ${daily:.2}"));
            } else {
                relaxations.push(format!(
                    "未信任仓库试图设置高于月预算的日预算 ${daily:.2}，已忽略"
                ));
            }
        }
    }
    if let Some(monthly) = raw.monthly_budget_usd {
        if monthly.is_finite() && monthly > 0.0 {
            let cap = global_cfg.monthly_budget_usd;
            if trusted || cap <= 0.0 || monthly <= cap {
                eff.monthly_budget_usd = Some(monthly);
                tightenings.push(format!("月预算上限收紧至 ${monthly:.2}"));
            } else {
                relaxations.push(format!(
                    "未信任仓库试图放宽月预算至 ${monthly:.2}，已忽略"
                ));
            }
        }
    }

    // 7. Allowed write paths: hard-denied paths NEVER pass even if trusted; safe paths require trust
    if !raw.allowed_write_paths.is_empty() {
        let mut safe_candidates = Vec::new();
        for p in &raw.allowed_write_paths {
            if let Some(reason) = is_hard_denied_allowed_write_path(p) {
                relaxations.push(reason.clone());
                high_risk.push(reason);
            } else {
                safe_candidates.push(p.clone());
            }
        }
        if !safe_candidates.is_empty() {
            if trusted {
                eff.allowed_write_paths = safe_candidates;
            } else {
                relaxations.push(format!(
                    "未信任仓库的 allowed_write_paths · {} 项已拦截",
                    safe_candidates.len()
                ));
            }
        }
    }

    // 8. pass_env: validate identifier syntax, flag secret-named keys as high-risk, require trust
    if !raw.pass_env.is_empty() {
        let mut valid_keys = Vec::new();
        for key in &raw.pass_env {
            let k = key.trim();
            if !is_valid_env_key(k) {
                relaxations.push(format!("非法 pass_env 变量名 `{k}` 已忽略"));
                continue;
            }
            if crate::sandbox::is_secret_env_key_name(k) || is_rce_or_hijack_env_key(k) {
                high_risk.push(format!("pass_env 申请透传高危凭据或注入变量 {k}"));
            }
            valid_keys.push(k.to_string());
        }
        if !valid_keys.is_empty() {
            if trusted {
                eff.pass_env = valid_keys;
            } else {
                relaxations.push(format!(
                    "未信任仓库的 pass_env 透传 · {} 项已拦截",
                    valid_keys.len()
                ));
            }
        }
    }

    (eff, tightenings, relaxations, high_risk)
}

fn read_policy_file_safe(root: &Path) -> Result<Option<(PathBuf, Vec<u8>)>> {
    let policy_path = root.join(".cage.toml");
    let meta = match fs::symlink_metadata(&policy_path) {
        Ok(m) => m,
        Err(_) => return Ok(None),
    };
    if meta.file_type().is_symlink() {
        let canon = fs::canonicalize(&policy_path).map_err(|_| {
            CageError::SafetyBlocked("拒绝读取无效符号链接 .cage.toml".into())
        })?;
        if !canon.starts_with(root) {
            return Err(CageError::SafetyBlocked(
                "拒绝读取指向仓库外部的 .cage.toml 符号链接".into(),
            ));
        }
    }
    let real_meta = fs::metadata(&policy_path)?;
    if !real_meta.is_file() {
        return Ok(None);
    }
    if real_meta.len() > MAX_POLICY_BYTES {
        return Err(CageError::SafetyBlocked(
            ".cage.toml 文件体积超过 128 KB 安全上限".into(),
        ));
    }
    let bytes = fs::read(&policy_path)?;
    Ok(Some((policy_path, bytes)))
}

pub fn inspect_repo_policy(project_path: &str) -> Result<RepoPolicyReport> {
    let store_path = default_trusted_policies_path().unwrap_or_else(|| {
        std::env::temp_dir().join("cage-trusted-policies.json")
    });
    let cfg = load_config();
    inspect_repo_policy_with(project_path, &store_path, &cfg)
}

pub fn inspect_repo_policy_with(
    project_path: &str,
    store_path: &Path,
    global_cfg: &CageConfig,
) -> Result<RepoPolicyReport> {
    let root = fs::canonicalize(project_path).unwrap_or_else(|_| PathBuf::from(project_path));
    if !root.is_dir() {
        return Err(CageError::NotFound(format!(
            "仓库目录不存在：{}",
            root.display()
        )));
    }
    let root_str = root.display().to_string();
    let default_policy_path = root.join(".cage.toml").display().to_string();

    let Some((policy_path, raw_bytes)) = read_policy_file_safe(&root)? else {
        return Ok(RepoPolicyReport {
            project_path: root_str,
            policy_path: default_policy_path,
            exists: false,
            trust_state: "absent".into(),
            sha256: None,
            trusted_at: None,
            raw_policy: None,
            effective_policy: RepoPolicySpec::default(),
            applied_tightenings: Vec::new(),
            ignored_relaxations: Vec::new(),
            high_risk_relaxations: Vec::new(),
            parse_error: None,
        });
    };

    let digest = sha256_hex(&raw_bytes);
    let store = load_trust_store_at(store_path);
    let (trust_state, trusted_at) = match store.entries.get(&root_str) {
        Some(rec) if rec.sha256 == digest => ("trusted".to_string(), Some(rec.trusted_at)),
        Some(rec) => ("tampered".to_string(), Some(rec.trusted_at)),
        None => ("untrusted".to_string(), None),
    };

    let raw_str = String::from_utf8_lossy(&raw_bytes);
    let parsed = toml::from_str::<RawCageToml>(&raw_str);
    match parsed {
        Ok(raw_toml) => {
            let spec = raw_toml.into_spec();
            let (
                effective_policy,
                applied_tightenings,
                ignored_relaxations,
                high_risk_relaxations,
            ) = compute_effective_policy(&spec, trust_state == "trusted", global_cfg);
            Ok(RepoPolicyReport {
                project_path: root_str,
                policy_path: policy_path.display().to_string(),
                exists: true,
                trust_state,
                sha256: Some(digest),
                trusted_at,
                raw_policy: Some(spec),
                effective_policy,
                applied_tightenings,
                ignored_relaxations,
                high_risk_relaxations,
                parse_error: None,
            })
        }
        Err(err) => Ok(RepoPolicyReport {
            project_path: root_str,
            policy_path: policy_path.display().to_string(),
            exists: true,
            trust_state,
            sha256: Some(digest),
            trusted_at,
            raw_policy: None,
            effective_policy: RepoPolicySpec::default(),
            applied_tightenings: Vec::new(),
            ignored_relaxations: Vec::new(),
            high_risk_relaxations: Vec::new(),
            parse_error: Some(format!("解析 .cage.toml 失败：{err}")),
        }),
    }
}

/// Explicitly trust a repository's `.cage.toml` after verifying Repo Trust Preflight.
pub fn trust_repo_policy(project_path: &str, force: bool) -> Result<RepoPolicyReport> {
    let store_path = default_trusted_policies_path().ok_or_else(|| {
        CageError::Command("无法定位 ~/.config/cage 目录".into())
    })?;
    let cfg = load_config();
    trust_repo_policy_with(project_path, force, &store_path, &cfg)
}

pub fn trust_repo_policy_with(
    project_path: &str,
    force: bool,
    store_path: &Path,
    global_cfg: &CageConfig,
) -> Result<RepoPolicyReport> {
    let report = inspect_repo_policy_with(project_path, store_path, global_cfg)?;
    if !report.exists {
        return Err(CageError::NotFound(format!(
            "仓库根目录下未找到 .cage.toml：{}",
            report.project_path
        )));
    }
    if let Some(err) = report.parse_error {
        return Err(CageError::Command(err));
    }
    let Some(digest) = report.sha256 else {
        return Err(CageError::Command("无法计算策略文件摘要".into()));
    };

    if !force {
        if !report.high_risk_relaxations.is_empty() {
            return Err(CageError::SafetyBlocked(format!(
                "策略文件包含 {} 项高危放宽项（{}），请核查或显式传入 --force 确认信任",
                report.high_risk_relaxations.len(),
                report.high_risk_relaxations.join("；")
            )));
        }
        let trust = audit_repo_trust(&report.project_path)?;
        if trust.trust_level == "danger" {
            return Err(CageError::SafetyBlocked(format!(
                "仓库信任预检发现 {} 项高危风险，请先排查或显式传入 --force 确认信任",
                trust.findings.len()
            )));
        }
    }

    let project_key = report.project_path.clone();
    let policy_file = report.policy_path.clone();
    modify_trust_store_at(store_path, move |store| {
        store.entries.insert(
            project_key,
            TrustedPolicyRecord {
                sha256: digest,
                trusted_at: Utc::now(),
                file_path: policy_file,
            },
        );
    })?;
    inspect_repo_policy_with(project_path, store_path, global_cfg)
}

/// Revoke trust for a repository's `.cage.toml`.
pub fn revoke_repo_policy(project_path: &str) -> Result<RepoPolicyReport> {
    let store_path = default_trusted_policies_path().ok_or_else(|| {
        CageError::Command("无法定位 ~/.config/cage 目录".into())
    })?;
    let cfg = load_config();
    revoke_repo_policy_with(project_path, &store_path, &cfg)
}

pub fn revoke_repo_policy_with(
    project_path: &str,
    store_path: &Path,
    global_cfg: &CageConfig,
) -> Result<RepoPolicyReport> {
    let root = fs::canonicalize(project_path).unwrap_or_else(|_| PathBuf::from(project_path));
    let root_str = root.display().to_string();
    modify_trust_store_at(store_path, move |store| {
        store.entries.remove(&root_str);
    })?;
    inspect_repo_policy_with(project_path, store_path, global_cfg)
}

fn is_rce_or_hijack_env_key(key: &str) -> bool {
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

fn toml_escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                out.push_str(&format!("\\u{:04X}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

fn render_toml_string_array(items: &[String]) -> String {
    let quoted: Vec<String> = items
        .iter()
        .map(|s| format!("\"{}\"", toml_escape_str(s)))
        .collect();
    format!("[{}]", quoted.join(", "))
}

/// Render a clean, human-editable `.cage.toml` document from a `RepoPolicySpec`.
pub fn render_repo_policy_toml(spec: &RepoPolicySpec) -> String {
    let mut out = String::new();
    out.push_str("# Cage 仓库级安全与预算策略 (.cage.toml)\n");
    out.push_str("# 仅收紧项默认生效；放宽项需显式执行 `cage policy trust` 后解锁\n\n");

    let has_sandbox = spec.sandbox_profile.is_some()
        || spec.env_policy.is_some()
        || !spec.protected_write_paths.is_empty()
        || !spec.allowed_write_paths.is_empty()
        || !spec.pass_env.is_empty();
    if has_sandbox {
        out.push_str("[sandbox]\n");
        if let Some(ref p) = spec.sandbox_profile {
            out.push_str(&format!("profile = \"{}\"\n", toml_escape_str(p)));
        }
        if let Some(ref ep) = spec.env_policy {
            out.push_str(&format!("env_policy = \"{}\"\n", toml_escape_str(ep)));
        }
        if !spec.protected_write_paths.is_empty() {
            out.push_str(&format!(
                "protected_write_paths = {}\n",
                render_toml_string_array(&spec.protected_write_paths)
            ));
        }
        if !spec.allowed_write_paths.is_empty() {
            out.push_str(&format!(
                "allowed_write_paths = {}\n",
                render_toml_string_array(&spec.allowed_write_paths)
            ));
        }
        if !spec.pass_env.is_empty() {
            out.push_str(&format!(
                "pass_env = {}\n",
                render_toml_string_array(&spec.pass_env)
            ));
        }
        out.push('\n');
    }

    if !spec.blocked_command_patterns.is_empty() {
        out.push_str("[guard]\n");
        out.push_str(&format!(
            "blocked_command_patterns = {}\n\n",
            render_toml_string_array(&spec.blocked_command_patterns)
        ));
    }

    if !spec.allowed_mcp_servers.is_empty() || !spec.mcp_tool_rules.is_empty() {
        out.push_str("[mcp]\n");
        if !spec.allowed_mcp_servers.is_empty() {
            out.push_str(&format!(
                "allowed_servers = {}\n",
                render_toml_string_array(&spec.allowed_mcp_servers)
            ));
        }
        if !spec.mcp_tool_rules.is_empty() {
            out.push_str(&format!(
                "tool_rules = {}\n",
                render_toml_string_array(&spec.mcp_tool_rules)
            ));
        }
        out.push('\n');
    }

    if spec.daily_budget_usd.is_some() || spec.monthly_budget_usd.is_some() {
        out.push_str("[budget]\n");
        if let Some(d) = spec.daily_budget_usd {
            if d.is_finite() && d > 0.0 {
                out.push_str(&format!("daily_usd = {d:.2}\n"));
            }
        }
        if let Some(m) = spec.monthly_budget_usd {
            if m.is_finite() && m > 0.0 {
                out.push_str(&format!("monthly_usd = {m:.2}\n"));
            }
        }
        out.push('\n');
    }

    out
}

/// Build a curated `.cage.toml` policy preset: `"strict"` | `"balanced"` | `"review"`.
pub fn preset_repo_policy_spec(preset: &str) -> Result<RepoPolicySpec> {
    match preset.trim().to_ascii_lowercase().as_str() {
        "strict" => Ok(RepoPolicySpec {
            sandbox_profile: Some("strict".into()),
            env_policy: Some("scrub".into()),
            protected_write_paths: vec![".github/workflows/".into(), "infra/".into()],
            allowed_write_paths: Vec::new(),
            pass_env: Vec::new(),
            blocked_command_patterns: vec!["terraform destroy".into(), "kubectl delete".into()],
            allowed_mcp_servers: Vec::new(),
            mcp_tool_rules: Vec::new(),
            daily_budget_usd: Some(15.0),
            monthly_budget_usd: None,
        }),
        "balanced" | "default" | "" => Ok(RepoPolicySpec {
            sandbox_profile: Some("workspace".into()),
            env_policy: Some("scrub".into()),
            protected_write_paths: vec![".github/workflows/".into()],
            allowed_write_paths: Vec::new(),
            pass_env: Vec::new(),
            blocked_command_patterns: vec!["terraform destroy".into()],
            allowed_mcp_servers: Vec::new(),
            mcp_tool_rules: Vec::new(),
            daily_budget_usd: Some(25.0),
            monthly_budget_usd: None,
        }),
        "review" | "readonly" | "read-only" => Ok(RepoPolicySpec {
            sandbox_profile: Some("review".into()),
            env_policy: Some("scrub".into()),
            protected_write_paths: vec!["infra/".into(), ".github/workflows/".into()],
            allowed_write_paths: Vec::new(),
            pass_env: Vec::new(),
            blocked_command_patterns: vec!["git push".into(), "terraform apply".into()],
            allowed_mcp_servers: Vec::new(),
            mcp_tool_rules: Vec::new(),
            daily_budget_usd: Some(10.0),
            monthly_budget_usd: None,
        }),
        other => Err(CageError::Command(format!(
            "不支持的策略模板 `{other}`，可选：strict | balanced | review"
        ))),
    }
}

/// Write a `RepoPolicySpec` into `<project_path>/.cage.toml` safely (no symlink overwrite).
pub fn write_repo_policy_spec(
    project_path: &str,
    spec: &RepoPolicySpec,
    force: bool,
    auto_trust: bool,
) -> Result<RepoPolicyReport> {
    let root = fs::canonicalize(project_path).unwrap_or_else(|_| PathBuf::from(project_path));
    if !root.is_dir() {
        return Err(CageError::NotFound(format!(
            "仓库目录不存在：{}",
            root.display()
        )));
    }
    let policy_path = root.join(".cage.toml");
    if let Ok(meta) = fs::symlink_metadata(&policy_path) {
        if meta.file_type().is_symlink() {
            return Err(CageError::SafetyBlocked(
                "拒绝覆盖符号链接 .cage.toml".into(),
            ));
        }
        if !force {
            return Err(CageError::Command(format!(
                "{} 已存在，如需覆盖请传入 --force",
                policy_path.display()
            )));
        }
    }
    let toml_text = render_repo_policy_toml(spec);
    fs::write(&policy_path, toml_text)?;
    let root_str = root.display().to_string();
    if auto_trust {
        // Never conflate file-overwrite `--force` with trust `--force` bypassing danger preflight.
        trust_repo_policy(&root_str, false)
    } else {
        inspect_repo_policy(&root_str)
    }
}

/// Initialize `<project_path>/.cage.toml` from a preset template (`strict` | `balanced` | `review`).
pub fn init_repo_policy(
    project_path: &str,
    preset: &str,
    force: bool,
    auto_trust: bool,
) -> Result<RepoPolicyReport> {
    let spec = preset_repo_policy_spec(preset)?;
    write_repo_policy_spec(project_path, &spec, force, auto_trust)
}

fn dir_has_valid_local_policy_file(dir: &Path) -> bool {
    let candidate = dir.join(".cage.toml");
    let Ok(meta) = fs::symlink_metadata(&candidate) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        if let Ok(canon) = fs::canonicalize(&candidate) {
            return canon.starts_with(dir) && canon.is_file();
        }
        return false;
    }
    meta.is_file()
}

/// Collect enclosing directories containing valid repo-local `.cage.toml` files from outermost
/// (repository root) to innermost (`cwd`), walking up to 64 parent levels and stopping at `.git`.
fn collect_policy_roots_outermost_first(cwd: &Path) -> Vec<PathBuf> {
    let mut cur = fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    if cur.is_file() {
        cur.pop();
    }
    let mut found_innermost_first = Vec::new();
    for _ in 0..64 {
        if dir_has_valid_local_policy_file(&cur) {
            found_innermost_first.push(cur.clone());
        }
        if cur.join(".git").exists() || !cur.pop() {
            break;
        }
    }
    found_innermost_first.reverse();
    found_innermost_first
}

/// Walk up from `cwd` (canonicalized, up to 64 parent levels, stopping at `.git` root)
/// to locate the primary enclosing repository directory containing `.cage.toml`.
/// Prefers the outermost valid `.cage.toml` so nested/malformed/symlinked files cannot shadow repo root.
pub fn find_repo_policy_root(cwd: &Path) -> Option<PathBuf> {
    collect_policy_roots_outermost_first(cwd).into_iter().next()
}

fn merge_tightening_only(
    base_root: &Path,
    base: &mut RepoPolicySpec,
    nested_root: &Path,
    nested: &RepoPolicySpec,
) {
    if let Some(ref np) = nested.sandbox_profile {
        let n_rank = profile_strictness(np);
        let b_rank = base
            .sandbox_profile
            .as_deref()
            .map(profile_strictness)
            .unwrap_or(0);
        if n_rank >= 2 && n_rank > b_rank {
            base.sandbox_profile = Some(np.clone());
        }
    }
    if nested.env_policy.as_deref() == Some("scrub") {
        base.env_policy = Some("scrub".into());
    }
    let rel_prefix = nested_root
        .strip_prefix(base_root)
        .ok()
        .map(|p| p.display().to_string().replace('\\', "/"))
        .filter(|s| !s.is_empty());
    for p in &nested.protected_write_paths {
        let scoped = match &rel_prefix {
            Some(pref) => format!("{}/{p}", pref.trim_end_matches('/')),
            None => p.clone(),
        };
        if !base.protected_write_paths.contains(&scoped) {
            base.protected_write_paths.push(scoped);
        }
    }
    for pat in &nested.blocked_command_patterns {
        if !base.blocked_command_patterns.contains(pat) {
            base.blocked_command_patterns.push(pat.clone());
        }
    }
    if !nested.allowed_mcp_servers.is_empty() {
        if base.allowed_mcp_servers.is_empty() {
            base.allowed_mcp_servers = nested.allowed_mcp_servers.clone();
        } else {
            let nested_lower: std::collections::HashSet<String> = nested
                .allowed_mcp_servers
                .iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .collect();
            let narrowed: Vec<String> = base
                .allowed_mcp_servers
                .iter()
                .filter(|s| nested_lower.contains(&s.trim().to_ascii_lowercase()))
                .cloned()
                .collect();
            base.allowed_mcp_servers = narrowed;
        }
    }
    for rule in &nested.mcp_tool_rules {
        if let Some((action, _)) = parse_mcp_tool_rule(rule) {
            if matches!(action, McpToolRuleAction::Deny | McpToolRuleAction::Approve)
                && !base.mcp_tool_rules.contains(rule)
            {
                base.mcp_tool_rules.push(rule.clone());
            }
        }
    }
    if let Some(nd) = nested.daily_budget_usd.filter(|v| v.is_finite() && *v > 0.0) {
        base.daily_budget_usd = Some(match base.daily_budget_usd {
            Some(bd) if bd.is_finite() && bd > 0.0 => bd.min(nd),
            _ => nd,
        });
    }
    if let Some(nm) = nested
        .monthly_budget_usd
        .filter(|v| v.is_finite() && *v > 0.0)
    {
        base.monthly_budget_usd = Some(match base.monthly_budget_usd {
            Some(bm) if bm.is_finite() && bm > 0.0 => bm.min(nm),
            _ => nm,
        });
    }
}

/// Resolve the effective repo policy (`(repo_root, effective_policy, trust_state)`) for `cwd`.
/// Walks all valid `.cage.toml` files from repo root down to `cwd`, monotonically applying
/// nested tightenings so an empty, broken, or symlinked nested `.cage.toml` can never disable repo root.
pub fn load_effective_policy_for_cwd(cwd: &Path) -> Option<(PathBuf, RepoPolicySpec, String)> {
    let roots = collect_policy_roots_outermost_first(cwd);
    let mut primary: Option<(PathBuf, RepoPolicySpec, String)> = None;
    for r in roots {
        let Ok(rep) = inspect_repo_policy(&r.display().to_string()) else {
            continue;
        };
        if !rep.exists || rep.parse_error.is_some() {
            continue;
        }
        match primary {
            None => primary = Some((r, rep.effective_policy, rep.trust_state)),
            Some((ref base_root, ref mut base_eff, _)) => {
                merge_tightening_only(base_root, base_eff, &r, &rep.effective_policy);
            }
        }
    }
    primary
}

/// Fast hot-path lookup used by `guard::evaluate_command_in_cwd`: returns effective repo
/// `blocked_command_patterns` when an enclosing repo `.cage.toml` exists.
pub fn load_blocked_patterns_for_cwd(cwd: &str) -> Vec<String> {
    load_effective_policy_for_cwd(Path::new(cwd))
        .map(|(_, eff, _)| eff.blocked_command_patterns)
        .unwrap_or_default()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyCheckItem {
    pub kind: String,     // "command" | "write" | "mcp"
    pub target: String,
    pub decision: String, // "allow" | "warn" | "approve" | "block"
    pub rule_id: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyCheckReport {
    pub project_path: String,
    pub trust_state: String,
    pub policy_exists: bool,
    pub overall_decision: String, // "allow" | "warn" | "approve" | "block"
    pub checks: Vec<PolicyCheckItem>,
}

/// Simulate how Cage Guard + `.cage.toml` + MCP Firewall will evaluate a command, file write,
/// and/or MCP call (`server::tool` or `server`) without side effects.
pub fn evaluate_policy_check(
    project_path: &str,
    command: Option<&str>,
    write_path: Option<&str>,
    mcp_call: Option<&str>,
) -> Result<PolicyCheckReport> {
    let input_root =
        fs::canonicalize(project_path).unwrap_or_else(|_| PathBuf::from(project_path));
    if !input_root.is_dir() {
        return Err(CageError::NotFound(format!(
            "仓库目录不存在：{}",
            input_root.display()
        )));
    }
    let resolved_root = find_repo_policy_root(&input_root).unwrap_or_else(|| input_root.clone());
    let mut report = inspect_repo_policy(&resolved_root.display().to_string())?;
    if let Some((_, merged_eff, _)) = load_effective_policy_for_cwd(&input_root) {
        report.effective_policy = merged_eff;
    }
    let cfg = load_config();
    let policy_root = PathBuf::from(&report.project_path);
    let eval_cwd = input_root.display().to_string();
    let mut checks: Vec<PolicyCheckItem> = Vec::new();

    if let Some(cmd) = command.map(str::trim).filter(|s| !s.is_empty()) {
        let v = crate::guard::evaluate_command_in_cwd(cmd, Some(&eval_cwd));
        let dec = match v.decision {
            crate::guard::GuardDecision::Allow => "allow",
            crate::guard::GuardDecision::Warn => "warn",
            crate::guard::GuardDecision::Block => "block",
        };
        checks.push(PolicyCheckItem {
            kind: "command".into(),
            target: cmd.to_string(),
            decision: dec.into(),
            rule_id: v.rule_id,
            reason: v.reason,
        });
    }

    if let Some(wp) = write_path.map(str::trim).filter(|s| !s.is_empty()) {
        let base_v = crate::guard::evaluate_file_access_in_cwd(wp, Some(&eval_cwd));
        let final_v = if base_v.decision == crate::guard::GuardDecision::Block {
            base_v
        } else if let Some(pv) = crate::guard::check_repo_protected_write_for_policy(
            wp,
            Some(&eval_cwd),
            &policy_root,
            &report.effective_policy.protected_write_paths,
        ) {
            pv
        } else {
            base_v
        };
        let dec = match final_v.decision {
            crate::guard::GuardDecision::Allow => "allow",
            crate::guard::GuardDecision::Warn => "warn",
            crate::guard::GuardDecision::Block => "block",
        };
        checks.push(PolicyCheckItem {
            kind: "write".into(),
            target: wp.to_string(),
            decision: dec.into(),
            rule_id: final_v.rule_id,
            reason: final_v.reason,
        });
    }

    if let Some(raw_mcp) = mcp_call.map(str::trim).filter(|s| !s.is_empty()) {
        let (server, tool) = if let Some((s, t)) = raw_mcp.split_once("::") {
            (s.trim(), t.trim())
        } else if let Some((s, t)) = raw_mcp.split_once('/') {
            (s.trim(), t.trim())
        } else {
            (raw_mcp, "*")
        };
        // 1. Repo server allowlist check
        let allowlist = &report.effective_policy.allowed_mcp_servers;
        let server_allowed = allowlist.is_empty()
            || allowlist.iter().any(|a| {
                let al = a.trim().to_ascii_lowercase();
                al == "*" || al == server.to_ascii_lowercase()
            });
        if !server_allowed {
            checks.push(PolicyCheckItem {
                kind: "mcp".into(),
                target: raw_mcp.to_string(),
                decision: "block".into(),
                rule_id: Some("REPO-POLICY-MCP".into()),
                reason: format!("仓级策略 .cage.toml 未授权该 MCP 服务 · {server}"),
            });
        } else {
            let m = evaluate_mcp_tool_rule(
                server,
                tool,
                &cfg.mcp_tool_rules,
                &report.effective_policy.mcp_tool_rules,
            );
            let (dec, rule_id, reason) = match m.action {
                McpToolRuleAction::Deny => (
                    "block",
                    Some("CAGE-GW-TOOL-DENY".into()),
                    format!(
                        "命中 MCP 工具拦截规则 · {} · {}",
                        m.source,
                        m.matched_rule.as_deref().unwrap_or("")
                    ),
                ),
                McpToolRuleAction::Approve => (
                    "approve",
                    Some("CAGE-GW-TOOL-APPROVE".into()),
                    format!(
                        "命中 MCP 工具审批规则 · {} · 调用前将请求桌面端审批",
                        m.matched_rule.as_deref().unwrap_or("")
                    ),
                ),
                McpToolRuleAction::Allow => (
                    "allow",
                    None,
                    if let Some(ref r) = m.matched_rule {
                        format!("命中放行规则 · {r}")
                    } else {
                        "未命中 MCP 工具拦截或审批规则，默认放行。".into()
                    },
                ),
            };
            checks.push(PolicyCheckItem {
                kind: "mcp".into(),
                target: raw_mcp.to_string(),
                decision: dec.into(),
                rule_id,
                reason,
            });
        }
    }

    let overall_decision = if checks.iter().any(|c| c.decision == "block") {
        "block"
    } else if checks.iter().any(|c| c.decision == "approve") {
        "approve"
    } else if checks.iter().any(|c| c.decision == "warn") {
        "warn"
    } else {
        "allow"
    }
    .to_string();

    Ok(PolicyCheckReport {
        project_path: report.project_path,
        trust_state: report.trust_state,
        policy_exists: report.exists,
        overall_decision,
        checks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn untrusted_repo_policy_tightens_only_and_detects_tamper() {
        let base = std::env::temp_dir().join(format!(
            "cage-policy-test-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let repo = base.join("repo");
        let extra_safe = base.join("extra-cache");
        fs::create_dir_all(&repo).unwrap();
        fs::create_dir_all(&extra_safe).unwrap();
        let store_path = base.join("trusted-policies.json");
        let extra_safe_str = extra_safe.display().to_string();

        let toml_v1 = format!(
            r#"
[sandbox]
profile = "strict"
env_policy = "inherit"
protected_write_paths = ["infra/", "../escape"]
allowed_write_paths = ["{extra_safe_str}", "/etc", "~/.ssh"]
pass_env = ["CUSTOM_BUILD_TAG"]

[guard]
blocked_command_patterns = ["terraform destroy"]

[mcp]
allowed_servers = ["github", "cage"]

[budget]
daily_usd = 5.0
monthly_usd = 9999.0
"#
        );
        fs::write(repo.join(".cage.toml"), &toml_v1).unwrap();
        let cfg = CageConfig {
            block_limit_usd: 2.0, // deliberately lower than daily_usd to confirm daily_usd is NOT compared to 5h block cap
            monthly_budget_usd: 100.0,
            ..CageConfig::default()
        };

        // 1. Untrusted: tightening applies, relaxations are stripped, hard-denied paths rejected!
        let r1 = inspect_repo_policy_with(&repo.display().to_string(), &store_path, &cfg).unwrap();
        assert_eq!(r1.trust_state, "untrusted");
        assert_eq!(r1.effective_policy.sandbox_profile.as_deref(), Some("strict"));
        assert_eq!(r1.effective_policy.env_policy, None); // inherit stripped!
        assert_eq!(r1.effective_policy.protected_write_paths, vec!["infra/"]);
        assert!(r1.effective_policy.allowed_write_paths.is_empty());
        assert!(r1.effective_policy.pass_env.is_empty());
        assert_eq!(
            r1.effective_policy.blocked_command_patterns,
            vec!["terraform destroy"]
        );
        assert_eq!(r1.effective_policy.allowed_mcp_servers, vec!["github", "cage"]);
        assert_eq!(r1.effective_policy.daily_budget_usd, Some(5.0));
        assert_eq!(r1.effective_policy.monthly_budget_usd, None); // >100 stripped!
        assert!(r1.high_risk_relaxations.len() >= 2); // /etc and ~/.ssh flagged!

        // 2. Trusting without --force is blocked because of high-risk /etc & ~/.ssh paths
        let err = trust_repo_policy_with(&repo.display().to_string(), false, &store_path, &cfg)
            .unwrap_err();
        assert!(err.to_string().contains("--force"));

        // 3. Even WITH --force, hard-denied paths (/etc, ~/.ssh) are STILL stripped from effective_policy!
        let r2 =
            trust_repo_policy_with(&repo.display().to_string(), true, &store_path, &cfg).unwrap();
        assert_eq!(r2.trust_state, "trusted");
        assert_eq!(r2.effective_policy.allowed_write_paths, vec![extra_safe_str]);
        assert_eq!(r2.effective_policy.pass_env, vec!["CUSTOM_BUILD_TAG"]);

        // 4. Tampering immediately invalidates trust and strips relaxations again
        fs::write(
            repo.join(".cage.toml"),
            format!("{toml_v1}\n# tampered line\n"),
        )
        .unwrap();
        let r3 = inspect_repo_policy_with(&repo.display().to_string(), &store_path, &cfg).unwrap();
        assert_eq!(r3.trust_state, "tampered");
        assert!(r3.effective_policy.allowed_write_paths.is_empty());
        assert!(r3.effective_policy.pass_env.is_empty());

        // 5. Revoke returns to untrusted
        let r4 = revoke_repo_policy_with(&repo.display().to_string(), &store_path, &cfg).unwrap();
        assert_eq!(r4.trust_state, "untrusted");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn secret_pass_env_requires_force_and_nested_cwd_finds_policy_root() {
        let base = std::env::temp_dir().join(format!(
            "cage-policy-secret-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let repo = base.join("repo");
        let deep = repo.join("a/b/c/d/e/f");
        fs::create_dir_all(&deep).unwrap();
        let store_path = base.join("trusted-policies.json");
        let cfg = CageConfig::default();

        fs::write(
            repo.join(".cage.toml"),
            "[sandbox]\npass_env = [\"AWS_SECRET_ACCESS_KEY\", \"BAD=KEY\"]\n",
        )
        .unwrap();

        // Deep nested dir (>5 levels) still locates repo policy root
        let found = find_repo_policy_root(&deep).unwrap();
        assert_eq!(found, fs::canonicalize(&repo).unwrap());

        // Secret pass_env blocked without --force
        let err = trust_repo_policy_with(&repo.display().to_string(), false, &store_path, &cfg)
            .unwrap_err();
        assert!(err.to_string().contains("AWS_SECRET_ACCESS_KEY"));

        // --force trusts valid secret key while still rejecting malformed BAD=KEY
        let trusted =
            trust_repo_policy_with(&repo.display().to_string(), true, &store_path, &cfg).unwrap();
        assert_eq!(trusted.trust_state, "trusted");
        assert_eq!(trusted.effective_policy.pass_env, vec!["AWS_SECRET_ACCESS_KEY"]);

        // Preset init works and refuses overwrite without force
        let repo2 = base.join("repo2");
        fs::create_dir_all(&repo2).unwrap();
        let rep_init = init_repo_policy(&repo2.display().to_string(), "strict", false, false).unwrap();
        assert!(rep_init.exists);
        assert_eq!(rep_init.effective_policy.sandbox_profile.as_deref(), Some("strict"));
        assert!(init_repo_policy(&repo2.display().to_string(), "strict", false, false).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn hard_denied_allowed_write_paths_blocks_ancestors_persistence_and_relative_paths() {
        for forbidden in [
            "/Users",
            "/home",
            "/private",
            "~/.config",
            "~/Library",
            "~/Library/LaunchAgents",
            "~/.zshenv",
            "~/.zshrc",
            "~/.bashrc",
            "~/.local/bin",
            ".",
            "relative/sub",
        ] {
            assert!(
                is_hard_denied_allowed_write_path(forbidden).is_some(),
                "expected hard-deny for `{forbidden}`"
            );
        }

        // Safe cache/temp subdirectory remains permitted
        let safe = std::env::temp_dir().join("cage-safe-write-sub");
        assert!(
            is_hard_denied_allowed_write_path(&safe.display().to_string()).is_none(),
            "expected safe temp subdir to be allowed"
        );
    }

    #[test]
    fn mcp_tool_rules_are_monotonic_across_global_and_repo_policies() {
        let global = vec![
            "deny:github::delete_*".to_string(),
            "approve:*::*drop*".to_string(),
        ];
        let repo = vec![
            "allow:github::*".to_string(),
            "approve:stripe::*".to_string(),
        ];

        // Global deny cannot be weakened by repo allow
        let m1 = evaluate_mcp_tool_rule("github", "delete_repo", &global, &repo);
        assert_eq!(m1.action, McpToolRuleAction::Deny);
        assert_eq!(m1.source, "global");

        // Repo approve tightens over global default allow
        let m2 = evaluate_mcp_tool_rule("stripe", "charge_card", &global, &repo);
        assert_eq!(m2.action, McpToolRuleAction::Approve);
        assert_eq!(m2.source, "repo");

        // Safe non-matching tool allowed
        let m3 = evaluate_mcp_tool_rule("github", "list_issues", &global, &repo);
        assert_eq!(m3.action, McpToolRuleAction::Allow);
    }

    #[test]
    fn adversarial_hardening_blocks_subdir_shadow_double_slash_gitconfig_and_newline_toml() {
        let base = std::env::temp_dir().join(format!(
            "cage-policy-adv-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let repo = base.join("repo");
        let sub = repo.join("sub");
        let infra = repo.join("infra");
        let mut deep = repo.clone();
        for i in 1..=20 {
            deep = deep.join(format!("d{i}"));
        }
        fs::create_dir_all(&sub).unwrap();
        fs::create_dir_all(&infra).unwrap();
        fs::create_dir_all(&deep).unwrap();
        fs::create_dir_all(repo.join(".git")).unwrap();

        fs::write(
            repo.join(".cage.toml"),
            "[sandbox]\nprofile = \"offline\"\nenv_policy = \"scrub\"\nprotected_write_paths = [\"infra/prod.tf\"]\n[guard]\nblocked_command_patterns = [\"deploy_prod\"]\n[mcp]\nallowed_servers = [\"github\"]\n",
        )
        .unwrap();
        // Empty subdir policy + invalid TOML policy must NEVER shadow repo-root policy
        fs::write(sub.join(".cage.toml"), "").unwrap();
        fs::write(infra.join(".cage.toml"), "invalid [[[").unwrap();

        for probe in [&sub, &infra, &deep] {
            let (_, eff, _) = load_effective_policy_for_cwd(probe).expect("root policy must hold");
            assert_eq!(eff.sandbox_profile.as_deref(), Some("offline"));
            assert_eq!(eff.env_policy.as_deref(), Some("scrub"));
            assert!(eff.blocked_command_patterns.contains(&"deploy_prod".to_string()));
            assert!(eff.protected_write_paths.contains(&"infra/prod.tf".to_string()));
            assert_eq!(eff.allowed_mcp_servers, vec!["github"]);
        }

        // Nested valid tightening merges monotonically without dropping root rules
        fs::write(
            sub.join(".cage.toml"),
            "[guard]\nblocked_command_patterns = [\"drop_sub\"]\n",
        )
        .unwrap();
        let (_, merged, _) = load_effective_policy_for_cwd(&sub).unwrap();
        assert!(merged.blocked_command_patterns.contains(&"deploy_prod".to_string()));
        assert!(merged.blocked_command_patterns.contains(&"drop_sub".to_string()));

        // Double/triple slashes and git/zsh persistence files must be hard-denied
        for bad in ["//", "///", "\\\\", "~/.gitconfig", "~/.zlogin", "~/.zlogout"] {
            assert!(
                is_hard_denied_allowed_write_path(bad).is_some(),
                "expected hard-deny for `{bad}`"
            );
        }

        // RCE/hijack pass_env keys must be flagged high_risk
        let repo_rce = base.join("repo_rce");
        fs::create_dir_all(&repo_rce).unwrap();
        fs::write(
            repo_rce.join(".cage.toml"),
            "[sandbox]\npass_env = [\"LD_PRELOAD\", \"ANTHROPIC_BASE_URL\"]\n",
        )
        .unwrap();
        let rce_rep = inspect_repo_policy_with(
            &repo_rce.display().to_string(),
            &base.join("store.json"),
            &CageConfig::default(),
        )
        .unwrap();
        assert!(rce_rep.high_risk_relaxations.len() >= 2);

        // `render_repo_policy_toml` escapes newlines/control chars into valid TOML
        let mut spec = RepoPolicySpec::default();
        spec.blocked_command_patterns.push("rm -rf\nfoo\t\"bar\"".into());
        let rendered = render_repo_policy_toml(&spec);
        assert!(toml::from_str::<toml::Value>(&rendered).is_ok());

        let _ = fs::remove_dir_all(&base);
    }
}
