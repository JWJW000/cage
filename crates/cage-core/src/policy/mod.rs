mod eval;
mod render;
mod rules;

#[cfg(test)]
mod tests;

pub use eval::{
    evaluate_policy_check, find_repo_policy_root, inspect_repo_policy, inspect_repo_policy_with,
    load_blocked_patterns_for_cwd, load_effective_policy_for_cwd, revoke_repo_policy,
    revoke_repo_policy_with, trust_repo_policy, trust_repo_policy_with, PolicyCheckItem,
    PolicyCheckReport,
};
pub use render::{
    init_repo_policy, preset_repo_policy_spec, render_repo_policy_toml, write_repo_policy_spec,
};
pub use rules::{
    evaluate_mcp_tool_rule, evaluate_mcp_tool_rule_for_spec, evaluate_mcp_tool_rule_layers,
    parse_mcp_tool_rule, McpToolRuleAction, McpToolRuleMatch,
};
pub(crate) use eval::{inspect_repo_policy_bytes, load_effective_policy_for_cwd_with_cfg};
pub(crate) use rules::is_hard_denied_allowed_write_path;

use crate::Result;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub(super) const MAX_POLICY_BYTES: u64 = 128 * 1024;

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
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allowed_mcp_servers_enforced: bool,
    #[serde(default)]
    pub mcp_tool_rules: Vec<String>,
    #[serde(skip)]
    pub(crate) nested_mcp_tool_rule_layers: Vec<Vec<String>>,
    pub daily_budget_usd: Option<f64>,
    pub monthly_budget_usd: Option<f64>,
}

impl RepoPolicySpec {
    pub fn has_mcp_tool_rules(&self) -> bool {
        !self.mcp_tool_rules.is_empty()
            || self
                .nested_mcp_tool_rule_layers
                .iter()
                .any(|l| !l.is_empty())
    }

    pub fn has_mcp_server_allowlist(&self) -> bool {
        self.allowed_mcp_servers_enforced || !self.allowed_mcp_servers.is_empty()
    }

    pub fn is_mcp_server_allowed(&self, server_name: &str) -> bool {
        if !self.has_mcp_server_allowlist() {
            return true;
        }
        let nl = server_name.trim().to_ascii_lowercase();
        if nl.is_empty() {
            return false;
        }
        self.allowed_mcp_servers.iter().any(|a| {
            let al = a.trim().to_ascii_lowercase();
            al == "*" || al == nl
        })
    }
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
    allowed_servers: Option<Vec<String>>,
    #[serde(default)]
    tool_rules: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
struct RawPolicySection {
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
    allowed_mcp_servers: Option<Vec<String>>,
    #[serde(default)]
    mcp_tool_rules: Vec<String>,
    daily_budget_usd: Option<f64>,
    monthly_budget_usd: Option<f64>,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct RawCageToml {
    #[serde(flatten)]
    flat: RawPolicySection,
    policy: Option<RawPolicySection>,
    sandbox: Option<RawSandboxSection>,
    guard: Option<RawGuardSection>,
    budget: Option<RawBudgetSection>,
    mcp: Option<RawMcpSection>,
}

impl RawCageToml {
    pub(super) fn into_spec(self) -> RepoPolicySpec {
        let pol = self.policy.unwrap_or_default();
        let sb = self.sandbox.unwrap_or_default();
        let gd = self.guard.unwrap_or_default();
        let bg = self.budget.unwrap_or_default();
        let mc = self.mcp.unwrap_or_default();

        let mut protected = self.flat.protected_write_paths;
        protected.extend(pol.protected_write_paths);
        protected.extend(sb.protected_write_paths);
        let mut allowed_w = self.flat.allowed_write_paths;
        allowed_w.extend(pol.allowed_write_paths);
        allowed_w.extend(sb.allowed_write_paths);
        let mut pass_env = self.flat.pass_env;
        pass_env.extend(pol.pass_env);
        pass_env.extend(sb.pass_env);
        let mut blocked = self.flat.blocked_command_patterns;
        blocked.extend(pol.blocked_command_patterns);
        blocked.extend(gd.blocked_command_patterns);
        let allowed_mcp_enforced = self.flat.allowed_mcp_servers.is_some()
            || pol.allowed_mcp_servers.is_some()
            || mc.allowed_servers.is_some();
        let mut allowed_mcp = self.flat.allowed_mcp_servers.unwrap_or_default();
        allowed_mcp.extend(pol.allowed_mcp_servers.unwrap_or_default());
        allowed_mcp.extend(mc.allowed_servers.unwrap_or_default());
        let mut tool_rules = self.flat.mcp_tool_rules;
        tool_rules.extend(pol.mcp_tool_rules);
        tool_rules.extend(mc.tool_rules);

        let allowed_mcp_clean = dedup_non_empty(allowed_mcp);
        RepoPolicySpec {
            sandbox_profile: sb.profile.or(pol.sandbox_profile).or(self.flat.sandbox_profile),
            env_policy: sb.env_policy.or(pol.env_policy).or(self.flat.env_policy),
            protected_write_paths: dedup_non_empty(protected),
            allowed_write_paths: dedup_non_empty(allowed_w),
            pass_env: dedup_non_empty(pass_env),
            blocked_command_patterns: dedup_non_empty(blocked),
            allowed_mcp_servers: allowed_mcp_clean,
            allowed_mcp_servers_enforced: allowed_mcp_enforced,
            mcp_tool_rules: dedup_non_empty(tool_rules),
            nested_mcp_tool_rule_layers: Vec::new(),
            daily_budget_usd: bg.daily_usd.or(pol.daily_budget_usd).or(self.flat.daily_budget_usd),
            monthly_budget_usd: bg.monthly_usd.or(pol.monthly_budget_usd).or(self.flat.monthly_budget_usd),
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
fn acquire_trust_store_lock(store_path: &Path, exclusive: bool) -> Result<Option<FileLockGuard>> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::os::unix::io::AsRawFd;
    let lock_path = store_path.with_extension("lock");
    if !exclusive && !store_path.exists() && !lock_path.exists() {
        return Ok(None);
    }
    if let Some(parent) = lock_path.parent() {
        if exclusive {
            crate::system::ensure_non_symlink_parent_dirs(&lock_path)?;
            let is_cage_dir = parent
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("cage"));
            if is_cage_dir {
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
        } else {
            if crate::system::verify_no_symlink_ancestors(&lock_path).is_err() {
                return Ok(None);
            }
            match fs::symlink_metadata(parent) {
                Ok(pmeta) if !pmeta.file_type().is_symlink() && pmeta.is_dir() => {}
                Ok(_) => {
                    return Err(crate::CageError::SafetyBlocked(format!(
                        "信任库目录为符号链接或非常规目录：{}",
                        parent.display()
                    )));
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
                    ) =>
                {
                    return Ok(None);
                }
                Err(e) => return Err(crate::CageError::Io(e)),
            }
        }
    }
    if let Ok(meta) = fs::symlink_metadata(&lock_path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(crate::CageError::SafetyBlocked(format!(
                "信任库锁文件为符号链接或非常规文件：{}",
                lock_path.display()
            )));
        }
    }
    let file = if exclusive {
        let f = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&lock_path)?;
        if !f.metadata()?.is_file() {
            return Err(crate::CageError::SafetyBlocked(format!(
                "信任库锁文件为非常规文件：{}",
                lock_path.display()
            )));
        }
        let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        f
    } else {
        match fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&lock_path)
        {
            Ok(f) => {
                if !f.metadata()?.is_file() {
                    return Err(crate::CageError::SafetyBlocked(format!(
                        "信任库锁文件为非常规文件：{}",
                        lock_path.display()
                    )));
                }
                f
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
                ) =>
            {
                return Ok(None);
            }
            Err(e) => return Err(crate::CageError::Io(e)),
        }
    };
    let op = if exclusive {
        libc::LOCK_EX
    } else {
        libc::LOCK_SH
    };
    loop {
        let rc = unsafe { libc::flock(file.as_raw_fd(), op) };
        if rc == 0 {
            return Ok(Some(FileLockGuard { _file: file }));
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(crate::CageError::Io(err));
    }
}

const MAX_TRUST_STORE_BYTES: usize = 2 * 1024 * 1024;

fn load_trust_store_strict_unlocked(path: &Path) -> Result<TrustedPolicyStore> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(crate::CageError::SafetyBlocked(format!(
                    "拒绝读取符号链接或非常规信任库文件：{}",
                    path.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(TrustedPolicyStore::default());
        }
        Err(e) => return Err(crate::CageError::Io(e)),
    }
    let Some(raw) = crate::system::read_file_capped_nofollow(path, MAX_TRUST_STORE_BYTES) else {
        return Err(crate::CageError::Command(format!(
            "信任库文件不可读或超出 2 MiB 安全上限：{}",
            path.display()
        )));
    };
    serde_json::from_str::<TrustedPolicyStore>(&raw).map_err(|e| {
        crate::CageError::Command(format!("解析信任库 {} 失败：{e}", path.display()))
    })
}

pub(super) fn load_trust_store_at(path: &Path) -> TrustedPolicyStore {
    #[cfg(unix)]
    let _guard = match acquire_trust_store_lock(path, false) {
        Ok(g) => g,
        Err(_) => return TrustedPolicyStore::default(),
    };
    load_trust_store_strict_unlocked(path).unwrap_or_default()
}

pub(super) fn modify_trust_store_at<F>(path: &Path, mutator: F) -> Result<()>
where
    F: FnOnce(&mut TrustedPolicyStore),
{
    crate::system::ensure_non_symlink_parent_dirs(path)?;
    #[cfg(unix)]
    let _guard = acquire_trust_store_lock(path, true)?;
    let mut store = load_trust_store_strict_unlocked(path)?;
    mutator(&mut store);
    let json = serde_json::to_string_pretty(&store)?;
    crate::config::write_private_atomic_file(path, json.as_bytes())
}
