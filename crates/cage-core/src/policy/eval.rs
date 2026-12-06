use super::rules::{
    evaluate_mcp_tool_rule_for_spec, is_hard_denied_allowed_write_path, is_rce_or_hijack_env_key,
    is_valid_env_key, parse_mcp_tool_rule, profile_strictness, sanitize_repo_relative_path,
    McpToolRuleAction,
};
use super::{
    default_trusted_policies_path, load_trust_store_at, modify_trust_store_at, RawCageToml,
    RepoPolicyReport, RepoPolicySpec, TrustedPolicyRecord, TrustedPolicyStore, MAX_POLICY_BYTES,
};
use crate::config::{load_config, CageConfig};
use crate::mcp_security::sha256_hex;
use crate::skills_guard::audit_repo_trust;
use crate::{CageError, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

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

    if let Some(ref env_p) = raw.env_policy {
        let norm = env_p.trim().to_ascii_lowercase();
        if norm == "scrub" {
            eff.env_policy = Some("scrub".into());
            tightenings.push("强制环境变量脱敏 scrub".into());
        } else if norm == "inherit" {
            high_risk.push("env_policy = inherit 将透传全部宿主环境变量与凭据".into());
            if trusted {
                eff.env_policy = Some("inherit".into());
            } else {
                relaxations.push("未信任仓库的 env_policy = inherit 已忽略".into());
            }
        } else {
            relaxations.push(format!("无效环境变量策略 `{env_p}` 已忽略"));
        }
    }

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

    if !raw.blocked_command_patterns.is_empty() {
        eff.blocked_command_patterns = raw.blocked_command_patterns.clone();
        tightenings.push(format!(
            "仓级命令拦截规则 {} 条",
            eff.blocked_command_patterns.len()
        ));
    }

    if raw.has_mcp_server_allowlist() {
        eff.allowed_mcp_servers = raw.allowed_mcp_servers.clone();
        eff.allowed_mcp_servers_enforced = true;
        tightenings.push(format!(
            "限定允许 MCP 服务 {} 个",
            eff.allowed_mcp_servers.len()
        ));
    }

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
            let is_tightening = month_cap <= 0.0 || daily <= month_cap;
            if trusted || is_tightening {
                eff.daily_budget_usd = Some(daily);
                if is_tightening {
                    tightenings.push(format!("日预算上限收紧至 ${daily:.2}"));
                }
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
            let is_tightening = cap <= 0.0 || monthly <= cap;
            if trusted || is_tightening {
                eff.monthly_budget_usd = Some(monthly);
                if is_tightening {
                    tightenings.push(format!("月预算上限收紧至 ${monthly:.2}"));
                }
            } else {
                relaxations.push(format!(
                    "未信任仓库试图放宽月预算至 ${monthly:.2}，已忽略"
                ));
            }
        }
    }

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
    use std::io::Read;
    let policy_path = root.join(".cage.toml");
    let meta = match fs::symlink_metadata(&policy_path) {
        Ok(m) => m,
        Err(_) => return Ok(None),
    };
    if meta.file_type().is_symlink() {
        return Err(CageError::SafetyBlocked(
            "拒绝读取符号链接形态的 .cage.toml".into(),
        ));
    }
    if !meta.is_file() {
        return Ok(None);
    }
    if meta.len() > MAX_POLICY_BYTES {
        return Err(CageError::SafetyBlocked(
            ".cage.toml 文件体积超过 128 KB 安全上限".into(),
        ));
    }
    let Some(f) = crate::system::open_regular_nofollow(&policy_path) else {
        return Err(CageError::SafetyBlocked(
            "拒绝读取非常规文件或符号链接 .cage.toml".into(),
        ));
    };
    let mut bytes = Vec::new();
    f.take(MAX_POLICY_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_POLICY_BYTES {
        return Err(CageError::SafetyBlocked(
            ".cage.toml 文件体积超过 128 KB 安全上限".into(),
        ));
    }
    Ok(Some((policy_path, bytes)))
}

pub fn inspect_repo_policy(project_path: &str) -> Result<RepoPolicyReport> {
    let cfg = load_config();
    match default_trusted_policies_path() {
        Some(store_path) => inspect_repo_policy_with(project_path, &store_path, &cfg),
        None => inspect_repo_policy_untrusted(project_path, &cfg),
    }
}

/// Inspect a pre-read `.cage.toml` byte blob (e.g. from the staged Git index) against
/// the canonical repository's trust store and global config, preventing index/worktree split bypasses.
pub(crate) fn inspect_repo_policy_bytes(
    project_path: &str,
    raw_bytes: Option<Vec<u8>>,
) -> Result<RepoPolicyReport> {
    let cfg = load_config();
    match default_trusted_policies_path() {
        Some(store_path) => {
            inspect_repo_policy_bytes_with(project_path, raw_bytes, &store_path, &cfg)
        }
        None => {
            let root =
                fs::canonicalize(project_path).unwrap_or_else(|_| PathBuf::from(project_path));
            if !root.is_dir() {
                return Err(CageError::NotFound(format!(
                    "仓库目录不存在：{}",
                    root.display()
                )));
            }
            inspect_repo_policy_bytes_with_store(&root, raw_bytes, &TrustedPolicyStore::default(), &cfg)
        }
    }
}

fn inspect_repo_policy_untrusted(
    project_path: &str,
    global_cfg: &CageConfig,
) -> Result<RepoPolicyReport> {
    let root = fs::canonicalize(project_path).unwrap_or_else(|_| PathBuf::from(project_path));
    if !root.is_dir() {
        return Err(CageError::NotFound(format!(
            "仓库目录不存在：{}",
            root.display()
        )));
    }
    let raw_bytes = read_policy_file_safe(&root)?.map(|(_, b)| b);
    inspect_repo_policy_bytes_with_store(&root, raw_bytes, &TrustedPolicyStore::default(), global_cfg)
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
    let raw_bytes = read_policy_file_safe(&root)?.map(|(_, b)| b);
    let store = load_trust_store_at(store_path);
    inspect_repo_policy_bytes_with_store(&root, raw_bytes, &store, global_cfg)
}

fn inspect_repo_policy_bytes_with(
    project_path: &str,
    raw_bytes_opt: Option<Vec<u8>>,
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
    let store = load_trust_store_at(store_path);
    inspect_repo_policy_bytes_with_store(&root, raw_bytes_opt, &store, global_cfg)
}

fn inspect_repo_policy_bytes_with_store(
    root: &Path,
    raw_bytes_opt: Option<Vec<u8>>,
    store: &TrustedPolicyStore,
    global_cfg: &CageConfig,
) -> Result<RepoPolicyReport> {
    let root_str = root.display().to_string();
    let default_policy_path = root.join(".cage.toml").display().to_string();

    let Some(raw_bytes) = raw_bytes_opt else {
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
    let policy_path = root.join(".cage.toml");

    let digest = sha256_hex(&raw_bytes);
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

fn dir_has_policy_entry(dir: &Path) -> bool {
    fs::symlink_metadata(dir.join(".cage.toml")).is_ok()
}

fn dir_has_valid_local_policy_file(dir: &Path) -> bool {
    let candidate = dir.join(".cage.toml");
    let Ok(meta) = fs::symlink_metadata(&candidate) else {
        return false;
    };
    !meta.file_type().is_symlink() && meta.is_file()
}

fn is_genuine_git_root(dir: &Path) -> bool {
    let dot_git = dir.join(".git");
    let Ok(meta) = fs::symlink_metadata(&dot_git) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return false;
    }
    if meta.is_dir() {
        return dot_git.join("HEAD").is_file() && dot_git.join("objects").is_dir();
    }
    if meta.is_file() {
        return crate::memory_sync::resolve_git_dir_pub(dir).is_some();
    }
    false
}

fn collect_policy_roots_outermost_first(cwd: &Path) -> Vec<PathBuf> {
    let mut cur = fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    if cur.is_file() {
        cur.pop();
    }
    let home_canon = dirs::home_dir().map(|h| fs::canonicalize(&h).unwrap_or(h));
    let mut visited: Vec<(PathBuf, bool, bool)> = Vec::new();
    for _ in 0..64 {
        let is_home = home_canon.as_deref() == Some(cur.as_path());
        let is_fs_root = cur.parent().is_none();
        if (is_home || is_fs_root) && !visited.is_empty() {
            break;
        }
        let has_policy = dir_has_policy_entry(&cur);
        let is_git = is_genuine_git_root(&cur);
        visited.push((cur.clone(), has_policy, is_git));
        if is_home || !cur.pop() {
            break;
        }
    }
    if let Some(outer_git_idx) = visited.iter().rposition(|(_, _, is_git)| *is_git) {
        visited.truncate(outer_git_idx + 1);
    }
    visited
        .into_iter()
        .filter_map(|(dir, has_policy, _)| has_policy.then_some(dir))
        .rev()
        .collect()
}

/// Walk up from `cwd` (canonicalized, up to 64 parent levels) to locate the primary enclosing
/// repository directory containing a valid `.cage.toml`.
pub fn find_repo_policy_root(cwd: &Path) -> Option<PathBuf> {
    collect_policy_roots_outermost_first(cwd)
        .into_iter()
        .find(|d| dir_has_valid_local_policy_file(d))
}

pub(super) fn merge_tightening_only(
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
    if nested.has_mcp_server_allowlist() {
        if !base.has_mcp_server_allowlist() {
            base.allowed_mcp_servers = nested.allowed_mcp_servers.clone();
            base.allowed_mcp_servers_enforced = true;
        } else {
            let base_has_star = base.allowed_mcp_servers.iter().any(|s| s.trim() == "*");
            let nested_has_star = nested.allowed_mcp_servers.iter().any(|s| s.trim() == "*");
            base.allowed_mcp_servers = if nested_has_star {
                base.allowed_mcp_servers.clone()
            } else if base_has_star {
                nested.allowed_mcp_servers.clone()
            } else {
                let nested_lower: std::collections::HashSet<String> = nested
                    .allowed_mcp_servers
                    .iter()
                    .map(|s| s.trim().to_ascii_lowercase())
                    .collect();
                base.allowed_mcp_servers
                    .iter()
                    .filter(|s| nested_lower.contains(&s.trim().to_ascii_lowercase()))
                    .cloned()
                    .collect()
            };
            base.allowed_mcp_servers_enforced = true;
        }
    }
    let collect_tightening_layer = |rules: &[String]| -> Vec<String> {
        let mut layer = Vec::new();
        for rule in rules {
            if let Some((action, _)) = parse_mcp_tool_rule(rule) {
                if matches!(action, McpToolRuleAction::Deny | McpToolRuleAction::Approve)
                    && !layer.contains(rule)
                {
                    layer.push(rule.clone());
                }
            }
        }
        layer
    };
    let primary_nested_layer = collect_tightening_layer(&nested.mcp_tool_rules);
    if !primary_nested_layer.is_empty() {
        base.nested_mcp_tool_rule_layers.push(primary_nested_layer);
    }
    for extra_layer in &nested.nested_mcp_tool_rule_layers {
        let tightened = collect_tightening_layer(extra_layer);
        if !tightened.is_empty() {
            base.nested_mcp_tool_rule_layers.push(tightened);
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
    if roots.is_empty() {
        return None;
    }
    let cfg = load_config();
    load_effective_policy_from_roots(roots, &cfg)
}

pub(crate) fn load_effective_policy_for_cwd_with_cfg(
    cwd: &Path,
    cfg: &CageConfig,
) -> Option<(PathBuf, RepoPolicySpec, String)> {
    let roots = collect_policy_roots_outermost_first(cwd);
    if roots.is_empty() {
        return None;
    }
    load_effective_policy_from_roots(roots, cfg)
}

fn load_effective_policy_from_roots(
    roots: Vec<PathBuf>,
    cfg: &CageConfig,
) -> Option<(PathBuf, RepoPolicySpec, String)> {
    let store = default_trusted_policies_path()
        .map(|p| load_trust_store_at(&p))
        .unwrap_or_default();
    let mut primary: Option<(PathBuf, RepoPolicySpec, String)> = None;
    for (idx, r) in roots.into_iter().enumerate() {
        let rep = read_policy_file_safe(&r).and_then(|opt| {
            inspect_repo_policy_bytes_with_store(&r, opt.map(|(_, b)| b), &store, cfg)
        });
        match rep {
            Ok(rep) if rep.exists && rep.parse_error.is_none() => match primary {
                None => primary = Some((r, rep.effective_policy, rep.trust_state)),
                Some((ref base_root, ref mut base_eff, _)) => {
                    merge_tightening_only(base_root, base_eff, &r, &rep.effective_policy);
                }
            },
            _ => {
                // If the outermost policy file itself is malformed or a blocked symlink,
                // do not promote a nested `.cage.toml` as primary; keep nested broken files ignored.
                if idx == 0 && is_genuine_git_root(&r) {
                    return None;
                }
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
    let (policy_root, effective_policy, trust_state, policy_exists) =
        match load_effective_policy_for_cwd(&input_root) {
            Some((root, eff, ts)) => (root, eff, ts, true),
            None => (
                input_root.clone(),
                RepoPolicySpec::default(),
                "none".into(),
                false,
            ),
        };
    let cfg = load_config();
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
            target: crate::guard::redact_secrets_in_text(cmd),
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
            &effective_policy.protected_write_paths,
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
            target: crate::guard::redact_secrets_in_text(wp),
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
        let server_allowed = effective_policy.is_mcp_server_allowed(server);
        if !server_allowed {
            checks.push(PolicyCheckItem {
                kind: "mcp".into(),
                target: crate::guard::redact_secrets_in_text(raw_mcp),
                decision: "block".into(),
                rule_id: Some("REPO-POLICY-MCP".into()),
                reason: format!("仓级策略 .cage.toml 未授权该 MCP 服务 · {server}"),
            });
        } else {
            let m = evaluate_mcp_tool_rule_for_spec(
                server,
                tool,
                &cfg.mcp_tool_rules,
                &effective_policy,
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
                target: crate::guard::redact_secrets_in_text(raw_mcp),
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
        project_path: policy_root.display().to_string(),
        trust_state,
        policy_exists,
        overall_decision,
        checks,
    })
}
