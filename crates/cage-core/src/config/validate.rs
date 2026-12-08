use super::*;
use std::path::Path;

pub fn validate_and_normalize_config(cfg: &CageConfig) -> Result<CageConfig> {
    let mut out = cfg.clone();

    let agent = out.default_agent.trim().to_ascii_lowercase();
    out.default_agent = match agent.as_str() {
        "" | "claude" => "claude".into(),
        "codex" | "gemini" | "opencode" | "cursor" => agent,
        other => {
            return Err(CageError::SafetyBlocked(format!(
                "不支持的默认 Agent `{other}`"
            )));
        }
    };

    let sb = out.default_sandbox_profile.trim().to_ascii_lowercase();
    out.default_sandbox_profile = match sb.as_str() {
        "" | "off" => "off".into(),
        "workspace" | "strict" | "offline" | "review" => sb,
        other => {
            return Err(CageError::SafetyBlocked(format!(
                "不支持的默认沙箱模式 `{other}`"
            )));
        }
    };

    let land = out.default_land_strategy.trim().to_ascii_lowercase();
    out.default_land_strategy = match land.as_str() {
        "" | "squash" => "squash".into(),
        "merge" | "ff-only" => land,
        other => {
            return Err(CageError::SafetyBlocked(format!(
                "不支持的默认合入策略 `{other}`"
            )));
        }
    };

    let ckpt_mode = out.auto_checkpoint_mode.trim().to_ascii_lowercase();
    if !matches!(ckpt_mode.as_str(), "off" | "risky" | "turn") {
        return Err(CageError::SafetyBlocked(format!(
            "无效的 auto_checkpoint_mode `{}`",
            out.auto_checkpoint_mode.trim()
        )));
    }
    out.auto_checkpoint_mode = ckpt_mode;
    out.auto_checkpoint_keep = out.auto_checkpoint_keep.clamp(1, 500);
    out.approval_timeout_secs = out.approval_timeout_secs.clamp(5, 120);

    let notify_filter = out.notify_filter.trim().to_ascii_lowercase();
    if !matches!(notify_filter.as_str(), "all" | "approvals" | "off") {
        return Err(CageError::SafetyBlocked(format!(
            "无效的 notify_filter `{}`",
            out.notify_filter.trim()
        )));
    }
    out.notify_filter = notify_filter;

    let preferred_terminal = out.preferred_terminal.trim().to_ascii_lowercase();
    if !matches!(
        preferred_terminal.as_str(),
        "auto" | "ghostty" | "iterm2" | "warp" | "wezterm" | "terminal"
    ) {
        return Err(CageError::SafetyBlocked(format!(
            "不支持的 preferred_terminal `{}`",
            out.preferred_terminal.trim()
        )));
    }
    out.preferred_terminal = preferred_terminal;

    let mut clean_overrides = HashMap::with_capacity(out.rule_overrides.len());
    for (rule_id, mode) in &out.rule_overrides {
        let rid = rule_id.trim();
        if rid.is_empty() || rid.chars().any(|c| c.is_control()) {
            return Err(CageError::SafetyBlocked("规则覆盖 ID 无效".into()));
        }
        let m = mode.trim().to_ascii_lowercase();
        if !matches!(m.as_str(), "block" | "warn" | "off") {
            return Err(CageError::SafetyBlocked(format!(
                "规则 `{rid}` 的覆盖模式 `{}` 无效",
                mode.trim()
            )));
        }
        clean_overrides.insert(rid.to_string(), m);
    }
    out.rule_overrides = clean_overrides;

    for rule in &mut out.custom_rules {
        let pat = rule.pattern.trim();
        if pat.is_empty() {
            return Err(CageError::SafetyBlocked("自定义规则正则表达式不能为空".into()));
        }
        regex::Regex::new(pat)
            .map_err(|e| CageError::SafetyBlocked(format!("自定义规则正则表达式无效: {e}")))?;
        rule.pattern = pat.to_string();
        let dec = rule.decision.trim().to_ascii_lowercase();
        if !matches!(dec.as_str(), "block" | "warn") {
            return Err(CageError::SafetyBlocked(format!(
                "自定义规则决策 `{}` 无效",
                rule.decision.trim()
            )));
        }
        rule.decision = dec;
        if rule.id.chars().any(|c| c.is_control())
            || rule.name.chars().any(|c| c.is_control())
            || rule.reason.chars().any(|c| c.is_control())
        {
            return Err(CageError::SafetyBlocked("自定义规则字段包含非法控制字符".into()));
        }
    }

    let mut clean_pinned: Vec<String> = Vec::new();
    for raw in &out.pinned_repos {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.chars().any(|c| c.is_control()) {
            return Err(CageError::SafetyBlocked("仓库路径包含非法控制字符".into()));
        }
        if !clean_pinned.iter().any(|p| p == trimmed) {
            clean_pinned.push(trimmed.to_string());
        }
    }
    out.pinned_repos = clean_pinned;

    for item in &out.trusted_dirs {
        if item.chars().any(|c| c.is_control()) {
            return Err(CageError::SafetyBlocked("信任目录列表包含非法控制字符".into()));
        }
    }

    Ok(out)
}

pub fn add_pinned_repo(repo_path: &str) -> Result<CageConfig> {
    let trimmed = repo_path.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
        return Err(CageError::SafetyBlocked("仓库路径不能为空或包含控制字符".into()));
    }
    let p = Path::new(trimmed);
    if !p.is_dir() {
        return Err(CageError::NotFound(format!("目录不存在：{trimmed}")));
    }
    let canon = std::fs::canonicalize(p)?;
    let top = crate::system::resolve_git_toplevel_checked(&canon)?.ok_or_else(|| {
        CageError::SafetyBlocked(format!("目录不是有效的 Git 仓库：{}", canon.display()))
    })?;
    let top_s = top.display().to_string();
    update_config_atomic(|cfg| {
        if !cfg.pinned_repos.iter().any(|r| r == &top_s) {
            cfg.pinned_repos.push(top_s.clone());
        }
        Ok(())
    })
}

pub fn remove_pinned_repo(repo_path: &str) -> Result<CageConfig> {
    let trimmed = repo_path.trim();
    let canon = std::fs::canonicalize(trimmed)
        .ok()
        .map(|p| p.display().to_string());
    update_config_atomic(|cfg| {
        cfg.pinned_repos.retain(|r| {
            r != trimmed && canon.as_deref().is_none_or(|c| r != c)
        });
        Ok(())
    })
}
