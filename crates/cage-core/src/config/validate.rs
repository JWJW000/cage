use super::*;

fn is_valid_env_var_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub fn validate_and_normalize_launch_preset(mut preset: LaunchPreset) -> Result<LaunchPreset> {
    let trimmed_name = preset.name.trim().to_string();
    if trimmed_name.is_empty() {
        return Err(CageError::SafetyBlocked("启动预设名称不能为空".into()));
    }
    if trimmed_name
        .chars()
        .any(|c| c.is_control() || matches!(c, '\r' | '\n' | '\0'))
    {
        return Err(CageError::SafetyBlocked(
            "启动预设名称包含非法控制字符或换行符".into(),
        ));
    }
    if preset.prompt_prefix.chars().any(|c| c.is_control()) {
        return Err(CageError::SafetyBlocked(
            "启动预设提示词前缀包含非法控制字符".into(),
        ));
    }
    if !crate::guard::scan_secret_dlp_hits(&trimmed_name).is_empty()
        || !crate::guard::scan_secret_dlp_hits(&preset.prompt_prefix).is_empty()
    {
        return Err(CageError::SafetyBlocked(
            "启动预设名称或提示词前缀禁止包含敏感密钥或凭据".into(),
        ));
    }
    let mut clean_allow_write = Vec::with_capacity(preset.allow_write.len());
    for raw_dir in &preset.allow_write {
        let dir = raw_dir.trim();
        if dir.is_empty() {
            continue;
        }
        if dir.chars().any(|c| c.is_control()) {
            return Err(CageError::SafetyBlocked(
                "allow_write 路径包含非法控制字符".into(),
            ));
        }
        if !crate::guard::scan_secret_dlp_hits(dir).is_empty() {
            return Err(CageError::SafetyBlocked(
                "allow_write 路径禁止包含敏感密钥或凭据".into(),
            ));
        }
        clean_allow_write.push(dir.to_string());
    }
    preset.allow_write = clean_allow_write;

    let mut clean_pass_env = Vec::with_capacity(preset.pass_env.len());
    for env_key in &preset.pass_env {
        let k = env_key.trim();
        if k.is_empty()
            || env_key.chars().any(|c| c.is_control())
            || !is_valid_env_var_name(k)
            || !crate::guard::scan_secret_dlp_hits(k).is_empty()
        {
            return Err(CageError::SafetyBlocked(
                "pass_env 仅允许填写合法环境变量名称（^[A-Za-z_][A-Za-z0-9_]*$），不能包含值或密钥"
                    .into(),
            ));
        }
        clean_pass_env.push(k.to_string());
    }
    preset.pass_env = clean_pass_env;

    preset.name = trimmed_name;
    let agent_norm = preset.agent.trim().to_ascii_lowercase();
    preset.agent = if agent_norm.is_empty() {
        "claude".into()
    } else if matches!(
        agent_norm.as_str(),
        "claude" | "codex" | "opencode" | "gemini" | "aider" | "zsh"
    ) {
        agent_norm
    } else {
        return Err(CageError::SafetyBlocked(format!(
            "不支持的启动预设 Agent `{}`（可选：claude | codex | opencode | gemini | aider | zsh）",
            preset.agent.trim()
        )));
    };

    let prof_raw = preset.sandbox_profile.trim();
    let prof_kind = if prof_raw.is_empty() {
        crate::sandbox::SandboxProfileKind::Strict
    } else {
        crate::sandbox::SandboxProfileKind::parse(prof_raw)?
    };
    preset.sandbox_profile = prof_kind.as_str().to_string();

    let env_raw = preset.env_policy.trim();
    let env_kind = if env_raw.is_empty() {
        crate::sandbox::SandboxEnvPolicy::Scrub
    } else {
        crate::sandbox::SandboxEnvPolicy::parse(env_raw)?
    };
    preset.env_policy = env_kind.as_str().to_string();

    let term_norm = preset.terminal_id.trim().to_ascii_lowercase();
    preset.terminal_id = if term_norm.is_empty() {
        "auto".into()
    } else if matches!(
        term_norm.as_str(),
        "auto" | "ghostty" | "iterm2" | "warp" | "wezterm" | "terminal"
    ) {
        term_norm
    } else {
        return Err(CageError::SafetyBlocked(format!(
            "不支持的启动预设终端 `{}`（可选：auto | ghostty | iterm2 | warp | wezterm | terminal）",
            preset.terminal_id.trim()
        )));
    };

    Ok(preset)
}

pub fn upsert_launch_preset(cfg: &mut CageConfig, preset: LaunchPreset) -> Result<()> {
    let preset = validate_and_normalize_launch_preset(preset)?;
    let trimmed_name = preset.name.clone();
    if let Some(existing) = cfg
        .launch_presets
        .iter_mut()
        .find(|p| p.name.trim().eq_ignore_ascii_case(&trimmed_name))
    {
        *existing = preset;
    } else {
        cfg.launch_presets.push(preset);
    }
    Ok(())
}

/// Validate and normalize an untrusted `CageConfig` payload (e.g. from desktop IPC)
/// before persisting it to disk.
pub fn validate_and_normalize_config(cfg: &CageConfig) -> Result<CageConfig> {
    let mut out = cfg.clone();

    let currency = out.currency.trim().to_ascii_uppercase();
    if !matches!(currency.as_str(), "CNY" | "USD") {
        return Err(CageError::SafetyBlocked(format!(
            "不支持的币种 `{}`（仅支持 CNY 或 USD）",
            out.currency.trim()
        )));
    }
    out.currency = currency;

    if !out.fx_rate.is_finite() || out.fx_rate <= 0.0 || out.fx_rate > 10_000.0 {
        return Err(CageError::SafetyBlocked(
            "汇率 fx_rate 必须为大于 0 的有限数值".into(),
        ));
    }
    if !out.group_multiplier.is_finite()
        || out.group_multiplier <= 0.0
        || out.group_multiplier > 1_000.0
    {
        return Err(CageError::SafetyBlocked(
            "分组倍率 group_multiplier 必须为大于 0 的有限数值".into(),
        ));
    }
    if !out.monthly_budget_usd.is_finite()
        || out.monthly_budget_usd < 0.0
        || out.monthly_budget_usd > 1_000_000.0
    {
        return Err(CageError::SafetyBlocked(
            "月预算 monthly_budget_usd 必须为非负有限数值".into(),
        ));
    }
    if !out.block_limit_usd.is_finite()
        || out.block_limit_usd < 0.0
        || out.block_limit_usd > 1_000_000.0
    {
        return Err(CageError::SafetyBlocked(
            "5 小时窗口上限 block_limit_usd 必须为非负有限数值".into(),
        ));
    }
    if !out.session_cost_warn_usd.is_finite()
        || out.session_cost_warn_usd < 0.0
        || out.session_cost_warn_usd > 1_000_000.0
    {
        return Err(CageError::SafetyBlocked(
            "单会话告警阈值 session_cost_warn_usd 必须为非负有限数值".into(),
        ));
    }

    let norm_mode = |raw: &str, field: &str| -> Result<String> {
        let m = raw.trim().to_ascii_lowercase();
        if matches!(m.as_str(), "off" | "warn" | "block") {
            Ok(m)
        } else {
            Err(CageError::SafetyBlocked(format!(
                "无效的 {field} 模式 `{}`（仅支持 off | warn | block）",
                raw.trim()
            )))
        }
    };
    out.budget_guard_mode = norm_mode(&out.budget_guard_mode, "budget_guard_mode")?;
    out.loop_guard_mode = norm_mode(&out.loop_guard_mode, "loop_guard_mode")?;

    let ckpt_mode = out.auto_checkpoint_mode.trim().to_ascii_lowercase();
    if !matches!(ckpt_mode.as_str(), "off" | "risky" | "turn") {
        return Err(CageError::SafetyBlocked(format!(
            "无效的 auto_checkpoint_mode `{}`（仅支持 off | risky | turn）",
            out.auto_checkpoint_mode.trim()
        )));
    }
    out.auto_checkpoint_mode = ckpt_mode;
    out.auto_checkpoint_keep = out.auto_checkpoint_keep.clamp(1, 500);
    out.approval_timeout_secs = out.approval_timeout_secs.clamp(5, 120);

    let notify_filter = out.notify_filter.trim().to_ascii_lowercase();
    if !matches!(notify_filter.as_str(), "all" | "approvals" | "off") {
        return Err(CageError::SafetyBlocked(format!(
            "无效的 notify_filter `{}`（仅支持 all | approvals | off）",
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
                "自定义规则决策 `{}` 无效（仅支持 block | warn）",
                rule.decision.trim()
            )));
        }
        rule.decision = dec;
        if rule.id.chars().any(|c| c.is_control())
            || rule.name.chars().any(|c| c.is_control())
            || rule.reason.chars().any(|c| c.is_control())
        {
            return Err(CageError::SafetyBlocked(
                "自定义规则字段包含非法控制字符".into(),
            ));
        }
    }

    let mut clean_pricing = Vec::with_capacity(out.custom_model_pricing.len());
    for entry in &out.custom_model_pricing {
        entry.validate()?;
        let sanitized = entry.sanitized();
        if sanitized.model_pattern.chars().any(|c| c.is_control()) {
            return Err(CageError::SafetyBlocked(
                "模型定价规则包含非法控制字符".into(),
            ));
        }
        clean_pricing.push(sanitized);
    }
    out.custom_model_pricing = clean_pricing;

    let mut clean_presets = Vec::with_capacity(out.launch_presets.len());
    for preset in out.launch_presets {
        clean_presets.push(validate_and_normalize_launch_preset(preset)?);
    }
    out.launch_presets = clean_presets;

    for list in [&out.trusted_dirs, &out.memory_watch_roots, &out.mcp_tool_rules] {
        for item in list {
            if item.chars().any(|c| c.is_control()) {
                return Err(CageError::SafetyBlocked(
                    "配置路径或规则列表包含非法控制字符".into(),
                ));
            }
        }
    }

    if !out.llm_hub.temperature.is_finite()
        || !(0.0..=2.0).contains(&out.llm_hub.temperature)
    {
        return Err(CageError::SafetyBlocked(
            "LLM temperature 必须为 0.0..=2.0 之间的有限数值".into(),
        ));
    }

    crate::llm::validate_api_key_env_reference(&out.llm.api_key)
        .map_err(CageError::SafetyBlocked)?;
    if !out.llm.base_url.trim().is_empty() {
        out.llm.base_url = crate::llm::http::sanitize_http_url(&out.llm.base_url)
            .map_err(CageError::SafetyBlocked)?;
    }

    let fp = out.llm_hub.failover_policy.trim().to_ascii_lowercase();
    out.llm_hub.failover_policy = match fp.as_str() {
        "" | "errors_429_5xx" => "errors_429_5xx".into(),
        "any_error" => "any_error".into(),
        "off" => "off".into(),
        other => {
            return Err(CageError::SafetyBlocked(format!(
                "不支持的 LLM failover_policy：`{other}`"
            )));
        }
    };
    let re = out.llm_hub.reasoning_effort.trim().to_ascii_lowercase();
    out.llm_hub.reasoning_effort = match re.as_str() {
        "" | "off" => "off".into(),
        "low" => "low".into(),
        "medium" => "medium".into(),
        "high" => "high".into(),
        other => {
            return Err(CageError::SafetyBlocked(format!(
                "不支持的 LLM reasoning_effort：`{other}`"
            )));
        }
    };
    out.llm_hub.max_tokens = if out.llm_hub.max_tokens == 0 {
        2048
    } else {
        out.llm_hub.max_tokens.clamp(128, 131_072)
    };

    let mut seen_provider_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
    for p in &mut out.llm_hub.providers {
        p.id = p.id.trim().to_string();
        if p.id.is_empty() || p.id.chars().any(|c| c.is_control()) {
            return Err(CageError::SafetyBlocked(
                "LLM 服务商 ID 不能为空且不能包含控制字符".into(),
            ));
        }
        if !seen_provider_ids.insert(p.id.to_ascii_lowercase()) {
            return Err(CageError::SafetyBlocked(format!(
                "LLM 服务商 ID 重复：`{}`",
                p.id
            )));
        }
        if p.name.chars().any(|c| c.is_control())
            || p.preset.chars().any(|c| c.is_control())
            || p.source_tag.chars().any(|c| c.is_control())
            || p.website.chars().any(|c| c.is_control())
        {
            return Err(CageError::SafetyBlocked(format!(
                "LLM 服务商 `{}` 元数据包含非法控制字符",
                p.id
            )));
        }
        let proto = p.protocol.trim().to_ascii_lowercase();
        p.protocol = match proto.as_str() {
            "" | "openai_chat" => "openai_chat".into(),
            "openai_responses" => "openai_responses".into(),
            "anthropic" => "anthropic".into(),
            "gemini" => "gemini".into(),
            other => {
                return Err(CageError::SafetyBlocked(format!(
                    "LLM 服务商 `{}` 使用了不支持的协议：`{other}`",
                    p.id
                )));
            }
        };
        if !p.base_url.trim().is_empty() {
            p.base_url = crate::llm::http::sanitize_http_url(&p.base_url)
                .map_err(CageError::SafetyBlocked)?;
        }
        if !p.endpoint_override.trim().is_empty() {
            p.endpoint_override = crate::llm::http::sanitize_http_url(&p.endpoint_override)
                .map_err(CageError::SafetyBlocked)?;
        }
        crate::llm::validate_api_key_env_reference(&p.api_key)
            .map_err(CageError::SafetyBlocked)?;
        p.timeout_secs = if p.timeout_secs == 0 {
            60
        } else {
            p.timeout_secs.clamp(5, 600)
        };
        for h in &p.custom_headers {
            if h.key.chars().any(|c| c.is_control()) || h.value.chars().any(|c| c.is_control()) {
                return Err(CageError::SafetyBlocked(format!(
                    "LLM 服务商 `{}` 的自定义请求头包含非法控制字符",
                    p.id
                )));
            }
        }
        for m in &p.models {
            if m.id.chars().any(|c| c.is_control())
                || m.display_name.chars().any(|c| c.is_control())
            {
                return Err(CageError::SafetyBlocked(format!(
                    "LLM 服务商 `{}` 的模型配置包含非法控制字符",
                    p.id
                )));
            }
        }
    }

    out.normalize_llm_hub_fields();
    out.sync_legacy_llm_from_hub();
    Ok(out)
}

pub fn delete_launch_preset(cfg: &mut CageConfig, name: &str) -> bool {
    let target = name.trim();
    if target.is_empty() {
        return false;
    }
    let before = cfg.launch_presets.len();
    cfg.launch_presets
        .retain(|p| !p.name.trim().eq_ignore_ascii_case(target));
    cfg.launch_presets.len() != before
}

pub fn upsert_model_pricing_override_in_config(
    cfg: &mut CageConfig,
    entry: ModelPricingOverride,
) -> Result<()> {
    entry.validate()?;
    let clean = entry.sanitized();
    if let Some(existing) = cfg
        .custom_model_pricing
        .iter_mut()
        .find(|item| item.model_pattern.trim().eq_ignore_ascii_case(&clean.model_pattern))
    {
        *existing = clean;
    } else {
        cfg.custom_model_pricing.push(clean);
    }
    Ok(())
}

pub fn delete_model_pricing_override_in_config(cfg: &mut CageConfig, pattern: &str) -> bool {
    let target = pattern.trim();
    if target.is_empty() {
        return false;
    }
    let before = cfg.custom_model_pricing.len();
    cfg.custom_model_pricing
        .retain(|item| !item.model_pattern.trim().eq_ignore_ascii_case(target));
    cfg.custom_model_pricing.len() != before
}

pub fn upsert_model_pricing_override(entry: ModelPricingOverride) -> Result<CageConfig> {
    update_config_atomic(|cfg| upsert_model_pricing_override_in_config(cfg, entry))
}

pub fn delete_model_pricing_override(pattern: &str) -> Result<bool> {
    update_config_atomic_with(|cfg| {
        let removed = delete_model_pricing_override_in_config(cfg, pattern);
        Ok((removed, removed))
    })
}

