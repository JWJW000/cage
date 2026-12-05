use super::*;

fn url_matches_redacted(incoming: &str, disk_raw: &str) -> bool {
    !disk_raw.is_empty()
        && (incoming == crate::llm::redact_url_credentials(disk_raw)
            || incoming == crate::guard::redact_secrets_in_text(disk_raw))
}

impl LlmProviderConfig {
    fn origins_authorized_by(&self, disk: &Self) -> bool {
        if !crate::llm::same_url_origin_or_both_empty(&self.base_url, &disk.base_url) {
            return false;
        }
        if self.endpoint_override.trim().is_empty() {
            return true;
        }
        if !disk.endpoint_override.trim().is_empty() {
            crate::llm::same_url_origin_or_both_empty(
                &self.endpoint_override,
                &disk.endpoint_override,
            )
        } else {
            !disk.base_url.trim().is_empty()
                && crate::llm::same_url_origin_or_both_empty(
                    &self.endpoint_override,
                    &disk.base_url,
                )
        }
    }

    fn restore_masked_urls_from(&mut self, disk: &Self) {
        if url_matches_redacted(&self.base_url, &disk.base_url) {
            self.base_url = disk.base_url.clone();
        }
        if url_matches_redacted(&self.endpoint_override, &disk.endpoint_override) {
            self.endpoint_override = disk.endpoint_override.clone();
        }
        if disk.api_key.trim().is_empty() && self.api_key.trim() == "无密钥" {
            self.api_key.clear();
        }
    }

    /// Restore unchanged masked secrets (`api_key`, `custom_headers[*].value`) from a persisted
    /// on-disk provider ONLY when endpoint origin(s) are unchanged, rejecting host-switch replay.
    pub fn try_restore_masked_secrets_from(&mut self, disk: &Self) -> Result<()> {
        self.restore_masked_urls_from(disk);
        let same_origin = self.origins_authorized_by(disk);

        if !disk.api_key.trim().is_empty() && self.api_key == crate::llm::mask_api_key(&disk.api_key)
        {
            if same_origin {
                self.api_key = disk.api_key.clone();
            } else {
                return Err(CageError::SafetyBlocked(
                    "服务商地址已变更，为防止密钥泄露，请重新输入 API Key".into(),
                ));
            }
        }
        for h in &mut self.custom_headers {
            if let Some(orig) = disk
                .custom_headers
                .iter()
                .find(|dh| dh.key.eq_ignore_ascii_case(&h.key))
            {
                if !orig.value.trim().is_empty()
                    && h.value == crate::llm::mask_api_key(&orig.value)
                {
                    if same_origin {
                        h.value = orig.value.clone();
                    } else {
                        return Err(CageError::SafetyBlocked(
                            "服务商地址已变更，为防止凭据泄露，请重新输入自定义请求头值".into(),
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// Infallible variant: restores masked secrets only when origin matches, and clears any
    /// replayed masked placeholders on origin change so neither secrets nor masked fragments leak.
    pub fn restore_masked_secrets_from(&mut self, disk: &Self) {
        self.restore_masked_urls_from(disk);
        let same_origin = self.origins_authorized_by(disk);
        if !disk.api_key.trim().is_empty() && self.api_key == crate::llm::mask_api_key(&disk.api_key)
        {
            if same_origin {
                self.api_key = disk.api_key.clone();
            } else {
                self.api_key.clear();
            }
        }
        for h in &mut self.custom_headers {
            if let Some(orig) = disk
                .custom_headers
                .iter()
                .find(|dh| dh.key.eq_ignore_ascii_case(&h.key))
            {
                if !orig.value.trim().is_empty()
                    && h.value == crate::llm::mask_api_key(&orig.value)
                {
                    if same_origin {
                        h.value = orig.value.clone();
                    } else {
                        h.value.clear();
                    }
                }
            }
        }
    }
}

impl LlmHubConfig {
    /// Return a copy safe for CLI/IPC output with all API keys, custom auth header values,
    /// and credentials embedded in URLs masked/redacted. Empty keys remain `""`.
    pub fn masked_for_output(&self) -> Self {
        let mut out = self.clone();
        for p in &mut out.providers {
            if p.api_key.trim().is_empty() {
                p.api_key.clear();
            } else {
                p.api_key = crate::llm::mask_api_key(&p.api_key);
            }
            p.base_url = crate::llm::redact_url_credentials(&p.base_url);
            p.endpoint_override = crate::llm::redact_url_credentials(&p.endpoint_override);
            for h in &mut p.custom_headers {
                if !h.value.trim().is_empty() {
                    h.value = crate::llm::mask_api_key(&h.value);
                }
            }
        }
        out
    }
}

impl CageConfig {
    /// Return a copy safe for CLI/IPC output with all legacy and hub LLM API keys,
    /// custom auth headers, and URL credentials masked/redacted.
    pub fn masked_for_output(&self) -> Self {
        let mut out = self.clone();
        if out.llm.api_key.trim().is_empty() {
            out.llm.api_key.clear();
        } else {
            out.llm.api_key = crate::llm::mask_api_key(&out.llm.api_key);
        }
        out.llm.base_url = crate::llm::redact_url_credentials(&out.llm.base_url);
        out.llm_hub = out.llm_hub.masked_for_output();
        out
    }

    /// Restore unchanged masked secrets from an on-disk `CageConfig`, rejecting host-switch replay.
    pub fn try_restore_masked_secrets_from(&mut self, disk: &Self) -> Result<()> {
        if url_matches_redacted(&self.llm.base_url, &disk.llm.base_url) {
            self.llm.base_url = disk.llm.base_url.clone();
        }
        if disk.llm.api_key.trim().is_empty() && self.llm.api_key.trim() == "无密钥" {
            self.llm.api_key.clear();
        }
        if !disk.llm.api_key.trim().is_empty()
            && self.llm.api_key == crate::llm::mask_api_key(&disk.llm.api_key)
        {
            if crate::llm::same_url_origin_or_both_empty(&self.llm.base_url, &disk.llm.base_url) {
                self.llm.api_key = disk.llm.api_key.clone();
            } else {
                return Err(CageError::SafetyBlocked(
                    "服务商地址已变更，为防止密钥泄露，请重新输入 API Key".into(),
                ));
            }
        }
        for p in &mut self.llm_hub.providers {
            if let Some(orig) = disk.llm_hub.providers.iter().find(|dp| dp.id == p.id) {
                p.try_restore_masked_secrets_from(orig)?;
            }
        }
        Ok(())
    }

    /// Restore unchanged masked secrets from an on-disk `CageConfig` prior to validation/saving.
    pub fn restore_masked_secrets_from(&mut self, disk: &Self) {
        if url_matches_redacted(&self.llm.base_url, &disk.llm.base_url) {
            self.llm.base_url = disk.llm.base_url.clone();
        }
        if disk.llm.api_key.trim().is_empty() && self.llm.api_key.trim() == "无密钥" {
            self.llm.api_key.clear();
        }
        if !disk.llm.api_key.trim().is_empty()
            && self.llm.api_key == crate::llm::mask_api_key(&disk.llm.api_key)
        {
            if crate::llm::same_url_origin_or_both_empty(&self.llm.base_url, &disk.llm.base_url) {
                self.llm.api_key = disk.llm.api_key.clone();
            } else {
                self.llm.api_key.clear();
            }
        }
        for p in &mut self.llm_hub.providers {
            if let Some(orig) = disk.llm_hub.providers.iter().find(|dp| dp.id == p.id) {
                p.restore_masked_secrets_from(orig);
            }
        }
    }

    /// Convert an official USD amount into display currency using relay multiplier & FX rate.
    pub fn effective_amount(&self, official_usd: f64) -> f64 {
        let adjusted_usd = official_usd * self.group_multiplier.max(0.01);
        if self.currency.eq_ignore_ascii_case("CNY") {
            adjusted_usd * self.fx_rate.max(0.01)
        } else {
            adjusted_usd
        }
    }

    /// Smoothly migrate legacy `llm` fields into `llm_hub` if `llm_hub.providers` is empty
    /// and enforce sane defaults across providers and routing parameters.
    pub fn normalize_llm_hub(&mut self) {
        if self.llm_hub.providers.is_empty() {
            let base = self.llm.base_url.trim();
            let model = self.llm.model.trim();
            let key = self.llm.api_key.trim();
            let is_local = base.contains("127.0.0.1") || base.contains("localhost");
            if (self.llm.enabled || !key.is_empty() || is_local) && !base.is_empty() {
                let (id, name, preset) = if base.contains("11434") {
                    ("ollama", "Ollama 本地", "ollama")
                } else if base.contains("1234") {
                    ("lmstudio", "LM Studio 本地", "lmstudio")
                } else if base.contains("deepseek.com") {
                    ("deepseek", "DeepSeek", "deepseek")
                } else if base.contains("bigmodel.cn") {
                    ("zhipu", "智谱 GLM", "zhipu")
                } else if base.contains("anthropic.com") {
                    ("anthropic", "Anthropic", "anthropic")
                } else if base.contains("openai.com") {
                    ("openai", "OpenAI", "openai")
                } else {
                    ("default-llm", "已迁移服务商", "custom")
                };
                let protocol = if self.llm.provider.eq_ignore_ascii_case("anthropic") {
                    "anthropic"
                } else {
                    "openai_chat"
                };
                let mut models = Vec::new();
                if !model.is_empty() {
                    models.push(crate::llm::make_model_item(model));
                }
                self.llm_hub.providers.push(LlmProviderConfig {
                    id: id.into(),
                    name: name.into(),
                    preset: preset.into(),
                    protocol: protocol.into(),
                    base_url: base.into(),
                    endpoint_override: String::new(),
                    api_key: key.into(),
                    enabled: true,
                    use_proxy: self.llm.use_proxy,
                    timeout_secs: 60,
                    custom_headers: Vec::new(),
                    models,
                    source_tag: "migrated".into(),
                    website: String::new(),
                });
                if !model.is_empty() {
                    self.llm_hub.default_model = Some(LlmModelRef {
                        provider_id: id.into(),
                        model_id: model.into(),
                    });
                }
            }
        }

        for p in &mut self.llm_hub.providers {
            if p.timeout_secs < 5 {
                p.timeout_secs = 60;
            }
            if p.protocol.trim().is_empty() || p.protocol == "openai_compatible" {
                p.protocol = "openai_chat".into();
            }
        }
        if self.llm_hub.max_tokens < 128 {
            self.llm_hub.max_tokens = 2048;
        }
        if self.llm_hub.failover_policy.trim().is_empty() {
            self.llm_hub.failover_policy = "errors_429_5xx".into();
        }
        if self.llm_hub.reasoning_effort.trim().is_empty() {
            self.llm_hub.reasoning_effort = "off".into();
        }

        // Auto-repair default_model if missing or pointing at a deleted provider
        let default_valid = self
            .llm_hub
            .default_model
            .as_ref()
            .map(|r| {
                !r.provider_id.is_empty()
                    && !r.model_id.is_empty()
                    && self
                        .llm_hub
                        .providers
                        .iter()
                        .any(|p| p.id == r.provider_id && p.enabled)
            })
            .unwrap_or(false);
        if !default_valid {
            self.llm_hub.default_model = self
                .llm_hub
                .providers
                .iter()
                .find(|p| p.enabled && p.models.iter().any(|m| m.enabled))
                .and_then(|p| {
                    p.models
                        .iter()
                        .find(|m| m.enabled)
                        .map(|m| LlmModelRef {
                            provider_id: p.id.clone(),
                            model_id: m.id.clone(),
                        })
                });
        }
    }

    /// Keep legacy `self.llm` mirrored to the active `llm_hub.default_model` for backwards compatibility.
    pub fn sync_legacy_llm_from_hub(&mut self) {
        if let Some(ref def) = self.llm_hub.default_model {
            if let Some(p) = self
                .llm_hub
                .providers
                .iter()
                .find(|p| p.id == def.provider_id)
            {
                self.llm.enabled = p.enabled;
                self.llm.provider = if p.protocol == "anthropic" {
                    "anthropic".into()
                } else {
                    "openai_compatible".into()
                };
                self.llm.base_url = p.base_url.clone();
                self.llm.model = def.model_id.clone();
                self.llm.api_key = p.api_key.clone();
                self.llm.use_proxy = p.use_proxy;
                return;
            }
        }
        self.llm.enabled = false;
        self.llm.api_key.clear();
        if self.llm_hub.providers.is_empty() {
            self.llm.base_url.clear();
            self.llm.model.clear();
        }
    }
}

