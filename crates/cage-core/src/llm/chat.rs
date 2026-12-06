use super::http::{
    build_auth_headers, curl_request, diagnostic_hint_for, extract_error_message,
    extract_non_null_error_field,
};
use super::{
    is_local_endpoint, make_model_item, redact_display_url, resolve_api_key,
    resolve_chat_endpoint, resolve_models_endpoint, truncate_str, validate_model_id_for_url,
};
use crate::config::{load_config, LlmHubConfig, LlmModelItem, LlmModelRef, LlmProviderConfig};
use crate::{CageError, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;

#[derive(Debug, Clone)]
pub struct LlmCompletion {
    pub content: String,
    pub provider_name: String,
    pub model_id: String,
    pub latency_ms: u64,
    pub used_fallback: bool,
}

#[derive(Debug)]
struct CallFailure {
    http_status: u16,
    is_timeout_or_network: bool,
    message: String,
}

fn execute_provider_chat(
    provider: &LlmProviderConfig,
    model_id: &str,
    system: &str,
    user: &str,
    temperature: f64,
    max_tokens: u32,
    reasoning_effort: &str,
) -> std::result::Result<LlmCompletion, CallFailure> {
    if provider.base_url.trim().is_empty() && provider.endpoint_override.trim().is_empty() {
        return Err(CallFailure {
            http_status: 0,
            is_timeout_or_network: false,
            message: format!("服务商「{}」缺少接口地址", provider.name),
        });
    }
    if model_id.trim().is_empty() {
        return Err(CallFailure {
            http_status: 0,
            is_timeout_or_network: false,
            message: format!("服务商「{}」未指定模型 ID", provider.name),
        });
    }

    let api_key = resolve_api_key(&provider.api_key).map_err(|e| CallFailure {
        http_status: 0,
        is_timeout_or_network: false,
        message: e,
    })?;
    if api_key.is_empty()
        && !is_local_endpoint(&provider.base_url)
        && provider.preset != "ollama"
        && provider.preset != "lmstudio"
    {
        return Err(CallFailure {
            http_status: 0,
            is_timeout_or_network: false,
            message: format!("服务商「{}」需要配置 API Key", provider.name),
        });
    }

    if let Err(msg) = validate_model_id_for_url(provider, model_id) {
        return Err(CallFailure {
            http_status: 0,
            is_timeout_or_network: false,
            message: format!("服务商「{}」{msg}", provider.name),
        });
    }

    let endpoint = resolve_chat_endpoint(provider, model_id);
    let headers = build_auth_headers(provider, &api_key);
    let body = build_chat_payload(
        &provider.protocol,
        model_id,
        system,
        user,
        temperature,
        max_tokens,
        reasoning_effort,
    );

    let reply = curl_request(
        "POST",
        &endpoint,
        &headers,
        Some(&body),
        provider.use_proxy,
        8,
        provider.timeout_secs.max(10),
    )
    .map_err(|e| CallFailure {
        http_status: 0,
        is_timeout_or_network: true,
        message: format!("{} 请求失败: {e}", provider.name),
    })?;

    if !(200..300).contains(&reply.status) {
        let api_msg = extract_error_message(&reply.body).unwrap_or_else(|| {
            crate::guard::redact_secrets_in_text(&truncate_str(reply.body.trim(), 160))
        });
        return Err(CallFailure {
            http_status: reply.status,
            is_timeout_or_network: false,
            message: format!("{} 返回 HTTP {}: {}", provider.name, reply.status, api_msg),
        });
    }

    let val: Value = serde_json::from_str(&reply.body).map_err(|e| CallFailure {
        http_status: reply.status,
        is_timeout_or_network: false,
        message: format!("{} 响应非合法 JSON: {e}", provider.name),
    })?;

    if let Some(err_msg) = extract_non_null_error_field(&val) {
        return Err(CallFailure {
            http_status: reply.status,
            is_timeout_or_network: false,
            message: format!("{} 接口报错: {err_msg}", provider.name),
        });
    }

    let text = extract_chat_text(&provider.protocol, &val).ok_or_else(|| CallFailure {
        http_status: reply.status,
        is_timeout_or_network: false,
        message: format!("{} 响应中未包含文本内容", provider.name),
    })?;

    Ok(LlmCompletion {
        content: text,
        provider_name: provider.name.clone(),
        model_id: model_id.to_string(),
        latency_ms: reply.latency_ms,
        used_fallback: false,
    })
}

pub(super) fn build_chat_payload(
    protocol: &str,
    model: &str,
    system: &str,
    user: &str,
    temperature: f64,
    max_tokens: u32,
    reasoning_effort: &str,
) -> Value {
    match protocol {
        "anthropic" => {
            let mut obj = json!({
                "model": model,
                "max_tokens": max_tokens.max(256),
                "system": system,
                "messages": [{ "role": "user", "content": user }]
            });
            if matches!(reasoning_effort, "low" | "medium" | "high") {
                let budget = match reasoning_effort {
                    "low" => 1024,
                    "high" => 4096,
                    _ => 2048,
                };
                if let Some(m) = obj.as_object_mut() {
                    m.insert("thinking".into(), json!({ "type": "enabled", "budget_tokens": budget }));
                    m.insert(
                        "max_tokens".into(),
                        json!(max_tokens.saturating_add(budget).max(4096)),
                    );
                }
            }
            obj
        }
        "openai_responses" => {
            let mut obj = json!({
                "model": model,
                "instructions": system,
                "input": user,
                "max_output_tokens": max_tokens.max(256),
            });
            if matches!(reasoning_effort, "low" | "medium" | "high") {
                if let Some(m) = obj.as_object_mut() {
                    m.insert("reasoning".into(), json!({ "effort": reasoning_effort }));
                }
            }
            obj
        }
        "gemini" => {
            json!({
                "systemInstruction": { "parts": [{ "text": system }] },
                "contents": [{ "role": "user", "parts": [{ "text": user }] }],
                "generationConfig": {
                    "temperature": temperature,
                    "maxOutputTokens": max_tokens.max(256)
                }
            })
        }
        _ => {
            let mut obj = json!({
                "model": model,
                "temperature": temperature,
                "max_tokens": max_tokens.max(256),
                "messages": [
                    { "role": "system", "content": system },
                    { "role": "user", "content": user }
                ]
            });
            if matches!(reasoning_effort, "low" | "medium" | "high") {
                if let Some(m) = obj.as_object_mut() {
                    m.insert("reasoning_effort".into(), json!(reasoning_effort));
                }
            }
            obj
        }
    }
}

pub(super) fn extract_chat_text(protocol: &str, val: &Value) -> Option<String> {
    match protocol {
        "anthropic" => {
            let parts = val.get("content")?.as_array()?;
            let joined: String = parts
                .iter()
                .filter(|p| p.get("type").and_then(|t| t.as_str()) != Some("thinking"))
                .filter_map(|p| p.get("text").and_then(|t| t.as_str()))
                .collect::<Vec<_>>()
                .join("\n");
            if joined.trim().is_empty() {
                None
            } else {
                Some(joined)
            }
        }
        "openai_responses" => {
            if let Some(t) = val.get("output_text").and_then(|v| v.as_str()) {
                if !t.trim().is_empty() {
                    return Some(t.to_string());
                }
            }
            let out = val.get("output")?.as_array()?;
            let mut texts = Vec::new();
            for item in out {
                if let Some(content) = item.get("content").and_then(|c| c.as_array()) {
                    for part in content {
                        if let Some(t) = part.get("text").and_then(|x| x.as_str()) {
                            texts.push(t);
                        }
                    }
                }
            }
            let joined = texts.join("\n");
            if joined.trim().is_empty() {
                None
            } else {
                Some(joined)
            }
        }
        "gemini" => {
            let parts = val
                .get("candidates")?
                .as_array()?
                .first()?
                .get("content")?
                .get("parts")?
                .as_array()?;
            let visible: String = parts
                .iter()
                .filter(|p| p.get("thought").and_then(|t| t.as_bool()) != Some(true))
                .filter_map(|p| p.get("text").and_then(|t| t.as_str()))
                .collect::<Vec<_>>()
                .join("\n");
            if !visible.trim().is_empty() {
                return Some(visible);
            }
            let fallback: String = parts
                .iter()
                .filter_map(|p| p.get("text").and_then(|t| t.as_str()))
                .collect::<Vec<_>>()
                .join("\n");
            if fallback.trim().is_empty() {
                None
            } else {
                Some(fallback)
            }
        }
        _ => {
            let msg = val.get("choices")?.as_array()?.first()?.get("message")?;
            if let Some(s) = msg.get("content").and_then(|v| v.as_str()) {
                if !s.trim().is_empty() {
                    return Some(s.to_string());
                }
            }
            // Some reasoning gateways return content as array or only reasoning_content
            if let Some(arr) = msg.get("content").and_then(|v| v.as_array()) {
                let joined: String = arr
                    .iter()
                    .filter_map(|p| p.get("text").and_then(|t| t.as_str()))
                    .collect::<Vec<_>>()
                    .join("\n");
                if !joined.trim().is_empty() {
                    return Some(joined);
                }
            }
            msg.get("reasoning_content")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .map(|s| s.to_string())
        }
    }
}

pub(super) fn resolve_role_target<'a>(
    hub: &'a LlmHubConfig,
    role: &str,
) -> Option<(&'a LlmProviderConfig, String)> {
    let pick_ref = |mref: Option<&LlmModelRef>| -> Option<(&'a LlmProviderConfig, String)> {
        let r = mref?;
        let p = hub.providers.iter().find(|p| p.id == r.provider_id && p.enabled)?;
        if r.model_id.trim().is_empty() {
            return None;
        }
        Some((p, r.model_id.clone()))
    };

    if role == "audit" {
        if let Some(found) = pick_ref(hub.audit_model.as_ref()) {
            return Some(found);
        }
    }
    if role == "fallback" {
        return pick_ref(hub.fallback_model.as_ref());
    }
    if let Some(found) = pick_ref(hub.default_model.as_ref()) {
        return Some(found);
    }
    // Fallback to first enabled provider that actually has a model configured
    hub.providers.iter().find_map(|p| {
        if !p.enabled {
            return None;
        }
        p.models
            .iter()
            .find(|m| m.enabled)
            .or_else(|| p.models.first())
            .map(|m| (p, m.id.clone()))
    })
}

/// Complete a chat request using the configured role (`"default"` | `"audit"`),
/// automatically failing over to `fallback_model` according to `failover_policy`.
pub fn chat_complete_for_role(role: &str, system: &str, user: &str) -> Result<LlmCompletion> {
    let cfg = load_config();
    let hub = &cfg.llm_hub;

    let (primary_provider, primary_model) = resolve_role_target(hub, role).ok_or_else(|| {
        CageError::Command(
            "尚未配置可用的 LLM 服务商，请前往「设置与授权 → 模型服务」添加或一键从本机导入。".into(),
        )
    })?;

    match execute_provider_chat(
        primary_provider,
        &primary_model,
        system,
        user,
        hub.temperature,
        hub.max_tokens,
        &hub.reasoning_effort,
    ) {
        Ok(res) => Ok(res),
        Err(first_err) => {
            let should_failover = match hub.failover_policy.as_str() {
                "off" => false,
                "any_error" => true,
                _ => {
                    first_err.is_timeout_or_network
                        || first_err.http_status == 429
                        || (500..600).contains(&first_err.http_status)
                }
            };
            if should_failover {
                if let Some((fb_provider, fb_model)) = resolve_role_target(hub, "fallback") {
                    if fb_provider.id != primary_provider.id || fb_model != primary_model {
                        if let Ok(mut fb_res) = execute_provider_chat(
                            fb_provider,
                            &fb_model,
                            system,
                            user,
                            hub.temperature,
                            hub.max_tokens,
                            &hub.reasoning_effort,
                        ) {
                            fb_res.used_fallback = true;
                            return Ok(fb_res);
                        }
                    }
                }
            }
            Err(CageError::Command(first_err.message))
        }
    }
}

// ---------------------------------------------------------------------------
// Connectivity Test & Online Model List Fetch
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmTestResult {
    pub ok: bool,
    pub http_status: u16,
    pub latency_ms: u64,
    pub resolved_url: String,
    pub model_id: String,
    pub reply_preview: String,
    pub diagnostic_hint: String,
    pub error: Option<String>,
}

pub fn test_provider_model(provider: &LlmProviderConfig, model_id: Option<&str>) -> LlmTestResult {
    let chosen_model = model_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            provider
                .models
                .iter()
                .find(|m| m.enabled)
                .or_else(|| provider.models.first())
                .map(|m| m.id.clone())
        })
        .unwrap_or_default();

    let resolved_url = resolve_chat_endpoint(provider, &chosen_model);
    let display_url = redact_display_url(&resolved_url);
    if resolved_url.is_empty() {
        return LlmTestResult {
            ok: false,
            http_status: 0,
            latency_ms: 0,
            resolved_url: display_url,
            model_id: chosen_model,
            reply_preview: String::new(),
            diagnostic_hint: "请先填写接口地址。".into(),
            error: Some("接口地址为空".into()),
        };
    }
    if chosen_model.is_empty() {
        return LlmTestResult {
            ok: false,
            http_status: 0,
            latency_ms: 0,
            resolved_url: display_url,
            model_id: chosen_model,
            reply_preview: String::new(),
            diagnostic_hint: "请先点击「拉取模型列表」或手动添加一个模型 ID。".into(),
            error: Some("未指定测试模型".into()),
        };
    }
    if let Err(msg) = validate_model_id_for_url(provider, &chosen_model) {
        return LlmTestResult {
            ok: false,
            http_status: 0,
            latency_ms: 0,
            resolved_url: display_url,
            model_id: chosen_model,
            reply_preview: String::new(),
            diagnostic_hint: msg.clone(),
            error: Some(msg),
        };
    }

    let api_key = match resolve_api_key(&provider.api_key) {
        Ok(k) => k,
        Err(e) => {
            return LlmTestResult {
                ok: false,
                http_status: 0,
                latency_ms: 0,
                resolved_url: display_url,
                model_id: chosen_model,
                reply_preview: String::new(),
                diagnostic_hint: e.clone(),
                error: Some(e),
            };
        }
    };

    let headers = build_auth_headers(provider, &api_key);
    let payload = build_chat_payload(
        &provider.protocol,
        &chosen_model,
        "Reply with OK only.",
        "ping",
        0.0,
        64,
        "off",
    );

    match curl_request(
        "POST",
        &resolved_url,
        &headers,
        Some(&payload),
        provider.use_proxy,
        8,
        provider.timeout_secs.clamp(10, 30),
    ) {
        Ok(reply) => {
            if (200..300).contains(&reply.status) {
                match serde_json::from_str::<Value>(&reply.body) {
                    Ok(val) => {
                        if let Some(err_msg) = extract_non_null_error_field(&val) {
                            LlmTestResult {
                                ok: false,
                                http_status: reply.status,
                                latency_ms: reply.latency_ms,
                                resolved_url: display_url,
                                model_id: chosen_model,
                                reply_preview: String::new(),
                                diagnostic_hint: format!("HTTP {} 但接口返回错误字段", reply.status),
                                error: Some(err_msg),
                            }
                        } else if let Some(preview) = extract_chat_text(&provider.protocol, &val) {
                            LlmTestResult {
                                ok: true,
                                http_status: reply.status,
                                latency_ms: reply.latency_ms,
                                resolved_url: display_url,
                                model_id: chosen_model,
                                reply_preview: crate::guard::redact_secrets_in_text(&truncate_str(
                                    preview.trim(),
                                    40,
                                )),
                                diagnostic_hint: format!(
                                    "HTTP {} · {} ms · 连通正常",
                                    reply.status, reply.latency_ms
                                ),
                                error: None,
                            }
                        } else {
                            LlmTestResult {
                                ok: false,
                                http_status: reply.status,
                                latency_ms: reply.latency_ms,
                                resolved_url: display_url,
                                model_id: chosen_model,
                                reply_preview: String::new(),
                                diagnostic_hint: "接口返回 2xx 但响应缺少有效模型回复内容，请检查协议类型或路径。".into(),
                                error: Some("响应中未包含有效聊天文本".into()),
                            }
                        }
                    }
                    Err(_) => LlmTestResult {
                        ok: false,
                        http_status: reply.status,
                        latency_ms: reply.latency_ms,
                        resolved_url: display_url,
                        model_id: chosen_model,
                        reply_preview: String::new(),
                        diagnostic_hint: "接口返回非 JSON 内容（可能为网关登录页或错误路径），请检查 Base URL。".into(),
                        error: Some(crate::guard::redact_secrets_in_text(&truncate_str(
                            reply.body.trim(),
                            120,
                        ))),
                    },
                }
            } else {
                let err_msg = extract_error_message(&reply.body).unwrap_or_else(|| {
                    crate::guard::redact_secrets_in_text(&truncate_str(reply.body.trim(), 140))
                });
                LlmTestResult {
                    ok: false,
                    http_status: reply.status,
                    latency_ms: reply.latency_ms,
                    resolved_url: display_url,
                    model_id: chosen_model,
                    reply_preview: String::new(),
                    diagnostic_hint: diagnostic_hint_for(reply.status, None, provider),
                    error: Some(format!("HTTP {}: {err_msg}", reply.status)),
                }
            }
        }
        Err(e) => {
            let safe_e = crate::guard::redact_secrets_in_text(&e);
            LlmTestResult {
                ok: false,
                http_status: 0,
                latency_ms: 0,
                resolved_url: display_url,
                model_id: chosen_model,
                reply_preview: String::new(),
                diagnostic_hint: diagnostic_hint_for(0, Some(&safe_e), provider),
                error: Some(safe_e),
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmFetchModelsResult {
    pub ok: bool,
    pub endpoint: String,
    pub latency_ms: u64,
    pub models: Vec<LlmModelItem>,
    pub message: String,
}

pub fn fetch_provider_models(provider: &LlmProviderConfig) -> LlmFetchModelsResult {
    let endpoint = resolve_models_endpoint(provider);
    let display_endpoint = redact_display_url(&endpoint);
    if endpoint.is_empty() {
        return LlmFetchModelsResult {
            ok: false,
            endpoint: display_endpoint,
            latency_ms: 0,
            models: Vec::new(),
            message: "请先填写接口地址。".into(),
        };
    }

    let api_key = match resolve_api_key(&provider.api_key) {
        Ok(k) => k,
        Err(e) => {
            return LlmFetchModelsResult {
                ok: false,
                endpoint: display_endpoint,
                latency_ms: 0,
                models: Vec::new(),
                message: e,
            };
        }
    };

    let headers = build_auth_headers(provider, &api_key);
    let reply = match curl_request("GET", &endpoint, &headers, None, provider.use_proxy, 6, 15) {
        Ok(r) => r,
        Err(e) => {
            let safe_e = crate::guard::redact_secrets_in_text(&e);
            let hint = diagnostic_hint_for(0, Some(&safe_e), provider);
            return LlmFetchModelsResult {
                ok: false,
                endpoint: display_endpoint,
                latency_ms: 0,
                models: Vec::new(),
                message: format!("拉取模型列表失败：{safe_e}。{hint}"),
            };
        }
    };

    if !(200..300).contains(&reply.status) {
        let hint = diagnostic_hint_for(reply.status, None, provider);
        return LlmFetchModelsResult {
            ok: false,
            endpoint: display_endpoint,
            latency_ms: reply.latency_ms,
            models: Vec::new(),
            message: format!(
                "接口返回 HTTP {} · 部分中转站未开放 /models，可直接手动添加模型 ID。{}",
                reply.status, hint
            ),
        };
    }

    let parsed = parse_models_response(&reply.body);
    if parsed.is_empty() {
        return LlmFetchModelsResult {
            ok: false,
            endpoint: display_endpoint,
            latency_ms: reply.latency_ms,
            models: Vec::new(),
            message: "接口未返回模型数组，请尝试手动添加模型 ID。".into(),
        };
    }

    let mut items: Vec<LlmModelItem> = parsed.into_iter().map(|id| make_model_item(&id)).collect();
    // Preserve enabled state for existing models; if fetching many models (>12), keep first 6 + existing enabled
    let existing_enabled: HashSet<&str> = provider
        .models
        .iter()
        .filter(|m| m.enabled)
        .map(|m| m.id.as_str())
        .collect();
    let total = items.len();
    for (idx, m) in items.iter_mut().enumerate() {
        if !existing_enabled.is_empty() {
            m.enabled = existing_enabled.contains(m.id.as_str());
        } else if total > 12 {
            m.enabled = idx < 6;
        }
    }

    LlmFetchModelsResult {
        ok: true,
        endpoint: display_endpoint,
        latency_ms: reply.latency_ms,
        models: items,
        message: format!("已同步 {} 个模型 · {} ms", total, reply.latency_ms),
    }
}

pub(crate) fn parse_models_response(body: &str) -> Vec<String> {
    let v: Value = match serde_json::from_str(body) {
        Ok(x) => x,
        Err(_) => return Vec::new(),
    };
    let mut ids = Vec::new();
    let mut seen = HashSet::new();
    let mut push_id = |raw: &str| {
        let cleaned = raw.trim().trim_start_matches("models/");
        if !cleaned.is_empty() && seen.insert(cleaned.to_string()) {
            ids.push(cleaned.to_string());
        }
    };

    // OpenAI / Anthropic / LM Studio: { data: [{ id: "..." }] }
    if let Some(arr) = v.get("data").and_then(|x| x.as_array()) {
        for item in arr {
            if let Some(id) = item.get("id").and_then(|x| x.as_str()) {
                push_id(id);
            }
        }
    }
    // Ollama /api/tags & Gemini /v1beta/models: { models: [{ name: "..." }] }
    if let Some(arr) = v.get("models").and_then(|x| x.as_array()) {
        for item in arr {
            if let Some(name) = item
                .get("name")
                .or_else(|| item.get("id"))
                .and_then(|x| x.as_str())
            {
                push_id(name);
            }
        }
    }
    // Plain array fallback
    if let Some(arr) = v.as_array() {
        for item in arr {
            if let Some(s) = item.as_str() {
                push_id(s);
            } else if let Some(s) = item.get("id").and_then(|x| x.as_str()) {
                push_id(s);
            }
        }
    }
    ids.sort();
    ids
}
