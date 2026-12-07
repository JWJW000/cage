mod chat;
pub(crate) mod http;
mod import;
mod importers;

#[cfg(test)]
mod tests;

pub use chat::{
    chat_complete_for_role, fetch_provider_models, test_provider_model, LlmCompletion,
    LlmFetchModelsResult, LlmTestResult,
};
pub use import::{
    discover_local_sources, import_local_sources, LocalImportCandidate, LocalImportPick,
    LocalImportResult, LocalImportSource,
};

use crate::config::{LlmModelItem, LlmProviderConfig};
use serde::{Deserialize, Serialize};


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmPresetDef {
    pub id: String,
    pub name: String,
    /// "domestic" | "global" | "local" | "relay"
    pub group: String,
    pub protocol: String,
    pub base_url: String,
    pub default_models: Vec<String>,
    pub key_optional: bool,
    pub recommended_proxy: bool,
    pub website: String,
    pub note: String,
    pub env_var: Option<String>,
}

pub fn builtin_presets() -> Vec<LlmPresetDef> {
    vec![
        LlmPresetDef {
            id: "deepseek".into(),
            name: "DeepSeek".into(),
            group: "domestic".into(),
            protocol: "openai_chat".into(),
            base_url: "https://api.deepseek.com/v1".into(),
            default_models: vec!["deepseek-chat".into(), "deepseek-reasoner".into()],
            key_optional: false,
            recommended_proxy: false,
            website: "https://platform.deepseek.com".into(),
            note: "国内直连 · 性价比极高，支持推理与常规双模型".into(),
            env_var: Some("DEEPSEEK_API_KEY".into()),
        },
        LlmPresetDef {
            id: "zhipu".into(),
            name: "智谱 GLM".into(),
            group: "domestic".into(),
            protocol: "openai_chat".into(),
            base_url: "https://open.bigmodel.cn/api/paas/v4".into(),
            default_models: vec!["glm-4.5-air".into(), "glm-4.5".into(), "glm-4.5-flash".into()],
            key_optional: false,
            recommended_proxy: false,
            website: "https://bigmodel.cn".into(),
            note: "国内直连 · 支持 Coding Plan 与免费 Flash 模型".into(),
            env_var: Some("ZHIPU_API_KEY".into()),
        },
        LlmPresetDef {
            id: "qwen".into(),
            name: "通义千问".into(),
            group: "domestic".into(),
            protocol: "openai_chat".into(),
            base_url: "https://dashscope.aliyuncs.com/compatible-mode/v1".into(),
            default_models: vec!["qwen-plus".into(), "qwen-max".into(), "qwen-turbo".into()],
            key_optional: false,
            recommended_proxy: false,
            website: "https://bailian.console.aliyun.com".into(),
            note: "阿里云百炼 OpenAI 兼容接口，国内直连".into(),
            env_var: Some("DASHSCOPE_API_KEY".into()),
        },
        LlmPresetDef {
            id: "moonshot".into(),
            name: "Kimi".into(),
            group: "domestic".into(),
            protocol: "openai_chat".into(),
            base_url: "https://api.moonshot.cn/v1".into(),
            default_models: vec!["kimi-k2-0905-preview".into(), "moonshot-v1-128k".into()],
            key_optional: false,
            recommended_proxy: false,
            website: "https://platform.moonshot.cn".into(),
            note: "国内直连 · 超长上下文文档总结表现优秀".into(),
            env_var: Some("MOONSHOT_API_KEY".into()),
        },
        LlmPresetDef {
            id: "siliconflow".into(),
            name: "硅基流动".into(),
            group: "domestic".into(),
            protocol: "openai_chat".into(),
            base_url: "https://api.siliconflow.cn/v1".into(),
            default_models: vec![
                "deepseek-ai/DeepSeek-V3".into(),
                "Qwen/Qwen2.5-72B-Instruct".into(),
            ],
            key_optional: false,
            recommended_proxy: false,
            website: "https://cloud.siliconflow.cn".into(),
            note: "国内聚合推理平台，涵盖 DeepSeek / Qwen / GLM".into(),
            env_var: Some("SILICONFLOW_API_KEY".into()),
        },
        LlmPresetDef {
            id: "volcengine".into(),
            name: "火山方舟".into(),
            group: "domestic".into(),
            protocol: "openai_chat".into(),
            base_url: "https://ark.cn-beijing.volces.com/api/v3".into(),
            default_models: vec!["doubao-1-5-pro-32k-250115".into(), "deepseek-v3-250324".into()],
            key_optional: false,
            recommended_proxy: false,
            website: "https://console.volcengine.com/ark".into(),
            note: "国内直连 · 支持豆包与 Coding Plan 接入点".into(),
            env_var: Some("ARK_API_KEY".into()),
        },
        LlmPresetDef {
            id: "anthropic".into(),
            name: "Anthropic".into(),
            group: "global".into(),
            protocol: "anthropic".into(),
            base_url: "https://api.anthropic.com".into(),
            default_models: vec![
                "claude-sonnet-4-5".into(),
                "claude-haiku-4-5".into(),
                "claude-opus-4-1".into(),
            ],
            key_optional: false,
            recommended_proxy: true,
            website: "https://console.anthropic.com".into(),
            note: "原生 Messages 协议 · 代码语义审计准确率最高".into(),
            env_var: Some("ANTHROPIC_API_KEY".into()),
        },
        LlmPresetDef {
            id: "openai".into(),
            name: "OpenAI".into(),
            group: "global".into(),
            protocol: "openai_chat".into(),
            base_url: "https://api.openai.com/v1".into(),
            default_models: vec!["gpt-4.1-mini".into(), "gpt-4.1".into(), "o4-mini".into()],
            key_optional: false,
            recommended_proxy: true,
            website: "https://platform.openai.com".into(),
            note: "支持 Chat Completions 与 Responses 双协议".into(),
            env_var: Some("OPENAI_API_KEY".into()),
        },
        LlmPresetDef {
            id: "gemini".into(),
            name: "Google Gemini".into(),
            group: "global".into(),
            protocol: "gemini".into(),
            base_url: "https://generativelanguage.googleapis.com/v1beta".into(),
            default_models: vec!["gemini-2.5-flash".into(), "gemini-2.5-pro".into()],
            key_optional: false,
            recommended_proxy: true,
            website: "https://aistudio.google.com".into(),
            note: "原生 Gemini 协议 · 1M 超大上下文窗口".into(),
            env_var: Some("GEMINI_API_KEY".into()),
        },
        LlmPresetDef {
            id: "openrouter".into(),
            name: "OpenRouter".into(),
            group: "relay".into(),
            protocol: "openai_chat".into(),
            base_url: "https://openrouter.ai/api/v1".into(),
            default_models: vec![
                "anthropic/claude-sonnet-4".into(),
                "deepseek/deepseek-chat-v3-0324".into(),
                "google/gemini-2.5-flash".into(),
            ],
            key_optional: false,
            recommended_proxy: false,
            website: "https://openrouter.ai".into(),
            note: "一站式聚合全球模型，支持动态拉取完整列表".into(),
            env_var: Some("OPENROUTER_API_KEY".into()),
        },
        LlmPresetDef {
            id: "xai".into(),
            name: "xAI".into(),
            group: "global".into(),
            protocol: "openai_chat".into(),
            base_url: "https://api.x.ai/v1".into(),
            default_models: vec!["grok-3-mini".into(), "grok-3".into()],
            key_optional: false,
            recommended_proxy: true,
            website: "https://console.x.ai".into(),
            note: "OpenAI 兼容接口".into(),
            env_var: Some("XAI_API_KEY".into()),
        },
        LlmPresetDef {
            id: "ollama".into(),
            name: "Ollama 本地".into(),
            group: "local".into(),
            protocol: "openai_chat".into(),
            base_url: "http://127.0.0.1:11434/v1".into(),
            default_models: vec!["qwen2.5:14b".into(), "deepseek-r1:14b".into()],
            key_optional: true,
            recommended_proxy: false,
            website: "https://ollama.com".into(),
            note: "100% 离线零费用 · 自动探测本机已拉取模型".into(),
            env_var: None,
        },
        LlmPresetDef {
            id: "lmstudio".into(),
            name: "LM Studio 本地".into(),
            group: "local".into(),
            protocol: "openai_chat".into(),
            base_url: "http://127.0.0.1:1234/v1".into(),
            default_models: vec![],
            key_optional: true,
            recommended_proxy: false,
            website: "https://lmstudio.ai".into(),
            note: "Apple Silicon MLX / GGUF 本地推理服务端".into(),
            env_var: None,
        },
        LlmPresetDef {
            id: "custom".into(),
            name: "自定义中转".into(),
            group: "relay".into(),
            protocol: "openai_chat".into(),
            base_url: "https://api.example.com/v1".into(),
            default_models: vec![],
            key_optional: false,
            recommended_proxy: false,
            website: String::new(),
            note: "兼容 New-API / One-API / LiteLLM / 企业私有网关".into(),
            env_var: None,
        },
    ]
}

pub(super) fn find_preset(id: &str) -> Option<LlmPresetDef> {
    builtin_presets().into_iter().find(|p| p.id == id)
}

pub fn make_model_item(id: &str) -> LlmModelItem {
    let clean = id.trim();
    let lc = clean.to_ascii_lowercase();
    let mut tags = Vec::new();

    if lc.contains("reasoner")
        || lc.contains("-r1")
        || lc.contains(":r1")
        || lc.starts_with("o1")
        || lc.starts_with("o3")
        || lc.starts_with("o4")
        || lc.contains("/o1")
        || lc.contains("/o3")
        || lc.contains("/o4")
        || lc.contains("thinking")
        || lc.contains("qwq")
    {
        tags.push("reasoning".into());
    }
    if lc.contains("flash")
        || lc.contains("mini")
        || lc.contains("haiku")
        || lc.contains("air")
        || lc.contains("turbo")
        || lc.contains("lite")
        || lc.contains("nano")
    {
        tags.push("fast".into());
    }
    if lc.contains("vision")
        || lc.contains("-vl")
        || lc.contains("gpt-4o")
        || lc.contains("gpt-4.1")
        || lc.contains("gpt-5")
        || lc.contains("claude-3.5")
        || lc.contains("claude-3.7")
        || lc.contains("claude-4")
        || lc.contains("claude-sonnet-4")
        || lc.contains("claude-opus-4")
        || lc.contains("gemini-2")
        || lc.contains("gemini-1.5")
    {
        tags.push("vision".into());
    }
    if lc.contains(":free") || lc.ends_with("-free") || lc.contains("glm-4.5-flash") {
        tags.push("free".into());
    }
    if lc.contains(':') && !lc.contains(":free") && !lc.starts_with("ft:") {
        tags.push("local".into());
    }

    let context_k = if lc.contains("gemini-2") || lc.contains("gemini-1.5") || lc.contains("gpt-4.1") {
        Some(1000)
    } else if lc.contains("claude") || lc.contains("kimi-k2") || lc.contains("grok-3") {
        Some(200)
    } else if lc.contains("deepseek")
        || lc.contains("gpt-4o")
        || lc.contains("gpt-5")
        || lc.contains("glm-4.5")
        || lc.contains("glm-5")
        || lc.contains("qwen")
        || lc.contains("128k")
    {
        Some(128)
    } else if lc.contains("32k") {
        Some(32)
    } else {
        None
    };

    LlmModelItem {
        id: clean.to_string(),
        display_name: clean.to_string(),
        enabled: true,
        tags,
        context_k,
        last_latency_ms: None,
    }
}

fn has_version_segment(base: &str) -> bool {
    let trimmed = base.trim_end_matches('/');
    let last = trimmed.rsplit('/').next().unwrap_or("");
    if last.starts_with('v')
        && last.len() >= 2
        && last.as_bytes()[1].is_ascii_digit()
    {
        return true;
    }
    trimmed.ends_with("/v1beta/openai") || trimmed.ends_with("/api/v3")
}

fn split_url_path_and_query(raw: &str) -> (&str, Option<&str>) {
    match raw.split_once('?') {
        Some((p, q)) => (p.trim_end_matches('/'), Some(q)),
        None => (raw.trim_end_matches('/'), None),
    }
}

fn attach_optional_query(path: String, query: Option<&str>) -> String {
    match query {
        Some(q) if !q.is_empty() => format!("{path}?{q}"),
        _ => path,
    }
}

pub fn resolve_chat_endpoint(provider: &LlmProviderConfig, model_id: &str) -> String {
    let model = model_id.trim();
    let ov = provider.endpoint_override.trim();
    if !ov.is_empty() {
        return ov.replace("{model}", model);
    }
    let raw = provider.base_url.trim();
    if let Some(exact) = raw.strip_suffix('#') {
        return exact.trim().replace("{model}", model);
    }
    let (base, query_opt) = split_url_path_and_query(raw);
    if base.is_empty() {
        return String::new();
    }

    let resolved = match provider.protocol.as_str() {
        "anthropic" => {
            if base.ends_with("/messages") {
                base.to_string()
            } else if base.ends_with("/v1") {
                format!("{base}/messages")
            } else {
                format!("{base}/v1/messages")
            }
        }
        "openai_responses" => {
            if base.ends_with("/responses") {
                base.to_string()
            } else if has_version_segment(base) {
                format!("{base}/responses")
            } else {
                format!("{base}/v1/responses")
            }
        }
        "gemini" => {
            let m = if model.is_empty() { "{model}" } else { model };
            if base.ends_with(":generateContent") {
                base.to_string()
            } else if base.ends_with("/v1beta") || base.ends_with("/v1") {
                format!("{base}/models/{m}:generateContent")
            } else {
                format!("{base}/v1beta/models/{m}:generateContent")
            }
        }
        _ => {
            if base.ends_with("/chat/completions") {
                base.to_string()
            } else if has_version_segment(base) {
                format!("{base}/chat/completions")
            } else {
                format!("{base}/v1/chat/completions")
            }
        }
    };
    let resolved = if !model.is_empty() && resolved.contains("{model}") {
        resolved.replace("{model}", model)
    } else {
        resolved
    };
    attach_optional_query(resolved, query_opt)
}

pub fn resolve_models_endpoint(provider: &LlmProviderConfig) -> String {
    let raw = provider.base_url.trim().trim_end_matches('#');
    let (base, query_opt) = split_url_path_and_query(raw);
    if base.is_empty() {
        return String::new();
    }
    let is_ollama_port = is_local_endpoint(base)
        && canonical_url_origin(base).is_some_and(|(_, _, port)| port == 11434);
    if provider.preset == "ollama" || is_ollama_port {
        let origin = base
            .strip_suffix("/v1")
            .unwrap_or(base)
            .trim_end_matches('/');
        return attach_optional_query(format!("{origin}/api/tags"), query_opt);
    }
    let resolved = match provider.protocol.as_str() {
        "gemini" => {
            if base.ends_with("/v1beta") || base.ends_with("/v1") {
                format!("{base}/models")
            } else {
                format!("{base}/v1beta/models")
            }
        }
        "anthropic" => {
            let b = base.strip_suffix("/messages").unwrap_or(base).trim_end_matches('/');
            if b.ends_with("/v1") {
                format!("{b}/models")
            } else {
                format!("{b}/v1/models")
            }
        }
        _ => {
            let b = base
                .strip_suffix("/chat/completions")
                .or_else(|| base.strip_suffix("/responses"))
                .unwrap_or(base)
                .trim_end_matches('/');
            if has_version_segment(b) {
                format!("{b}/models")
            } else {
                format!("{b}/v1/models")
            }
        }
    };
    attach_optional_query(resolved, query_opt)
}

pub fn is_allowed_llm_api_key_env_var(name: &str) -> bool {
    const ALLOWED: &[&str] = &[
        "AI_GATEWAY_API_KEY",
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_AUTH_TOKEN",
        "ARK_API_KEY",
        "AZURE_OPENAI_API_KEY",
        "BAICHUAN_API_KEY",
        "BAILIAN_API_KEY",
        "BEDROCK_API_KEY",
        "CAGE_LLM_API_KEY",
        "CEREBRAS_API_KEY",
        "COHERE_API_KEY",
        "DASHSCOPE_API_KEY",
        "DEEPINFRA_API_KEY",
        "DEEPSEEK_API_KEY",
        "FIREWORKS_API_KEY",
        "GEMINI_API_KEY",
        "GLM_API_KEY",
        "GOOGLE_API_KEY",
        "GROQ_API_KEY",
        "HUNYUAN_API_KEY",
        "HYPERBOLIC_API_KEY",
        "KIMI_API_KEY",
        "LMSTUDIO_API_KEY",
        "MINIMAX_API_KEY",
        "MISTRAL_API_KEY",
        "MOONSHOT_API_KEY",
        "NOVITA_API_KEY",
        "NVIDIA_API_KEY",
        "OLLAMA_API_KEY",
        "OPENAI_API_KEY",
        "OPENROUTER_API_KEY",
        "PERPLEXITY_API_KEY",
        "QWEN_API_KEY",
        "SAMBANOVA_API_KEY",
        "SILICONFLOW_API_KEY",
        "STEPFUN_API_KEY",
        "TOGETHER_API_KEY",
        "VERTEX_API_KEY",
        "VOLCENGINE_API_KEY",
        "XAI_API_KEY",
        "YI_API_KEY",
        "ZHIPU_API_KEY",
    ];
    ALLOWED.contains(&name)
}

fn is_valid_env_var_identifier(var: &str) -> bool {
    let bytes = var.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

fn is_safe_env_var_echo_name(var: &str) -> bool {
    let bytes = var.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return false;
    }
    (bytes[0].is_ascii_uppercase() || bytes[0] == b'_')
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
}

pub fn validate_api_key_env_reference(raw: &str) -> std::result::Result<Option<String>, String> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('$') {
        return Ok(None);
    }
    let var = if let Some(inner) = trimmed.strip_prefix("${") {
        inner
            .strip_suffix('}')
            .map(str::trim)
            .ok_or_else(|| "无效的环境变量引用".to_string())?
    } else {
        let rest = trimmed.trim_start_matches('$').trim();
        if rest.contains('{') || rest.contains('}') {
            return Err("无效的环境变量引用".into());
        }
        rest
    };
    if !is_valid_env_var_identifier(var) {
        return Err("无效的环境变量引用".into());
    }
    if !is_allowed_llm_api_key_env_var(var) {
        if is_safe_env_var_echo_name(var) {
            return Err(format!("不允许引用非模型服务商环境变量 ${var}"));
        }
        return Err("无效的环境变量引用".into());
    }
    Ok(Some(var.to_string()))
}

pub fn resolve_api_key(raw: &str) -> std::result::Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if let Some(var) = validate_api_key_env_reference(trimmed)? {
        match std::env::var(&var) {
            Ok(val) if !val.trim().is_empty() => Ok(val.trim().to_string()),
            _ => Err(format!("环境变量 ${var} 未设置或为空")),
        }
    } else {
        Ok(trimmed.to_string())
    }
}

pub fn mask_secret_literal(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() {
        return "无密钥".into();
    }
    let chars: Vec<char> = t.chars().collect();
    if chars.len() <= 8 {
        return "••••".into();
    }
    let prefix: String = chars.iter().take(4).collect();
    let suffix: String = chars
        .iter()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("{prefix}••••{suffix}")
}

pub fn mask_api_key(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() {
        return "无密钥".into();
    }
    if t.starts_with('$') && validate_api_key_env_reference(t).ok().flatten().is_some() {
        return t.to_string();
    }
    mask_secret_literal(t)
}

fn parse_c_ipv4_part(part: &str) -> Option<u32> {
    if part.is_empty() {
        return None;
    }
    if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
        if hex.is_empty() {
            return None;
        }
        return u32::from_str_radix(hex, 16).ok();
    }
    if part.len() > 1 && part.starts_with('0') {
        return u32::from_str_radix(part, 8).ok();
    }
    part.parse::<u32>().ok()
}

fn parse_inet_aton_ipv4(host: &str) -> Option<std::net::Ipv4Addr> {
    let parts: Vec<&str> = host.split('.').collect();
    if !(1..=4).contains(&parts.len()) {
        return None;
    }
    let vals: Option<Vec<u32>> = parts.iter().map(|p| parse_c_ipv4_part(p)).collect();
    let v = vals?;
    match v.as_slice() {
        [a] => Some(std::net::Ipv4Addr::from(*a)),
        [a, b] if *a <= 0xff && *b <= 0x00ff_ffff => Some(std::net::Ipv4Addr::from((*a << 24) | *b)),
        [a, b, c] if *a <= 0xff && *b <= 0xff && *c <= 0xffff => {
            Some(std::net::Ipv4Addr::from((*a << 24) | (*b << 16) | *c))
        }
        [a, b, c, d] if *a <= 0xff && *b <= 0xff && *c <= 0xff && *d <= 0xff => {
            Some(std::net::Ipv4Addr::new(*a as u8, *b as u8, *c as u8, *d as u8))
        }
        _ => None,
    }
}

pub fn is_local_endpoint(url: &str) -> bool {
    let raw = host_of(url);
    let trimmed = raw
        .trim_end_matches('.')
        .trim_start_matches('[')
        .trim_end_matches(']');
    if trimmed == "localhost"
        || trimmed.ends_with(".localhost")
        || trimmed == "0.0.0.0"
    {
        return true;
    }
    if let Some(v4) = parse_inet_aton_ipv4(trimmed) {
        return v4.is_loopback() || v4.is_unspecified();
    }
    let ip_part = trimmed.split('%').next().unwrap_or(trimmed);
    if let Ok(ip) = ip_part.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified(),
            std::net::IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6
                        .to_ipv4_mapped()
                        .is_some_and(|v4| v4.is_loopback() || v4.is_unspecified())
            }
        };
    }
    false
}

fn is_sensitive_query_key(key: &str) -> bool {
    let k = key.trim().to_ascii_lowercase();
    matches!(
        k.as_str(),
        "key"
            | "api_key"
            | "apikey"
            | "api-key"
            | "token"
            | "access_token"
            | "access-token"
            | "auth"
            | "auth_token"
            | "secret"
            | "client_secret"
            | "password"
            | "passwd"
            | "pwd"
            | "sig"
            | "signature"
    )
}

/// Redact `userinfo@` credentials, sensitive query parameters (`key`, `api_key`, `token`, etc.),
/// and embedded secret tokens from a URL while preserving non-sensitive query params and `#` suffix.
pub fn redact_url_credentials(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let (without_frag, frag_part) = match trimmed.split_once('#') {
        Some((before, frag)) => (before, Some(frag)),
        None => (trimmed, None),
    };
    let (before_query, query_part) = match without_frag.split_once('?') {
        Some((before, q)) => (before, Some(q)),
        None => (without_frag, None),
    };

    let masked_base = if let Some((scheme, rest)) = before_query.split_once("://") {
        let auth_end = rest.find('/').unwrap_or(rest.len());
        let authority = &rest[..auth_end];
        let path = &rest[auth_end..];
        let clean_auth = if let Some((_, host_port)) = authority.rsplit_once('@') {
            format!("[REDACTED]@{host_port}")
        } else {
            authority.to_string()
        };
        format!("{scheme}://{clean_auth}{path}")
    } else {
        before_query.to_string()
    };

    let mut out = masked_base;
    if let Some(q) = query_part {
        let masked_params: Vec<String> = q
            .split('&')
            .map(|pair| {
                if let Some((k, v)) = pair.split_once('=') {
                    if is_sensitive_query_key(k) && !v.is_empty() {
                        format!("{k}=[REDACTED]")
                    } else {
                        pair.to_string()
                    }
                } else {
                    pair.to_string()
                }
            })
            .collect();
        out.push('?');
        out.push_str(&masked_params.join("&"));
    }
    if let Some(frag) = frag_part {
        out.push('#');
        if !frag.is_empty() {
            out.push_str(frag);
        }
    }
    crate::guard::redact_secrets_in_text(&out)
}

pub(crate) fn redact_display_url(raw: &str) -> String {
    let no_frag = raw.split('#').next().unwrap_or(raw);
    let no_query = no_frag.split('?').next().unwrap_or(no_frag);
    redact_url_credentials(no_query)
}

/// Extract canonical `(scheme, host, port)` origin from an HTTP/HTTPS URL.
pub(crate) fn canonical_url_origin(raw: &str) -> Option<(String, String, u16)> {
    let s = raw.trim().trim_end_matches('#');
    let (scheme_raw, rest) = s.split_once("://")?;
    let scheme = scheme_raw.trim().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority)
        .trim();
    if host_port.is_empty() {
        return None;
    }
    let default_port = if scheme == "https" { 443 } else { 80 };
    let (host, port) = if let Some(after_bracket) = host_port.strip_prefix('[') {
        let (v6, tail) = after_bracket.split_once(']')?;
        let host = v6.trim().to_ascii_lowercase();
        if host.is_empty() {
            return None;
        }
        let port = if tail.is_empty() {
            default_port
        } else {
            let p_str = tail.strip_prefix(':')?;
            p_str.parse::<u16>().ok()?
        };
        (host, port)
    } else if let Some((h, p_str)) = host_port.rsplit_once(':') {
        let host = h.trim().to_ascii_lowercase();
        if host.is_empty() || host.contains(':') {
            return None;
        }
        let port = p_str.parse::<u16>().ok()?;
        (host, port)
    } else {
        (host_port.to_ascii_lowercase(), default_port)
    };
    if host.is_empty() {
        return None;
    }
    Some((scheme, host, port))
}

pub(crate) fn same_url_origin_or_both_empty(a: &str, b: &str) -> bool {
    let ta = a.trim().trim_end_matches('#');
    let tb = b.trim().trim_end_matches('#');
    if ta.is_empty() && tb.is_empty() {
        return true;
    }
    if ta.is_empty() || tb.is_empty() {
        return false;
    }
    match (canonical_url_origin(ta), canonical_url_origin(tb)) {
        (Some(oa), Some(ob)) => oa == ob,
        _ => ta == tb,
    }
}

pub(super) fn validate_model_id_for_url(provider: &LlmProviderConfig, model_id: &str) -> std::result::Result<(), String> {
    let interpolates_url = provider.endpoint_override.contains("{model}")
        || provider.base_url.contains("{model}")
        || provider.protocol == "gemini";
    if !interpolates_url {
        return Ok(());
    }
    let trimmed = model_id.trim();
    if trimmed.is_empty()
        || trimmed.contains("..")
        || trimmed.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(c, '/' | '\\' | '?' | '#' | '{' | '}' | '[' | ']' | '%' | '"' | '\'')
        })
    {
        return Err("模型 ID 包含不允许用于 URL 路径的特殊字符".into());
    }
    Ok(())
}

pub(crate) fn host_of(raw: &str) -> String {
    let s = raw.trim().trim_end_matches('#');
    let without_scheme = s
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(s);
    let authority = without_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    if let Some(after_bracket) = host_port.strip_prefix('[') {
        if let Some((v6, _)) = after_bracket.split_once(']') {
            return v6.to_ascii_lowercase();
        }
    }
    host_port
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}


pub(super) fn truncate_str(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        t.push('…');
        t
    }
}

