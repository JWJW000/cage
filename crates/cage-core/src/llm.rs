use crate::config::{
    load_config, save_config, CageConfig, LlmHeader, LlmHubConfig, LlmModelItem, LlmModelRef,
    LlmProviderConfig,
};
use crate::{CageError, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

// ---------------------------------------------------------------------------
// Built-in Provider Presets (Domestic Direct / Global Official / Local / Relay)
// ---------------------------------------------------------------------------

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

fn find_preset(id: &str) -> Option<LlmPresetDef> {
    builtin_presets().into_iter().find(|p| p.id == id)
}

// ---------------------------------------------------------------------------
// Model Metadata & Capability Tag Inference
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// Endpoint Resolution (Shared between Live Execution & Frontend Preview)
// ---------------------------------------------------------------------------

fn has_version_segment(base: &str) -> bool {
    let trimmed = base.trim_end_matches('/');
    let last = trimmed.rsplit('/').next().unwrap_or("");
    // Matches /v1, /v2, /v3, /v4, /v1beta, /openai, /compatible-mode/v1, /api/paas/v4
    if last.starts_with('v')
        && last.len() >= 2
        && last.as_bytes()[1].is_ascii_digit()
    {
        return true;
    }
    trimmed.ends_with("/v1beta/openai") || trimmed.ends_with("/api/v3")
}

pub fn resolve_chat_endpoint(provider: &LlmProviderConfig, model_id: &str) -> String {
    let ov = provider.endpoint_override.trim();
    if !ov.is_empty() {
        return ov.replace("{model}", model_id);
    }
    let raw = provider.base_url.trim();
    if let Some(exact) = raw.strip_suffix('#') {
        return exact.trim().replace("{model}", model_id);
    }
    let base = raw.trim_end_matches('/');
    if base.is_empty() {
        return String::new();
    }

    match provider.protocol.as_str() {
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
            let m = if model_id.is_empty() { "{model}" } else { model_id };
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
    }
}

pub fn resolve_models_endpoint(provider: &LlmProviderConfig) -> String {
    let raw = provider.base_url.trim().trim_end_matches('#');
    let base = raw.trim_end_matches('/');
    if base.is_empty() {
        return String::new();
    }
    if provider.preset == "ollama" || base.contains("11434") {
        // Native Ollama tag list gives every pulled local model reliably
        let origin = base
            .strip_suffix("/v1")
            .unwrap_or(base)
            .trim_end_matches('/');
        return format!("{origin}/api/tags");
    }
    match provider.protocol.as_str() {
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
    }
}

pub fn resolve_api_key(raw: &str) -> std::result::Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if let Some(var_name) = trimmed.strip_prefix('$') {
        let var = var_name
            .trim_start_matches('{')
            .trim_end_matches('}')
            .trim();
        if var.is_empty() {
            return Err("无效的环境变量引用".into());
        }
        match std::env::var(var) {
            Ok(val) if !val.trim().is_empty() => Ok(val.trim().to_string()),
            _ => Err(format!("环境变量 ${var} 未设置或为空")),
        }
    } else {
        Ok(trimmed.to_string())
    }
}

pub fn mask_api_key(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() {
        return "无密钥".into();
    }
    if t.starts_with('$') {
        return t.to_string();
    }
    let chars: Vec<char> = t.chars().collect();
    if chars.len() <= 8 {
        return "••••".into();
    }
    let prefix: String = chars.iter().take(4).collect();
    let suffix: String = chars.iter().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect();
    format!("{prefix}••••{suffix}")
}

fn is_ipv4_loopback(host: &str) -> bool {
    let mut parts = host.split('.');
    let Some(first) = parts.next() else {
        return false;
    };
    if first != "127" {
        return false;
    }
    let mut count = 1usize;
    for part in parts {
        if part.is_empty() || part.parse::<u8>().is_err() {
            return false;
        }
        count += 1;
    }
    count == 4
}

pub fn is_local_endpoint(url: &str) -> bool {
    let h = host_of(url);
    h == "localhost" || h == "::1" || h == "0.0.0.0" || is_ipv4_loopback(&h)
}

fn redact_display_url(raw: &str) -> String {
    let no_frag = raw.split('#').next().unwrap_or(raw);
    let no_query = no_frag.split('?').next().unwrap_or(no_frag);
    crate::guard::redact_secrets_in_text(no_query)
}

fn validate_model_id_for_url(provider: &LlmProviderConfig, model_id: &str) -> std::result::Result<(), String> {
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

// ---------------------------------------------------------------------------
// Low-Level Secure Direct-First HTTP Runner (Headers via curl `-K -` stdin)
// ---------------------------------------------------------------------------

const MAX_LLM_STDOUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_LLM_STDERR_BYTES: usize = 64 * 1024;
static LLM_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempPayloadGuard(PathBuf);

impl Drop for TempPayloadGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn write_private_temp_payload(bytes: &[u8]) -> std::result::Result<TempPayloadGuard, String> {
    let pid = std::process::id();
    let nanos = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    for _ in 0..8 {
        let seq = LLM_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("cage_llm_{pid}_{nanos}_{seq}.json"));
        let mut opts = fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        match opts.open(&p) {
            Ok(mut f) => {
                let guard = TempPayloadGuard(p);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    f.set_permissions(fs::Permissions::from_mode(0o600))
                        .map_err(|e| format!("设置临时请求权限失败: {e}"))?;
                }
                f.write_all(bytes)
                    .map_err(|e| format!("写入临时请求失败: {e}"))?;
                return Ok(guard);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("创建临时请求失败: {e}")),
        }
    }
    Err("创建唯一临时请求文件失败".into())
}

struct HttpReply {
    status: u16,
    body: String,
    latency_ms: u64,
}

fn sanitize_header_value(s: &str) -> String {
    s.chars()
        .filter(|&c| !c.is_control() && !matches!(c, '\r' | '\n' | '\0' | '"' | '\\'))
        .collect()
}

fn sanitize_http_url(raw: &str) -> std::result::Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("请求 URL 不能为空".into());
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '"' | '\'' | '\\'))
    {
        return Err("请求 URL 包含非法控制字符、空白或引号".into());
    }
    let (scheme, rest) = if trimmed
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        ("https", &trimmed[8..])
    } else if trimmed
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
    {
        ("http", &trimmed[7..])
    } else {
        return Err("仅允许 http:// 或 https:// 协议".into());
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if rest.is_empty()
        || rest.starts_with('/')
        || rest.starts_with('?')
        || rest.starts_with('#')
        || authority.is_empty()
    {
        return Err("请求 URL 缺少合法主机名".into());
    }
    if authority.contains('@') {
        return Err("请求 URL 不允许在主机名中内嵌账号密码".into());
    }
    Ok(format!("{scheme}://{rest}"))
}

fn clear_proxy_env(cmd: &mut Command) {
    for var in [
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
    ] {
        cmd.env_remove(var);
    }
}

fn read_stream_bounded<R: Read>(mut reader: R, cap: usize) -> (Vec<u8>, bool) {
    let mut buf = Vec::new();
    let _ = reader.by_ref().take((cap + 1) as u64).read_to_end(&mut buf);
    let exceeded = buf.len() > cap;
    if exceeded {
        buf.truncate(cap);
    }
    (buf, exceeded)
}

fn curl_request(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body_json: Option<&Value>,
    use_proxy: bool,
    connect_timeout_secs: u32,
    max_time_secs: u32,
) -> std::result::Result<HttpReply, String> {
    let safe_url = sanitize_http_url(url)?;
    let effective_use_proxy = use_proxy && !is_local_endpoint(&safe_url);
    let start = Instant::now();
    let mut _tmp_payload: Option<TempPayloadGuard> = None;

    let mut cmd = Command::new("/usr/bin/curl");
    cmd.args([
        "-q",
        "-g",
        "-sS",
        "--proto",
        "=http,https",
        "--proto-redir",
        "=http,https",
        "--max-filesize",
        &MAX_LLM_STDOUT_BYTES.to_string(),
    ])
    .arg("--connect-timeout")
    .arg(connect_timeout_secs.max(1).to_string())
    .arg("--max-time")
    .arg(max_time_secs.max(2).to_string())
    .arg("-X")
    .arg(method)
    .arg("-K")
    .arg("-")
    .arg("-w")
    .arg("\n__CAGE_HTTP_STATUS__:%{http_code}");

    if !effective_use_proxy {
        clear_proxy_env(&mut cmd);
        cmd.args(["--noproxy", "*"]);
    }

    if let Some(payload) = body_json {
        let bytes = serde_json::to_vec(payload).map_err(|e| format!("序列化请求体失败: {e}"))?;
        let guard = write_private_temp_payload(&bytes)?;
        cmd.arg("--data-binary")
            .arg(format!("@{}", guard.0.display()));
        _tmp_payload = Some(guard);
    }

    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut cfg_stdin = String::new();
    cfg_stdin.push_str(&format!("url = \"{safe_url}\"\n"));
    if body_json.is_some() {
        cfg_stdin.push_str("header = \"Content-Type: application/json\"\n");
    }
    for (k, v) in headers {
        let ck = sanitize_header_value(k.trim());
        let cv = sanitize_header_value(v.trim());
        if !ck.is_empty() && !cv.is_empty() {
            cfg_stdin.push_str(&format!("header = \"{ck}: {cv}\"\n"));
        }
    }

    let mut child = cmd.spawn().map_err(|e| format!("启动 curl 失败: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(cfg_stdin.as_bytes());
    }
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let ((stdout_bytes, stdout_overflow), (stderr_bytes, _)) = std::thread::scope(|s| {
        let h_out = s.spawn(move || {
            stdout_pipe
                .map(|p| read_stream_bounded(p, MAX_LLM_STDOUT_BYTES))
                .unwrap_or_default()
        });
        let h_err = s.spawn(move || {
            stderr_pipe
                .map(|p| read_stream_bounded(p, MAX_LLM_STDERR_BYTES))
                .unwrap_or_default()
        });
        (
            h_out.join().unwrap_or_default(),
            h_err.join().unwrap_or_default(),
        )
    });
    if stdout_overflow {
        let _ = child.kill();
        let _ = child.wait();
        return Err("上游响应体积超过 16 MiB 安全上限".into());
    }
    let status = child
        .wait()
        .map_err(|e| format!("等待网络响应失败: {e}"))?;

    let latency_ms = start.elapsed().as_millis() as u64;
    if !status.success() {
        let err = crate::guard::redact_secrets_in_text(
            String::from_utf8_lossy(&stderr_bytes).trim(),
        );
        return Err(if err.is_empty() {
            "网络连接失败".into()
        } else {
            err
        });
    }

    let raw = String::from_utf8_lossy(&stdout_bytes).into_owned();
    let (body, status) = if let Some((b, code_s)) = raw.rsplit_once("\n__CAGE_HTTP_STATUS__:") {
        (b.to_string(), code_s.trim().parse::<u16>().unwrap_or(0))
    } else {
        (raw, 0)
    };

    Ok(HttpReply {
        status,
        body,
        latency_ms,
    })
}

fn build_auth_headers(provider: &LlmProviderConfig, api_key: &str) -> Vec<(String, String)> {
    let mut headers = Vec::new();
    match provider.protocol.as_str() {
        "anthropic" => {
            headers.push(("anthropic-version".into(), "2023-06-01".into()));
            if !api_key.is_empty() {
                headers.push(("x-api-key".into(), api_key.to_string()));
            }
        }
        "gemini" => {
            if !api_key.is_empty() {
                headers.push(("x-goog-api-key".into(), api_key.to_string()));
            }
        }
        _ => {
            if !api_key.is_empty() {
                headers.push(("Authorization".into(), format!("Bearer {api_key}")));
            }
        }
    }
    for h in &provider.custom_headers {
        let k = h.key.trim();
        let v = h.value.trim();
        if !k.is_empty() && !v.is_empty() {
            headers.push((k.to_string(), v.to_string()));
        }
    }
    headers
}

fn diagnostic_hint_for(status: u16, err: Option<&str>, provider: &LlmProviderConfig) -> String {
    if let Some(e) = err {
        let lc = e.to_ascii_lowercase();
        if lc.contains("timed out") || lc.contains("timeout") || lc.contains("could not connect") || lc.contains("failed to connect") {
            if is_local_endpoint(&provider.base_url) {
                return "本地服务未启动或端口未监听，请先启动 Ollama / LM Studio。".into();
            }
            if !provider.use_proxy {
                return "直连超时或无法连接。若是海外官方接口，可在下方「高级选项」中仅为此服务商开启代理。".into();
            }
            return "连接超时，请检查 Base URL、超时秒数或代理配置。".into();
        }
        if lc.contains("resolve host") {
            return "域名解析失败，请核对 Base URL 拼写。".into();
        }
    }
    match status {
        200..=299 => "接口连通正常，密钥与模型均可正常响应。".into(),
        400 => "请求参数不被接受，请核对协议类型（OpenAI Chat / Responses / Anthropic / Gemini）是否匹配。".into(),
        401 => "鉴权失败（401），请检查 API Key 或环境变量是否有效。".into(),
        403 => "无权访问（403），可能是区域限制、余额不足或该模型未开通权限。".into(),
        404 => "端点或模型不存在（404），请检查最终请求路径预览（是否多/少 `/v1`）与模型 ID。".into(),
        429 => "触发限流或额度耗尽（429），可配置「降级备选模型」自动切换。".into(),
        500..=599 => "上游服务商临时异常（5xx），建议稍后重试或配置降级备选。".into(),
        _ => String::new(),
    }
}

fn extract_non_null_error_field(v: &Value) -> Option<String> {
    let err = v.get("error").filter(|e| !e.is_null())?;
    err.get("message")
        .and_then(|m| m.as_str())
        .or_else(|| err.as_str())
        .map(|s| crate::guard::redact_secrets_in_text(s.trim()))
        .filter(|s| !s.is_empty())
        .or_else(|| {
            Some(crate::guard::redact_secrets_in_text(&truncate_str(
                &err.to_string(),
                160,
            )))
        })
}

fn extract_error_message(body: &str) -> Option<String> {
    let v: Value = serde_json::from_str(body).ok()?;
    extract_non_null_error_field(&v).or_else(|| {
        v.get("message")
            .and_then(|m| m.as_str())
            .map(|s| crate::guard::redact_secrets_in_text(s.trim()))
            .filter(|s| !s.is_empty())
    })
}

// ---------------------------------------------------------------------------
// Multi-Protocol Chat Completion + Automatic Failover
// ---------------------------------------------------------------------------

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
            message: format!("服务商「{}」缺少接口地址 (Base URL)", provider.name),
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

fn build_chat_payload(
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
                    m.insert("max_tokens".into(), json!((max_tokens + budget).max(4096)));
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

fn extract_chat_text(protocol: &str, val: &Value) -> Option<String> {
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
            let joined: String = parts
                .iter()
                .filter_map(|p| p.get("text").and_then(|t| t.as_str()))
                .collect::<Vec<_>>()
                .join("\n");
            if joined.trim().is_empty() {
                None
            } else {
                Some(joined)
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

fn resolve_role_target<'a>(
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
            diagnostic_hint: "请先填写接口地址 (Base URL)。".into(),
            error: Some("Base URL 为空".into()),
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
            message: "请先填写接口地址 (Base URL)。".into(),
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
                "接口返回 HTTP {}（部分中转站未开放 /models，可直接手动添加模型 ID）。{}",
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
        message: format!("已同步 {} 个模型（{} ms）", total, reply.latency_ms),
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

// ---------------------------------------------------------------------------
// Magpie-Inspired Read-Only Local Discovery & Safe Zero-Leak Import
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalImportCandidate {
    pub ref_id: String,
    pub from: String,
    pub name: String,
    pub preset: String,
    pub protocol: String,
    pub base_url: String,
    /// Masked key preview (`sk-••••4a2f` or `$ENV_VAR`); raw key NEVER sent to UI!
    pub key_hint: String,
    pub has_key: bool,
    pub models: Vec<String>,
    /// "new" | "same" | "conflict"
    pub status: String,
    pub existing_name: Option<String>,
    pub off_reason: Option<String>,
    pub skip_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalImportSource {
    pub id: String,
    pub name: String,
    pub path: String,
    pub found: bool,
    pub error: Option<String>,
    pub items: Vec<LocalImportCandidate>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalImportPick {
    pub source_id: String,
    pub ref_id: String,
    /// "add" | "replace"
    #[serde(default = "default_pick_mode")]
    pub mode: String,
}

fn default_pick_mode() -> String {
    "add".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalImportResult {
    pub imported_count: usize,
    pub skipped_count: usize,
    pub added_names: Vec<String>,
    pub config: CageConfig,
}

#[derive(Debug, Clone)]
struct RawImportEntry {
    ref_id: String,
    from: String,
    provider: LlmProviderConfig,
    off_reason: Option<String>,
    skip_reason: Option<String>,
}

struct RawImportSource {
    id: String,
    name: String,
    path: String,
    found: bool,
    error: Option<String>,
    entries: Vec<RawImportEntry>,
}

/// Discover LLM providers from local AI tools (Magpie, Alma, CC Switch, Claude Code,
/// Codex, OpenCode, Ollama/LM Studio, and Env Vars) strictly read-only with masked keys.
pub fn discover_local_sources(cfg: &CageConfig) -> Vec<LocalImportSource> {
    let raw_sources = scan_all_local_sources_raw();
    let have = &cfg.llm_hub.providers;

    raw_sources
        .into_iter()
        .map(|src| {
            let mut items: Vec<LocalImportCandidate> = src
                .entries
                .into_iter()
                .map(|e| to_masked_candidate(&e, have))
                .collect();
            // Sort importable items first (just like Magpie's settle): new -> conflict -> same -> skip
            items.sort_by_key(|it| {
                if it.skip_reason.is_some() {
                    4u8
                } else if it.status == "same" {
                    3
                } else if it.off_reason.is_some() {
                    2
                } else if it.status == "conflict" {
                    1
                } else {
                    0
                }
            });
            LocalImportSource {
                id: src.id,
                name: src.name,
                path: src.path,
                found: src.found,
                error: src.error,
                items,
            }
        })
        .collect()
}

/// Safely import user-selected local provider refs by re-reading local sources inside Rust
/// (raw API keys never transit through WebView IPC) and saving atomically to 0600 `config.json`.
pub fn import_local_sources(picks: &[LocalImportPick]) -> Result<LocalImportResult> {
    let mut cfg = load_config();
    let raw_sources = scan_all_local_sources_raw();
    let mut by_key: HashMap<(String, String), RawImportEntry> = HashMap::new();
    for src in raw_sources {
        for e in src.entries {
            by_key.insert((src.id.clone(), e.ref_id.clone()), e);
        }
    }

    let mut imported_count = 0usize;
    let mut skipped_count = 0usize;
    let mut added_names = Vec::new();

    for pk in picks {
        let Some(entry) = by_key.get(&(pk.source_id.clone(), pk.ref_id.clone())) else {
            skipped_count += 1;
            continue;
        };
        if entry.skip_reason.is_some() {
            skipped_count += 1;
            continue;
        }
        let mut p = entry.provider.clone();
        p.source_tag = format!("import:{}", pk.source_id);

        // Deduplicate identical (host, api_key, protocol) already in Cage
        if cfg
            .llm_hub
            .providers
            .iter()
            .any(|h| same_provider_identity(h, &p))
        {
            skipped_count += 1;
            continue;
        }

        if pk.mode == "replace" {
            if let Some(pos) = cfg
                .llm_hub
                .providers
                .iter()
                .position(|h| h.id == p.id || h.name.eq_ignore_ascii_case(&p.name))
            {
                let keep_id = cfg.llm_hub.providers[pos].id.clone();
                p.id = keep_id;
                added_names.push(p.name.clone());
                cfg.llm_hub.providers[pos] = p;
                imported_count += 1;
                continue;
            }
        }

        p.id = unique_provider_id(&p.id, &cfg.llm_hub.providers);
        p.name = unique_provider_name(&p.name, &cfg.llm_hub.providers);
        added_names.push(p.name.clone());
        cfg.llm_hub.providers.push(p);
        imported_count += 1;
    }

    cfg.normalize_llm_hub();
    save_config(&cfg)?;

    Ok(LocalImportResult {
        imported_count,
        skipped_count,
        added_names,
        config: cfg,
    })
}

fn to_masked_candidate(e: &RawImportEntry, have: &[LlmProviderConfig]) -> LocalImportCandidate {
    let mut status = "new".to_string();
    let mut existing_name = None;

    if e.skip_reason.is_none() {
        for h in have {
            if same_provider_identity(h, &e.provider) {
                status = "same".into();
                existing_name = Some(h.name.clone());
                break;
            }
            if h.id == e.provider.id || h.name.eq_ignore_ascii_case(&e.provider.name) {
                status = "conflict".into();
                existing_name = Some(h.name.clone());
            }
        }
    }

    LocalImportCandidate {
        ref_id: e.ref_id.clone(),
        from: e.from.clone(),
        name: e.provider.name.clone(),
        preset: e.provider.preset.clone(),
        protocol: e.provider.protocol.clone(),
        base_url: e.provider.base_url.clone(),
        key_hint: mask_api_key(&e.provider.api_key),
        has_key: !e.provider.api_key.trim().is_empty(),
        models: e.provider.models.iter().map(|m| m.id.clone()).collect(),
        status,
        existing_name,
        off_reason: e.off_reason.clone(),
        skip_reason: e.skip_reason.clone(),
    }
}

fn same_provider_identity(a: &LlmProviderConfig, b: &LlmProviderConfig) -> bool {
    let ha = host_of(&a.base_url);
    let hb = host_of(&b.base_url);
    if ha.is_empty() || ha != hb {
        return false;
    }
    a.api_key.trim() == b.api_key.trim() && a.protocol == b.protocol
}

fn unique_provider_id(base: &str, existing: &[LlmProviderConfig]) -> String {
    let slug = slugify(base);
    let root = if slug.is_empty() { "imported".into() } else { slug };
    let taken: HashSet<&str> = existing.iter().map(|p| p.id.as_str()).collect();
    if !taken.contains(root.as_str()) {
        return root;
    }
    for n in 2..999 {
        let cand = format!("{root}-{n}");
        if !taken.contains(cand.as_str()) {
            return cand;
        }
    }
    format!("{root}-x")
}

fn unique_provider_name(base: &str, existing: &[LlmProviderConfig]) -> String {
    let root = if base.trim().is_empty() {
        "导入服务商".to_string()
    } else {
        base.trim().to_string()
    };
    let taken: HashSet<String> = existing.iter().map(|p| p.name.to_ascii_lowercase()).collect();
    if !taken.contains(&root.to_ascii_lowercase()) {
        return root;
    }
    for n in 2..999 {
        let cand = format!("{root} ({n})");
        if !taken.contains(&cand.to_ascii_lowercase()) {
            return cand;
        }
    }
    root
}

fn slugify(s: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    out.trim_matches('-').to_string()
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

fn infer_preset_from_url(base_url: &str) -> String {
    let h = host_of(base_url);
    if h.contains("deepseek.com") {
        "deepseek"
    } else if h.contains("bigmodel.cn") || h.contains("z.ai") {
        "zhipu"
    } else if h.contains("dashscope.aliyuncs.com") {
        "qwen"
    } else if h.contains("moonshot.cn") || h.contains("moonshot.ai") {
        "moonshot"
    } else if h.contains("siliconflow") {
        "siliconflow"
    } else if h.contains("volces.com") {
        "volcengine"
    } else if h.contains("anthropic.com") {
        "anthropic"
    } else if h.contains("openai.com") {
        "openai"
    } else if h.contains("generativelanguage.googleapis.com") {
        "gemini"
    } else if h.contains("openrouter.ai") {
        "openrouter"
    } else if h.contains("api.x.ai") {
        "xai"
    } else if base_url.contains("11434") {
        "ollama"
    } else if base_url.contains("1234") {
        "lmstudio"
    } else {
        "custom"
    }
    .to_string()
}

fn scan_all_local_sources_raw() -> Vec<RawImportSource> {
    let home = match dirs::home_dir() {
        Some(h) => h,
        None => return Vec::new(),
    };
    let mut sources = Vec::new();

    // 1. Magpie (~/.config/magpie/providers.json)
    let magpie_path = home.join(".config/magpie/providers.json");
    sources.push(read_source_wrapper("magpie", "Magpie", &magpie_path, read_magpie_providers));

    // 2. Alma (~/Library/Application Support/alma/chat_threads.db)
    let alma_path = dirs::config_dir()
        .unwrap_or_else(|| home.join("Library/Application Support"))
        .join("alma/chat_threads.db");
    sources.push(read_source_wrapper("alma", "Alma", &alma_path, read_alma_db));

    // 3. CC Switch (~/.cc-switch/cc-switch.db or config.json)
    let cc_db = home.join(".cc-switch/cc-switch.db");
    let cc_json = home.join(".cc-switch/config.json");
    let cc_path = if cc_db.exists() { cc_db } else { cc_json };
    sources.push(read_source_wrapper("cc-switch", "CC Switch", &cc_path, read_cc_switch));

    // 4. Claude Code (~/.claude/settings.json)
    let claude_path = home.join(".claude/settings.json");
    sources.push(read_source_wrapper(
        "claude-code",
        "Claude Code",
        &claude_path,
        read_claude_settings,
    ));

    // 5. Codex (~/.codex/config.toml)
    let codex_path = home.join(".codex/config.toml");
    sources.push(read_source_wrapper("codex", "Codex CLI", &codex_path, read_codex_config));

    // 6. OpenCode (~/.config/opencode/opencode.json + ~/.local/share/opencode/auth.json)
    let oc_json = home.join(".config/opencode/opencode.json");
    let oc_auth = home.join(".local/share/opencode/auth.json");
    sources.push(read_opencode_source(&oc_json, &oc_auth));

    // 7. Local Engines (Ollama 11434 + LM Studio 1234)
    sources.push(probe_local_engines_source());

    // 8. Shell Environment Variables
    sources.push(read_env_vars_source());

    sources
}

fn read_source_wrapper(
    id: &str,
    name: &str,
    path: &Path,
    reader: fn(&Path) -> std::result::Result<Vec<RawImportEntry>, String>,
) -> RawImportSource {
    if !path.exists() {
        return RawImportSource {
            id: id.into(),
            name: name.into(),
            path: path.display().to_string(),
            found: false,
            error: None,
            entries: Vec::new(),
        };
    }
    match reader(path) {
        Ok(entries) => RawImportSource {
            id: id.into(),
            name: name.into(),
            path: path.display().to_string(),
            found: true,
            error: None,
            entries,
        },
        Err(err) => RawImportSource {
            id: id.into(),
            name: name.into(),
            path: path.display().to_string(),
            found: true,
            error: Some(crate::guard::redact_secrets_in_text(&err)),
            entries: Vec::new(),
        },
    }
}

fn query_sqlite_readonly_json(db_path: &Path, sql: &str) -> std::result::Result<Vec<Value>, String> {
    let out = Command::new("/usr/bin/sqlite3")
        .arg("-readonly")
        .arg("-json")
        .arg(db_path)
        .arg(sql)
        .output()
        .map_err(|e| format!("无法调用 sqlite3: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if err.is_empty() {
            "读取 SQLite 数据库失败".into()
        } else {
            err
        });
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if text.is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_str::<Vec<Value>>(&text).map_err(|e| format!("解析 SQLite JSON 失败: {e}"))
}

// --- 1. Magpie reader (~/.config/magpie/providers.json) ---
fn read_magpie_providers(path: &Path) -> std::result::Result<Vec<RawImportEntry>, String> {
    let raw = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let val: Value = serde_json::from_str(&strip_json_comments(&raw))
        .map_err(|e| format!("解析 Magpie providers.json 失败: {e}"))?;
    let arr = val
        .get("providers")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    let mut out = Vec::new();
    for (idx, item) in arr.iter().enumerate() {
        if item.get("hidden").and_then(|x| x.as_bool()).unwrap_or(false) {
            continue;
        }
        let id = item
            .get("id")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("magpie-{idx}"));
        let name = item
            .get("name")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(&id)
            .to_string();
        let key = item
            .get("key")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let chat = item.get("chat").and_then(|x| x.as_str()).unwrap_or("").trim();
        let responses = item.get("responses").and_then(|x| x.as_str()).unwrap_or("").trim();
        let anthropic = item.get("anthropic").and_then(|x| x.as_str()).unwrap_or("").trim();
        let gemini = item.get("gemini").and_then(|x| x.as_str()).unwrap_or("").trim();
        let off = item.get("off").and_then(|x| x.as_bool()).unwrap_or(false);
        let website = item.get("website").and_then(|x| x.as_str()).unwrap_or("").to_string();

        let (protocol, base_url) = if !chat.is_empty() {
            ("openai_chat", chat.to_string())
        } else if !anthropic.is_empty() {
            ("anthropic", anthropic.to_string())
        } else if !responses.is_empty() {
            ("openai_responses", responses.to_string())
        } else if !gemini.is_empty() {
            ("gemini", gemini.to_string())
        } else {
            out.push(RawImportEntry {
                ref_id: id.clone(),
                from: "providers.json".into(),
                provider: LlmProviderConfig {
                    id,
                    name,
                    ..Default::default()
                },
                off_reason: None,
                skip_reason: Some("订阅登录态".into()),
            });
            continue;
        };

        let mut models: Vec<LlmModelItem> = item
            .get("models")
            .and_then(|m| m.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .map(make_model_item)
                    .collect()
            })
            .unwrap_or_default();

        let headers = parse_headers_value(item.get("headers"));
        let preset = item
            .get("preset")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| infer_preset_from_url(&base_url));

        if models.is_empty() {
            if let Some(pr) = find_preset(&preset) {
                models = pr.default_models.iter().map(|m| make_model_item(m)).collect();
            }
        }

        let skip_reason = if key.is_empty() && !is_local_endpoint(&base_url) {
            Some("未配置 API Key".into())
        } else {
            None
        };

        out.push(RawImportEntry {
            ref_id: id.clone(),
            from: "providers.json".into(),
            provider: LlmProviderConfig {
                id,
                name,
                preset,
                protocol: protocol.into(),
                base_url,
                endpoint_override: String::new(),
                api_key: key,
                enabled: !off,
                use_proxy: false,
                timeout_secs: 60,
                custom_headers: headers,
                models,
                source_tag: "import:magpie".into(),
                website,
            },
            off_reason: if off { Some("在 Magpie 中已关闭".into()) } else { None },
            skip_reason,
        });
    }
    Ok(out)
}

// --- 2. Alma reader (~/Library/Application Support/alma/chat_threads.db) ---
fn read_alma_db(path: &Path) -> std::result::Result<Vec<RawImportEntry>, String> {
    let rows = query_sqlite_readonly_json(
        path,
        "SELECT id, name, type, COALESCE(api_key,'') AS api_key, COALESCE(models,'[]') AS models, COALESCE(base_url,'') AS base_url, enabled, COALESCE(api_format,'') AS api_format, COALESCE(is_response_api,0) AS is_response_api, COALESCE(custom_headers,'') AS custom_headers FROM providers ORDER BY created_at;",
    )?;

    let sign_in_types = [
        "acp",
        "copilot",
        "claude-subscription",
        "codex-subscription",
        "gemini-cli",
        "antigravity",
        "cursor",
    ];

    let mut out = Vec::new();
    for row in rows {
        let id = row.get("id").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let name = row.get("name").and_then(|x| x.as_str()).unwrap_or(&id).to_string();
        let typ = row.get("type").and_then(|x| x.as_str()).unwrap_or("");
        let key = row.get("api_key").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
        let mut base = row.get("base_url").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
        let format = row.get("api_format").and_then(|x| x.as_str()).unwrap_or("");
        let is_resp = row.get("is_response_api").and_then(|x| x.as_i64()).unwrap_or(0) != 0;
        let enabled = row.get("enabled").and_then(|x| x.as_i64()).unwrap_or(1) != 0;

        if sign_in_types.contains(&typ) {
            out.push(RawImportEntry {
                ref_id: id.clone(),
                from: "Alma".into(),
                provider: LlmProviderConfig {
                    id,
                    name,
                    ..Default::default()
                },
                off_reason: None,
                skip_reason: Some("订阅登录态".into()),
            });
            continue;
        }

        if base.is_empty() {
            if let Some(pr) = find_preset(map_alma_preset(typ)) {
                base = pr.base_url;
            }
        }

        let protocol = if format == "anthropic" || typ == "anthropic" {
            "anthropic"
        } else if format == "gemini" || typ == "google" {
            "gemini"
        } else if is_resp || format == "openai-responses" {
            "openai_responses"
        } else {
            "openai_chat"
        };

        let models_raw = row.get("models").and_then(|x| x.as_str()).unwrap_or("[]");
        let models: Vec<LlmModelItem> = serde_json::from_str::<Vec<String>>(models_raw)
            .unwrap_or_default()
            .into_iter()
            .filter(|s| !s.trim().is_empty())
            .map(|s| make_model_item(&s))
            .collect();

        let headers_raw = row.get("custom_headers").and_then(|x| x.as_str()).unwrap_or("");
        let headers = serde_json::from_str::<Value>(headers_raw)
            .ok()
            .map(|v| parse_headers_value(Some(&v)))
            .unwrap_or_default();

        let skip_reason = if base.is_empty() {
            Some("缺少 Base URL".into())
        } else if key.is_empty() && !is_local_endpoint(&base) {
            Some("未配置 API Key".into())
        } else {
            None
        };

        let preset = infer_preset_from_url(&base);
        out.push(RawImportEntry {
            ref_id: id.clone(),
            from: "Alma".into(),
            provider: LlmProviderConfig {
                id: slugify(&name),
                name,
                preset,
                protocol: protocol.into(),
                base_url: base,
                endpoint_override: String::new(),
                api_key: key,
                enabled: true,
                use_proxy: false,
                timeout_secs: 60,
                custom_headers: headers,
                models,
                source_tag: "import:alma".into(),
                website: String::new(),
            },
            off_reason: if !enabled {
                Some("在 Alma 中已停用".into())
            } else {
                None
            },
            skip_reason,
        });
    }
    Ok(out)
}

fn map_alma_preset(typ: &str) -> &str {
    match typ {
        "google" => "gemini",
        "zhipu" | "zhipuai" => "zhipu",
        other => other,
    }
}

// --- 3. CC Switch reader (~/.cc-switch/cc-switch.db or config.json) ---
fn read_cc_switch(path: &Path) -> std::result::Result<Vec<RawImportEntry>, String> {
    let mut raw_rows: Vec<(String, String, String, Value, String)> = Vec::new();
    if path.extension().and_then(|s| s.to_str()) == Some("db") {
        let rows = query_sqlite_readonly_json(
            path,
            "SELECT id, app_type, name, COALESCE(settings_config,'{}') AS settings_config, COALESCE(website_url,'') AS website_url FROM providers ORDER BY app_type, COALESCE(sort_index, 0), created_at;",
        )?;
        for r in rows {
            let id = r.get("id").and_then(|x| x.as_str()).unwrap_or("").to_string();
            let app = r.get("app_type").and_then(|x| x.as_str()).unwrap_or("").to_string();
            let name = r.get("name").and_then(|x| x.as_str()).unwrap_or(&id).to_string();
            let cfg_str = r.get("settings_config").and_then(|x| x.as_str()).unwrap_or("{}");
            let settings: Value = serde_json::from_str(cfg_str).unwrap_or(json!({}));
            let website = r.get("website_url").and_then(|x| x.as_str()).unwrap_or("").to_string();
            raw_rows.push((id, app, name, settings, website));
        }
    } else {
        let raw = fs::read_to_string(path).map_err(|e| e.to_string())?;
        let val: Value = serde_json::from_str(&strip_json_comments(&raw))
            .map_err(|e| format!("解析 CC Switch config.json 失败: {e}"))?;
        if let Some(obj) = val.as_object() {
            for (app, sec) in obj {
                if let Some(provs) = sec.get("providers").and_then(|x| x.as_object()) {
                    for (id, p) in provs {
                        let name = p.get("name").and_then(|x| x.as_str()).unwrap_or(id).to_string();
                        let settings = p.get("settingsConfig").cloned().unwrap_or(json!({}));
                        let website = p.get("websiteUrl").and_then(|x| x.as_str()).unwrap_or("").to_string();
                        raw_rows.push((id.clone(), app.clone(), name, settings, website));
                    }
                }
            }
        }
    }

    let mut out: Vec<RawImportEntry> = Vec::new();
    for (id, app, name, settings, website) in raw_rows {
        let ref_id = format!("{app}/{id}");
        let from_label = match app.as_str() {
            "claude" => "Claude Code",
            "claude-desktop" => "Claude Desktop",
            "codex" => "Codex",
            "gemini" => "Gemini CLI",
            "opencode" => "OpenCode",
            other => other,
        };
        let entry = parse_cc_switch_entry(&ref_id, from_label, &app, &name, &settings, &website);
        merge_import_entry(&mut out, entry);
    }
    Ok(out)
}

/// Magpie-style merge: fold entries within the same source that share identical
/// `(host, api_key, protocol)` into one entry with the union of their models.
fn merge_import_entry(list: &mut Vec<RawImportEntry>, entry: RawImportEntry) {
    if entry.skip_reason.is_some() {
        list.push(entry);
        return;
    }
    for existing in list.iter_mut() {
        if existing.skip_reason.is_some() {
            continue;
        }
        if same_provider_identity(&existing.provider, &entry.provider) {
            let mut seen: HashSet<String> = existing.provider.models.iter().map(|m| m.id.clone()).collect();
            for m in entry.provider.models {
                if seen.insert(m.id.clone()) {
                    existing.provider.models.push(m);
                }
            }
            if !existing.from.split(", ").any(|f| f == entry.from) {
                existing.from = format!("{}, {}", existing.from, entry.from);
            }
            if existing.provider.name.eq_ignore_ascii_case("default")
                && !entry.provider.name.eq_ignore_ascii_case("default")
            {
                existing.provider.name = entry.provider.name;
            }
            return;
        }
    }
    list.push(entry);
}

fn parse_cc_switch_entry(
    ref_id: &str,
    from: &str,
    app: &str,
    name: &str,
    settings: &Value,
    website: &str,
) -> RawImportEntry {
    let env = settings.get("env");
    let get_str = |obj: Option<&Value>, keys: &[&str]| -> String {
        let Some(m) = obj.and_then(|v| v.as_object()) else {
            return String::new();
        };
        for k in keys {
            if let Some(s) = m.get(*k).and_then(|x| x.as_str()) {
                if !s.trim().is_empty() {
                    return s.trim().to_string();
                }
            }
        }
        String::new()
    };

    let (protocol, base_url, api_key, models_vec, skip_reason) = match app {
        "claude" | "claude-desktop" => {
            let mut base = get_str(env, &["ANTHROPIC_BASE_URL"]);
            let key = get_str(env, &["ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_API_KEY"]);
            if base.is_empty() && key.is_empty() {
                (
                    "anthropic",
                    String::new(),
                    String::new(),
                    Vec::new(),
                    Some("官方登录态".into()),
                )
            } else {
                if base.is_empty() {
                    base = "https://api.anthropic.com".into();
                }
                let mut ms = Vec::new();
                for mk in [
                    "ANTHROPIC_MODEL",
                    "ANTHROPIC_DEFAULT_SONNET_MODEL",
                    "ANTHROPIC_DEFAULT_OPUS_MODEL",
                    "ANTHROPIC_DEFAULT_HAIKU_MODEL",
                ] {
                    let m = get_str(env, &[mk]);
                    if !m.is_empty() && !ms.contains(&m) {
                        ms.push(m);
                    }
                }
                ("anthropic", base, key, ms, None)
            }
        }
        "codex" => {
            let mut key = get_str(settings.get("auth"), &["OPENAI_API_KEY"]);
            let toml_text = settings.get("config").and_then(|x| x.as_str()).unwrap_or("");
            let parsed = toml_text.parse::<toml::Value>().ok();
            let mp_name = parsed
                .as_ref()
                .and_then(|t| t.get("model_provider"))
                .and_then(|x| x.as_str())
                .unwrap_or("");
            let mp_tbl = parsed
                .as_ref()
                .and_then(|t| t.get("model_providers"))
                .and_then(|m| m.get(mp_name));
            let mut base = mp_tbl
                .and_then(|t| t.get("base_url"))
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            if key.is_empty() {
                key = mp_tbl
                    .and_then(|t| t.get("experimental_bearer_token"))
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
            }
            let wire = mp_tbl
                .and_then(|t| t.get("wire_api"))
                .and_then(|x| x.as_str())
                .unwrap_or("responses");
            let proto = if wire == "chat" {
                "openai_chat"
            } else {
                "openai_responses"
            };
            let mut ms = Vec::new();
            if let Some(m) = parsed
                .as_ref()
                .and_then(|t| t.get("model"))
                .and_then(|x| x.as_str())
            {
                if !m.trim().is_empty() {
                    ms.push(m.trim().to_string());
                }
            }
            if base.is_empty() && key.is_empty() {
                (
                    proto,
                    String::new(),
                    String::new(),
                    ms,
                    Some("官方登录态".into()),
                )
            } else {
                if base.is_empty() {
                    base = "https://api.openai.com/v1".into();
                }
                (proto, base, key, ms, None)
            }
        }
        "gemini" => {
            let key = get_str(env, &["GEMINI_API_KEY", "GOOGLE_API_KEY"]);
            let mut base = get_str(env, &["GOOGLE_GEMINI_BASE_URL"]);
            if base.is_empty() {
                base = "https://generativelanguage.googleapis.com/v1beta".into();
            }
            let mut ms = Vec::new();
            let m = get_str(env, &["GEMINI_MODEL"]);
            if !m.is_empty() {
                ms.push(m);
            }
            let skip = if key.is_empty() {
                Some("官方登录态".into())
            } else {
                None
            };
            ("gemini", base, key, ms, skip)
        }
        _ => {
            let opts = settings.get("options");
            let mut base = get_str(Some(settings), &["baseUrl", "baseURL", "base_url"]);
            if base.is_empty() {
                base = get_str(opts, &["baseURL", "baseUrl", "base_url"]);
            }
            let mut key = get_str(Some(settings), &["apiKey", "api_key"]);
            if key.is_empty() {
                key = get_str(opts, &["apiKey", "api_key"]);
            }
            let api_hint = get_str(Some(settings), &["api", "npm", "type"]).to_ascii_lowercase();
            let proto = if api_hint.contains("anthropic") {
                "anthropic"
            } else if api_hint.contains("responses") {
                "openai_responses"
            } else if api_hint.contains("google") || api_hint.contains("gemini") {
                "gemini"
            } else {
                "openai_chat"
            };
            let ms = extract_models_from_settings(settings);
            let skip = if base.is_empty() {
                Some("缺少 Base URL".into())
            } else if key.is_empty() && !is_local_endpoint(&base) {
                Some("未配置 API Key".into())
            } else {
                None
            };
            (proto, base, key, ms, skip)
        }
    };

    let skip_final = skip_reason.or_else(|| {
        if api_key.is_empty() && !is_local_endpoint(&base_url) {
            Some("未配置 API Key".into())
        } else {
            None
        }
    });

    let preset = infer_preset_from_url(&base_url);
    let clean_name = if name.trim().is_empty() || name.eq_ignore_ascii_case("default") {
        let h = host_of(&base_url);
        if !h.is_empty() {
            format!("{h} ({from})")
        } else {
            from.to_string()
        }
    } else {
        name.trim().to_string()
    };
    let mut final_models: Vec<LlmModelItem> = models_vec.iter().map(|m| make_model_item(m)).collect();
    if final_models.is_empty() {
        if let Some(pr) = find_preset(&preset) {
            final_models = pr.default_models.iter().map(|m| make_model_item(m)).collect();
        }
    }
    RawImportEntry {
        ref_id: ref_id.to_string(),
        from: from.to_string(),
        provider: LlmProviderConfig {
            id: slugify(&clean_name),
            name: clean_name,
            preset,
            protocol: protocol.into(),
            base_url,
            endpoint_override: String::new(),
            api_key,
            enabled: true,
            use_proxy: false,
            timeout_secs: 60,
            custom_headers: Vec::new(),
            models: final_models,
            source_tag: "import:cc-switch".into(),
            website: website.to_string(),
        },
        off_reason: None,
        skip_reason: skip_final,
    }
}

// --- 4. Claude Code reader (~/.claude/settings.json) ---
fn read_claude_settings(path: &Path) -> std::result::Result<Vec<RawImportEntry>, String> {
    let raw = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let val: Value = serde_json::from_str(&strip_json_comments(&raw))
        .map_err(|e| format!("解析 Claude settings.json 失败: {e}"))?;
    let env = match val.get("env").and_then(|v| v.as_object()) {
        Some(m) => m,
        None => return Ok(Vec::new()),
    };
    let base = env
        .get("ANTHROPIC_BASE_URL")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim();
    let key = env
        .get("ANTHROPIC_AUTH_TOKEN")
        .or_else(|| env.get("ANTHROPIC_API_KEY"))
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim();
    if base.is_empty() && key.is_empty() {
        return Ok(Vec::new());
    }
    let final_base = if base.is_empty() {
        "https://api.anthropic.com".to_string()
    } else {
        base.to_string()
    };
    let host = host_of(&final_base);
    let display = if host.is_empty() {
        "Claude Code 渠道".into()
    } else {
        format!("Claude ({host})")
    };
    let entry = parse_cc_switch_entry(
        "claude-settings",
        "settings.json",
        "claude",
        &display,
        &val,
        "",
    );
    Ok(vec![entry])
}

// --- 5. Codex reader (~/.codex/config.toml) ---
fn read_codex_config(path: &Path) -> std::result::Result<Vec<RawImportEntry>, String> {
    let raw = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let val: toml::Value = raw
        .parse()
        .map_err(|e| format!("解析 Codex config.toml 失败: {e}"))?;
    let Some(mps) = val.get("model_providers").and_then(|x| x.as_table()) else {
        return Ok(Vec::new());
    };
    let top_provider = val
        .get("model_provider")
        .and_then(|x| x.as_str())
        .unwrap_or("");
    let top_model = val.get("model").and_then(|x| x.as_str()).unwrap_or("");

    let mut out = Vec::new();
    for (id, tbl) in mps {
        let name = tbl
            .get("name")
            .and_then(|x| x.as_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(id)
            .to_string();
        let base_url = tbl
            .get("base_url")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let key = tbl
            .get("experimental_bearer_token")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let env_key_name = tbl
            .get("env_key")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .trim();
        let resolved_key = if !key.is_empty() {
            key
        } else if !env_key_name.is_empty() {
            format!("${env_key_name}")
        } else {
            String::new()
        };
        let wire = tbl
            .get("wire_api")
            .and_then(|x| x.as_str())
            .unwrap_or("responses");
        let protocol = if wire == "chat" {
            "openai_chat"
        } else {
            "openai_responses"
        };

        let mut models = Vec::new();
        if top_provider == id && !top_model.trim().is_empty() {
            models.push(make_model_item(top_model));
        }
        if let Some(profiles) = val.get("profiles").and_then(|x| x.as_table()) {
            for (_, prof) in profiles {
                let pp = prof
                    .get("model_provider")
                    .and_then(|x| x.as_str())
                    .unwrap_or(top_provider);
                if pp == id {
                    if let Some(pm) = prof.get("model").and_then(|x| x.as_str()) {
                        if !pm.trim().is_empty() && !models.iter().any(|m| m.id == pm.trim()) {
                            models.push(make_model_item(pm));
                        }
                    }
                }
            }
        }

        let mut headers = Vec::new();
        if let Some(hdrs) = tbl.get("http_headers").and_then(|x| x.as_table()) {
            for (hk, hv) in hdrs {
                if let Some(s) = hv.as_str() {
                    headers.push(LlmHeader {
                        key: hk.clone(),
                        value: s.to_string(),
                    });
                }
            }
        }

        let skip_reason = if base_url.is_empty() {
            Some("缺少 Base URL".into())
        } else if resolved_key.is_empty() && !is_local_endpoint(&base_url) {
            Some("未配置 API Key / env_key".into())
        } else {
            None
        };

        let preset = infer_preset_from_url(&base_url);
        out.push(RawImportEntry {
            ref_id: id.clone(),
            from: "config.toml".into(),
            provider: LlmProviderConfig {
                id: slugify(&name),
                name,
                preset,
                protocol: protocol.into(),
                base_url,
                endpoint_override: String::new(),
                api_key: resolved_key,
                enabled: true,
                use_proxy: false,
                timeout_secs: 60,
                custom_headers: headers,
                models,
                source_tag: "import:codex".into(),
                website: String::new(),
            },
            off_reason: None,
            skip_reason,
        });
    }
    Ok(out)
}

// --- 6. OpenCode reader (~/.config/opencode/opencode.json + ~/.local/share/opencode/auth.json) ---
fn read_opencode_source(cfg_path: &Path, auth_path: &Path) -> RawImportSource {
    let found = cfg_path.exists() || auth_path.exists();
    let display_path = if cfg_path.exists() {
        cfg_path.display().to_string()
    } else {
        auth_path.display().to_string()
    };
    if !found {
        return RawImportSource {
            id: "opencode".into(),
            name: "OpenCode".into(),
            path: display_path,
            found: false,
            error: None,
            entries: Vec::new(),
        };
    }

    let mut entries = Vec::new();
    let mut err_msg = None;

    if cfg_path.exists() {
        match fs::read_to_string(cfg_path)
            .map_err(|e| e.to_string())
            .and_then(|s| {
                serde_json::from_str::<Value>(&strip_json_comments(&s))
                    .map_err(|e| format!("解析 opencode.json 失败: {e}"))
            }) {
            Ok(val) => {
                if let Some(provs) = val.get("provider").and_then(|x| x.as_object()) {
                    for (id, p) in provs {
                        let name = p
                            .get("name")
                            .and_then(|x| x.as_str())
                            .filter(|s| !s.is_empty())
                            .unwrap_or(id);
                        entries.push(parse_cc_switch_entry(
                            &format!("cfg/{id}"),
                            "opencode.json",
                            "opencode",
                            name,
                            p,
                            "",
                        ));
                    }
                }
            }
            Err(e) => err_msg = Some(e),
        }
    }

    if auth_path.exists() {
        if let Ok(raw) = fs::read_to_string(auth_path) {
            if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&strip_json_comments(&raw))
            {
                for (id, v) in map {
                    let typ = v.get("type").and_then(|x| x.as_str()).unwrap_or("");
                    if typ != "api" {
                        continue;
                    }
                    let key = v.get("key").and_then(|x| x.as_str()).unwrap_or("").trim();
                    if key.is_empty() {
                        continue;
                    }
                    let preset_id = match id.as_str() {
                        "moonshotai" | "moonshotai-cn" => "moonshot",
                        "siliconflow-cn" => "siliconflow",
                        "zhipuai" | "zai" => "zhipu",
                        "alibaba" | "alibaba-cn" => "qwen",
                        "google" => "gemini",
                        other => other,
                    };
                    if let Some(pr) = find_preset(preset_id) {
                        entries.push(RawImportEntry {
                            ref_id: format!("auth/{id}"),
                            from: "auth.json".into(),
                            provider: LlmProviderConfig {
                                id: pr.id.clone(),
                                name: pr.name.clone(),
                                preset: pr.id,
                                protocol: pr.protocol,
                                base_url: pr.base_url,
                                endpoint_override: String::new(),
                                api_key: key.to_string(),
                                enabled: true,
                                use_proxy: false,
                                timeout_secs: 60,
                                custom_headers: Vec::new(),
                                models: pr.default_models.iter().map(|m| make_model_item(m)).collect(),
                                source_tag: "import:opencode".into(),
                                website: pr.website,
                            },
                            off_reason: None,
                            skip_reason: None,
                        });
                    }
                }
            }
        }
    }

    RawImportSource {
        id: "opencode".into(),
        name: "OpenCode".into(),
        path: display_path,
        found: true,
        error: err_msg.map(|e| crate::guard::redact_secrets_in_text(&e)),
        entries,
    }
}

// --- 7. Zero-config Local Engines Probe (Ollama 11434 + LM Studio 1234) ---
fn probe_local_engines_source() -> RawImportSource {
    let mut entries = Vec::new();

    if let Ok(r) = curl_request(
        "GET",
        "http://127.0.0.1:11434/api/tags",
        &[],
        None,
        false,
        1,
        1,
    ) {
        if (200..300).contains(&r.status) {
            let models: Vec<LlmModelItem> = parse_models_response(&r.body)
                .into_iter()
                .map(|m| make_model_item(&m))
                .collect();
            entries.push(RawImportEntry {
                ref_id: "ollama-local".into(),
                from: format!("127.0.0.1:11434 · {} 个已下载模型", models.len()),
                provider: LlmProviderConfig {
                    id: "ollama".into(),
                    name: "Ollama 本地".into(),
                    preset: "ollama".into(),
                    protocol: "openai_chat".into(),
                    base_url: "http://127.0.0.1:11434/v1".into(),
                    endpoint_override: String::new(),
                    api_key: String::new(),
                    enabled: true,
                    use_proxy: false,
                    timeout_secs: 180,
                    custom_headers: Vec::new(),
                    models,
                    source_tag: "import:local-engines".into(),
                    website: "https://ollama.com".into(),
                },
                off_reason: None,
                skip_reason: None,
            });
        }
    }

    if let Ok(r) = curl_request(
        "GET",
        "http://127.0.0.1:1234/v1/models",
        &[],
        None,
        false,
        1,
        1,
    ) {
        if (200..300).contains(&r.status) {
            let models: Vec<LlmModelItem> = parse_models_response(&r.body)
                .into_iter()
                .map(|m| make_model_item(&m))
                .collect();
            entries.push(RawImportEntry {
                ref_id: "lmstudio-local".into(),
                from: format!("127.0.0.1:1234 · {} 个可用模型", models.len()),
                provider: LlmProviderConfig {
                    id: "lmstudio".into(),
                    name: "LM Studio 本地".into(),
                    preset: "lmstudio".into(),
                    protocol: "openai_chat".into(),
                    base_url: "http://127.0.0.1:1234/v1".into(),
                    endpoint_override: String::new(),
                    api_key: String::new(),
                    enabled: true,
                    use_proxy: false,
                    timeout_secs: 180,
                    custom_headers: Vec::new(),
                    models,
                    source_tag: "import:local-engines".into(),
                    website: "https://lmstudio.ai".into(),
                },
                off_reason: None,
                skip_reason: None,
            });
        }
    }

    RawImportSource {
        id: "local-engines".into(),
        name: "本机推理引擎".into(),
        path: "127.0.0.1:11434 · 127.0.0.1:1234".into(),
        found: !entries.is_empty(),
        error: None,
        entries,
    }
}

// --- 8. Shell Environment Variables (imported as `$ENV_VAR` reference, zero secret duplication!) ---
fn read_env_vars_source() -> RawImportSource {
    let mut entries = Vec::new();
    for preset in builtin_presets() {
        let Some(ref env_var) = preset.env_var else {
            continue;
        };
        if let Ok(val) = std::env::var(env_var) {
            if !val.trim().is_empty() {
                entries.push(RawImportEntry {
                    ref_id: format!("env/{env_var}"),
                    from: format!("${env_var}"),
                    provider: LlmProviderConfig {
                        id: preset.id.clone(),
                        name: preset.name.clone(),
                        preset: preset.id.clone(),
                        protocol: preset.protocol.clone(),
                        base_url: preset.base_url.clone(),
                        endpoint_override: String::new(),
                        api_key: format!("${env_var}"), // Reference only — never duplicates plaintext!
                        enabled: true,
                        use_proxy: false,
                        timeout_secs: 60,
                        custom_headers: Vec::new(),
                        models: preset.default_models.iter().map(|m| make_model_item(m)).collect(),
                        source_tag: "import:env".into(),
                        website: preset.website,
                    },
                    off_reason: None,
                    skip_reason: None,
                });
            }
        }
    }

    RawImportSource {
        id: "env".into(),
        name: "环境变量".into(),
        path: "系统环境变量".into(),
        found: !entries.is_empty(),
        error: None,
        entries,
    }
}

fn parse_headers_value(val: Option<&Value>) -> Vec<LlmHeader> {
    let mut out = Vec::new();
    if let Some(obj) = val.and_then(|v| v.as_object()) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                if !k.trim().is_empty() && !s.trim().is_empty() {
                    out.push(LlmHeader {
                        key: k.trim().to_string(),
                        value: s.trim().to_string(),
                    });
                }
            }
        }
    }
    out
}

fn extract_models_from_settings(settings: &Value) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(arr) = settings.get("models").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(s) = item.as_str() {
                out.push(s.to_string());
            } else if let Some(id) = item.get("id").and_then(|x| x.as_str()) {
                out.push(id.to_string());
            }
        }
    } else if let Some(obj) = settings.get("models").and_then(|v| v.as_object()) {
        for k in obj.keys() {
            out.push(k.clone());
        }
        out.sort();
    }
    out
}

/// Strip BOM and JSONC `//` / `/* */` comments outside quoted strings while preserving UTF-8 bytes.
pub(crate) fn strip_json_comments(input: &str) -> String {
    let s = input.trim_start_matches('\u{feff}');
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut in_str = false;
    let mut escaped = false;

    while i < bytes.len() {
        let ch = bytes[i];
        if in_str {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == b'\\' {
                escaped = true;
            } else if ch == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if ch == b'"' {
            in_str = true;
            out.push(b'"');
            i += 1;
            continue;
        }
        if ch == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if ch == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        out.push(ch);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        t.push('…');
        t
    }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_endpoints_across_all_four_protocols_and_hash_escape() {
        let mut p = LlmProviderConfig {
            protocol: "openai_chat".into(),
            base_url: "https://api.deepseek.com".into(),
            ..Default::default()
        };
        assert_eq!(
            resolve_chat_endpoint(&p, "deepseek-chat"),
            "https://api.deepseek.com/v1/chat/completions"
        );

        p.base_url = "https://open.bigmodel.cn/api/paas/v4".into();
        assert_eq!(
            resolve_chat_endpoint(&p, "glm-4.5-air"),
            "https://open.bigmodel.cn/api/paas/v4/chat/completions"
        );

        // `#` suffix forces verbatim URL without appending `/v1/chat/completions`
        p.base_url = "https://custom.relay.local/my/completions#".into();
        assert_eq!(
            resolve_chat_endpoint(&p, "m1"),
            "https://custom.relay.local/my/completions"
        );

        p.protocol = "openai_responses".into();
        p.base_url = "https://api.openai.com/v1".into();
        assert_eq!(
            resolve_chat_endpoint(&p, "gpt-5"),
            "https://api.openai.com/v1/responses"
        );

        p.protocol = "anthropic".into();
        p.base_url = "https://api.anthropic.com".into();
        assert_eq!(
            resolve_chat_endpoint(&p, "claude-sonnet-4-5"),
            "https://api.anthropic.com/v1/messages"
        );

        p.protocol = "gemini".into();
        p.base_url = "https://generativelanguage.googleapis.com".into();
        assert_eq!(
            resolve_chat_endpoint(&p, "gemini-2.5-flash"),
            "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent"
        );
    }

    #[test]
    fn parses_models_across_openai_ollama_and_gemini_formats() {
        let openai = r#"{"data":[{"id":"deepseek-chat"},{"id":"deepseek-reasoner"}]}"#;
        assert_eq!(
            parse_models_response(openai),
            vec!["deepseek-chat", "deepseek-reasoner"]
        );

        let ollama = r#"{"models":[{"name":"qwen2.5:14b"},{"name":"deepseek-r1:14b"}]}"#;
        assert_eq!(
            parse_models_response(ollama),
            vec!["deepseek-r1:14b", "qwen2.5:14b"]
        );

        let gemini = r#"{"models":[{"name":"models/gemini-2.5-flash"}]}"#;
        assert_eq!(parse_models_response(gemini), vec!["gemini-2.5-flash"]);
    }

    #[test]
    fn parses_magpie_claude_and_codex_local_configs_and_masks_keys() {
        let dir = std::env::temp_dir().join(format!("cage_llm_imp_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let magpie_file = dir.join("providers.json");
        fs::write(
            &magpie_file,
            r#"{
              "providers": [
                {
                  "id": "ds",
                  "name": "DeepSeek Main",
                  "chat": "https://api.deepseek.com/v1",
                  "key": "sk-1234567890abcdef",
                  "models": ["deepseek-chat", "deepseek-reasoner"]
                },
                {
                  "id": "hidden-one",
                  "name": "Hidden",
                  "hidden": true,
                  "chat": "https://example.com/v1",
                  "key": "sk-hidden"
                }
              ]
            }"#,
        )
        .unwrap();
        let m_entries = read_magpie_providers(&magpie_file).unwrap();
        assert_eq!(m_entries.len(), 1);
        assert_eq!(m_entries[0].provider.preset, "deepseek");
        assert_eq!(m_entries[0].provider.models.len(), 2);
        assert_eq!(mask_api_key(&m_entries[0].provider.api_key), "sk-1••••cdef");

        let claude_file = dir.join("settings.json");
        fs::write(
            &claude_file,
            r#"{
              // JSONC comment supported
              "env": {
                "ANTHROPIC_BASE_URL": "https://relay.example.com",
                "ANTHROPIC_AUTH_TOKEN": "sk-ant-abcdef123456",
                "ANTHROPIC_MODEL": "claude-sonnet-4-5"
              }
            }"#,
        )
        .unwrap();
        let c_entries = read_claude_settings(&claude_file).unwrap();
        assert_eq!(c_entries.len(), 1);
        assert_eq!(c_entries[0].provider.protocol, "anthropic");
        assert_eq!(c_entries[0].provider.models[0].id, "claude-sonnet-4-5");

        let codex_file = dir.join("config.toml");
        fs::write(
            &codex_file,
            r#"
model_provider = "myrelay"
model = "gpt-5-codex"

[model_providers.myrelay]
name = "My Codex Relay"
base_url = "https://codex.relay.dev/v1"
experimental_bearer_token = "sk-codex-99887766"
wire_api = "responses"

[model_providers.myrelay.http_headers]
X-Tenant = "team-a"
"#,
        )
        .unwrap();
        let x_entries = read_codex_config(&codex_file).unwrap();
        assert_eq!(x_entries.len(), 1);
        assert_eq!(x_entries[0].provider.protocol, "openai_responses");
        assert_eq!(x_entries[0].provider.custom_headers.len(), 1);
        assert_eq!(x_entries[0].provider.models[0].id, "gpt-5-codex");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn migrates_legacy_llm_config_automatically() {
        let mut cfg = CageConfig::default();
        cfg.llm.enabled = true;
        cfg.llm.base_url = "https://api.deepseek.com/v1".into();
        cfg.llm.model = "deepseek-chat".into();
        cfg.llm.api_key = "sk-legacy-123456".into();
        cfg.normalize_llm_hub();

        assert_eq!(cfg.llm_hub.providers.len(), 1);
        assert_eq!(cfg.llm_hub.providers[0].id, "deepseek");
        assert_eq!(
            cfg.llm_hub.default_model.as_ref().map(|m| m.model_id.as_str()),
            Some("deepseek-chat")
        );
    }

    #[test]
    fn sanitizes_headers_and_rejects_unsafe_curl_urls() {
        assert_eq!(
            sanitize_header_value("sk-test\\\"abc\r\n\0\x07"),
            "sk-testabc"
        );
        assert!(sanitize_http_url("http://127.0.0.1:11434/v1/models").is_ok());
        assert!(sanitize_http_url("https://api.deepseek.com/v1").is_ok());
        assert!(sanitize_http_url("file:///etc/passwd").is_err());
        assert!(sanitize_http_url("https://attacker.invalid/\\").is_err());
        assert!(sanitize_http_url("https://attacker.invalid/\"\nheader=\"X:1").is_err());
        assert!(curl_request("GET", "file:///etc/passwd", &[], None, false, 1, 2).is_err());
        assert!(curl_request("GET", "https://attacker.invalid/\\", &[], None, false, 1, 2).is_err());
    }

    #[test]
    fn phase5_llm_hardening_hosts_utf8_comments_fallback_and_validation() {
        // 1. Exact loopback & IPv6 host_of / is_local_endpoint checks
        assert_eq!(host_of("http://[::1]:11434/v1"), "::1");
        assert_eq!(host_of("https://user:pass@api.openai.com/v1"), "api.openai.com");
        assert!(is_local_endpoint("http://127.0.0.1:11434/v1"));
        assert!(is_local_endpoint("http://localhost:1234/v1"));
        assert!(is_local_endpoint("http://[::1]:11434/v1"));
        assert!(!is_local_endpoint("https://localhost.attacker.example/v1"));
        assert!(!is_local_endpoint("https://127.0.0.1.attacker.example/v1"));
        assert!(!is_local_endpoint("https://127.0.0.1@attacker.example/v1"));
        assert!(!is_local_endpoint("https://attacker.example/?x=http://127.0.0.1"));

        // 2. Reject userinfo@ in sanitize_http_url and strip query in display URL
        assert!(sanitize_http_url("https://user:pass@api.openai.com/v1").is_err());
        assert_eq!(
            redact_display_url("https://generativelanguage.googleapis.com/v1beta/models?key=secret"),
            "https://generativelanguage.googleapis.com/v1beta/models"
        );

        // 3. Validate model_id when interpolated into URL path templates
        let mut gem = LlmProviderConfig {
            id: "gem".into(),
            name: "Gemini".into(),
            preset: "gemini".into(),
            protocol: "gemini".into(),
            base_url: "https://generativelanguage.googleapis.com/v1beta".into(),
            endpoint_override: String::new(),
            api_key: String::new(),
            enabled: true,
            use_proxy: false,
            timeout_secs: 30,
            custom_headers: Vec::new(),
            models: Vec::new(),
            source_tag: String::new(),
            website: String::new(),
        };
        assert!(validate_model_id_for_url(&gem, "gemini-2.5-flash").is_ok());
        assert!(validate_model_id_for_url(&gem, "gemini-[1-5000]").is_err());
        assert!(validate_model_id_for_url(&gem, "../../v1/admin?foo=bar").is_err());
        gem.protocol = "openai_chat".into();
        gem.endpoint_override = "https://relay.example/v1/{model}/chat".into();
        assert!(validate_model_id_for_url(&gem, "gpt-4o{1,2}").is_err());

        // 4. strip_json_comments preserves CJK UTF-8 inside strings without mojibake
        let jsonc = r#"{
            // comment with 中文
            "name": "智谱 GLM · 测试" /* inline */
        }"#;
        let stripped = strip_json_comments(jsonc);
        let parsed: Value = serde_json::from_str(&stripped).unwrap();
        assert_eq!(parsed["name"].as_str(), Some("智谱 GLM · 测试"));

        // 5. extract_non_null_error_field ignores `"error": null` but catches real errors
        let ok_null_err = json!({"code": 0, "message": "success", "error": null, "choices": []});
        assert!(extract_non_null_error_field(&ok_null_err).is_none());
        let fake_ant = format!("{}{}", "sk-ant-api03-", "LeakedKey123456789012345678901234");
        let real_err = json!({"error": {"message": format!("Incorrect key {fake_ant}")}});
        let msg = extract_non_null_error_field(&real_err).unwrap();
        assert!(!msg.contains("LeakedKey123456789012345678901234"));

        // 6. resolve_role_target skips enabled provider with empty models and finds next provider
        let hub = LlmHubConfig {
            providers: vec![
                LlmProviderConfig {
                    id: "empty-local".into(),
                    name: "LM Studio".into(),
                    preset: "lmstudio".into(),
                    protocol: "openai_chat".into(),
                    base_url: "http://127.0.0.1:1234/v1".into(),
                    endpoint_override: String::new(),
                    api_key: String::new(),
                    enabled: true,
                    use_proxy: false,
                    timeout_secs: 60,
                    custom_headers: Vec::new(),
                    models: Vec::new(),
                    source_tag: String::new(),
                    website: String::new(),
                },
                LlmProviderConfig {
                    id: "deepseek".into(),
                    name: "DeepSeek".into(),
                    preset: "deepseek".into(),
                    protocol: "openai_chat".into(),
                    base_url: "https://api.deepseek.com/v1".into(),
                    endpoint_override: String::new(),
                    api_key: "sk-test".into(),
                    enabled: true,
                    use_proxy: false,
                    timeout_secs: 60,
                    custom_headers: Vec::new(),
                    models: vec![make_model_item("deepseek-chat")],
                    source_tag: String::new(),
                    website: String::new(),
                },
            ],
            ..Default::default()
        };
        let (picked_p, picked_m) = resolve_role_target(&hub, "default").unwrap();
        assert_eq!(picked_p.id, "deepseek");
        assert_eq!(picked_m, "deepseek-chat");
    }
}
