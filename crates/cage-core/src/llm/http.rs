use super::{is_local_endpoint, truncate_str};
use crate::config::LlmProviderConfig;
use chrono::Utc;
use serde_json::Value;
use std::fs;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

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

pub(super) struct HttpReply {
    pub(super) status: u16,
    pub(super) body: String,
    pub(super) latency_ms: u64,
}

pub(super) fn sanitize_header_value(s: &str) -> String {
    s.chars()
        .filter(|&c| !c.is_control() && !matches!(c, '\r' | '\n' | '\0' | '"' | '\\'))
        .collect()
}

pub(super) fn sanitize_http_url(raw: &str) -> std::result::Result<String, String> {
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

pub(super) fn curl_request(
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

pub(super) fn build_auth_headers(provider: &LlmProviderConfig, api_key: &str) -> Vec<(String, String)> {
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

pub(super) fn diagnostic_hint_for(status: u16, err: Option<&str>, provider: &LlmProviderConfig) -> String {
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

pub(super) fn extract_non_null_error_field(v: &Value) -> Option<String> {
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

pub(super) fn extract_error_message(body: &str) -> Option<String> {
    let v: Value = serde_json::from_str(body).ok()?;
    extract_non_null_error_field(&v).or_else(|| {
        v.get("message")
            .and_then(|m| m.as_str())
            .map(|s| crate::guard::redact_secrets_in_text(s.trim()))
            .filter(|s| !s.is_empty())
    })
}
