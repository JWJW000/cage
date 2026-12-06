use super::*;
use super::probe_stdio::{
    expand_env_value, extract_init_instructions, read_bounded_line, ChildGuard, ProbeOutput,
    TempFileGuard, MAX_CURL_HEADER_BYTES, MAX_CURL_STDERR_BYTES, MAX_CURL_STDOUT_BYTES,
    MAX_SSE_EVENT_BYTES, MAX_SSE_LINE_BYTES,
};

fn curl_binary() -> &'static str {
    if Path::new("/usr/bin/curl").exists() {
        "/usr/bin/curl"
    } else {
        "curl"
    }
}

pub(super) fn sanitize_header_value(s: &str) -> String {
    s.chars()
        .filter(|&c| !c.is_control() && !matches!(c, '\r' | '\n' | '\0' | '"' | '\\'))
        .collect()
}

pub(super) fn sanitize_http_url(raw: &str) -> std::result::Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("URL 不能为空".into());
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '"' | '\'' | '\\'))
    {
        return Err("URL 包含非法控制字符、空白或引号".into());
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
        || authority.contains('@')
    {
        return Err("URL 缺少合法主机名或包含凭据".into());
    }
    Ok(format!("{scheme}://{rest}"))
}

fn extract_http_origin(safe_url: &str) -> Option<(String, String, u16)> {
    let (scheme, rest) = safe_url.split_once("://")?;
    let scheme_l = scheme.to_ascii_lowercase();
    let default_port: u16 = match scheme_l.as_str() {
        "http" => 80,
        "https" => 443,
        _ => return None,
    };
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (h, after) = bracketed.split_once(']')?;
        let p = if let Some(p_str) = after.strip_prefix(':') {
            p_str.parse::<u16>().ok()?
        } else if after.is_empty() {
            default_port
        } else {
            return None;
        };
        (h.to_ascii_lowercase(), p)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str.parse::<u16>().ok()?;
        (h.to_ascii_lowercase(), p)
    } else {
        (authority.to_ascii_lowercase(), default_port)
    };
    if host.is_empty() {
        return None;
    }
    Some((scheme_l, host, port))
}

pub(crate) struct CurlResponse {
    pub(crate) status: u16,
    pub(crate) headers: HashMap<String, String>,
    pub(crate) body: String,
}

fn parse_http_headers(raw: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("HTTP/") {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            map.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    map
}

pub(crate) fn curl_post_direct(
    url: &str,
    headers: &BTreeMap<String, String>,
    session_id: Option<&str>,
    body_json: &Value,
    timeout: Duration,
) -> std::result::Result<CurlResponse, String> {
    curl_post_direct_inner(url, headers, session_id, body_json, timeout, true)
}

fn curl_post_direct_inner(
    url: &str,
    headers: &BTreeMap<String, String>,
    session_id: Option<&str>,
    body_json: &Value,
    timeout: Duration,
    allow_env_expand: bool,
) -> std::result::Result<CurlResponse, String> {
    let safe_url = sanitize_http_url(url)?;
    let max_secs = timeout.as_secs().max(2);
    let connect_secs = max_secs.clamp(1, 5);

    let (payload_file, mut pf) = TempFileGuard::create_private("cage_mcp_req", "json")
        .map_err(|e| format!("Temp payload file error: {e}"))?;
    let (header_file, hf) = TempFileGuard::create_private("cage_mcp_hdr", "txt")
        .map_err(|e| format!("Temp header file error: {e}"))?;
    drop(hf);

    let payload_bytes =
        serde_json::to_vec(body_json).map_err(|e| format!("Failed serializing JSON: {e}"))?;
    pf.write_all(&payload_bytes)
        .and_then(|_| pf.flush())
        .map_err(|e| format!("Failed writing request body: {e}"))?;
    drop(pf);

    let mut cmd = Command::new(curl_binary());
    crate::system::clear_proxy_env(&mut cmd);
    cmd.args([
        "-q",
        "-g",
        "--noproxy",
        "*",
        "--proto",
        "=http,https",
        "--proto-redir",
        "=http,https",
        "--max-filesize",
        &MAX_CURL_STDOUT_BYTES.to_string(),
        "-sS",
    ])
        .arg("--connect-timeout")
        .arg(connect_secs.to_string())
        .arg("--max-time")
        .arg(max_secs.to_string())
        .arg("-X")
        .arg("POST")
        .arg("-D")
        .arg(&header_file.path)
        .arg("-K")
        .arg("-")
        .arg("--data-binary")
        .arg(format!("@{}", payload_file.path.display()))
        .arg("-w")
        .arg("\n__CAGE_HTTP_STATUS__:%{http_code}")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut cfg_stdin = String::new();
    cfg_stdin.push_str(&format!("url = \"{safe_url}\"\n"));
    cfg_stdin.push_str("header = \"Content-Type: application/json\"\n");
    cfg_stdin.push_str("header = \"Accept: application/json, text/event-stream\"\n");
    if let Some(sid) = session_id {
        cfg_stdin.push_str(&format!(
            "header = \"Mcp-Session-Id: {}\"\n",
            sanitize_header_value(sid)
        ));
    }
    for (k, v) in headers {
        let ck = sanitize_header_value(k.trim());
        let raw_val = if allow_env_expand {
            expand_env_value(v.trim())
        } else {
            v.trim().to_string()
        };
        let cv = sanitize_header_value(&raw_val);
        if !ck.is_empty() && !cv.is_empty() {
            cfg_stdin.push_str(&format!("header = \"{ck}: {cv}\"\n"));
        }
    }

    let mut child = cmd.spawn().map_err(|e| format!("Failed spawning curl: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(cfg_stdin.as_bytes());
    }
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_handle = std::thread::spawn(move || -> (Vec<u8>, bool) {
        let mut buf = Vec::new();
        let mut overflow = false;
        if let Some(pipe) = stdout_pipe {
            let mut limited = pipe.take((MAX_CURL_STDOUT_BYTES as u64).saturating_add(1));
            let _ = limited.read_to_end(&mut buf);
            if buf.len() > MAX_CURL_STDOUT_BYTES {
                overflow = true;
                buf.truncate(MAX_CURL_STDOUT_BYTES);
            }
        }
        (buf, overflow)
    });
    let err_handle = std::thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(pipe) = stderr_pipe {
            let mut limited = pipe.take(MAX_CURL_STDERR_BYTES as u64);
            let _ = limited.read_to_end(&mut buf);
        }
        buf
    });

    let (stdout_bytes, overflow) = out_handle.join().unwrap_or_default();
    if overflow {
        let _ = child.kill();
        let _ = child.wait();
        let _ = err_handle.join();
        return Err("MCP HTTP response exceeded 16 MiB safety limit".into());
    }
    let status_res = child
        .wait()
        .map_err(|e| format!("Failed waiting for curl: {e}"))?;
    let stderr_bytes = err_handle.join().unwrap_or_default();

    if !status_res.success() {
        let err = crate::guard::redact_secrets_in_text(
            String::from_utf8_lossy(&stderr_bytes).trim(),
        );
        return Err(if err.is_empty() {
            "HTTP request failed".into()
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
    let mut hdr_bytes = Vec::new();
    if let Ok(hf_read) = fs::File::open(&header_file.path) {
        let _ = hf_read.take(MAX_CURL_HEADER_BYTES as u64).read_to_end(&mut hdr_bytes);
    }
    let hdr_text = String::from_utf8_lossy(&hdr_bytes);
    let parsed_headers = parse_http_headers(&hdr_text);

    Ok(CurlResponse {
        status,
        headers: parsed_headers,
        body,
    })
}

pub(crate) fn extract_jsonrpc_response(body: &str, expected_id: u64) -> Option<Value> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        if super::probe_stdio::is_jsonrpc_response_for_id(&val, expected_id) {
            return Some(val);
        }
        if let Some(arr) = val.as_array() {
            for item in arr {
                if super::probe_stdio::is_jsonrpc_response_for_id(item, expected_id) {
                    return Some(item.clone());
                }
            }
        }
    }

    // Parse SSE `data:` blocks
    let mut current_data = Vec::new();
    for line in trimmed.lines() {
        let l = line.trim_end_matches('\r');
        if l.is_empty() {
            if !current_data.is_empty() {
                let joined = current_data.join("\n");
                current_data.clear();
                if let Ok(val) = serde_json::from_str::<Value>(&joined) {
                    if super::probe_stdio::is_jsonrpc_response_for_id(&val, expected_id) {
                        return Some(val);
                    }
                }
            }
        } else if let Some(rest) = l.strip_prefix("data:") {
            current_data.push(rest.trim_start().to_string());
        }
    }
    if !current_data.is_empty() {
        let joined = current_data.join("\n");
        if let Ok(val) = serde_json::from_str::<Value>(&joined) {
            if super::probe_stdio::is_jsonrpc_response_for_id(&val, expected_id) {
                return Some(val);
            }
        }
    }
    None
}

pub(super) fn resolve_sse_endpoint(base_url: &str, endpoint: &str) -> std::result::Result<String, String> {
    let safe_base = sanitize_http_url(base_url)?;
    let base_origin = extract_http_origin(&safe_base)
        .ok_or_else(|| "Invalid SSE base URL origin".to_string())?;
    let ep = endpoint.trim();
    if ep.is_empty() || ep.starts_with("//") {
        return Err("Invalid SSE endpoint URL".into());
    }
    let resolved = if ep.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("http://"))
        || ep.get(..8).is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        ep.to_string()
    } else if let Some((scheme, rest)) = safe_base.split_once("://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if ep.starts_with('/') {
            format!("{scheme}://{authority}{ep}")
        } else {
            let base_no_query = safe_base.split(['?', '#']).next().unwrap_or(&safe_base);
            match base_no_query.rfind('/') {
                Some(idx) if idx > scheme.len() + 3 => format!("{}{ep}", &base_no_query[..=idx]),
                _ => format!("{scheme}://{authority}/{ep}"),
            }
        }
    } else {
        return Err("Invalid SSE base URL".into());
    };
    let safe_target = sanitize_http_url(&resolved)?;
    let target_origin = extract_http_origin(&safe_target)
        .ok_or_else(|| "Invalid SSE endpoint origin".to_string())?;
    if target_origin != base_origin {
        return Err(
            "SSE endpoint origin mismatch rejected to prevent cross-origin SSRF and auth header leakage"
                .into(),
        );
    }
    Ok(safe_target)
}

#[derive(Debug)]
enum SseEventMsg {
    Endpoint(String),
    Json(Value),
}

fn probe_legacy_sse(
    url: &str,
    headers: &BTreeMap<String, String>,
    timeout: Duration,
    allow_env_expand: bool,
) -> std::result::Result<ProbeOutput, String> {
    let safe_url = sanitize_http_url(url)?;
    let max_secs = timeout.as_secs().max(2);
    let connect_secs = max_secs.clamp(1, 5);

    let mut cmd = Command::new(curl_binary());
    crate::system::clear_proxy_env(&mut cmd);
    cmd.args([
        "-q",
        "-g",
        "--noproxy",
        "*",
        "--proto",
        "=http,https",
        "--proto-redir",
        "=http,https",
        "-sS",
        "-N",
    ])
        .arg("--connect-timeout")
        .arg(connect_secs.to_string())
        .arg("--max-time")
        .arg(max_secs.to_string())
        .arg("-K")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut cfg_stdin = String::new();
    cfg_stdin.push_str(&format!("url = \"{safe_url}\"\n"));
    cfg_stdin.push_str("header = \"Accept: text/event-stream\"\n");
    for (k, v) in headers {
        let ck = sanitize_header_value(k.trim());
        let raw_val = if allow_env_expand {
            expand_env_value(v.trim())
        } else {
            v.trim().to_string()
        };
        let cv = sanitize_header_value(&raw_val);
        if !ck.is_empty() && !cv.is_empty() {
            cfg_stdin.push_str(&format!("header = \"{ck}: {cv}\"\n"));
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed spawning SSE curl: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(cfg_stdin.as_bytes());
    }
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "Failed opening SSE stdout".to_string())?;
    let _guard = ChildGuard::new(child);

    let (tx, rx) = mpsc::sync_channel::<SseEventMsg>(64);
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let mut cur_event = String::new();
        let mut cur_data: Vec<String> = Vec::new();
        let mut cur_data_bytes = 0usize;
        while let Ok(n) = read_bounded_line(&mut reader, &mut line, MAX_SSE_LINE_BYTES) {
            if n == 0 {
                break;
            }
            let l = line.trim_end_matches(&['\r', '\n'][..]);
            if l.is_empty() {
                if !cur_data.is_empty() {
                    let data = cur_data.join("\n");
                    cur_data.clear();
                    cur_data_bytes = 0;
                    if cur_event == "endpoint"
                        || (!data.trim_start().starts_with('{') && cur_event.is_empty())
                    {
                        if tx.send(SseEventMsg::Endpoint(data)).is_err() {
                            break;
                        }
                    } else if let Ok(v) = serde_json::from_str::<Value>(&data) {
                        if super::probe_stdio::is_jsonrpc_response(&v)
                            && tx.send(SseEventMsg::Json(v)).is_err()
                        {
                            break;
                        }
                    }
                }
                cur_event.clear();
                continue;
            }
            if let Some(ev) = l.strip_prefix("event:") {
                cur_event = ev.trim().to_string();
            } else if let Some(d) = l.strip_prefix("data:") {
                let piece = d.trim_start();
                if cur_data_bytes.saturating_add(piece.len()) > MAX_SSE_EVENT_BYTES {
                    cur_data.clear();
                    break;
                }
                cur_data_bytes += piece.len();
                cur_data.push(piece.to_string());
            }
        }
    });

    let deadline = Instant::now() + timeout;
    let endpoint = loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err("Timed out waiting for SSE endpoint event".into());
        }
        match rx.recv_timeout(rem) {
            Ok(SseEventMsg::Endpoint(ep)) => break resolve_sse_endpoint(&safe_url, &ep)?,
            Ok(SseEventMsg::Json(_)) => continue,
            Err(_) => return Err("SSE stream closed before endpoint event".into()),
        }
    };

    let wait_sse_id = |expected_id: u64, dl: Instant| -> std::result::Result<Value, String> {
        loop {
            let rem = dl.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err("Timed out waiting for SSE JSON-RPC response".into());
            }
            match rx.recv_timeout(rem) {
                Ok(SseEventMsg::Json(val)) => {
                    if super::probe_stdio::is_jsonrpc_response_for_id(&val, expected_id) {
                        if let Some(err) = val.get("error") {
                            let msg = err
                                .get("message")
                                .and_then(|m| m.as_str())
                                .unwrap_or("JSON-RPC error");
                            return Err(format!("JSON-RPC error: {msg}"));
                        }
                        return Ok(val);
                    }
                }
                Ok(SseEventMsg::Endpoint(_)) => continue,
                Err(_) => return Err("SSE stream closed waiting for response".into()),
            }
        }
    };

    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "cage", "version": env!("CARGO_PKG_VERSION") }
        }
    });
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err("SSE probe timed out before initialize".into());
    }
    let init_reply =
        curl_post_direct_inner(&endpoint, headers, None, &init_req, rem, allow_env_expand)?;
    if init_reply.status >= 400 {
        return Err(format!("SSE POST initialize returned HTTP {}", init_reply.status));
    }
    let init_resp = match extract_jsonrpc_response(&init_reply.body, 1) {
        Some(v) => v,
        None => wait_sse_id(1, deadline)?,
    };
    if let Some(err) = init_resp.get("error") {
        let msg = err
            .get("message")
            .and_then(|m| m.as_str())
            .unwrap_or("JSON-RPC error");
        return Err(format!("JSON-RPC error: {msg}"));
    }
    let instructions = extract_init_instructions(&init_resp);

    let notif = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err("SSE probe timed out after initialize".into());
    }
    let _ = curl_post_direct_inner(&endpoint, headers, None, &notif, rem, allow_env_expand);

    let mut all_tools = Vec::new();
    let mut cursor: Option<String> = None;
    let mut seen_cursors: HashSet<String> = HashSet::new();
    let mut req_id = 2u64;

    for page in 0..10 {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err("SSE tools/list timed out".into());
        }
        let params = match &cursor {
            Some(c) => json!({ "cursor": c }),
            None => json!({}),
        };
        let list_req = json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/list",
            "params": params
        });
        let list_reply =
            curl_post_direct_inner(&endpoint, headers, None, &list_req, rem, allow_env_expand)?;
        if list_reply.status >= 400 {
            return Err(format!("SSE POST tools/list returned HTTP {}", list_reply.status));
        }
        let resp = match extract_jsonrpc_response(&list_reply.body, req_id) {
            Some(v) => v,
            None => wait_sse_id(req_id, deadline)?,
        };
        if let Some(err) = resp.get("error") {
            let msg = err
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("JSON-RPC error");
            return Err(format!("JSON-RPC error: {msg}"));
        }
        let result = resp.get("result").cloned().unwrap_or_else(|| json!({}));
        all_tools.extend(parse_tools_from_result(&result));

        let next = result
            .get("nextCursor")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        if let Some(c) = next {
            if !seen_cursors.insert(c.clone()) {
                return Err("MCP SSE server returned cyclic tools/list pagination cursor".into());
            }
            if page == 9 {
                return Err(
                    "MCP SSE server tools/list exceeded 10-page limit; refusing truncated tool list"
                        .into(),
                );
            }
            cursor = Some(c);
            req_id += 1;
        } else {
            break;
        }
    }

    Ok(ProbeOutput {
        tools: all_tools,
        instructions,
    })
}

pub(super) fn probe_http(
    spec: &McpServerSpec,
    timeout: Duration,
    untrusted_project: bool,
) -> std::result::Result<ProbeOutput, String> {
    let allow_env_expand = !untrusted_project;
    let url = spec
        .url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing HTTP/SSE URL".to_string())?;

    let deadline = Instant::now() + timeout;
    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {
                "name": "cage",
                "version": env!("CARGO_PKG_VERSION")
            }
        }
    });

    let init_reply =
        curl_post_direct_inner(url, &spec.headers, None, &init_req, timeout, allow_env_expand)?;
    if matches!(init_reply.status, 404 | 405) {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err("HTTP/SSE probe timed out".into());
        }
        return probe_legacy_sse(url, &spec.headers, rem, allow_env_expand);
    }
    if init_reply.status >= 400 || init_reply.status == 0 {
        return Err(format!("HTTP initialize failed with status {}", init_reply.status));
    }

    let init_resp = extract_jsonrpc_response(&init_reply.body, 1)
        .ok_or_else(|| "Invalid JSON-RPC initialize response over HTTP".to_string())?;
    if let Some(err) = init_resp.get("error") {
        let msg = err
            .get("message")
            .and_then(|m| m.as_str())
            .unwrap_or("JSON-RPC error");
        return Err(format!("JSON-RPC error: {msg}"));
    }
    let instructions = extract_init_instructions(&init_resp);

    let session_id = init_reply.headers.get("mcp-session-id").cloned();

    let notif = json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    });
    let rem = deadline.saturating_duration_since(Instant::now()).max(Duration::from_secs(1));
    let _ = curl_post_direct_inner(
        url,
        &spec.headers,
        session_id.as_deref(),
        &notif,
        rem,
        allow_env_expand,
    );

    let mut all_tools = Vec::new();
    let mut cursor: Option<String> = None;
    let mut seen_cursors: HashSet<String> = HashSet::new();
    let mut req_id = 2u64;

    for page in 0..10 {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err("HTTP tools/list timed out".into());
        }
        let params = match &cursor {
            Some(c) => json!({ "cursor": c }),
            None => json!({}),
        };
        let list_req = json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/list",
            "params": params
        });
        let list_reply = curl_post_direct_inner(
            url,
            &spec.headers,
            session_id.as_deref(),
            &list_req,
            rem.max(Duration::from_secs(1)),
            allow_env_expand,
        )?;
        if list_reply.status >= 400 || list_reply.status == 0 {
            return Err(format!("HTTP tools/list failed with status {}", list_reply.status));
        }
        let list_resp = extract_jsonrpc_response(&list_reply.body, req_id)
            .ok_or_else(|| "Invalid JSON-RPC tools/list response over HTTP".to_string())?;
        if let Some(err) = list_resp.get("error") {
            let msg = err
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("JSON-RPC error");
            return Err(format!("JSON-RPC error: {msg}"));
        }

        let result = list_resp.get("result").cloned().unwrap_or_else(|| json!({}));
        all_tools.extend(parse_tools_from_result(&result));

        let next = result
            .get("nextCursor")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        if let Some(c) = next {
            if !seen_cursors.insert(c.clone()) {
                return Err("MCP HTTP server returned cyclic tools/list pagination cursor".into());
            }
            if page == 9 {
                return Err(
                    "MCP HTTP server tools/list exceeded 10-page limit; refusing truncated tool list"
                        .into(),
                );
            }
            cursor = Some(c);
            req_id += 1;
        } else {
            break;
        }
    }

    Ok(ProbeOutput {
        tools: all_tools,
        instructions,
    })
}

