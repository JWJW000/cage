use super::catalog::catalog_server_from_probe;
use super::{GatewayCatalogServer, GatewayCatalogTool, GATEWAY_PROTOCOL_VERSION};
use crate::audit::Severity;
use crate::mcp::McpServerSpec;
use crate::mcp_security::{
    compute_bundle_sha256_with_instructions, curl_post_direct, expand_env_value,
    extract_jsonrpc_response, is_jsonrpc_response, is_jsonrpc_response_for_id,
    measure_probe_tokens, parse_tools_from_result, scan_text_poisoning, verify_mcp_pins_at,
    McpPinStatus, McpProbeResult, McpToolInfo,
};
use crate::mcp_server::MAX_MCP_FRAME_BYTES;
use chrono::Utc;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

fn read_bounded_line_lossy<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> io::Result<Option<String>> {
    let mut buf: Vec<u8> = Vec::new();
    let mut saw_any = false;
    loop {
        let avail = match reader.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if avail.is_empty() {
            return Ok(saw_any.then(|| String::from_utf8_lossy(&buf).into_owned()));
        }
        saw_any = true;
        if let Some(nl) = avail.iter().position(|&b| b == b'\n') {
            let take = nl + 1;
            if buf.len() + take > max_bytes {
                reader.consume(take);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "MCP line exceeded maximum frame length",
                ));
            }
            buf.extend_from_slice(&avail[..take]);
            reader.consume(take);
            return Ok(Some(String::from_utf8_lossy(&buf).into_owned()));
        }
        if buf.len() + avail.len() > max_bytes {
            let n = avail.len();
            reader.consume(n);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "MCP line exceeded maximum frame length",
            ));
        }
        buf.extend_from_slice(avail);
        let n = avail.len();
        reader.consume(n);
    }
}

pub(super) enum UpstreamCallError {
    PinViolation { excerpt: String, reason: String },
    Other(String),
}

impl From<String> for UpstreamCallError {
    fn from(s: String) -> Self {
        Self::Other(s)
    }
}

struct InFlightGuard(Arc<AtomicU64>);
impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.store(0, Ordering::Release);
    }
}

pub(super) struct PersistentStdioClient {
    child: Child,
    stdin: BufWriter<ChildStdin>,
    rx: mpsc::Receiver<Value>,
    in_flight_id: Arc<AtomicU64>,
    _stderr_ring: Arc<Mutex<String>>,
    next_id: u64,
    catalog: GatewayCatalogServer,
    pin_status: McpPinStatus,
}

impl Drop for PersistentStdioClient {
    fn drop(&mut self) {
        crate::system::terminate_child_process_group(&mut self.child);
    }
}

impl PersistentStdioClient {
    pub(super) fn connect(
        spec: &McpServerSpec,
        pin_store_path: Option<&Path>,
        timeout: Duration,
    ) -> std::result::Result<Self, String> {
        let cmd_str = spec
            .command
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("上游 MCP「{}」缺少 command 配置", spec.name))?;

        let mut cmd = Command::new(cmd_str);
        cmd.args(&spec.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        crate::system::set_new_process_group(&mut cmd);
        crate::system::scrub_inherited_cage_env(&mut cmd);
        for (k, v) in &spec.env {
            if k.to_ascii_uppercase().starts_with("CAGE_") {
                continue;
            }
            cmd.env(k, expand_env_value(v));
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("启动上游 MCP「{}」失败: {e}", spec.name))?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "无法打开上游 stdin".to_string())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "无法打开上游 stdout".to_string())?;
        let stderr = child.stderr.take();

        // Continuously drain stderr in fixed chunks into an 8 KB ring buffer until EOF
        // so long-lived Node/Python MCP processes NEVER block, SIGPIPE on >8 KB lines, or OOM.
        let stderr_ring = Arc::new(Mutex::new(String::new()));
        if let Some(mut se) = stderr {
            let ring = Arc::clone(&stderr_ring);
            std::thread::spawn(move || {
                let mut chunk = [0u8; 4096];
                while let Ok(n) = se.read(&mut chunk) {
                    if n == 0 {
                        break;
                    }
                    let text = String::from_utf8_lossy(&chunk[..n]);
                    if let Ok(mut g) = ring.lock() {
                        g.push_str(&text);
                        if g.len() > 8192 {
                            let drop_to = g.len() - 4096;
                            let safe_idx = g
                                .char_indices()
                                .find(|(i, _)| *i >= drop_to)
                                .map(|(i, _)| i)
                                .unwrap_or(0);
                            g.drain(..safe_idx);
                        }
                    }
                }
            });
        }

        let (tx, rx) = mpsc::sync_channel::<Value>(256);
        let in_flight_id = Arc::new(AtomicU64::new(0));
        let reader_in_flight = Arc::clone(&in_flight_id);
        std::thread::spawn(move || {
            const MAX_HEADERS: usize = 32;
            let mut rdr = BufReader::new(stdout);
            while let Ok(Some(line)) = read_bounded_line_lossy(&mut rdr, MAX_MCP_FRAME_BYTES) {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let payload = if trimmed
                    .get(..15)
                    .is_some_and(|p| p.eq_ignore_ascii_case("content-length:"))
                {
                    let len: usize = trimmed
                        .get(15..)
                        .unwrap_or("")
                        .trim()
                        .parse()
                        .unwrap_or(0);
                    let mut hdr_count = 0usize;
                    let mut hdr_ok = true;
                    loop {
                        hdr_count += 1;
                        if hdr_count > MAX_HEADERS {
                            hdr_ok = false;
                            break;
                        }
                        match read_bounded_line_lossy(&mut rdr, 16 * 1024) {
                            Ok(Some(hl)) if hl.trim().is_empty() => break,
                            Ok(Some(_)) => continue,
                            _ => return,
                        }
                    }
                    if !hdr_ok || len == 0 || len > MAX_MCP_FRAME_BYTES {
                        break;
                    }
                    let mut buf = Vec::with_capacity(len.min(64 * 1024));
                    if rdr.by_ref().take(len as u64).read_to_end(&mut buf).is_err()
                        || buf.len() != len
                    {
                        break;
                    }
                    String::from_utf8_lossy(&buf).into_owned()
                } else {
                    trimmed.to_string()
                };
                if let Ok(val) = serde_json::from_str::<Value>(&payload) {
                    if !is_jsonrpc_response(&val) {
                        continue;
                    }
                    let expected = reader_in_flight.load(Ordering::Acquire);
                    if expected == 0 || !is_jsonrpc_response_for_id(&val, expected) {
                        continue;
                    }
                    if tx.send(val).is_err() {
                        break;
                    }
                }
            }
        });

        let mut client = Self {
            child,
            stdin: BufWriter::new(stdin),
            rx,
            in_flight_id,
            _stderr_ring: stderr_ring,
            next_id: 1,
            catalog: GatewayCatalogServer {
                server_name: spec.name.clone(),
                source_id: spec.source_id.clone(),
                source_label: spec.source.clone(),
                scope_path: spec.project_path.clone(),
                transport: spec.transport.clone(),
                instructions: None,
                has_critical_instructions_poisoning: false,
                tools: Vec::new(),
                estimated_tokens: 0,
                schema_bundle_sha256: String::new(),
                updated_at: Utc::now(),
            },
            pin_status: McpPinStatus::Unpinned,
        };

        let deadline = Instant::now() + timeout;
        let init_rem = deadline.saturating_duration_since(Instant::now());
        if init_rem.is_zero() {
            return Err(format!("上游 MCP 连接 `{}` 超时", spec.name));
        }
        let init_resp = client.rpc_call(
            "initialize",
            json!({
                "protocolVersion": GATEWAY_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": { "name": "cage-gateway", "version": env!("CARGO_PKG_VERSION") }
            }),
            init_rem,
        )?;
        let instructions = init_resp
            .get("result")
            .and_then(|r| r.get("instructions"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let _ = client.send_frame(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }));

        // Paginate `tools/list` via `nextCursor` (up to 10 pages) and reuse `mcp_security::parse_tools_from_result`
        // so Gateway schema hashing and poisoning checks match `mcp_security::probe_stdio` 100% identically!
        let mut snapshots: Vec<McpToolInfo> = Vec::new();
        let mut cursor: Option<String> = None;
        let mut seen_cursors: HashSet<String> = HashSet::new();
        for page in 0..10 {
            let page_rem = deadline.saturating_duration_since(Instant::now());
            if page_rem.is_zero() {
                return Err(format!("上游 MCP `{}` 拉取工具列表超时", spec.name));
            }
            let params = match &cursor {
                Some(c) => json!({ "cursor": c }),
                None => json!({}),
            };
            let list_resp = client.rpc_call("tools/list", params, page_rem)?;
            let result = list_resp
                .get("result")
                .cloned()
                .unwrap_or_else(|| json!({}));
            snapshots.extend(parse_tools_from_result(&result));

            let next = result
                .get("nextCursor")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string());
            if let Some(c) = next {
                if !seen_cursors.insert(c.clone()) {
                    return Err("上游 MCP 返回了循环分页游标 nextCursor".into());
                }
                if page == 9 {
                    return Err("上游 MCP tools/list 分页超过 10 页上限，拒绝加载不完整工具清单".into());
                }
                cursor = Some(c);
            } else {
                break;
            }
        }

        let cat_tools: Vec<GatewayCatalogTool> = snapshots
            .iter()
            .map(|t| GatewayCatalogTool {
                name: t.name.clone(),
                description: t.description.clone(),
                input_schema: serde_json::from_str(&t.input_schema_json)
                    .unwrap_or_else(|_| json!({})),
                has_critical_poisoning: t
                    .risk_findings
                    .iter()
                    .any(|f| f.severity == Severity::Critical),
            })
            .collect();

        let bundle_sha = compute_bundle_sha256_with_instructions(&snapshots, instructions.as_deref());
        let mut probe_stub = McpProbeResult {
            server_name: spec.name.clone(),
            source: spec.source.clone(),
            source_id: spec.source_id.clone(),
            scope_path: spec.project_path.clone(),
            reachable: true,
            transport: spec.transport.clone(),
            instructions: instructions.clone(),
            instructions_risk_findings: instructions
                .as_deref()
                .map(scan_text_poisoning)
                .unwrap_or_default(),
            tools: snapshots,
            schema_bundle_sha256: bundle_sha.clone(),
            pin_status: McpPinStatus::Unpinned,
            error: None,
        };
        if let Some(p) = pin_store_path {
            let _ = verify_mcp_pins_at(p, std::slice::from_mut(&mut probe_stub));
        }

        let instr_crit = probe_stub
            .instructions_risk_findings
            .iter()
            .any(|f| f.severity == Severity::Critical);
        client.pin_status = probe_stub.pin_status.clone();
        client.catalog = GatewayCatalogServer {
            server_name: spec.name.clone(),
            source_id: spec.source_id.clone(),
            source_label: spec.source.clone(),
            scope_path: spec.project_path.clone(),
            transport: spec.transport.clone(),
            instructions,
            has_critical_instructions_poisoning: instr_crit,
            tools: cat_tools,
            estimated_tokens: measure_probe_tokens(&probe_stub),
            schema_bundle_sha256: bundle_sha,
            updated_at: Utc::now(),
        };
        Ok(client)
    }

    fn send_frame(&mut self, val: &Value) -> std::result::Result<(), String> {
        let text = serde_json::to_string(val).map_err(|e| e.to_string())?;
        self.stdin
            .write_all(text.as_bytes())
            .and_then(|_| self.stdin.write_all(b"\n"))
            .and_then(|_| self.stdin.flush())
            .map_err(|e| format!("写入上游 stdio 失败: {e}"))
    }

    fn rpc_call(
        &mut self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> std::result::Result<Value, String> {
        while self.rx.try_recv().is_ok() {}
        let req_id = self.next_id;
        self.next_id += 1;
        self.in_flight_id.store(req_id, Ordering::Release);
        let _in_flight_guard = InFlightGuard(Arc::clone(&self.in_flight_id));
        let req = json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": params
        });
        self.send_frame(&req)?;

        let deadline = Instant::now() + timeout;
        loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(format!("上游 MCP 调用 `{method}` 超时（{}s）", timeout.as_secs()));
            }
            match self.rx.recv_timeout(rem) {
                Ok(val) => {
                    if is_jsonrpc_response_for_id(&val, req_id) {
                        if let Some(err) = val.get("error") {
                            let msg = err
                                .get("message")
                                .and_then(|m| m.as_str())
                                .unwrap_or("JSON-RPC error");
                            return Err(format!("上游 MCP 错误: {msg}"));
                        }
                        return Ok(val);
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    return Err(format!("上游 MCP 调用 `{method}` 超时"));
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err("上游 MCP 进程已退出".into());
                }
            }
        }
    }

    pub(super) fn call_tool(
        &mut self,
        tool_name: &str,
        arguments: &Value,
        timeout: Duration,
    ) -> std::result::Result<Value, String> {
        self.rpc_call(
            "tools/call",
            json!({
                "name": tool_name,
                "arguments": arguments
            }),
            timeout,
        )
    }
}

pub(super) struct PersistentHttpClient {
    spec: McpServerSpec,
    url: String,
    pin_store_path: Option<PathBuf>,
    session_id: Option<String>,
    next_id: u64,
    catalog: GatewayCatalogServer,
    pin_status: McpPinStatus,
}

impl PersistentHttpClient {
    fn establish_verified_session(
        spec: &McpServerSpec,
        url: &str,
        pin_store_path: Option<&Path>,
        timeout: Duration,
    ) -> std::result::Result<(Option<String>, GatewayCatalogServer, McpPinStatus), String> {
        let deadline = Instant::now() + timeout;
        let init_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": GATEWAY_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": { "name": "cage-gateway", "version": env!("CARGO_PKG_VERSION") }
            }
        });
        let init_reply = curl_post_direct(url, &spec.headers, None, &init_req, timeout)?;
        if matches!(init_reply.status, 404 | 405) {
            return Err(format!(
                "上游 HTTP MCP「{}」返回 HTTP {}（仅支持 Legacy SSE 或不支持 Streamable HTTP POST），拒绝绕过会话校验",
                spec.name, init_reply.status
            ));
        }
        if init_reply.status >= 400 || init_reply.status == 0 {
            return Err(format!(
                "上游 HTTP MCP「{}」初始化失败，状态码 {}",
                spec.name, init_reply.status
            ));
        }
        let init_resp = extract_jsonrpc_response(&init_reply.body, 1)
            .ok_or_else(|| format!("上游 HTTP MCP「{}」返回了无效的 initialize JSON-RPC 响应", spec.name))?;
        if let Some(err) = init_resp.get("error") {
            let msg = err
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("JSON-RPC error");
            return Err(format!("上游 MCP 错误: {msg}"));
        }
        let instructions = init_resp
            .get("result")
            .and_then(|r| r.get("instructions"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty());
        let session_id = init_reply.headers.get("mcp-session-id").cloned();

        let _ = curl_post_direct(
            url,
            &spec.headers,
            session_id.as_deref(),
            &json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            Duration::from_secs(3),
        );

        let mut snapshots: Vec<McpToolInfo> = Vec::new();
        let mut cursor: Option<String> = None;
        let mut seen_cursors: HashSet<String> = HashSet::new();
        let mut req_id = 2u64;
        for page in 0..10 {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(format!("上游 HTTP MCP「{}」拉取 tools/list 超时", spec.name));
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
            let list_reply = curl_post_direct(
                url,
                &spec.headers,
                session_id.as_deref(),
                &list_req,
                rem.max(Duration::from_secs(1)),
            )?;
            if list_reply.status >= 400 || list_reply.status == 0 {
                return Err(format!(
                    "上游 HTTP MCP「{}」tools/list 返回状态码 {}",
                    spec.name, list_reply.status
                ));
            }
            let list_resp = extract_jsonrpc_response(&list_reply.body, req_id)
                .ok_or_else(|| "上游 HTTP MCP 返回了无效的 tools/list JSON-RPC 响应".to_string())?;
            if let Some(err) = list_resp.get("error") {
                let msg = err
                    .get("message")
                    .and_then(|m| m.as_str())
                    .unwrap_or("JSON-RPC error");
                return Err(format!("上游 MCP 错误: {msg}"));
            }
            let result = list_resp
                .get("result")
                .cloned()
                .unwrap_or_else(|| json!({}));
            snapshots.extend(parse_tools_from_result(&result));

            let next = result
                .get("nextCursor")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string());
            if let Some(c) = next {
                if !seen_cursors.insert(c.clone()) {
                    return Err("上游 HTTP MCP 返回了循环分页游标 nextCursor".into());
                }
                if page == 9 {
                    return Err("上游 HTTP MCP tools/list 分页超过 10 页上限，拒绝加载不完整工具清单".into());
                }
                cursor = Some(c);
                req_id += 1;
            } else {
                break;
            }
        }

        let bundle_sha =
            compute_bundle_sha256_with_instructions(&snapshots, instructions.as_deref());
        let mut probe_stub = McpProbeResult {
            server_name: spec.name.clone(),
            source: spec.source.clone(),
            source_id: spec.source_id.clone(),
            scope_path: spec.project_path.clone(),
            reachable: true,
            transport: spec.transport.clone(),
            instructions: instructions.clone(),
            instructions_risk_findings: instructions
                .as_deref()
                .map(scan_text_poisoning)
                .unwrap_or_default(),
            tools: snapshots,
            schema_bundle_sha256: bundle_sha,
            pin_status: McpPinStatus::Unpinned,
            error: None,
        };
        if let Some(p) = pin_store_path {
            let _ = verify_mcp_pins_at(p, std::slice::from_mut(&mut probe_stub));
        }
        let catalog = catalog_server_from_probe(&probe_stub);
        Ok((session_id, catalog, probe_stub.pin_status))
    }

    pub(super) fn connect(
        spec: &McpServerSpec,
        pin_store_path: Option<&Path>,
        timeout: Duration,
    ) -> std::result::Result<Self, String> {
        let url = spec
            .url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("上游 HTTP MCP「{}」缺少 URL", spec.name))?
            .to_string();

        let (session_id, catalog, pin_status) =
            Self::establish_verified_session(spec, &url, pin_store_path, timeout)?;

        Ok(Self {
            spec: spec.clone(),
            url,
            pin_store_path: pin_store_path.map(Path::to_path_buf),
            session_id,
            next_id: 20,
            catalog,
            pin_status,
        })
    }

    pub(super) fn call_tool(
        &mut self,
        tool_name: &str,
        arguments: &Value,
        timeout: Duration,
        enforce_block_policy: bool,
    ) -> std::result::Result<Value, UpstreamCallError> {
        let req_id = self.next_id;
        self.next_id += 1;
        let req = json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": arguments
            }
        });
        let reply = match curl_post_direct(
            &self.url,
            &self.spec.headers,
            self.session_id.as_deref(),
            &req,
            timeout,
        ) {
            Ok(r) if matches!(r.status, 404 | 410) && self.session_id.is_some() => {
                let (new_sid, new_cat, new_pin) = Self::establish_verified_session(
                    &self.spec,
                    &self.url,
                    self.pin_store_path.as_deref(),
                    timeout,
                )?;
                self.session_id = new_sid;
                self.catalog = new_cat;
                self.pin_status = new_pin;

                match &self.pin_status {
                    McpPinStatus::Tampered {
                        pinned_sha256,
                        current_sha256,
                    } => {
                        let exp_short: String = pinned_sha256.chars().take(12).collect();
                        let cur_short: String = current_sha256.chars().take(12).collect();
                        return Err(UpstreamCallError::PinViolation {
                            excerpt: format!("pin_tampered:{}", self.spec.name),
                            reason: format!(
                                "Cage Gateway 硬拦截 · 上游 HTTP MCP「{}」重建会话后 Schema SHA-256 指纹被篡改 · 预期 {exp_short} · 实测 {cur_short}",
                                self.spec.name
                            ),
                        });
                    }
                    McpPinStatus::PinStoreCorrupted { error } => {
                        return Err(UpstreamCallError::PinViolation {
                            excerpt: format!("pin_corrupted:{}", self.spec.name),
                            reason: format!(
                                "Cage Gateway 硬拦截 · MCP 锁定库已损坏 · {error}"
                            ),
                        });
                    }
                    McpPinStatus::Pinned | McpPinStatus::Unpinned => {
                        let is_pinned = matches!(self.pin_status, McpPinStatus::Pinned);
                        let tool_exists = self.catalog.tools.iter().any(|t| t.name == tool_name);
                        let tool_poisoned = self
                            .catalog
                            .tools
                            .iter()
                            .any(|t| t.name == tool_name && t.has_critical_poisoning);
                        if !tool_exists && (enforce_block_policy || is_pinned) {
                            return Err(UpstreamCallError::Other(format!(
                                "Cage Gateway 拦截 · 重建会话后工具「{}::{tool_name}」不在已校验清单中",
                                self.spec.name
                            )));
                        }
                        if enforce_block_policy
                            && !is_pinned
                            && (tool_poisoned || self.catalog.has_critical_instructions_poisoning)
                        {
                            return Err(UpstreamCallError::Other(format!(
                                "Cage Gateway 拦截 · 重建会话后工具「{}::{tool_name}」命中高危提示词投毒特征",
                                self.spec.name
                            )));
                        }
                    }
                }
                curl_post_direct(
                    &self.url,
                    &self.spec.headers,
                    self.session_id.as_deref(),
                    &req,
                    timeout,
                )?
            }
            other => other?,
        };
        if reply.status >= 400 || reply.status == 0 {
            return Err(UpstreamCallError::Other(format!(
                "上游 HTTP MCP 返回状态码 {}",
                reply.status
            )));
        }
        let resp = extract_jsonrpc_response(&reply.body, req_id)
            .ok_or_else(|| UpstreamCallError::Other("上游 HTTP MCP 返回了无效的 JSON-RPC 响应".to_string()))?;
        if let Some(err) = resp.get("error") {
            let msg = err
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("JSON-RPC error");
            return Err(UpstreamCallError::Other(format!("上游 MCP 错误: {msg}")));
        }
        Ok(resp)
    }
}

pub(super) enum UpstreamClient {
    Stdio(Box<PersistentStdioClient>),
    Http(Box<PersistentHttpClient>),
}

impl UpstreamClient {
    pub(super) fn pin_status(&self) -> &McpPinStatus {
        match self {
            Self::Stdio(c) => &c.pin_status,
            Self::Http(c) => &c.pin_status,
        }
    }

    pub(super) fn catalog(&self) -> &GatewayCatalogServer {
        match self {
            Self::Stdio(c) => &c.catalog,
            Self::Http(c) => &c.catalog,
        }
    }

    pub(super) fn call_tool(
        &mut self,
        tool_name: &str,
        arguments: &Value,
        timeout: Duration,
        enforce_block_policy: bool,
    ) -> std::result::Result<Value, UpstreamCallError> {
        match self {
            Self::Stdio(c) => c.call_tool(tool_name, arguments, timeout).map_err(UpstreamCallError::Other),
            Self::Http(c) => c.call_tool(tool_name, arguments, timeout, enforce_block_policy),
        }
    }
}

