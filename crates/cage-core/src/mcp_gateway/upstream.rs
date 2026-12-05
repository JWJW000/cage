use super::catalog::catalog_server_from_probe;
use super::{GatewayCatalogServer, GatewayCatalogTool, GATEWAY_PROTOCOL_VERSION};
use crate::audit::Severity;
use crate::mcp::McpServerSpec;
use crate::mcp_security::{
    compute_bundle_sha256_with_instructions, curl_post_direct, extract_jsonrpc_response,
    measure_probe_tokens, parse_tools_from_result, probe_mcp_server_with_timeout,
    scan_text_poisoning, verify_mcp_pins_at, McpPinStatus, McpProbeResult, McpToolInfo,
};
use crate::mcp_server::{read_bounded_line, MAX_MCP_FRAME_BYTES};
use chrono::Utc;
use serde_json::{json, Value};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Persistent Lazy Upstream Clients (Stdio + Streamable HTTP)
// ---------------------------------------------------------------------------

pub(super) struct PersistentStdioClient {
    child: Child,
    stdin: BufWriter<ChildStdin>,
    rx: mpsc::Receiver<Value>,
    _stderr_ring: Arc<Mutex<String>>,
    next_id: u64,
    catalog: GatewayCatalogServer,
    pin_status: McpPinStatus,
}

impl Drop for PersistentStdioClient {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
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
        for (k, v) in &spec.env {
            cmd.env(k, v);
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

        // Continuously drain stderr into a bounded 8 KB ring buffer (using bounded line reads)
        // so long-lived Node/Python MCP processes NEVER block, SIGPIPE, or OOM on unbounded stderr!
        let stderr_ring = Arc::new(Mutex::new(String::new()));
        if let Some(se) = stderr {
            let ring = Arc::clone(&stderr_ring);
            std::thread::spawn(move || {
                let mut rdr = BufReader::new(se);
                while let Ok(Some(line)) = read_bounded_line(&mut rdr, 8192) {
                    if let Ok(mut g) = ring.lock() {
                        g.push_str(&line);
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

        // Background stdout JSON-RPC frame reader (supports both NDJSON and case-insensitive Content-Length,
        // with strict 16 MiB per-line/frame cap, header-count cap, and UTF-8 safe prefix slicing)
        let (tx, rx) = mpsc::channel::<Value>();
        std::thread::spawn(move || {
            const MAX_HEADERS: usize = 32;
            let mut rdr = BufReader::new(stdout);
            while let Ok(Some(line)) = read_bounded_line(&mut rdr, MAX_MCP_FRAME_BYTES) {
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
                        match read_bounded_line(&mut rdr, 16 * 1024) {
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
            _stderr_ring: stderr_ring,
            next_id: 1,
            catalog: GatewayCatalogServer {
                server_name: spec.name.clone(),
                source_id: spec.source_id.clone(),
                source_label: spec.source.clone(),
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

        // Handshake: initialize -> notifications/initialized -> tools/list + SHA-256 pin check
        let init_resp = client.rpc_call(
            "initialize",
            json!({
                "protocolVersion": GATEWAY_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": { "name": "cage-gateway", "version": env!("CARGO_PKG_VERSION") }
            }),
            timeout,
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
        for _page in 0..10 {
            let params = match &cursor {
                Some(c) => json!({ "cursor": c }),
                None => json!({}),
            };
            let list_resp = client.rpc_call("tools/list", params, timeout)?;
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
            if next.is_some() {
                cursor = next;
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
        let req_id = self.next_id;
        self.next_id += 1;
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
                    // Ignore server notifications (such as notifications/progress) while waiting for matching id
                    if val.get("id").and_then(|v| v.as_u64()) == Some(req_id) {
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
    session_id: Option<String>,
    next_id: u64,
    catalog: GatewayCatalogServer,
    pin_status: McpPinStatus,
}

impl PersistentHttpClient {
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

        let probe = probe_mcp_server_with_timeout(spec, timeout, pin_store_path);
        if !probe.reachable {
            return Err(probe
                .error
                .unwrap_or_else(|| format!("无法连接上游 HTTP MCP「{}」", spec.name)));
        }
        // Establish session for subsequent tools/call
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
        let session_id = curl_post_direct(&url, &spec.headers, None, &init_req, timeout)
            .ok()
            .and_then(|r| r.headers.get("mcp-session-id").cloned());
        if session_id.is_some() {
            let _ = curl_post_direct(
                &url,
                &spec.headers,
                session_id.as_deref(),
                &json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
                Duration::from_secs(3),
            );
        }

        Ok(Self {
            spec: spec.clone(),
            url,
            session_id,
            next_id: 2,
            catalog: catalog_server_from_probe(&probe),
            pin_status: probe.pin_status,
        })
    }

    pub(super) fn call_tool(
        &mut self,
        tool_name: &str,
        arguments: &Value,
        timeout: Duration,
    ) -> std::result::Result<Value, String> {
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
                // Auto-reinitialize once if upstream HTTP MCP session expired (HTTP 404/410)
                let init_req = json!({
                    "jsonrpc": "2.0",
                    "id": self.next_id,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": GATEWAY_PROTOCOL_VERSION,
                        "capabilities": {},
                        "clientInfo": { "name": "cage-gateway", "version": env!("CARGO_PKG_VERSION") }
                    }
                });
                self.next_id += 1;
                self.session_id = curl_post_direct(&self.url, &self.spec.headers, None, &init_req, timeout)
                    .ok()
                    .and_then(|ir| ir.headers.get("mcp-session-id").cloned());
                if self.session_id.is_some() {
                    let _ = curl_post_direct(
                        &self.url,
                        &self.spec.headers,
                        self.session_id.as_deref(),
                        &json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
                        Duration::from_secs(3),
                    );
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
            return Err(format!("上游 HTTP MCP 返回状态码 {}", reply.status));
        }
        let resp = extract_jsonrpc_response(&reply.body, req_id)
            .ok_or_else(|| "上游 HTTP MCP 返回了无效的 JSON-RPC 响应".to_string())?;
        if let Some(err) = resp.get("error") {
            let msg = err
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("JSON-RPC error");
            return Err(format!("上游 MCP 错误: {msg}"));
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
    ) -> std::result::Result<Value, String> {
        match self {
            Self::Stdio(c) => c.call_tool(tool_name, arguments, timeout),
            Self::Http(c) => c.call_tool(tool_name, arguments, timeout),
        }
    }
}

