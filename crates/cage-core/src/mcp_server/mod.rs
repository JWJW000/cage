mod dispatch_memory;
mod dispatch_ops;
mod dispatch_read;
mod tools;

#[cfg(test)]
mod tests;

pub use tools::mcp_tool_definitions;

use crate::guard::redact_secrets_in_text;
use crate::{CageError, Result};
use serde_json::{json, Value};
use std::io::{self, BufRead, Read, Write};

const DEFAULT_PROTOCOL_VERSION: &str = "2024-11-05";
pub(crate) const MAX_MCP_FRAME_BYTES: usize = 16 * 1024 * 1024;

enum ReadFrameError {
    Io(io::Error),
    TooLarge(String),
    InvalidUtf8,
}

fn read_bounded_frame_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> std::result::Result<Option<String>, ReadFrameError> {
    let mut buf: Vec<u8> = Vec::new();
    let cap = max_bytes.saturating_add(1) as u64;
    let n = reader
        .take(cap)
        .read_until(b'\n', &mut buf)
        .map_err(ReadFrameError::Io)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max_bytes {
        return Err(ReadFrameError::TooLarge(format!(
            "MCP frame line exceeds {max_bytes} byte limit"
        )));
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| ReadFrameError::InvalidUtf8)
}

/// Read a single newline-terminated line while bounding memory to `max_bytes` so a hostile
/// peer omitting `\n` cannot trigger an unbounded heap allocation (OOM DoS).
pub(crate) fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> io::Result<Option<String>> {
    match read_bounded_frame_line(reader, max_bytes) {
        Ok(line) => Ok(line),
        Err(ReadFrameError::Io(e)) => Err(e),
        Err(ReadFrameError::TooLarge(msg)) => Err(io::Error::new(io::ErrorKind::InvalidData, msg)),
        Err(ReadFrameError::InvalidUtf8) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Parse error: invalid UTF-8 in MCP frame",
        )),
    }
}

/// Run the Cage local stdio MCP server until EOF on stdin.
/// Protocol frames are written strictly to `stdout`; any diagnostics go only to `stderr`.
pub fn serve_stdio() -> Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = io::BufReader::new(stdin.lock());
    let mut writer = io::BufWriter::new(stdout.lock());
    serve_reader_writer(&mut reader, &mut writer)
}

pub fn serve_reader_writer<R: BufRead, W: Write>(reader: &mut R, writer: &mut W) -> Result<()> {
    serve_jsonrpc_loop(reader, writer, handle_jsonrpc_message)
}

pub(crate) fn serve_jsonrpc_loop<R: BufRead, W: Write, F: FnMut(&Value) -> Option<Value>>(
    reader: &mut R,
    writer: &mut W,
    mut handler: F,
) -> Result<()> {
    loop {
        let line = match read_bounded_frame_line(reader, MAX_MCP_FRAME_BYTES) {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(ReadFrameError::InvalidUtf8) => {
                let resp = jsonrpc_error(
                    Value::Null,
                    -32700,
                    "Parse error: invalid UTF-8 in MCP frame",
                );
                write_framed_json(writer, &resp, false)?;
                continue;
            }
            Err(ReadFrameError::TooLarge(msg)) => {
                let resp = jsonrpc_error(Value::Null, -32600, &msg);
                write_framed_json(writer, &resp, false)?;
                break;
            }
            Err(ReadFrameError::Io(err)) => return Err(err.into()),
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        // Support both LSP-style Content-Length framed transport (case-insensitive headers, any order)
        // and standard newline-delimited JSON, echoing responses in the matching framing.
        fn parse_content_length_header(line: &str) -> Option<std::result::Result<usize, ()>> {
            line.get(..15)
                .filter(|p| p.eq_ignore_ascii_case("content-length:"))
                .map(|_| {
                    line.get(15..)
                        .map(str::trim)
                        .and_then(|s| s.parse::<usize>().ok())
                        .filter(|&n| n > 0)
                        .ok_or(())
                })
        }

        let mut use_content_length = false;
        let first_cl = parse_content_length_header(trimmed);
        let is_ct_header = trimmed
            .get(..13)
            .is_some_and(|p| p.eq_ignore_ascii_case("content-type:"));
        let payload = if first_cl.is_some() || is_ct_header {
            use_content_length = true;
            let mut content_length: Option<usize> = None;
            let mut invalid_cl = false;
            match first_cl {
                Some(Ok(n)) => content_length = Some(n),
                Some(Err(())) => invalid_cl = true,
                None => {}
            }
            const MAX_HEADERS: usize = 32;
            let mut header_count = 1usize;
            let mut eof_in_headers = false;
            let mut header_err: Option<String> = None;
            loop {
                match read_bounded_line(reader, 16 * 1024) {
                    Ok(None) => {
                        eof_in_headers = true;
                        break;
                    }
                    Ok(Some(hl)) => {
                        let ht = hl.trim();
                        if ht.is_empty() {
                            break;
                        }
                        header_count += 1;
                        if header_count > MAX_HEADERS {
                            header_err = Some("Too many MCP headers".into());
                            break;
                        }
                        match parse_content_length_header(ht) {
                            Some(Ok(n)) => {
                                if content_length.is_some() {
                                    invalid_cl = true;
                                } else {
                                    content_length = Some(n);
                                }
                            }
                            Some(Err(())) => invalid_cl = true,
                            None => {}
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::InvalidData => {
                        header_err = Some(err.to_string());
                        break;
                    }
                    Err(err) => return Err(err.into()),
                }
            }
            if let Some(msg) = header_err {
                let resp = jsonrpc_error(Value::Null, -32600, &msg);
                write_framed_json(writer, &resp, true)?;
                break;
            }
            if eof_in_headers {
                break;
            }
            if invalid_cl {
                let resp = jsonrpc_error(Value::Null, -32600, "Invalid Content-Length header");
                write_framed_json(writer, &resp, true)?;
                break;
            }
            let Some(len) = content_length else {
                let resp = jsonrpc_error(Value::Null, -32600, "Missing Content-Length header");
                write_framed_json(writer, &resp, true)?;
                break;
            };
            if len > MAX_MCP_FRAME_BYTES {
                let resp = jsonrpc_error(
                    Value::Null,
                    -32600,
                    &format!("Content-Length {len} exceeds 16 MiB limit"),
                );
                write_framed_json(writer, &resp, true)?;
                break;
            }
            let mut buf = Vec::with_capacity(len.min(64 * 1024));
            reader.take(len as u64).read_to_end(&mut buf)?;
            if buf.len() < len {
                break;
            }
            match String::from_utf8(buf) {
                Ok(s) => s,
                Err(_) => {
                    let resp = jsonrpc_error(
                        Value::Null,
                        -32700,
                        "Parse error: invalid UTF-8 in MCP Content-Length body",
                    );
                    write_framed_json(writer, &resp, true)?;
                    continue;
                }
            }
        } else {
            trimmed.to_string()
        };

        let req: Value = match serde_json::from_str(&payload) {
            Ok(v) => v,
            Err(err) => {
                let resp = jsonrpc_error(Value::Null, -32700, &format!("Parse error: {err}"));
                write_framed_json(writer, &resp, use_content_length)?;
                continue;
            }
        };

        if let Some(resp) = handler(&req) {
            write_framed_json(writer, &resp, use_content_length)?;
        }
    }
    Ok(())
}

fn write_framed_json<W: Write>(
    writer: &mut W,
    val: &Value,
    use_content_length: bool,
) -> Result<()> {
    let text = serde_json::to_string(val)?;
    if use_content_length {
        write!(writer, "Content-Length: {}\r\n\r\n", text.len())?;
        writer.write_all(text.as_bytes())?;
    } else {
        writer.write_all(text.as_bytes())?;
        writer.write_all(b"\n")?;
    }
    writer.flush()?;
    Ok(())
}

pub(crate) fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

pub(crate) fn jsonrpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    })
}

/// Process a JSON-RPC 2.0 MCP message (single request or batch array).
/// Returns `None` for notifications (no `id`) or all-notification batches.
pub fn handle_jsonrpc_message(req: &Value) -> Option<Value> {
    if let Some(batch) = req.as_array() {
        if batch.is_empty() {
            return Some(jsonrpc_error(
                Value::Null,
                -32600,
                "Invalid Request: empty JSON-RPC batch",
            ));
        }
        const MAX_BATCH_ITEMS: usize = 64;
        if batch.len() > MAX_BATCH_ITEMS {
            return Some(jsonrpc_error(
                Value::Null,
                -32600,
                "Invalid Request: JSON-RPC batch exceeds 64 items",
            ));
        }
        let mut responses = Vec::new();
        for item in batch {
            if !item.is_object() {
                responses.push(jsonrpc_error(
                    Value::Null,
                    -32600,
                    "Invalid Request: batch element must be a JSON-RPC object",
                ));
                continue;
            }
            if let Some(resp) = handle_single_jsonrpc_object(item) {
                responses.push(resp);
            }
        }
        return (!responses.is_empty()).then_some(Value::Array(responses));
    }
    if !req.is_object() {
        return Some(jsonrpc_error(
            Value::Null,
            -32600,
            "Invalid Request: expected JSON-RPC object",
        ));
    }
    handle_single_jsonrpc_object(req)
}

fn is_valid_jsonrpc_id(val: &Value) -> bool {
    matches!(val, Value::Null | Value::String(_) | Value::Number(_))
}

fn handle_single_jsonrpc_object(req: &Value) -> Option<Value> {
    let raw_id = req.get("id");
    let valid_id = match raw_id {
        None => None,
        Some(v) if is_valid_jsonrpc_id(v) => Some(v.clone()),
        Some(_) => {
            return Some(jsonrpc_error(
                Value::Null,
                -32600,
                "Invalid Request: id must be a string, number, or null",
            ));
        }
    };
    let err_id = valid_id.clone().unwrap_or(Value::Null);

    if req.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") {
        return Some(jsonrpc_error(
            err_id,
            -32600,
            "Invalid Request: jsonrpc must be \"2.0\"",
        ));
    }

    let Some(method) = req
        .get("method")
        .and_then(|m| m.as_str())
        .filter(|s| !s.is_empty())
    else {
        return Some(jsonrpc_error(
            err_id,
            -32600,
            "Invalid Request: missing or non-string method",
        ));
    };

    let params = match req.get("params") {
        None | Some(Value::Null) => json!({}),
        Some(v) if v.is_object() => v.clone(),
        Some(_) => {
            return Some(jsonrpc_error(
                err_id,
                -32600,
                "Invalid Request: params must be an object",
            ));
        }
    };

    // Valid notifications (no `id` key) expect no response
    let id = valid_id?;

    match method {
        "initialize" => {
            let client_ver = params
                .get("protocolVersion")
                .and_then(|v| v.as_str())
                .filter(|v| v.starts_with("202"))
                .unwrap_or(DEFAULT_PROTOCOL_VERSION);
            Some(jsonrpc_ok(
                id,
                json!({
                    "protocolVersion": client_ver,
                    "capabilities": {
                        "tools": {
                            "listChanged": false
                        }
                    },
                    "serverInfo": {
                        "name": "cage",
                        "version": env!("CARGO_PKG_VERSION")
                    },
                    "instructions": "Cage local code-graph and verified project memory MCP server. Use get_architecture_map, get_god_nodes, trace_impact, query_project_memory, and verify_project_memory before editing unfamiliar modules to save tokens and avoid architectural drift."
                }),
            ))
        }
        "ping" => Some(jsonrpc_ok(id, json!({}))),
        "tools/list" => Some(jsonrpc_ok(id, json!({ "tools": mcp_tool_definitions() }))),
        "tools/call" => {
            let Some(name) = params
                .get("name")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return Some(jsonrpc_error(
                    id,
                    -32602,
                    "Invalid params: missing or non-string tool name",
                ));
            };
            let args = match params.get("arguments") {
                None | Some(Value::Null) => json!({}),
                Some(v) if v.is_object() => v.clone(),
                Some(_) => {
                    return Some(jsonrpc_error(
                        id,
                        -32602,
                        "Invalid params: arguments must be an object",
                    ));
                }
            };
            let Some(tool_result) = dispatch_tool(name, &args) else {
                return Some(jsonrpc_error(
                    id,
                    -32602,
                    &format!("Invalid params: unknown tool '{name}'"),
                ));
            };
            match tool_result {
                Ok(text) => {
                    let safe_text = redact_secrets_in_text(&text);
                    Some(jsonrpc_ok(
                        id,
                        json!({
                            "content": [
                                {
                                    "type": "text",
                                    "text": safe_text
                                }
                            ],
                            "isError": false
                        }),
                    ))
                }
                Err(err) => {
                    let raw_err_text = match &err {
                        CageError::Conflict { .. } => {
                            format!(
                                "Error: {err}\n\n```json\n{}\n```",
                                serde_json::to_string_pretty(&err.to_error_json())
                                    .unwrap_or_default()
                            )
                        }
                        _ => format!("Error: {err}"),
                    };
                    let safe_err_text = redact_secrets_in_text(&raw_err_text);
                    Some(jsonrpc_ok(
                        id,
                        json!({
                            "content": [
                                {
                                    "type": "text",
                                    "text": safe_err_text
                                }
                            ],
                            "isError": true
                        }),
                    ))
                }
            }
        }
        _ => Some(jsonrpc_error(
            id,
            -32601,
            &format!("Method not found: {method}"),
        )),
    }
}

pub(super) fn optional_str<'a>(args: &'a Value, key: &str) -> Result<Option<&'a str>> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            Ok((!trimmed.is_empty()).then_some(trimmed))
        }
        Some(_) => Err(CageError::Command(format!(
            "Invalid argument '{key}': expected string"
        ))),
    }
}

pub(super) fn optional_str_raw<'a>(args: &'a Value, key: &str) -> Result<Option<&'a str>> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(CageError::Command(format!(
            "Invalid argument '{key}': expected string"
        ))),
    }
}

pub(super) fn optional_bool(args: &Value, key: &str, default: bool) -> Result<bool> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(CageError::Command(format!(
            "Invalid argument '{key}': expected boolean"
        ))),
    }
}

pub(super) fn optional_u64_clamped(
    args: &Value,
    key: &str,
    default: u64,
    min: u64,
    max: u64,
) -> Result<u64> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Number(n)) => match n.as_u64() {
            Some(v) => Ok(v.clamp(min, max)),
            None => Err(CageError::Command(format!(
                "Invalid argument '{key}': expected non-negative integer"
            ))),
        },
        Some(_) => Err(CageError::Command(format!(
            "Invalid argument '{key}': expected non-negative integer"
        ))),
    }
}

fn trimmed_arg<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn tool_accepts_project_path(tool_name: &str, args: &Value) -> bool {
    match tool_name {
        "list_projects" | "search_past_sessions" | "get_tool_trace_summary" => false,
        "manage_memory_state_and_undo" => matches!(trimmed_arg(args, "action"), Some("list_undo")),
        "get_session_handoff" => trimmed_arg(args, "session_id").is_none(),
        _ => true,
    }
}

fn push_unique_policy_dir(
    dirs: &mut Vec<std::path::PathBuf>,
    seen: &mut std::collections::HashSet<std::path::PathBuf>,
    dir: std::path::PathBuf,
) {
    if dir.as_os_str().is_empty() {
        return;
    }
    let key = std::fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
    if seen.insert(key) {
        dirs.push(dir);
    }
}

fn collect_mcp_policy_dirs(
    tool_name: &str,
    args: &Value,
    current_dir: Option<&std::path::Path>,
) -> Vec<std::path::PathBuf> {
    let mut dirs = Vec::new();
    let mut seen = std::collections::HashSet::new();

    if let Some(cwd) = current_dir {
        push_unique_policy_dir(&mut dirs, &mut seen, cwd.to_path_buf());
    }

    let project_path = if tool_accepts_project_path(tool_name, args) {
        trimmed_arg(args, "project_path").map(std::path::PathBuf::from)
    } else {
        None
    };

    if let Some(ref proj) = project_path {
        push_unique_policy_dir(&mut dirs, &mut seen, proj.clone());
    }

    let nested_target_key = match tool_name {
        "edit_project_memory_line" | "remove_project_memory_line" => Some("source_path"),
        "promote_project_memory" | "curate_memory_candidates" => Some("target_rel_path"),
        "sync_project_rules" => Some("canonical_rel_path"),
        _ => None,
    };
    if let Some(raw) = nested_target_key.and_then(|key| trimmed_arg(args, key)) {
        let p = std::path::Path::new(raw);
        let full = if p.is_absolute() {
            p.to_path_buf()
        } else if let Some(ref proj) = project_path {
            proj.join(p)
        } else {
            p.to_path_buf()
        };
        if let Some(parent) = dispatch_memory::deepest_existing_parent_dir(&full) {
            push_unique_policy_dir(&mut dirs, &mut seen, parent);
        }
    }

    if tool_name == "manage_memory_state_and_undo" && trimmed_arg(args, "action") == Some("undo") {
        if let Some(uid) = trimmed_arg(args, "undo_id") {
            if let Some(entry) = crate::memory_fix::find_undo_entry_by_id(uid) {
                if !entry.project_path.trim().is_empty() {
                    push_unique_policy_dir(
                        &mut dirs,
                        &mut seen,
                        std::path::PathBuf::from(&entry.project_path),
                    );
                }
                for f in &entry.files {
                    if let Some(parent) =
                        dispatch_memory::deepest_existing_parent_dir(std::path::Path::new(&f.target_path))
                    {
                        push_unique_policy_dir(&mut dirs, &mut seen, parent);
                    }
                }
            }
        }
    }

    dirs
}

fn enforce_mcp_server_policy_with_cwd_and_gateway(
    tool_name: &str,
    args: &Value,
    current_dir: Option<&std::path::Path>,
    gateway_approved_cwd: Option<&std::path::Path>,
) -> Result<()> {
    let cfg = crate::config::load_config();
    enforce_mcp_server_policy_with_cfg(tool_name, args, current_dir, gateway_approved_cwd, &cfg)
}

fn enforce_mcp_server_policy_with_cfg(
    tool_name: &str,
    args: &Value,
    current_dir: Option<&std::path::Path>,
    gateway_approved_cwd: Option<&std::path::Path>,
    cfg: &crate::config::CageConfig,
) -> Result<()> {
    let policy_dirs = collect_mcp_policy_dirs(tool_name, args, current_dir);
    let gw_canon = gateway_approved_cwd
        .map(|p| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()));

    let mut loaded_policies = Vec::new();
    for dir in &policy_dirs {
        if let Some((_, eff, _)) = crate::policy::load_effective_policy_for_cwd_with_cfg(dir, cfg) {
            if eff.has_mcp_server_allowlist()
                && !eff.allowed_mcp_servers.iter().any(|s| {
                    let t = s.trim();
                    t == "*" || t.eq_ignore_ascii_case("cage")
                })
            {
                return Err(CageError::SafetyBlocked(
                    "仓库 .cage.toml MCP 服务器白名单未放行内置服务器 `cage`".into(),
                ));
            }
            loaded_policies.push((dir.clone(), eff));
        }
    }

    let default_spec = crate::policy::RepoPolicySpec::default();
    let specs_to_eval: Vec<(Option<&std::path::PathBuf>, &crate::policy::RepoPolicySpec)> =
        if loaded_policies.is_empty() {
            vec![(policy_dirs.first(), &default_spec)]
        } else {
            loaded_policies.iter().map(|(d, e)| (Some(d), e)).collect()
        };

    let mut approve_hit: Option<(Option<std::path::PathBuf>, Option<String>)> = None;
    for (dir_opt, eff) in specs_to_eval {
        let rule_match = crate::policy::evaluate_mcp_tool_rule_for_spec(
            "cage",
            tool_name,
            &cfg.mcp_tool_rules,
            eff,
        );
        match rule_match.action {
            crate::policy::McpToolRuleAction::Allow => {}
            crate::policy::McpToolRuleAction::Deny => {
                return Err(CageError::SafetyBlocked(format!(
                    "MCP 工具规则拒绝调用 `cage/{tool_name}`（{}）",
                    rule_match.matched_rule.as_deref().unwrap_or("policy")
                )));
            }
            crate::policy::McpToolRuleAction::Approve => {
                let covered_by_gateway = gw_canon.as_ref().is_some_and(|gw| {
                    if !eff.has_mcp_tool_rules() {
                        return true;
                    }
                    dir_opt.is_some_and(|d| {
                        let dc = std::fs::canonicalize(d).unwrap_or_else(|_| d.clone());
                        dc == *gw
                    })
                });
                if !covered_by_gateway && approve_hit.is_none() {
                    approve_hit = Some((dir_opt.cloned(), rule_match.matched_rule));
                }
            }
        }
    }

    let Some((approve_cwd, matched_rule)) = approve_hit else {
        return Ok(());
    };

    let now = chrono::Utc::now();
    let timeout_secs = cfg.approval_timeout_secs.clamp(5, 120);
    let cwd_str = approve_cwd.as_ref().map(|p| p.display().to_string());
    let project_name = approve_cwd
        .as_ref()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("cage")
        .to_string();
    let req = crate::approval::PendingApprovalRequest {
        request_id: crate::approval::generate_request_id(),
        agent: "MCP Server".into(),
        project: project_name,
        cwd: cwd_str,
        tool_name: format!("cage/{tool_name}"),
        summary: format!("请求调用内置 MCP 工具 `cage/{tool_name}`"),
        rule_verdict: Some(format!(
            "命中 MCP 工具审批规则 · {}",
            matched_rule.as_deref().unwrap_or("policy")
        )),
        created_at: now,
        expires_at: now + chrono::Duration::seconds(timeout_secs as i64),
    };
    let approved = if cfg.interactive_approval {
        matches!(
            crate::approval::request_interactive_approval(
                &req,
                std::time::Duration::from_secs(timeout_secs)
                    + std::time::Duration::from_millis(750),
            ),
            Ok(Some(r)) if r.decision == crate::approval::ApprovalDecision::Allow
        )
    } else {
        false
    };
    if approved {
        Ok(())
    } else {
        Err(CageError::SafetyBlocked(format!(
            "MCP 工具审批规则阻断调用 `cage/{tool_name}`：未获得桌面端审批"
        )))
    }
}

#[cfg_attr(not(test), allow(dead_code))]
fn enforce_mcp_server_policy_with_cwd(
    tool_name: &str,
    args: &Value,
    current_dir: Option<&std::path::Path>,
) -> Result<()> {
    enforce_mcp_server_policy_with_cwd_and_gateway(tool_name, args, current_dir, None)
}

fn enforce_mcp_server_policy(
    tool_name: &str,
    args: &Value,
    gateway_approved_cwd: Option<&std::path::Path>,
) -> Result<()> {
    let cwd = std::env::current_dir().ok();
    enforce_mcp_server_policy_with_cwd_and_gateway(
        tool_name,
        args,
        cwd.as_deref(),
        gateway_approved_cwd,
    )
}


pub(super) fn require_str<'a>(args: &'a Value, key: &str) -> Result<&'a str> {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CageError::Command(format!("Missing required string argument: {key}")))
}

fn dispatch_tool_with_gateway(
    name: &str,
    args: &Value,
    gateway_approved_cwd: Option<&std::path::Path>,
) -> Option<Result<String>> {
    let handler: fn(&str, &Value) -> Result<String> = match name {
        "list_projects"
        | "get_architecture_map"
        | "get_god_nodes"
        | "trace_impact"
        | "query_project_memory"
        | "verify_project_memory"
        | "analyze_git_diff_impact"
        | "get_worktree_collisions"
        | "search_past_sessions" => dispatch_read::execute,
        "list_checkpoints"
        | "get_tool_trace_summary"
        | "analyze_context_diet"
        | "get_repo_policy"
        | "create_checkpoint"
        | "diff_checkpoint"
        | "run_pre_commit_gate"
        | "get_session_handoff" => dispatch_ops::execute,
        "refresh_project_memory"
        | "edit_project_memory_line"
        | "remove_project_memory_line"
        | "batch_fix_project_memory"
        | "resolve_memory_conflict"
        | "promote_project_memory"
        | "curate_memory_candidates"
        | "sync_project_rules"
        | "manage_memory_state_and_undo" => dispatch_memory::execute,
        _ => return None,
    };
    if let Err(err) = enforce_mcp_server_policy(name, args, gateway_approved_cwd) {
        return Some(Err(err));
    }
    Some(handler(name, args))
}

fn dispatch_tool(name: &str, args: &Value) -> Option<Result<String>> {
    dispatch_tool_with_gateway(name, args, None)
}

pub(crate) fn execute_tool_from_gateway(
    name: &str,
    args: &Value,
    gateway_approved_cwd: Option<&std::path::Path>,
) -> Result<String> {
    dispatch_tool_with_gateway(name, args, gateway_approved_cwd)
        .unwrap_or_else(|| Err(CageError::NotFound(format!("Unknown MCP tool: {name}"))))
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn execute_tool(name: &str, args: &Value) -> Result<String> {
    execute_tool_from_gateway(name, args, None)
}
