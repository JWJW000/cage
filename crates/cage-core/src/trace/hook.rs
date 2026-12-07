use super::*;
use super::store::{append_tool_trace_sanitized_at, read_scoped_traces_for_loop_check};

/// Canonical hook `cwd` extractor shared between PreToolUse (`guard/hook_eval.rs`) and
/// PostToolUse (`trace/hook.rs`) so omitted/empty `cwd` never breaks loop-breaker partition matching.
pub(crate) fn extract_hook_cwd(payload: &serde_json::Value) -> Option<String> {
    payload
        .get("cwd")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            payload
                .get("workspace_roots")
                .and_then(|v| v.as_array())
                .and_then(|arr| arr.iter().find_map(|x| x.as_str()))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
        .or_else(|| {
            std::env::current_dir()
                .ok()
                .map(|p| p.display().to_string())
        })
}

/// Canonical `(server, tool)` extractor shared between PreToolUse and PostToolUse hooks.
pub(crate) fn extract_hook_server_and_tool(
    payload: &serde_json::Value,
    tool_name: &str,
    is_cursor_shell: bool,
) -> (String, String) {
    if is_cursor_shell {
        return ("local".to_string(), "Bash".to_string());
    }
    let explicit_server = payload
        .get("server")
        .or_else(|| payload.get("server_name"))
        .or_else(|| payload.get("mcp_server"))
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(s) = explicit_server {
        (s.to_string(), tool_name.to_string())
    } else if let Some(rest) = tool_name.strip_prefix("mcp__") {
        let mut parts = rest.splitn(2, "__");
        let s = parts.next().unwrap_or("mcp").to_string();
        let t = parts.next().unwrap_or(rest).to_string();
        (s, t)
    } else if let Some(rest) = tool_name.strip_prefix("mcp_") {
        let mut parts = rest.splitn(2, '_');
        let s = parts.next().unwrap_or("mcp").to_string();
        let t = parts.next().unwrap_or(rest).to_string();
        (s, t)
    } else {
        ("local".to_string(), tool_name.to_string())
    }
}


/// Record a PostToolUse / PostToolUseFailure / AfterTool / afterShellExecution / afterMCPExecution
/// hook payload into `tool-trace.jsonl` and return a matching LoopAlert if a runaway loop is detected.
pub fn ingest_post_tool_hook(
    raw_stdin: &str,
    event_hint: Option<&str>,
    trace_path: Option<&Path>,
) -> Result<Option<LoopAlert>> {
    let val: serde_json::Value = match serde_json::from_str(raw_stdin) {
        Ok(v) => v,
        Err(_) => return Ok(None),
    };
    let hook_ev = event_hint
        .or_else(|| val.get("hook_event_name").and_then(|x| x.as_str()))
        .unwrap_or("PostToolUse");
    let is_cursor_shell = hook_ev.eq_ignore_ascii_case("afterShellExecution")
        || (val.get("tool_name").is_none()
            && val.get("tool").is_none()
            && val.get("command").and_then(|x| x.as_str()).is_some());
    let tool = if is_cursor_shell {
        "Bash".to_string()
    } else {
        val.get("tool_name")
            .or_else(|| val.get("tool"))
            .and_then(|x| x.as_str())
            .unwrap_or("unknown")
            .to_string()
    };
    let cwd = extract_hook_cwd(&val);
    let agent = if val.get("conversation_id").is_some()
        || hook_ev.eq_ignore_ascii_case("afterShellExecution")
        || hook_ev.eq_ignore_ascii_case("afterMCPExecution")
    {
        "Cursor"
    } else if hook_ev.eq_ignore_ascii_case("AfterTool") {
        "Gemini CLI"
    } else if val.get("agent").and_then(|x| x.as_str()) == Some("codex") {
        "Codex CLI"
    } else {
        "Claude Code"
    };

    let (server, clean_tool) = extract_hook_server_and_tool(&val, &tool, is_cursor_shell);

    let input_str = if is_cursor_shell {
        val.get("command")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    } else {
        val.get("tool_input")
            .or_else(|| val.get("arguments"))
            .or_else(|| val.get("input"))
            .map(|v| v.to_string())
            .unwrap_or_default()
    };
    let resp_str = val
        .get("tool_response")
        .or_else(|| val.get("result"))
        .or_else(|| val.get("output"))
        .or_else(|| val.get("error"))
        .map(|v| v.to_string())
        .unwrap_or_default();
    let exit_nonzero = val
        .get("exit_code")
        .or_else(|| val.get("exitCode"))
        .and_then(|n| n.as_i64())
        .is_some_and(|c| c != 0);
    let has_truthy_error = val.get("error").is_some_and(|e| match e {
        serde_json::Value::Null | serde_json::Value::Bool(false) => false,
        serde_json::Value::String(s) => !s.trim().is_empty(),
        serde_json::Value::Array(a) => !a.is_empty(),
        serde_json::Value::Object(m) => !m.is_empty(),
        _ => true,
    });
    let is_fail = hook_ev.eq_ignore_ascii_case("PostToolUseFailure")
        || exit_nonzero
        || has_truthy_error
        || val
            .get("status")
            .and_then(|s| s.as_str())
            .is_some_and(|s| matches!(s.to_ascii_lowercase().as_str(), "error" | "failed" | "failure"))
        || val
            .get("tool_response")
            .and_then(|r| r.get("isError").or_else(|| r.get("is_error")))
            .and_then(|b| b.as_bool())
            .unwrap_or(false);

    let ev = ToolTraceEvent {
        timestamp: Utc::now(),
        source: "hook".into(),
        agent: agent.into(),
        server: server.clone(),
        tool: clean_tool.clone(),
        status: if is_fail { "error".into() } else { "ok".into() },
        latency_ms: val
            .get("duration_ms")
            .or_else(|| val.get("duration"))
            .and_then(|n| n.as_u64())
            .unwrap_or(0),
        response_tokens_est: resp_str.chars().count() / 4,
        args_fingerprint: fingerprint_text(&input_str),
        excerpt: sanitize_excerpt(
            if is_fail && !resp_str.is_empty() {
                &resp_str
            } else {
                &input_str
            },
            100,
        ),
        cwd: cwd.clone(),
    };

    let path = match trace_path {
        Some(p) => p.to_path_buf(),
        None => match default_trace_path() {
            Some(p) => p,
            None => return Ok(None),
        },
    };
    let clean = match append_tool_trace_sanitized_at(&path, &ev) {
        Ok(c) => c,
        Err(CageError::Io(ref io_err))
            if io_err.kind() == std::io::ErrorKind::PermissionDenied =>
        {
            let c = sanitize_trace_event(&ev);
            if let Ok(val) = serde_json::to_value(&c) {
                let _ = crate::approval::relay_trace_event(&val);
            }
            return Ok(None);
        }
        Err(err) => return Err(err),
    };
    let scoped = read_scoped_traces_for_loop_check(
        &path,
        clean.cwd.as_deref(),
        &clean.agent,
        300,
        128,
    );
    let alerts = detect_loop_alerts(&scoped, 300);
    Ok(alerts.into_iter().find(|a| {
        if a.kind == "ping_pong_cycle" {
            ping_pong_matches(a, &clean.server, &clean.tool)
        } else {
            a.server.eq_ignore_ascii_case(&clean.server)
                && a.tool == clean.tool
                && (a.args_fingerprint.is_empty() || a.args_fingerprint == clean.args_fingerprint)
        }
    }))
}

