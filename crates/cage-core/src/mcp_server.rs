use crate::guard::redact_secrets_in_text;
use crate::memory::{
    export_project_graph_report, get_memory_overview_cached, inspect_project_memory,
    inspect_project_memory_fresh, refresh_project_memory_cache, toggle_dismiss_memory_fact,
    toggle_pin_memory_fact,
};
use crate::memory_distill::{
    approve_memory_candidate_with_options, dismiss_memory_candidate,
    harvest_session_memory_candidates, lookup_cached_candidate_line, restore_memory_candidate,
};
use crate::memory_fix::{
    batch_apply_memory_fixes, load_undo_history_for_project, promote_memory_to_doc,
    remove_memory_line_checked, replace_memory_line_checked, resolve_memory_conflict,
    undo_memory_edit_checked, BatchFixItem,
};
use crate::memory_graph::{
    analyze_git_diff_impact_with_options, render_graph_report_markdown, trace_code_impact,
};
use crate::memory_qa::query_project_memory;
use crate::memory_sync::{apply_canonical_rule_sync, preview_canonical_rule_sync};
use crate::{CageError, Result};
use serde_json::{json, Value};
use std::io::{self, BufRead, Read, Write};
use std::time::Duration;

const DEFAULT_PROTOCOL_VERSION: &str = "2024-11-05";
pub(crate) const MAX_MCP_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Read a single newline-terminated line while bounding memory to `max_bytes` so a hostile
/// peer omitting `\n` cannot trigger an unbounded heap allocation (OOM DoS).
pub(crate) fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> io::Result<Option<String>> {
    let mut buf: Vec<u8> = Vec::new();
    let cap = max_bytes.saturating_add(1) as u64;
    let n = reader.take(cap).read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("MCP frame line exceeds {max_bytes} byte limit"),
        ));
    }
    Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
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
        let line = match read_bounded_line(reader, MAX_MCP_FRAME_BYTES) {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(err) if err.kind() == io::ErrorKind::InvalidData => {
                let resp = jsonrpc_error(Value::Null, -32600, &err.to_string());
                write_framed_json(writer, &resp, false)?;
                break;
            }
            Err(err) => return Err(err.into()),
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
            String::from_utf8_lossy(&buf).into_owned()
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

fn handle_single_jsonrpc_object(req: &Value) -> Option<Value> {
    let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
    // Notifications without `id` expect no response
    let id = req.get("id")?.clone();
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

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
            let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match execute_tool(name, &args) {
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

pub fn mcp_tool_definitions() -> Value {
    json!([
        {
            "name": "list_projects",
            "description": "List local repositories and agent memory projects discovered by Cage on this machine, with trust scores and issue counts.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "get_architecture_map",
            "description": "Return the deterministic Graphify code topology for a local repository: architectural communities, cohesion, God Nodes, undocumented hubs, cross-community bridges, and inline WHY/NOTE rationales.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": {
                        "type": "string",
                        "description": "Absolute path to the local repository root."
                    }
                },
                "required": ["project_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "get_god_nodes",
            "description": "Return the highest-coupling hub files (God Nodes) in a repository ranked by reverse import degree, including exported symbols and undocumented blind spots.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": {
                        "type": "string",
                        "description": "Absolute path to the local repository root."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 30,
                        "description": "Maximum number of God Nodes to return (default 12)."
                    }
                },
                "required": ["project_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "trace_impact",
            "description": "Trace the multi-hop reverse-dependency blast radius (1-3 hops), outbound dependencies, risk level, and related verified memory rules before modifying a file or symbol.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": {
                        "type": "string",
                        "description": "Absolute path to the local repository root."
                    },
                    "target": {
                        "type": "string",
                        "description": "Relative file path, filename, or exported symbol name (e.g. 'crates/cage-core/src/memory.rs' or 'MemoryOverview')."
                    }
                },
                "required": ["project_path", "target"],
                "additionalProperties": false
            }
        },
        {
            "name": "query_project_memory",
            "description": "Zero-LLM-token bilingual full-section recall across all project memory docs (AGENTS.md, CLAUDE.md, PROJECT_MEMORY.md, Claude/Codex memory, and live code topology) with exact file and line citations.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": {
                        "type": "string",
                        "description": "Absolute path to the local repository root."
                    },
                    "query": {
                        "type": "string",
                        "description": "Natural language question, business keyword, or technical identifier."
                    }
                },
                "required": ["project_path", "query"],
                "additionalProperties": false
            }
        },
        {
            "name": "verify_project_memory",
            "description": "Verify project memory documents against ground-truth repository files, manifests, code symbols, and git state. Returns trust score, fact IDs, file SHA-256 digests, verified constraints, hallucinated paths/symbols, stale docs, cross-doc conflicts, and deterministic fix hints.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": {
                        "type": "string",
                        "description": "Absolute path to the local repository root."
                    },
                    "fresh": {
                        "type": "boolean",
                        "description": "Set true to bypass the in-memory cache and force a fresh scan (default false)."
                    }
                },
                "required": ["project_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "analyze_git_diff_impact",
            "description": "Analyze the aggregated 1-3 hop blast radius, touched God Nodes, related verified memory rules, and potentially stale docs for uncommitted working-tree changes, staged changes, or commits since an optional base_ref.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": {
                        "type": "string",
                        "description": "Absolute path to the local Git repository root."
                    },
                    "base_ref": {
                        "type": "string",
                        "description": "Optional git base ref (e.g. 'main' or 'HEAD~3'). Omit to analyze uncommitted working-tree changes."
                    },
                    "staged": {
                        "type": "boolean",
                        "description": "When true, analyze staged Git changes only (default false)."
                    }
                },
                "required": ["project_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "get_worktree_collisions",
            "description": "Scan parallel Git worktrees across local repositories (or a specific project_path) to detect active multi-agent file collisions, 1-hop dependency overlaps, and missing .env files before editing contested files.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": {
                        "type": "string",
                        "description": "Optional absolute path to a specific Git repository or worktree."
                    }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "search_past_sessions",
            "description": "Cross-agent episodic memory search across past Claude Code, Codex CLI, OpenCode, Gemini CLI, and Cursor session transcripts. Returns DLP-redacted excerpts showing how a problem or module was previously handled.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Keywords, error messages, file names, or concepts to search across past sessions."
                    },
                    "agent": {
                        "type": "string",
                        "description": "Optional agent filter: claude | codex | opencode | gemini | cursor."
                    },
                    "project": {
                        "type": "string",
                        "description": "Optional substring filter on project path."
                    },
                    "days": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 365,
                        "description": "Optional lookback window in days (default 30)."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 20,
                        "description": "Maximum number of matching sessions to return (default 8)."
                    }
                },
                "required": ["query"],
                "additionalProperties": false
            }
        },
        {
            "name": "list_checkpoints",
            "description": "List Cage shadow Git checkpoints (refs/cage/checkpoints/*) for a local repository so agents or developers can inspect restore points before making risky edits.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": {
                        "type": "string",
                        "description": "Absolute path to the local Git repository."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 50,
                        "description": "Maximum number of checkpoints to return (default 15)."
                    }
                },
                "required": ["project_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "get_tool_trace_summary",
            "description": "Summarize recent MCP and Agent tool-call latency, error rates, response token volume, and active runaway loop circuit-breaker alerts.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "hours": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 168,
                        "description": "Lookback window in hours (default 24)."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 50,
                        "description": "Maximum recent events to include (default 15)."
                    }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "analyze_context_diet",
            "description": "Audit a workspace's cold-start AI context token tax across CLAUDE.md/AGENTS.md files, enabled MCP schemas, local skills, and large unignored files.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": {
                        "type": "string",
                        "description": "Absolute path to the local repository root."
                    }
                },
                "required": ["project_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "get_repo_policy",
            "description": "Inspect the effective repository `.cage.toml` security and budget policy (sandbox profile, protected write paths, blocked commands, allowed MCP servers, tool rules, and trust state).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": {
                        "type": "string",
                        "description": "Absolute path to the local repository root."
                    }
                },
                "required": ["project_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "create_checkpoint",
            "description": "Create a non-destructive Cage shadow Git checkpoint (refs/cage/checkpoints/*) before making risky multi-file edits. Deduplicates automatically when working tree is unchanged.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": {
                        "type": "string",
                        "description": "Absolute path to the local Git repository."
                    },
                    "label": {
                        "type": "string",
                        "description": "Short human-readable checkpoint label (e.g. 'before auth refactor')."
                    },
                    "agent": {
                        "type": "string",
                        "description": "Optional agent identifier (default 'mcp')."
                    }
                },
                "required": ["project_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "diff_checkpoint",
            "description": "Compare the current working tree against a saved Cage shadow checkpoint (read-only diff preview and changed file stats).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": {
                        "type": "string",
                        "description": "Absolute path to the local Git repository."
                    },
                    "checkpoint_id": {
                        "type": "string",
                        "description": "Checkpoint ID returned by list_checkpoints or create_checkpoint."
                    }
                },
                "required": ["project_path", "checkpoint_id"],
                "additionalProperties": false
            }
        },
        {
            "name": "run_pre_commit_gate",
            "description": "Run Cage's deterministic pre-commit secret DLP, repo-trust poisoning, and broken memory-reference scanner over staged Git changes before committing.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": {
                        "type": "string",
                        "description": "Absolute path to the local Git repository."
                    },
                    "fail_on_broken_memory": {
                        "type": "boolean",
                        "description": "Hard-block when staged deletes/renames break active memory doc references (default false)."
                    }
                },
                "required": ["project_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "get_session_handoff",
            "description": "Generate a DLP-redacted Markdown handoff brief from a coding session ID (or the most recent session for project_path) to seamlessly transfer context across agents.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {
                        "type": "string",
                        "description": "Optional session ID or path; if omitted, uses the most recent session matching project_path."
                    },
                    "project_path": {
                        "type": "string",
                        "description": "Optional repository path used to locate the latest session when session_id is omitted."
                    },
                    "target_agent": {
                        "type": "string",
                        "description": "Target agent format: claude | codex | opencode | cursor | gemini (default 'claude')."
                    }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "refresh_project_memory",
            "description": "Force-evict Cage's memory & code-graph cache for a repository and rebuild a fresh snapshot (optionally writing GRAPH_REPORT.md).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string", "description": "Absolute path to the local repository root." },
                    "write_graph_report": { "type": "boolean", "description": "Write GRAPH_REPORT.md to repo root (default false)." }
                },
                "required": ["project_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "edit_project_memory_line",
            "description": "Safely rewrite a single line in a writable project memory document with automatic backup, Undo Ledger entry, and optional CAS guards (expected_old_line / expected_file_sha256). Defaults to dry_run=true.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string", "description": "Absolute path to the repository root." },
                    "source_path": { "type": "string", "description": "Absolute path to the writable memory Markdown/rule file." },
                    "line_number": { "type": "integer", "minimum": 1, "description": "1-based line number to replace." },
                    "new_line": { "type": "string", "description": "Single-line replacement text (no newlines)." },
                    "expected_old_line": { "type": "string", "description": "Optional CAS guard: exact current line text expected before edit." },
                    "expected_file_sha256": { "type": "string", "description": "Optional CAS guard: expected file SHA-256 hex digest from verify_project_memory." },
                    "dry_run": { "type": "boolean", "description": "Preview diff without modifying disk (default true)." }
                },
                "required": ["project_path", "source_path", "line_number", "new_line"],
                "additionalProperties": false
            }
        },
        {
            "name": "remove_project_memory_line",
            "description": "Safely delete an obsolete or hallucinated line from a writable project memory document with backup, Undo Ledger entry, and optional CAS guards. Defaults to dry_run=true.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string", "description": "Absolute path to the repository root." },
                    "source_path": { "type": "string", "description": "Absolute path to the writable memory Markdown/rule file." },
                    "line_number": { "type": "integer", "minimum": 1, "description": "1-based line number to delete." },
                    "expected_old_line": { "type": "string", "description": "Optional CAS guard: exact current line text expected before delete." },
                    "expected_file_sha256": { "type": "string", "description": "Optional CAS guard: expected file SHA-256 hex digest." },
                    "dry_run": { "type": "boolean", "description": "Preview deletion without modifying disk (default true)." }
                },
                "required": ["project_path", "source_path", "line_number"],
                "additionalProperties": false
            }
        },
        {
            "name": "batch_fix_project_memory",
            "description": "Preview or apply all high-confidence deterministic memory drift fixes (git renames, package manager fixes) in one atomic Undo transaction with per-line CAS guards. Defaults to dry_run=true.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string", "description": "Absolute path to the repository root." },
                    "dry_run": { "type": "boolean", "description": "Preview fixes without writing files (default true)." }
                },
                "required": ["project_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "resolve_memory_conflict",
            "description": "Arbitrate a cross-document memory contradiction by updating the losing document to match winner_fact_id (or custom_replacement) with CAS check and atomic Undo. Defaults to dry_run=true.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string", "description": "Absolute path to the repository root." },
                    "winner_fact_id": { "type": "string", "description": "Fact ID of the authoritative winning claim from verify_project_memory." },
                    "loser_fact_id": { "type": "string", "description": "Fact ID of the outdated/contradictory claim to update." },
                    "custom_replacement": { "type": "string", "description": "Optional custom single-line replacement text for the losing line." },
                    "dry_run": { "type": "boolean", "description": "Preview conflict resolution without modifying disk (default true)." }
                },
                "required": ["project_path", "winner_fact_id", "loser_fact_id"],
                "additionalProperties": false
            }
        },
        {
            "name": "promote_project_memory",
            "description": "Idempotently append a verified rule or constraint under `## 项目关键记忆` in a project memory doc (e.g. AGENTS.md) with automatic backup and Undo. Defaults to dry_run=true.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string", "description": "Absolute path to the repository root." },
                    "content_line": { "type": "string", "description": "Concise single-line memory rule to record." },
                    "target_rel_path": { "type": "string", "description": "Relative target memory doc path (default 'AGENTS.md')." },
                    "dry_run": { "type": "boolean", "description": "Preview without modifying disk (default true)." }
                },
                "required": ["project_path", "content_line"],
                "additionalProperties": false
            }
        },
        {
            "name": "curate_memory_candidates",
            "description": "Harvest pending project memory candidates from recent coding-agent sessions, or approve/dismiss/restore a candidate ID with atomic Undo and delete-resurrection protection.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string", "description": "Absolute path to the repository root." },
                    "action": { "type": "string", "enum": ["harvest", "approve", "dismiss", "restore"], "description": "Curation operation to run." },
                    "candidate_id": { "type": "string", "description": "Candidate ID (required for approve, dismiss, restore)." },
                    "content_line": { "type": "string", "description": "Optional edited rule text for approve (defaults to cached harvested line)." },
                    "target_rel_path": { "type": "string", "description": "Target relative doc path for approve (default 'AGENTS.md')." },
                    "also_sync_all": { "type": "boolean", "description": "Also sync canonical rules to sibling agent docs on approve (default true)." },
                    "dry_run": { "type": "boolean", "description": "Preview approve without modifying disk (default true)." }
                },
                "required": ["project_path", "action"],
                "additionalProperties": false
            }
        },
        {
            "name": "sync_project_rules",
            "description": "Preview or synchronize canonical project instructions (e.g. AGENTS.md) into managed blocks across CLAUDE.md, GEMINI.md, Cursor, Copilot, and Antigravity rule files with atomic Undo. Defaults to dry_run=true.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string", "description": "Absolute path to the repository root." },
                    "canonical_rel_path": { "type": "string", "description": "Optional canonical source doc (defaults to AGENTS.md)." },
                    "target_ids": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional subset of target IDs (e.g. ['claude','cursor']). Empty syncs all targets."
                    },
                    "dry_run": { "type": "boolean", "description": "Preview sync plan without modifying disk (default true)." }
                },
                "required": ["project_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "manage_memory_state_and_undo",
            "description": "Pin/unpin/dismiss/restore verified memory facts, list project Undo Ledger entries, or execute a CAS-checked rollback of a previous memory correction.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["pin", "unpin", "dismiss_fact", "restore_fact", "list_undo", "undo"],
                        "description": "State or Undo action."
                    },
                    "project_path": { "type": "string", "description": "Repository path (required for list_undo)." },
                    "fact_id": { "type": "string", "description": "Fact ID (required for pin, unpin, dismiss_fact, restore_fact)." },
                    "undo_id": { "type": "string", "description": "Undo entry ID (required for undo)." },
                    "force": { "type": "boolean", "description": "For undo: force restore even if file changed externally (saves a pre-undo snapshot; default false)." }
                },
                "required": ["action"],
                "additionalProperties": false
            }
        }
    ])
}

fn require_str<'a>(args: &'a Value, key: &str) -> Result<&'a str> {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CageError::Command(format!("Missing required string argument: {key}")))
}

pub(crate) fn execute_tool(name: &str, args: &Value) -> Result<String> {
    match name {
        "list_projects" => {
            let overview = get_memory_overview_cached(&[], Duration::from_secs(45));
            let mut out = format!(
                "# Cage Discovered Projects ({})\n\n| Project | Path | Trust | Sources | Drift | Conflicts |\n| --- | --- | ---: | ---: | ---: | ---: |\n",
                overview.total_projects
            );
            for p in overview.projects.iter().take(40) {
                out.push_str(&format!(
                    "| {} | `{}` | {}/100 | {} | {} | {} |\n",
                    p.name,
                    p.path,
                    p.trust_score,
                    p.total_sources,
                    p.hallucinated_count,
                    p.conflict_count
                ));
            }
            Ok(out)
        }
        "get_architecture_map" => {
            let project_path = require_str(args, "project_path")?;
            let detail = inspect_project_memory(project_path)?;
            Ok(render_graph_report_markdown(&detail))
        }
        "get_god_nodes" => {
            let project_path = require_str(args, "project_path")?;
            let limit = args
                .get("limit")
                .and_then(|v| v.as_u64())
                .map(|n| (n as usize).clamp(1, 30))
                .unwrap_or(12);
            let detail = inspect_project_memory(project_path)?;
            let Some(arch) = detail.architecture else {
                return Ok(format!(
                    "No source-code topology parsed for `{}`.",
                    detail.summary.path
                ));
            };
            let mut out = format!(
                "# God Nodes · {} ({} files parsed · {} import edges)\n\n",
                detail.summary.name, arch.files_parsed, arch.import_edges_count
            );
            out.push_str("| Path | Community | In | Out | Doc Mentions | Undocumented | Key Symbols |\n");
            out.push_str("| --- | --- | ---: | ---: | ---: | :---: | --- |\n");
            for g in arch.god_nodes.iter().take(limit) {
                let syms = if g.symbols.is_empty() {
                    "—".into()
                } else {
                    g.symbols.iter().take(5).cloned().collect::<Vec<_>>().join(", ")
                };
                out.push_str(&format!(
                    "| `{}` | `{}` | {} | {} | {} | {} | `{}` |\n",
                    g.path,
                    g.community_label,
                    g.in_degree,
                    g.out_degree,
                    g.doc_mentions,
                    if g.undocumented { "YES" } else { "no" },
                    syms
                ));
            }
            if !arch.undocumented_hubs.is_empty() {
                out.push_str("\n## Undocumented Blind Spots\n");
                for u in arch.undocumented_hubs.iter().take(6) {
                    out.push_str(&format!(
                        "- `{}` (`{}` · {} dependents · 0 doc mentions)\n",
                        u.path, u.community_label, u.in_degree
                    ));
                }
            }
            Ok(out)
        }
        "trace_impact" => {
            let project_path = require_str(args, "project_path")?;
            let target = require_str(args, "target")?;
            let report = trace_code_impact(project_path, target)?;
            let mut out = format!(
                "# Impact Analysis · `{}`\n\n- Risk: **{}** ({})\n- God Node: {}\n- Blast Radius: **{}** files ({} direct · {} transitive)\n",
                report.query,
                report.risk_level.to_ascii_uppercase(),
                report.risk_reason,
                if report.is_god_node { "YES" } else { "no" },
                report.total_blast_radius,
                report.direct_dependents.len(),
                report.transitive_dependents.len()
            );
            if !report.matched_files.is_empty() {
                out.push_str(&format!(
                    "- Matched Target(s): {}\n",
                    report
                        .matched_files
                        .iter()
                        .map(|f| format!("`{f}`"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            if !report.affected_communities.is_empty() {
                out.push_str(&format!(
                    "- Affected Communities ({}): {}\n",
                    report.affected_communities.len(),
                    report
                        .affected_communities
                        .iter()
                        .map(|c| format!("`{c}`"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            if !report.direct_dependents.is_empty() {
                out.push_str("\n## Direct Dependents (Hop 1)\n");
                for n in report.direct_dependents.iter().take(25) {
                    out.push_str(&format!(
                        "- `{}` (`{}` · in-degree {} · via `{}`)\n",
                        n.path, n.community_label, n.in_degree, n.via
                    ));
                }
            }
            if !report.transitive_dependents.is_empty() {
                out.push_str("\n## Transitive Dependents (Hop 2-3)\n");
                for n in report.transitive_dependents.iter().take(25) {
                    out.push_str(&format!(
                        "- `[hop {}]` `{}` (`{}` · via `{}`)\n",
                        n.hop, n.path, n.community_label, n.via
                    ));
                }
            }
            if !report.direct_dependencies.is_empty() {
                out.push_str("\n## Direct Dependencies (Outbound)\n");
                for n in report.direct_dependencies.iter().take(15) {
                    out.push_str(&format!("- `{}` (`{}`)\n", n.path, n.community_label));
                }
            }
            if !report.related_facts.is_empty() {
                out.push_str("\n## Related Project Memory Rules & Risks\n");
                for f in &report.related_facts {
                    let ln = f.line_number.map(|l| format!(":L{l}")).unwrap_or_default();
                    out.push_str(&format!(
                        "- `[{}]` {} (`{}{}`)\n",
                        f.status, f.title, f.source_label, ln
                    ));
                }
            }
            Ok(out)
        }
        "query_project_memory" => {
            let project_path = require_str(args, "project_path")?;
            let query = require_str(args, "query")?;
            let res = query_project_memory(project_path, query, false)?;
            let mut out = format!(
                "# Memory Search · `{}`\n\n- Scanned {} docs / {} sections in {} ms · {} hits\n",
                res.query, res.total_docs_scanned, res.total_chunks_scanned, res.latency_ms, res.hits.len()
            );
            if res.hits.is_empty() {
                out.push_str("\nNo matching memory sections found.\n");
            } else {
                for (idx, h) in res.hits.iter().take(8).enumerate() {
                    let excerpt: String = redact_secrets_in_text(&h.snippet)
                        .chars()
                        .take(1200)
                        .collect();
                    out.push_str(&format!(
                        "\n## {}. {} · `{}` (L{}-L{} · score {} · editable={})\n- Path: `{}`\n{}\n",
                        idx + 1,
                        h.heading,
                        h.source_label,
                        h.line_start,
                        h.line_end,
                        h.score,
                        h.editable,
                        h.source_path,
                        excerpt
                    ));
                }
            }
            Ok(out)
        }
        "verify_project_memory" => {
            let project_path = require_str(args, "project_path")?;
            let fresh = args.get("fresh").and_then(|v| v.as_bool()).unwrap_or(false);
            let detail = if fresh {
                inspect_project_memory_fresh(project_path)?
            } else {
                inspect_project_memory(project_path)?
            };
            let snap_at = detail.scanned_at.as_deref().unwrap_or("unknown");
            let mut out = format!(
                "# Verified Memory Audit · {}\n\n- Trust Score: **{}/100** · Snapshot: `{}` (`from_cache={}`)\n- Counts: verified {} · hallucinated {} · conflict {} · stale {} · auto-fixable {}\n",
                detail.summary.name,
                detail.summary.trust_score,
                snap_at,
                detail.from_cache,
                detail.summary.verified_count,
                detail.summary.hallucinated_count,
                detail.summary.conflict_count,
                detail.summary.stale_count,
                detail.auto_fixable_count
            );
            if !detail.truth_anchor.tech_stack.is_empty() {
                out.push_str(&format!(
                    "- Tech Stack: {}\n",
                    detail.truth_anchor.tech_stack.join(" / ")
                ));
            }
            if let Some(ref pm) = detail.truth_anchor.package_manager {
                out.push_str(&format!("- Ground-Truth Package Manager: `{pm}`\n"));
            }

            let verified: Vec<_> = detail
                .facts
                .iter()
                .filter(|f| !f.dismissed && f.status == "verified")
                .take(20)
                .collect();
            if !verified.is_empty() {
                out.push_str("\n## Verified Constraints & Conventions\n");
                for f in verified {
                    let ln = f.line_number.map(|l| format!(":L{l}")).unwrap_or_default();
                    let sha = f
                        .file_sha256
                        .as_deref()
                        .map(|s| format!(" · sha256=`{}`", &s[..s.len().min(12)]))
                        .unwrap_or_default();
                    out.push_str(&format!(
                        "- **[{}]** `{}` {} (`{}{}` · editable={}{})\n",
                        f.confidence, f.id, f.title, f.source_label, ln, f.editable, sha
                    ));
                }
            }

            let issues: Vec<_> = detail
                .facts
                .iter()
                .filter(|f| {
                    !f.dismissed
                        && matches!(f.status.as_str(), "hallucinated" | "conflict" | "stale")
                })
                .take(25)
                .collect();
            if !issues.is_empty() {
                out.push_str("\n## Active Drift, Staleness & Contradictions\n");
                for f in issues {
                    let ln = f.line_number.map(|l| format!(":L{l}")).unwrap_or_default();
                    let sha_full = f.file_sha256.as_deref().unwrap_or("");
                    let hint = f
                        .suggested_fix
                        .as_ref()
                        .map(|sf| {
                            format!(
                                " -> Fix [{}]: `{}` => `{}`",
                                sf.confidence, sf.old_token, sf.new_token
                            )
                        })
                        .unwrap_or_default();
                    out.push_str(&format!(
                        "- `[{}]` `{}` `{}{}` (path=`{}` · editable={} · sha256=`{}`): {}{}\n",
                        f.status,
                        f.id,
                        f.source_label,
                        ln,
                        f.source_path,
                        f.editable,
                        sha_full,
                        f.evidence,
                        hint
                    ));
                }
            }

            if !detail.conflicts.is_empty() {
                out.push_str("\n## Cross-Document Conflicts\n");
                for c in &detail.conflicts {
                    out.push_str(&format!(
                        "- **{}**: {} (`{}` [id=`{}`] vs `{}` [id=`{}`])\n",
                        c.topic,
                        c.explanation,
                        c.left_label,
                        c.left_fact_id,
                        c.right_label,
                        c.right_fact_id
                    ));
                }
            }
            Ok(out)
        }
        "analyze_git_diff_impact" => {
            let project_path = require_str(args, "project_path")?;
            let base_ref = args.get("base_ref").and_then(|v| v.as_str());
            let staged = args.get("staged").and_then(|v| v.as_bool()).unwrap_or(false);
            let report = analyze_git_diff_impact_with_options(project_path, base_ref, staged)?;
            let mut out = format!(
                "# Git Diff Blast Radius · `{}`\n\n- Overall Risk: **{}** ({})\n- Changed Files: **{}** · God Nodes Touched: **{}** · Blast Radius: **{}** ({} direct · {} transitive)\n",
                report.base_ref,
                report.overall_risk_level.to_ascii_uppercase(),
                report.risk_summary,
                report.changed_files.len(),
                report.god_nodes_touched,
                report.total_blast_radius,
                report.direct_dependents.len(),
                report.transitive_dependents.len()
            );
            if !report.changed_files.is_empty() {
                out.push_str("\n## Changed Files\n");
                for c in report.changed_files.iter().take(25) {
                    out.push_str(&format!(
                        "- `[{}]` `{}` (`{}`{} · {} direct dependents)\n",
                        c.git_status,
                        c.path,
                        c.community_label,
                        if c.is_god_node { " · GOD NODE" } else { "" },
                        c.direct_dependents_count
                    ));
                }
            }
            if !report.direct_dependents.is_empty() {
                out.push_str("\n## Direct Dependents (Hop 1)\n");
                for n in report.direct_dependents.iter().take(20) {
                    out.push_str(&format!(
                        "- `{}` (`{}` · via `{}`)\n",
                        n.path, n.community_label, n.via
                    ));
                }
            }
            if !report.transitive_dependents.is_empty() {
                out.push_str("\n## Transitive Dependents (Hop 2-3)\n");
                for n in report.transitive_dependents.iter().take(20) {
                    out.push_str(&format!(
                        "- `[hop {}]` `{}` (`{}` · via `{}`)\n",
                        n.hop, n.path, n.community_label, n.via
                    ));
                }
            }
            if !report.stale_doc_hints.is_empty() {
                out.push_str("\n## Documentation Review Hints\n");
                for h in &report.stale_doc_hints {
                    out.push_str(&format!("- `{}`: {}\n", h.doc_path, h.reason));
                }
            }
            if !report.related_facts.is_empty() {
                out.push_str("\n## Related Verified Constraints\n");
                for f in &report.related_facts {
                    let ln = f.line_number.map(|l| format!(":L{l}")).unwrap_or_default();
                    out.push_str(&format!(
                        "- `[{}]` {} (`{}{}`)\n",
                        f.status, f.title, f.source_label, ln
                    ));
                }
            }
            Ok(out)
        }
        "get_worktree_collisions" => {
            let extra: Vec<std::path::PathBuf> = args
                .get("project_path")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| vec![std::path::PathBuf::from(s)])
                .unwrap_or_default();
            let report = crate::worktrees::scan_worktrees(&extra, false);
            let mut out = format!(
                "# Worktree Collision Radar\n\n- Repos: **{}** ({} multi-worktree) · Total worktrees: **{}** · Collisions: **{}** ({} critical) · Missing `.env`: **{}**\n",
                report.total_repos,
                report.multi_worktree_repos,
                report.total_worktrees,
                report.collision_count,
                report.critical_collisions,
                report.missing_env_count
            );
            if report.collisions.is_empty() {
                out.push_str("\nNo active cross-worktree file collisions detected.\n");
            } else {
                out.push_str("\n## Active Collisions\n");
                for c in report.collisions.iter().take(20) {
                    out.push_str(&format!(
                        "- **[{} · {}]** `{}` ({}) — {}\n",
                        c.severity.to_ascii_uppercase(),
                        c.repo_name,
                        c.file_path,
                        c.worktrees.join(" vs "),
                        c.detail
                    ));
                }
            }
            for repo in report.repos.iter().filter(|r| r.worktrees.len() >= 2).take(10) {
                out.push_str(&format!("\n## {} ({} worktrees)\n", repo.repo_name, repo.worktrees.len()));
                for wt in &repo.worktrees {
                    let agents: Vec<&str> = wt
                        .active_sessions
                        .iter()
                        .map(|s| s.agent_name.as_str())
                        .collect();
                    let env_note = if wt.missing_env_files.is_empty() {
                        String::new()
                    } else {
                        format!(" · missing {}", wt.missing_env_files.join(", "))
                    };
                    out.push_str(&format!(
                        "- `{}` (`{}`) · {} dirty · agents: {}{env_note}\n",
                        wt.name,
                        wt.branch,
                        wt.dirty_count,
                        if agents.is_empty() {
                            "none".into()
                        } else {
                            agents.join(", ")
                        }
                    ));
                }
            }
            Ok(out)
        }
        "search_past_sessions" => {
            let query = require_str(args, "query")?;
            let agent = args.get("agent").and_then(|v| v.as_str());
            let project = args.get("project").and_then(|v| v.as_str());
            let days = args
                .get("days")
                .and_then(|v| v.as_u64())
                .map(|n| n.clamp(1, 365) as u32)
                .or(Some(30));
            let limit = args
                .get("limit")
                .and_then(|v| v.as_u64())
                .map(|n| (n as usize).clamp(1, 20))
                .unwrap_or(8);
            let res = crate::transcripts::search_session_transcripts(
                query, agent, project, days, limit,
            );
            let mut out = format!(
                "# Past Session Search · `{}`\n\n- Scanned {} transcript files in {} ms · {} matching sessions\n",
                res.query, res.total_files_scanned, res.latency_ms, res.total_hits
            );
            if res.hits.is_empty() {
                out.push_str("\nNo matching past sessions found.\n");
            } else {
                for (idx, h) in res.hits.iter().enumerate() {
                    out.push_str(&format!(
                        "\n## {}. {} · `{}` (`{}` · {})\n- Session ID: `{}` · Matched turns: {}\n> {}\n",
                        idx + 1,
                        h.agent_name,
                        h.project,
                        h.model.as_deref().unwrap_or("—"),
                        h.timestamp,
                        h.session_id,
                        h.matched_turns,
                        h.snippet
                    ));
                }
            }
            Ok(out)
        }
        "list_checkpoints" => {
            let project_path = require_str(args, "project_path")?;
            let limit = args
                .get("limit")
                .and_then(|v| v.as_u64())
                .map(|n| (n as usize).clamp(1, 50))
                .unwrap_or(15);
            let mut items = crate::checkpoint::list_checkpoints(project_path)?;
            items.truncate(limit);
            let mut out = format!("# Shadow Checkpoints · `{project_path}` ({})\n\n", items.len());
            if items.is_empty() {
                out.push_str("No shadow checkpoints recorded yet.\n");
            } else {
                for cp in &items {
                    out.push_str(&format!(
                        "- `{}` ({}) · branch `{}` · agent `{}` · {} files · {}\n",
                        cp.id,
                        cp.created_at.format("%Y-%m-%d %H:%M:%S UTC"),
                        cp.branch,
                        cp.agent,
                        cp.changed_files,
                        cp.label
                    ));
                }
            }
            Ok(out)
        }
        "get_tool_trace_summary" => {
            let hours = args
                .get("hours")
                .and_then(|v| v.as_u64())
                .map(|n| n.clamp(1, 168) as u32)
                .unwrap_or(24);
            let limit = args
                .get("limit")
                .and_then(|v| v.as_u64())
                .map(|n| (n as usize).clamp(1, 50))
                .unwrap_or(15);
            let rep = crate::trace::summarize_tool_traces(hours, limit);
            let mut out = format!(
                "# Tool Trace Summary ({}h)\n\n- Calls: **{}** · Errors: {} · Blocked: {} ({}% error rate) · Avg Latency: {} ms · Response Tokens Est: {}\n",
                rep.hours_window,
                rep.total_calls,
                rep.error_calls,
                rep.blocked_calls,
                rep.error_rate_pct,
                rep.avg_latency_ms,
                rep.total_response_tokens_est
            );
            if !rep.loop_alerts.is_empty() {
                out.push_str("\n## Runaway Loop Alerts\n");
                for a in &rep.loop_alerts {
                    out.push_str(&format!(
                        "- **[{}]** `{}/{}` × {} — {}\n",
                        a.severity.to_ascii_uppercase(),
                        a.server,
                        a.tool,
                        a.repeat_count,
                        a.detail
                    ));
                }
            }
            if !rep.recent_events.is_empty() {
                out.push_str("\n## Recent Calls\n");
                for e in rep.recent_events.iter().take(limit) {
                    out.push_str(&format!(
                        "- `[{}]` `{}/{}` · {} ms · ~{} tok\n",
                        e.status, e.server, e.tool, e.latency_ms, e.response_tokens_est
                    ));
                }
            }
            Ok(out)
        }
        "analyze_context_diet" => {
            let project_path = require_str(args, "project_path")?;
            let rep = crate::diet::analyze_context_diet(project_path)?;
            let mut out = format!(
                "# Context Diet · `{}`\n\n- Grade: **{}** · Cold-Start Tokens: **{}** ({:.1}% of 200K)\n- Breakdown: Instructions {} · MCP Schemas {} · Skills {}\n",
                rep.project_path,
                rep.grade,
                rep.cold_start_tokens_total,
                rep.context_budget_pct,
                rep.instruction_tokens,
                rep.mcp_schema_tokens,
                rep.skills_tokens
            );
            if !rep.recommendations.is_empty() {
                out.push_str("\n## Recommendations\n");
                for r in &rep.recommendations {
                    out.push_str(&format!(
                        "- **[{}]** {} (~{} tok savings) — {}\n",
                        r.priority.to_ascii_uppercase(),
                        r.title,
                        r.estimated_savings_tokens,
                        r.detail
                    ));
                }
            }
            Ok(out)
        }
        "get_repo_policy" => {
            let project_path = require_str(args, "project_path")?;
            let rep = crate::policy::inspect_repo_policy(project_path)?;
            let eff = &rep.effective_policy;
            let mut out = format!(
                "# Repo Policy · `{}`\n\n- Exists: **{}** · Trust State: **{}**\n",
                rep.project_path,
                if rep.exists { "yes" } else { "no" },
                rep.trust_state
            );
            if let Some(ref err) = rep.parse_error {
                out.push_str(&format!("- Parse Error: `{err}`\n"));
            }
            if let Some(ref prof) = eff.sandbox_profile {
                out.push_str(&format!("- Sandbox Profile: `{prof}`\n"));
            }
            if let Some(ref ep) = eff.env_policy {
                out.push_str(&format!("- Env Policy: `{ep}`\n"));
            }
            if !eff.protected_write_paths.is_empty() {
                out.push_str(&format!(
                    "- Protected Write Paths: {}\n",
                    eff.protected_write_paths
                        .iter()
                        .map(|p| format!("`{p}`"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            if !eff.blocked_command_patterns.is_empty() {
                out.push_str(&format!(
                    "- Blocked Commands: {}\n",
                    eff.blocked_command_patterns
                        .iter()
                        .map(|p| format!("`{p}`"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            if !eff.allowed_mcp_servers.is_empty() {
                out.push_str(&format!(
                    "- Allowed MCP Servers: {}\n",
                    eff.allowed_mcp_servers.join(", ")
                ));
            }
            if !eff.mcp_tool_rules.is_empty() {
                out.push_str(&format!(
                    "- MCP Tool Rules: {}\n",
                    eff.mcp_tool_rules.join(", ")
                ));
            }
            if let Some(d) = eff.daily_budget_usd {
                out.push_str(&format!("- Daily Budget Cap: ${d:.2}\n"));
            }
            if let Some(m) = eff.monthly_budget_usd {
                out.push_str(&format!("- Monthly Budget Cap: ${m:.2}\n"));
            }
            if !rep.applied_tightenings.is_empty() {
                out.push_str("\n## Applied Tightenings\n");
                for t in &rep.applied_tightenings {
                    out.push_str(&format!("- {t}\n"));
                }
            }
            if !rep.ignored_relaxations.is_empty() {
                out.push_str("\n## Ignored Relaxations\n");
                for r in &rep.ignored_relaxations {
                    out.push_str(&format!("- {r}\n"));
                }
            }
            Ok(out)
        }
        "create_checkpoint" => {
            let project_path = require_str(args, "project_path")?;
            let label = args.get("label").and_then(|v| v.as_str());
            let agent = args
                .get("agent")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .or(Some("mcp"));
            let res = crate::checkpoint::create_checkpoint(project_path, label, agent, true)?;
            Ok(format!(
                "# Shadow Checkpoint {}\n\n- ID: `{}`\n- Branch: `{}` · Files: {} · Deduped: {}\n- Ref: `{}`\n- Label: {}\n",
                if res.deduplicated { "Reused" } else { "Created" },
                res.checkpoint.id,
                res.checkpoint.branch,
                res.checkpoint.changed_files,
                res.deduplicated,
                res.checkpoint.ref_name,
                res.checkpoint.label
            ))
        }
        "diff_checkpoint" => {
            let project_path = require_str(args, "project_path")?;
            let checkpoint_id = require_str(args, "checkpoint_id")?;
            let diff = crate::checkpoint::diff_checkpoint(project_path, checkpoint_id)?;
            let mut out = format!(
                "# Checkpoint Diff · `{}`\n\n- Changed Files: **{}** (+{} / -{}){}\n",
                diff.checkpoint_id,
                diff.changed_files.len(),
                diff.additions,
                diff.deletions,
                if diff.truncated { " · diff truncated" } else { "" }
            );
            if !diff.changed_files.is_empty() {
                out.push_str("\n## Changed Files\n");
                for f in diff.changed_files.iter().take(40) {
                    out.push_str(&format!("- `{f}`\n"));
                }
            }
            if !diff.patch.trim().is_empty() {
                let preview: String = diff.patch.chars().take(12_000).collect();
                out.push_str(&format!("\n```diff\n{preview}\n```\n"));
            }
            Ok(out)
        }
        "run_pre_commit_gate" => {
            let project_path = require_str(args, "project_path")?;
            let fail_on_broken = args
                .get("fail_on_broken_memory")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let rep = crate::git_gate::run_pre_commit_gate(project_path, fail_on_broken)?;
            let mut out = format!(
                "# Pre-Commit Security Gate · `{}`\n\n- Status: **{}** · {} ms\n- Secrets: {} · Critical Trust Findings: {} · Broken Memory Refs: {}\n",
                rep.repo_path,
                if rep.passed { "PASSED" } else { "BLOCKED" },
                rep.latency_ms,
                rep.secret_findings.len(),
                rep.critical_trust_findings.len(),
                rep.broken_memory_refs.len()
            );
            if !rep.blocked_reasons.is_empty() {
                out.push_str("\n## Blocked Reasons\n");
                for r in &rep.blocked_reasons {
                    out.push_str(&format!("- {r}\n"));
                }
            }
            if !rep.secret_findings.is_empty() {
                out.push_str("\n## Secret Findings\n");
                for f in rep.secret_findings.iter().take(20) {
                    out.push_str(&format!(
                        "- `[{}]` `{}:{}` · {} · `{}`\n",
                        f.rule_id, f.file, f.line, f.label, f.masked_preview
                    ));
                }
            }
            if !rep.broken_memory_refs.is_empty() {
                out.push_str("\n## Broken Memory References\n");
                for br in rep.broken_memory_refs.iter().take(25) {
                    out.push_str(&format!(
                        "- `{}` -> `{}`: {}\n",
                        br.doc_path, br.broken_target, br.reason
                    ));
                }
            }
            if !rep.warnings.is_empty() {
                out.push_str("\n## Warnings\n");
                for w in &rep.warnings {
                    out.push_str(&format!("- {w}\n"));
                }
            }
            Ok(out)
        }
        "get_session_handoff" => {
            let target_agent = args
                .get("target_agent")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("claude");
            let explicit_sid = args
                .get("session_id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let proj_filter = args
                .get("project_path")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());

            let resolved_sid = if let Some(sid) = explicit_sid {
                sid
            } else {
                let live = crate::sessions::scan_live_sessions(240);
                let live_match = live.sessions.iter().find(|s| {
                    proj_filter.is_none_or(|p| {
                        crate::transcripts::path_matches_project_boundary(&s.project_path, p)
                    })
                });
                if let Some(ls) = live_match {
                    ls.id.clone()
                } else if let Some(sid) =
                    crate::transcripts::find_latest_session_id_for_project(proj_filter, 14)
                {
                    sid
                } else {
                    return Ok("No recent coding session found for handoff.".into());
                }
            };
            let report =
                crate::sessions::generate_session_handoff(&resolved_sid, target_agent, 8000, None)?;
            Ok(report.prompt_markdown)
        }
        "refresh_project_memory" => {
            let project_path = require_str(args, "project_path")?;
            let write_graph = args
                .get("write_graph_report")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let detail = refresh_project_memory_cache(project_path)?;
            let graph_note = if write_graph {
                let exp = export_project_graph_report(project_path, true)?;
                format!("\n- Graph Report: {}", exp.message)
            } else {
                String::new()
            };
            Ok(format!(
                "# Refreshed Project Memory · {}\n\n- Trust Score: **{}/100** · Sources: {} · Active Facts: {} · Drift: {} · Conflicts: {} · Snapshot: `{}`{}",
                detail.summary.name,
                detail.summary.trust_score,
                detail.summary.total_sources,
                detail.summary.total_facts,
                detail.summary.hallucinated_count,
                detail.summary.conflict_count,
                detail.scanned_at.as_deref().unwrap_or("now"),
                graph_note
            ))
        }
        "edit_project_memory_line" => {
            let project_path = require_str(args, "project_path")?;
            let source_path = require_str(args, "source_path")?;
            let line_number = args
                .get("line_number")
                .and_then(|v| v.as_u64())
                .map(|n| n as usize)
                .ok_or_else(|| CageError::Command("Missing required integer argument: line_number".into()))?;
            let new_line = args
                .get("new_line")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| CageError::Command("Missing required string argument: new_line".into()))?;
            let expected_old_line = args.get("expected_old_line").and_then(|v| v.as_str());
            let expected_file_sha256 = args.get("expected_file_sha256").and_then(|v| v.as_str());
            let dry_run = args.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(true);
            let res = replace_memory_line_checked(
                project_path,
                BatchFixItem {
                    source_path: source_path.to_string(),
                    line_number,
                    new_line: new_line.to_string(),
                    expected_old_line: expected_old_line.map(str::to_string),
                    expected_file_sha256: expected_file_sha256.map(str::to_string),
                },
                &[],
                dry_run,
            )?;
            Ok(format_mutation_result_md("Edit Memory Line", &res))
        }
        "remove_project_memory_line" => {
            let project_path = require_str(args, "project_path")?;
            let source_path = require_str(args, "source_path")?;
            let line_number = args
                .get("line_number")
                .and_then(|v| v.as_u64())
                .map(|n| n as usize)
                .ok_or_else(|| CageError::Command("Missing required integer argument: line_number".into()))?;
            let expected_old_line = args.get("expected_old_line").and_then(|v| v.as_str());
            let expected_file_sha256 = args.get("expected_file_sha256").and_then(|v| v.as_str());
            let dry_run = args.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(true);
            let res = remove_memory_line_checked(
                Some(project_path),
                source_path,
                line_number,
                expected_old_line,
                expected_file_sha256,
                dry_run,
            )?;
            let mut out = format!(
                "# Remove Memory Line (`dry_run={}`)\n\n- Message: {}\n- Target: `{}`:L{}\n- Removed: `{}`\n",
                res.dry_run, res.message, res.path, res.line_number, res.removed_line
            );
            if let Some(ref uid) = res.undo_id {
                out.push_str(&format!("- Undo ID: `{uid}`\n"));
            }
            Ok(out)
        }
        "batch_fix_project_memory" => {
            let project_path = require_str(args, "project_path")?;
            let dry_run = args.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(true);
            let detail = inspect_project_memory_fresh(project_path)?;
            let items: Vec<BatchFixItem> = detail
                .facts
                .iter()
                .filter_map(|f| {
                    if f.dismissed || !f.editable {
                        return None;
                    }
                    let ln = f.line_number?;
                    let sf = f.suggested_fix.as_ref()?;
                    if sf.confidence != "high" {
                        return None;
                    }
                    Some(BatchFixItem {
                        source_path: f.source_path.clone(),
                        line_number: ln,
                        new_line: sf.replacement_line.clone(),
                        expected_old_line: f.raw_line.clone(),
                        expected_file_sha256: f.file_sha256.clone(),
                    })
                })
                .collect();
            if items.is_empty() {
                return Ok("No high-confidence deterministic memory fixes available.".into());
            }
            let res = batch_apply_memory_fixes(&detail.summary.path, &items, dry_run)?;
            Ok(format_mutation_result_md("Batch Fix Memory", &res))
        }
        "resolve_memory_conflict" => {
            let project_path = require_str(args, "project_path")?;
            let winner_fact_id = require_str(args, "winner_fact_id")?;
            let loser_fact_id = require_str(args, "loser_fact_id")?;
            let custom_replacement = args.get("custom_replacement").and_then(|v| v.as_str());
            let dry_run = args.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(true);
            let res = resolve_memory_conflict(
                project_path,
                winner_fact_id,
                loser_fact_id,
                custom_replacement,
                dry_run,
            )?;
            Ok(format_mutation_result_md("Resolve Memory Conflict", &res))
        }
        "promote_project_memory" => {
            let project_path = require_str(args, "project_path")?;
            let content_line = require_str(args, "content_line")?;
            let target_rel_path = args
                .get("target_rel_path")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("AGENTS.md");
            let dry_run = args.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(true);
            let res = promote_memory_to_doc(project_path, target_rel_path, content_line, None, dry_run)?;
            Ok(format_mutation_result_md("Promote Memory Rule", &res))
        }
        "curate_memory_candidates" => {
            let project_path = require_str(args, "project_path")?;
            let action = require_str(args, "action")?;
            match action {
                "harvest" => {
                    let res = harvest_session_memory_candidates(project_path, false)?;
                    let mut out = format!(
                        "# Harvested Memory Candidates · `{}`\n\n- Sessions scanned: {} · Pending: {} · {} ms\n",
                        res.project_path,
                        res.sessions_scanned,
                        res.candidates.len(),
                        res.latency_ms
                    );
                    for c in &res.candidates {
                        out.push_str(&format!(
                            "- `{}` [{} · {} · {}]: {}\n",
                            c.id, c.category, c.confidence, c.source_agent, c.suggested_line
                        ));
                    }
                    Ok(out)
                }
                "approve" => {
                    let cid = require_str(args, "candidate_id")?;
                    let target_rel = args
                        .get("target_rel_path")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("AGENTS.md");
                    let also_sync = args
                        .get("also_sync_all")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true);
                    let dry_run = args.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(true);
                    let line = if let Some(custom) = args
                        .get("content_line")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        custom.to_string()
                    } else if let Some(cached) = lookup_cached_candidate_line(cid) {
                        cached
                    } else {
                        let harvested = harvest_session_memory_candidates(project_path, false)?;
                        harvested
                            .candidates
                            .into_iter()
                            .find(|c| c.id == cid)
                            .map(|c| c.suggested_line)
                            .ok_or_else(|| {
                                CageError::NotFound(format!("未找到待审核候选记忆: {cid}"))
                            })?
                    };
                    let res = approve_memory_candidate_with_options(
                        project_path,
                        cid,
                        target_rel,
                        &line,
                        also_sync,
                        dry_run,
                    )?;
                    let mut out = format!(
                        "# Approve Memory Candidate (`dry_run={}`)\n\n- Candidate: `{}`\n- Message: {}\n- Files: {}\n",
                        dry_run,
                        res.candidate_id,
                        res.message,
                        res.synced_files.join(", ")
                    );
                    if let Some(ref uid) = res.undo_id {
                        out.push_str(&format!("- Undo ID: `{uid}`\n"));
                    }
                    Ok(out)
                }
                "dismiss" => {
                    let cid = require_str(args, "candidate_id")?;
                    let msg = dismiss_memory_candidate(cid)?;
                    Ok(format!("{msg} (`{cid}`)"))
                }
                "restore" => {
                    let cid = require_str(args, "candidate_id")?;
                    let msg = restore_memory_candidate(cid)?;
                    Ok(format!("{msg} (`{cid}`)"))
                }
                other => Err(CageError::Command(format!(
                    "Unsupported curate_memory_candidates action: {other}"
                ))),
            }
        }
        "sync_project_rules" => {
            let project_path = require_str(args, "project_path")?;
            let canonical_rel = args.get("canonical_rel_path").and_then(|v| v.as_str());
            let target_ids: Vec<String> = args
                .get("target_ids")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            let dry_run = args.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(true);
            if dry_run && target_ids.is_empty() {
                let plan = preview_canonical_rule_sync(project_path, canonical_rel)?;
                let mut out = format!(
                    "# Rule Sync Plan (`dry_run=true`)\n\n- Canonical: `{}` (exists={}, {} lines)\n",
                    plan.canonical_rel_path, plan.canonical_exists, plan.canonical_line_count
                );
                for t in &plan.targets {
                    out.push_str(&format!(
                        "- `{}` (`{}`): status=`{}` · changed_lines={}\n",
                        t.id, t.rel_path, t.status, t.changed_lines
                    ));
                }
                Ok(out)
            } else {
                let res =
                    apply_canonical_rule_sync(project_path, canonical_rel, &target_ids, dry_run)?;
                Ok(format_mutation_result_md("Sync Project Rules", &res))
            }
        }
        "manage_memory_state_and_undo" => {
            let action = require_str(args, "action")?;
            match action {
                "pin" => {
                    let fid = require_str(args, "fact_id")?;
                    toggle_pin_memory_fact(fid, true)?;
                    Ok(format!("Pinned memory fact `{fid}`."))
                }
                "unpin" => {
                    let fid = require_str(args, "fact_id")?;
                    toggle_pin_memory_fact(fid, false)?;
                    Ok(format!("Unpinned memory fact `{fid}`."))
                }
                "dismiss_fact" => {
                    let fid = require_str(args, "fact_id")?;
                    toggle_dismiss_memory_fact(fid, true)?;
                    Ok(format!("Dismissed memory fact `{fid}`."))
                }
                "restore_fact" => {
                    let fid = require_str(args, "fact_id")?;
                    toggle_dismiss_memory_fact(fid, false)?;
                    Ok(format!("Restored memory fact `{fid}`."))
                }
                "list_undo" => {
                    let project_path = require_str(args, "project_path")?;
                    let entries = load_undo_history_for_project(project_path);
                    if entries.is_empty() {
                        return Ok("No undo history entries for this project.".into());
                    }
                    let mut out = format!("# Memory Undo Ledger ({})\n\n", entries.len());
                    for e in entries {
                        out.push_str(&format!(
                            "- `{}` [{} · {} · undone={}] {} ({} files)\n",
                            e.id,
                            e.action_kind,
                            e.timestamp,
                            e.undone,
                            e.summary,
                            e.files.len()
                        ));
                    }
                    Ok(out)
                }
                "undo" => {
                    let uid = require_str(args, "undo_id")?;
                    let force = args.get("force").and_then(|v| v.as_bool()).unwrap_or(false);
                    let res = undo_memory_edit_checked(uid, force)?;
                    Ok(format_mutation_result_md("Undo Memory Mutation", &res))
                }
                other => Err(CageError::Command(format!(
                    "Unsupported manage_memory_state_and_undo action: {other}"
                ))),
            }
        }
        other => Err(CageError::NotFound(format!("Unknown MCP tool: {other}"))),
    }
}

fn format_mutation_result_md(title: &str, res: &crate::memory_fix::MemoryMutationResult) -> String {
    let mut out = format!(
        "# {title} (`dry_run={}`)\n\n- Status: {}\n- Message: {}\n",
        res.dry_run,
        if res.ok { "OK" } else { "FAILED" },
        res.message
    );
    if let Some(ref uid) = res.undo_id {
        out.push_str(&format!("- Undo ID: `{uid}`\n"));
    }
    if !res.changed_files.is_empty() {
        out.push_str(&format!("- Files: {}\n", res.changed_files.join(", ")));
    }
    if !res.diffs.is_empty() {
        out.push_str("\n## Diffs\n");
        for d in res.diffs.iter().take(20) {
            out.push_str(&format!(
                "- `{}:L{}`\n  - `- {}`\n  - `+ {}`\n",
                d.label, d.line_number, d.old_line, d.new_line
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Cursor;

    #[test]
    fn mcp_stdio_roundtrip_initialize_list_and_tools_call() {
        let root = std::env::temp_dir().join(format!("cage_mcp_srv_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("AGENTS.md"),
            "# Rules\n- Always keep `src/core.rs` backwards compatible.\n",
        )
        .unwrap();
        fs::write(
            root.join("src/core.rs"),
            "pub struct EngineState { pub ready: bool }\n",
        )
        .unwrap();
        fs::write(
            root.join("src/app.rs"),
            "use crate::core;\npub fn boot() { let _ = core::EngineState { ready: true }; }\n",
        )
        .unwrap();

        let p = root.display().to_string();
        let input_lines = [
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}).to_string(),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}).to_string(),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}).to_string(),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"trace_impact","arguments":{"project_path":p,"target":"EngineState"}}}).to_string(),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"query_project_memory","arguments":{"project_path":p,"query":"backwards compatible"}}}).to_string(),
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"verify_project_memory","arguments":{"project_path":p}}}).to_string(),
            json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"get_repo_policy","arguments":{"project_path":p}}}).to_string(),
        ]
        .join("\n")
            + "\n";

        let mut reader = Cursor::new(input_lines.into_bytes());
        let mut out_buf: Vec<u8> = Vec::new();
        serve_reader_writer(&mut reader, &mut out_buf).unwrap();

        let out_str = String::from_utf8(out_buf).unwrap();
        let responses: Vec<Value> = out_str
            .lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap())
            .collect();
        // Notification produced no response -> 6 responses total
        assert_eq!(responses.len(), 6);
        assert_eq!(responses[0]["result"]["serverInfo"]["name"], "cage");
        assert_eq!(responses[1]["result"]["tools"].as_array().unwrap().len(), 26);

        let impact_txt = responses[2]["result"]["content"][0]["text"].as_str().unwrap();
        assert!(impact_txt.contains("src/core.rs"));
        assert!(impact_txt.contains("src/app.rs"));
        assert_eq!(responses[2]["result"]["isError"], false);

        let qa_txt = responses[3]["result"]["content"][0]["text"].as_str().unwrap();
        assert!(qa_txt.contains("AGENTS.md"));

        let verify_txt = responses[4]["result"]["content"][0]["text"].as_str().unwrap();
        assert!(verify_txt.contains("Trust Score"));

        let policy_txt = responses[5]["result"]["content"][0]["text"].as_str().unwrap();
        assert!(policy_txt.contains("Repo Policy"));

        // Verify Content-Length case-insensitive framing echoes Content-Length header back
        let ping_body = json!({"jsonrpc":"2.0","id":9,"method":"ping"}).to_string();
        let framed_in = format!("CONTENT-LENGTH: {}\r\n\r\n{}", ping_body.len(), ping_body);
        let mut cl_reader = Cursor::new(framed_in.into_bytes());
        let mut cl_out = Vec::new();
        serve_reader_writer(&mut cl_reader, &mut cl_out).unwrap();
        let cl_text = String::from_utf8(cl_out).unwrap();
        assert!(
            cl_text.starts_with("Content-Length: ") && cl_text.contains("\r\n\r\n{"),
            "expected Content-Length framed response, got: {cl_text}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn mcp_symmetric_memory_correction_cas_conflict_and_undo_roundtrip() {
        let root = std::env::temp_dir().join(format!("cage_mcp_corr_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("src")).unwrap();
        let agents_md = root.join("AGENTS.md");
        fs::write(
            &agents_md,
            "# Rules\n- Core logic lives in `src/missing_old.rs`.\n",
        )
        .unwrap();
        fs::write(root.join("src/new_core.rs"), "pub fn init() {}\n").unwrap();

        let p = root.display().to_string();
        let src_p = agents_md.display().to_string();

        // 1. Fresh verify surfaces fact_id, sha256, and drift
        let verify = execute_tool(
            "verify_project_memory",
            &json!({"project_path": p, "fresh": true}),
        )
        .unwrap();
        assert!(verify.contains("from_cache=false"));
        assert!(verify.contains("sha256=`"));
        assert!(verify.contains("src/missing_old.rs"));

        // 2. Dry-run edit previews diff without modifying disk
        let preview = execute_tool(
            "edit_project_memory_line",
            &json!({
                "project_path": p,
                "source_path": src_p,
                "line_number": 2,
                "new_line": "- Core logic lives in `src/new_core.rs`.",
                "expected_old_line": "- Core logic lives in `src/missing_old.rs`.",
                "dry_run": true
            }),
        )
        .unwrap();
        assert!(preview.contains("dry_run=true"));
        assert!(fs::read_to_string(&agents_md).unwrap().contains("src/missing_old.rs"));

        // 3. Stale CAS returns structured CageError::Conflict
        let conflict = execute_tool(
            "edit_project_memory_line",
            &json!({
                "project_path": p,
                "source_path": src_p,
                "line_number": 2,
                "new_line": "- Core logic lives in `src/new_core.rs`.",
                "expected_old_line": "- WRONG OLD LINE",
                "dry_run": false
            }),
        )
        .unwrap_err();
        assert!(matches!(conflict, CageError::Conflict { line_number: 2, .. }));

        // 4. Real apply mutates disk and returns Undo ID; Undo restores cleanly!
        let applied = execute_tool(
            "edit_project_memory_line",
            &json!({
                "project_path": p,
                "source_path": src_p,
                "line_number": 2,
                "new_line": "- Core logic lives in `src/new_core.rs`.",
                "expected_old_line": "- Core logic lives in `src/missing_old.rs`.",
                "dry_run": false
            }),
        )
        .unwrap();
        assert!(fs::read_to_string(&agents_md).unwrap().contains("src/new_core.rs"));
        let uid = applied
            .lines()
            .find_map(|l| l.strip_prefix("- Undo ID: `").and_then(|s| s.strip_suffix('`')))
            .expect("Undo ID in MCP response");

        let undone = execute_tool(
            "manage_memory_state_and_undo",
            &json!({"action": "undo", "undo_id": uid, "force": false}),
        )
        .unwrap();
        assert!(undone.contains("OK"));
        assert!(fs::read_to_string(&agents_md).unwrap().contains("src/missing_old.rs"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn phase5_mcp_utf8_framing_header_order_and_egress_redaction() {
        // 1. Multibyte UTF-8 at byte offset 15 in NDJSON must NOT panic
        let cjk_req = "{\"id\":\"中文测试\",\"method\":\"ping\",\"jsonrpc\":\"2.0\"}\n";
        let mut out = Vec::new();
        serve_reader_writer(&mut io::Cursor::new(cjk_req.as_bytes()), &mut out).unwrap();
        let reply = String::from_utf8(out).unwrap();
        assert!(reply.contains("\"id\":\"中文测试\""), "reply={reply}");

        // 2. Content-Type header BEFORE Content-Length must parse as a single valid framed response
        let body = r#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#;
        let framed = format!(
            "Content-Type: application/vscode-jsonrpc; charset=utf-8\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        let mut out2 = Vec::new();
        serve_reader_writer(&mut io::Cursor::new(framed.as_bytes()), &mut out2).unwrap();
        let reply2 = String::from_utf8(out2).unwrap();
        assert!(reply2.starts_with("Content-Length:"), "reply2={reply2}");
        assert!(reply2.contains("\"id\":7"), "reply2={reply2}");
        assert!(!reply2.contains("-32700"), "unexpected parse error: {reply2}");

        // 3. Malformed Content-Length returns framed -32600 instead of silently desyncing
        let bad_cl = "Content-Length: invalid\r\n\r\n{}";
        let mut out3 = Vec::new();
        serve_reader_writer(&mut io::Cursor::new(bad_cl.as_bytes()), &mut out3).unwrap();
        let reply3 = String::from_utf8(out3).unwrap();
        assert!(reply3.contains("-32600"), "reply3={reply3}");

        // 4. Truncated EOF after huge Content-Length exits cleanly without OOM or error
        let trunc = "Content-Length: 16777216\r\n";
        let mut out4 = Vec::new();
        serve_reader_writer(&mut io::Cursor::new(trunc.as_bytes()), &mut out4).unwrap();
        assert!(out4.is_empty());

        // 5. Egress DLP redaction covers both Ok and CageError::Conflict payloads
        let root = std::env::temp_dir().join(format!(
            "cage_mcp_p5_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let fake_ant = format!("{}{}", "sk-ant-api03-", "McpEgressSecret998877665544332211");
        let agents_md = root.join("AGENTS.md");
        fs::write(&agents_md, format!("# Rules\n- token is {fake_ant}\n")).unwrap();

        let resp = handle_jsonrpc_message(&json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "edit_project_memory_line",
                "arguments": {
                    "project_path": root.to_str().unwrap(),
                    "source_path": agents_md.to_str().unwrap(),
                    "line_number": 2,
                    "new_line": "- clean",
                    "expected_old_line": "- MISMATCH",
                    "dry_run": false
                }
            }
        }))
        .unwrap();
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        assert!(
            !text.contains("McpEgressSecret998877665544332211"),
            "Conflict error leaked raw secret: {text}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn phase7_mcp_duplicate_cl_batches_handoff_boundaries_and_indent_preservation() {
        // M2a: Duplicate Content-Length header rejected with -32600
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
        let dup_cl = format!(
            "Content-Length: 5\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        let mut out = Vec::new();
        serve_reader_writer(&mut io::Cursor::new(dup_cl.as_bytes()), &mut out).unwrap();
        let reply = String::from_utf8(out).unwrap();
        assert!(reply.contains("-32600"), "duplicate Content-Length must error: {reply}");

        // M2b: Empty batch & non-object return -32600; valid batch returns array response
        let empty_batch = handle_jsonrpc_message(&json!([])).unwrap();
        assert_eq!(empty_batch["error"]["code"], -32600);
        let scalar = handle_jsonrpc_message(&json!(123)).unwrap();
        assert_eq!(scalar["error"]["code"], -32600);
        let batch_resp = handle_jsonrpc_message(&json!([
            {"jsonrpc": "2.0", "id": 10, "method": "ping"},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 11, "method": "ping"}
        ]))
        .unwrap();
        let arr = batch_resp.as_array().expect("batch must return JSON array");
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0]["id"], 10);
        assert_eq!(arr[1]["id"], 11);

        // M1: Project boundary matching rejects empty, root, and sibling prefixes
        assert!(!crate::transcripts::path_matches_project_boundary("", "/work/app"));
        assert!(!crate::transcripts::path_matches_project_boundary("/work/app-secret", "/work/app"));
        assert!(!crate::transcripts::path_matches_project_boundary("/", "/work/app"));
        assert!(crate::transcripts::path_matches_project_boundary("/work/app", "/work/app"));
        assert!(crate::transcripts::path_matches_project_boundary("/work/app/sub", "/work/app"));

        // M1b: 14-day recency fallback resolves matching project transcript
        let home = std::env::temp_dir().join(format!("cage_mcp_p7_m1_{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        let proj_dir = home.join(".claude/projects/demo");
        fs::create_dir_all(&proj_dir).unwrap();
        fs::write(
            proj_dir.join("sess-target.jsonl"),
            "{\"sessionId\":\"sess-target\",\"cwd\":\"/work/target-repo\",\"type\":\"user\",\"message\":{\"role\":\"user\",\"content\":\"hello\"}}\n",
        )
        .unwrap();
        assert_eq!(
            crate::transcripts::find_latest_session_id_for_project_in(&home, Some("/work/target-repo"), 14)
                .as_deref(),
            Some("sess-target")
        );
        assert!(
            crate::transcripts::find_latest_session_id_for_project_in(&home, Some("/work/target-repo-other"), 14)
                .is_none()
        );
        let _ = fs::remove_dir_all(&home);

        // M3: edit_project_memory_line preserves leading indentation in new_line
        let root = std::env::temp_dir().join(format!("cage_mcp_p7_m3_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let doc = root.join("AGENTS.md");
        fs::write(&doc, "# Rules\n  - old nested bullet\n").unwrap();
        let edit_resp = handle_jsonrpc_message(&json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "tools/call",
            "params": {
                "name": "edit_project_memory_line",
                "arguments": {
                    "project_path": root.to_str().unwrap(),
                    "source_path": doc.to_str().unwrap(),
                    "line_number": 2,
                    "new_line": "  - preserved nested bullet",
                    "dry_run": false
                }
            }
        }))
        .unwrap();
        assert!(edit_resp.get("error").is_none());
        let updated = fs::read_to_string(&doc).unwrap();
        assert!(
            updated.contains("\n  - preserved nested bullet\n"),
            "leading indentation was stripped: {updated:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }
}
