use crate::memory::{get_memory_overview_cached, inspect_project_memory};
use crate::memory_graph::{
    analyze_git_diff_impact, render_graph_report_markdown, trace_code_impact,
};
use crate::memory_qa::query_project_memory;
use crate::{CageError, Result};
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::time::Duration;

const DEFAULT_PROTOCOL_VERSION: &str = "2024-11-05";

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
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        // Support optional Content-Length framed transport as well as standard newline-delimited JSON
        let payload = if let Some(rest) = trimmed
            .strip_prefix("Content-Length:")
            .or_else(|| trimmed.strip_prefix("content-length:"))
        {
            let len: usize = rest.trim().parse().unwrap_or(0);
            loop {
                line.clear();
                let hn = reader.read_line(&mut line)?;
                if hn == 0 || line.trim().is_empty() {
                    break;
                }
            }
            if len == 0 {
                continue;
            }
            let mut buf = vec![0u8; len];
            reader.read_exact(&mut buf)?;
            String::from_utf8_lossy(&buf).into_owned()
        } else {
            trimmed.to_string()
        };

        let req: Value = match serde_json::from_str(&payload) {
            Ok(v) => v,
            Err(err) => {
                let resp = jsonrpc_error(Value::Null, -32700, &format!("Parse error: {err}"));
                write_json_line(writer, &resp)?;
                continue;
            }
        };

        if let Some(resp) = handler(&req) {
            write_json_line(writer, &resp)?;
        }
    }
    Ok(())
}

fn write_json_line<W: Write>(writer: &mut W, val: &Value) -> Result<()> {
    let text = serde_json::to_string(val)?;
    writer.write_all(text.as_bytes())?;
    writer.write_all(b"\n")?;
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

/// Process a single JSON-RPC 2.0 MCP message. Returns `None` for notifications (no `id`).
pub fn handle_jsonrpc_message(req: &Value) -> Option<Value> {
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
                Ok(text) => Some(jsonrpc_ok(
                    id,
                    json!({
                        "content": [
                            {
                                "type": "text",
                                "text": text
                            }
                        ],
                        "isError": false
                    }),
                )),
                Err(err) => Some(jsonrpc_ok(
                    id,
                    json!({
                        "content": [
                            {
                                "type": "text",
                                "text": format!("Error: {err}")
                            }
                        ],
                        "isError": true
                    }),
                )),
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
            "description": "Verify project memory documents against ground-truth repository files, manifests, and git state. Returns trust score, verified constraints, hallucinated paths, cross-doc conflicts, and deterministic fix hints.",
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
            "name": "analyze_git_diff_impact",
            "description": "Analyze the aggregated 1-3 hop blast radius, touched God Nodes, related verified memory rules, and potentially stale docs for uncommitted working-tree changes or commits since an optional base_ref.",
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
                for (idx, h) in res.hits.iter().take(6).enumerate() {
                    let excerpt: String = h.snippet.chars().take(1200).collect();
                    out.push_str(&format!(
                        "\n## {}. {} · `{}` (L{}-L{})\n{}\n",
                        idx + 1,
                        h.heading,
                        h.source_label,
                        h.line_start,
                        h.line_end,
                        excerpt
                    ));
                }
            }
            Ok(out)
        }
        "verify_project_memory" => {
            let project_path = require_str(args, "project_path")?;
            let detail = inspect_project_memory(project_path)?;
            let mut out = format!(
                "# Verified Memory Audit · {}\n\n- Trust Score: **{}/100**\n- Counts: verified {} · hallucinated {} · conflict {} · stale {} · auto-fixable {}\n",
                detail.summary.name,
                detail.summary.trust_score,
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
                    out.push_str(&format!(
                        "- **[{}]** {} (`{}{}`)\n",
                        f.confidence, f.title, f.source_label, ln
                    ));
                }
            }

            let issues: Vec<_> = detail
                .facts
                .iter()
                .filter(|f| !f.dismissed && matches!(f.status.as_str(), "hallucinated" | "conflict"))
                .take(20)
                .collect();
            if !issues.is_empty() {
                out.push_str("\n## Active Drift & Contradictions\n");
                for f in issues {
                    let ln = f.line_number.map(|l| format!(":L{l}")).unwrap_or_default();
                    let hint = f
                        .suggested_fix
                        .as_ref()
                        .map(|sf| format!(" -> Suggested fix: {}", sf.label))
                        .unwrap_or_default();
                    out.push_str(&format!(
                        "- `[{}]` `{}{}`: {}{}\n",
                        f.status, f.source_label, ln, f.evidence, hint
                    ));
                }
            }

            if !detail.conflicts.is_empty() {
                out.push_str("\n## Cross-Document Conflicts\n");
                for c in &detail.conflicts {
                    out.push_str(&format!(
                        "- **{}**: {} (`{}` vs `{}`)\n",
                        c.topic, c.explanation, c.left_label, c.right_label
                    ));
                }
            }
            Ok(out)
        }
        "analyze_git_diff_impact" => {
            let project_path = require_str(args, "project_path")?;
            let base_ref = args.get("base_ref").and_then(|v| v.as_str());
            let report = analyze_git_diff_impact(project_path, base_ref)?;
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
        other => Err(CageError::NotFound(format!("Unknown MCP tool: {other}"))),
    }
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
        // Notification produced no response -> 5 responses total
        assert_eq!(responses.len(), 5);
        assert_eq!(responses[0]["result"]["serverInfo"]["name"], "cage");
        assert_eq!(responses[1]["result"]["tools"].as_array().unwrap().len(), 9);

        let impact_txt = responses[2]["result"]["content"][0]["text"].as_str().unwrap();
        assert!(impact_txt.contains("src/core.rs"));
        assert!(impact_txt.contains("src/app.rs"));
        assert_eq!(responses[2]["result"]["isError"], false);

        let qa_txt = responses[3]["result"]["content"][0]["text"].as_str().unwrap();
        assert!(qa_txt.contains("AGENTS.md"));

        let verify_txt = responses[4]["result"]["content"][0]["text"].as_str().unwrap();
        assert!(verify_txt.contains("Trust Score"));

        let _ = fs::remove_dir_all(&root);
    }
}
