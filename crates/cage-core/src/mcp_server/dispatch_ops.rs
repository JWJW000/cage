use super::require_str;
use crate::{CageError, Result};
use serde_json::Value;

pub(super) fn execute(name: &str, args: &Value) -> Result<String> {
    match name {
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
            let mut rep = crate::policy::inspect_repo_policy(project_path)?;
            if !rep.exists {
                if let Some(enclosing) =
                    crate::policy::find_repo_policy_root(std::path::Path::new(project_path))
                {
                    if let Ok(parent_rep) =
                        crate::policy::inspect_repo_policy(&enclosing.display().to_string())
                    {
                        rep = parent_rep;
                    }
                }
            }
            let effective_override =
                crate::policy::load_effective_policy_for_cwd(std::path::Path::new(project_path));
            let eff = effective_override
                .as_ref()
                .map(|(_, spec, _)| spec)
                .unwrap_or(&rep.effective_policy);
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
            if eff.has_mcp_server_allowlist() {
                let allowed_desc = if eff.allowed_mcp_servers.is_empty() {
                    "(none — all MCP servers denied)".to_string()
                } else {
                    eff.allowed_mcp_servers.join(", ")
                };
                out.push_str(&format!("- Allowed MCP Servers: {allowed_desc}\n"));
            }
            let mut all_mcp_rules: Vec<&str> =
                eff.mcp_tool_rules.iter().map(String::as_str).collect();
            for layer in &eff.nested_mcp_tool_rule_layers {
                for r in layer {
                    all_mcp_rules.push(r.as_str());
                }
            }
            if !all_mcp_rules.is_empty() {
                out.push_str(&format!(
                    "- MCP Tool Rules: {}\n",
                    all_mcp_rules.join(", ")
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
            let label = super::optional_str(args, "label")?;
            let agent = super::optional_str(args, "agent")?.or(Some("mcp"));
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
            let fail_on_broken = super::optional_bool(args, "fail_on_broken_memory", false)?;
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
            if !rep.critical_trust_findings.is_empty() {
                out.push_str("\n## Critical Trust Findings\n");
                for tf in rep.critical_trust_findings.iter().take(20) {
                    out.push_str(&format!(
                        "- `[{}]` `{}` · {} — {}\n",
                        tf.id, tf.file, tf.title, tf.detail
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
            let target_agent = super::optional_str(args, "target_agent")?.unwrap_or("claude");
            let explicit_sid = super::optional_str(args, "session_id")?.map(str::to_string);
            let proj_filter = super::optional_str(args, "project_path")?;

            let resolved_sid = if let Some(sid) = explicit_sid {
                sid
            } else {
                let live = crate::sessions::scan_live_sessions(240);
                let live_match = live.sessions.iter().find(|s| {
                    !s.id.starts_with("proc:")
                        && !s.id.starts_with("attn:")
                        && proj_filter.is_none_or(|p| {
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
        other => Err(CageError::NotFound(format!("Unknown MCP tool: {other}"))),
    }
}
