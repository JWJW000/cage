use super::require_str;
use crate::guard::redact_secrets_in_text;
use crate::memory::{
    get_memory_overview_cached, inspect_project_memory, inspect_project_memory_fresh,
};
use crate::memory_graph::{
    analyze_git_diff_impact_with_options, render_graph_report_markdown, trace_code_impact,
};
use crate::memory_qa::query_project_memory;
use crate::{CageError, Result};
use serde_json::Value;
use std::time::Duration;

pub(super) fn execute(name: &str, args: &Value) -> Result<String> {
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
        other => Err(CageError::NotFound(format!("Unknown MCP tool: {other}"))),
    }
}
