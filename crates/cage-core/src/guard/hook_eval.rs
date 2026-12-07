use super::budget::{
    cached_budget_spend_snapshot_full, estimate_transcript_cost_usd,
    evaluate_budget_circuit_breaker_with_session,
};
use super::dlp::redact_secrets_in_text;
use super::files::{
    check_repo_allowed_mcp, check_target_repo_protected_write, evaluate_file_access_with_cfg,
    evaluate_search_dir_access_with_cfg, evaluate_write_persistence_access_with_cfg,
    mcp_server_tool_candidates, MCP_SERVER_KEYS,
};
use super::rules::{
    evaluate_command_with_ctx, evaluate_secret_dlp_with_cfg, normalize_shell_words,
};
use super::{
    append_guard_event, append_guard_event_at, truncate_excerpt, GuardDecision, GuardEvent,
    GuardVerdict,
};
use crate::config::{load_config, CageConfig};
use crate::Result;
use chrono::Utc;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

pub(super) fn evaluate_apply_patch(
    patch_text: &str,
    cwd: Option<&str>,
    cfg: &CageConfig,
    repo_policy: Option<&(PathBuf, crate::policy::RepoPolicySpec, String)>,
) -> (GuardVerdict, String) {
    let mut first_warn: Option<(GuardVerdict, String)> = None;
    let mut added_lines: Vec<&str> = Vec::new();
    let mut in_add_file = false;
    let mut in_codex_section = false;
    let mut in_hunk = false;

    for line in patch_text.lines() {
        let trimmed = line.trim();
        let target = trimmed
            .strip_prefix("*** Update File:")
            .or_else(|| trimmed.strip_prefix("*** Add File:"))
            .or_else(|| trimmed.strip_prefix("*** Delete File:"))
            .or_else(|| trimmed.strip_prefix("*** Move to:"))
            .map(|s| s.trim());
        if let Some(path) = target {
            in_add_file = trimmed.starts_with("*** Add File:");
            in_codex_section = true;
            in_hunk = false;
            if path.is_empty() {
                continue;
            }
            let v = evaluate_file_access_with_cfg(path, cwd, cfg);
            if v.decision == GuardDecision::Block {
                return (v, truncate_excerpt(path, 120));
            }
            if let Some(wv) = evaluate_write_persistence_access_with_cfg(path, cwd, cfg) {
                if wv.decision == GuardDecision::Block {
                    return (wv, truncate_excerpt(path, 120));
                }
                if first_warn.is_none() {
                    first_warn = Some((wv, truncate_excerpt(path, 120)));
                }
            }
            if let Some(pv) = check_target_repo_protected_write(path, cwd, cfg, repo_policy) {
                return (pv, truncate_excerpt(path, 120));
            }
            if v.decision == GuardDecision::Warn && first_warn.is_none() {
                first_warn = Some((v, truncate_excerpt(path, 120)));
            }
            continue;
        }
        if trimmed.starts_with("*** ") {
            in_add_file = false;
            in_codex_section = false;
            in_hunk = false;
            continue;
        }
        if trimmed.starts_with("@@") {
            in_hunk = true;
            continue;
        }
        if let Some(rest) = line.strip_prefix('+') {
            let is_diff_header = !in_add_file
                && !in_codex_section
                && !in_hunk
                && (line == "+++" || line.starts_with("+++ "));
            if !is_diff_header {
                added_lines.push(rest);
            }
        } else if in_add_file && !line.starts_with('-') {
            added_lines.push(line);
        }
    }

    if !added_lines.is_empty() {
        let joined = added_lines.join("\n");
        if let Some(v) = evaluate_secret_dlp_with_cfg(&joined, cfg) {
            let ex = v
                .matched_excerpt
                .clone()
                .unwrap_or_else(|| "apply_patch".into());
            if v.decision == GuardDecision::Block {
                return (v, ex);
            }
            if first_warn.is_none() {
                first_warn = Some((v, ex));
            }
        }
    }

    if let Some(w) = first_warn {
        return w;
    }
    (
        GuardVerdict {
            decision: GuardDecision::Allow,
            rule_id: None,
            reason: "补丁目标位于安全工作区内。".into(),
            matched_excerpt: None,
        },
        String::new(),
    )
}

pub(super) fn collect_json_dlp_inputs_depth(
    val: &Value,
    parent_key: Option<&str>,
    depth: usize,
    out: &mut Vec<String>,
) {
    if depth > 8 {
        let fallback = val.to_string();
        if !fallback.is_empty() {
            let capped: String = fallback.chars().take(65_536).collect();
            out.push(capped);
        }
        return;
    }
    match val {
        Value::String(s) => {
            if !s.is_empty() {
                out.push(s.clone());
                if let Some(k) = parent_key {
                    let k_trimmed = k.trim();
                    let s_trimmed = s.trim();
                    if !k_trimmed.is_empty() && !s_trimmed.is_empty() {
                        out.push(format!("\"{k_trimmed}\": \"{s_trimmed}\""));
                    }
                }
                let st = s.trim();
                if (st.starts_with('{') && st.ends_with('}'))
                    || (st.starts_with('[') && st.ends_with(']'))
                {
                    if let Ok(nested) = serde_json::from_str::<Value>(st) {
                        collect_json_dlp_inputs_depth(&nested, parent_key, depth + 1, out);
                    }
                }
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_json_dlp_inputs_depth(item, parent_key, depth + 1, out);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                if !k.trim().is_empty() {
                    out.push(k.clone());
                }
                collect_json_dlp_inputs_depth(v, Some(k.as_str()), depth + 1, out);
            }
        }
        _ => {}
    }
}

pub(super) fn collect_json_dlp_inputs(val: &Value, parent_key: Option<&str>, out: &mut Vec<String>) {
    collect_json_dlp_inputs_depth(val, parent_key, 0, out);
}

fn first_non_empty_str<'a>(val: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|k| val.get(*k).and_then(|v| v.as_str()).filter(|s| !s.is_empty()))
}

fn first_non_null_value<'a>(val: &'a Value, keys: &[&str]) -> &'a Value {
    keys.iter()
        .find_map(|k| val.get(*k).filter(|v| !v.is_null()))
        .unwrap_or(&Value::Null)
}

fn is_builtin_local_tool_name(name: &str) -> bool {
    matches!(
        name,
        "Bash"
            | "bash"
            | "shell"
            | "run_command"
            | "run_shell_command"
            | "Read"
            | "read"
            | "read_file"
            | "Write"
            | "write"
            | "write_file"
            | "create_file"
            | "write_to_file"
            | "Edit"
            | "edit"
            | "edit_file"
            | "MultiEdit"
            | "replace"
            | "replace_file_content"
            | "multi_replace_file_content"
            | "NotebookEdit"
            | "notebook_edit"
            | "Grep"
            | "grep"
            | "grep_search"
            | "search_file_content"
            | "Glob"
            | "glob"
            | "read_many_files"
            | "apply_patch"
            | "ApplyPatch"
    )
}

pub(super) fn evaluate_file_tool_with_dlp(
    tool_name: &str,
    input: &Value,
    path: &str,
    cwd: Option<&str>,
    cfg: &CageConfig,
    repo_policy: Option<&(PathBuf, crate::policy::RepoPolicySpec, String)>,
) -> (GuardVerdict, String) {
    let path_verdict = evaluate_file_access_with_cfg(path, cwd, cfg);
    if path_verdict.decision == GuardDecision::Block {
        return (path_verdict, truncate_excerpt(path, 120));
    }

    let mut write_warn: Option<(GuardVerdict, String)> = None;
    let is_write_tool = !matches!(tool_name, "Read" | "read" | "read_file");
    if is_write_tool {
        if let Some(wv) = evaluate_write_persistence_access_with_cfg(path, cwd, cfg) {
            if wv.decision == GuardDecision::Block {
                return (wv, truncate_excerpt(path, 120));
            }
            if wv.decision == GuardDecision::Warn {
                write_warn = Some((wv, truncate_excerpt(path, 120)));
            }
        }
        if let Some(pv) = check_target_repo_protected_write(path, cwd, cfg, repo_policy) {
            if pv.decision == GuardDecision::Block {
                return (pv, truncate_excerpt(path, 120));
            }
            if pv.decision == GuardDecision::Warn && write_warn.is_none() {
                write_warn = Some((pv, truncate_excerpt(path, 120)));
            }
        }
    }

    let mut texts: Vec<&str> = Vec::new();
    match tool_name {
        "Write" | "write" | "write_file" | "create_file" | "write_to_file" => {
            if let Some(c) = first_non_empty_str(input, &["content", "CodeContent", "code_content"]) {
                texts.push(c);
            }
        }
        "NotebookEdit" | "notebook_edit" => {
            if let Some(n) = first_non_empty_str(input, &["new_source", "content"]) {
                texts.push(n);
            }
        }
        "Edit" | "edit" | "edit_file" | "replace" | "replace_file_content" => {
            if let Some(n) = first_non_empty_str(
                input,
                &[
                    "new_string",
                    "new_text",
                    "newText",
                    "replacement",
                    "ReplacementContent",
                    "replacement_content",
                ],
            ) {
                texts.push(n);
            }
        }
        "MultiEdit" => {
            if let Some(arr) = input.get("edits").and_then(|v| v.as_array()) {
                for item in arr {
                    if let Some(n) = first_non_empty_str(
                        item,
                        &[
                            "new_string",
                            "new_text",
                            "newText",
                            "replacement",
                            "ReplacementContent",
                            "replacement_content",
                        ],
                    ) {
                        texts.push(n);
                    }
                }
            }
        }
        "multi_replace_file_content" => {
            if let Some(arr) =
                first_non_null_value(input, &["ReplacementChunks", "replacement_chunks"]).as_array()
            {
                for item in arr {
                    if let Some(n) = first_non_empty_str(
                        item,
                        &[
                            "ReplacementContent",
                            "replacement_content",
                            "new_string",
                            "replacement",
                        ],
                    ) {
                        texts.push(n);
                    }
                }
            }
        }
        _ => {}
    }

    if !texts.is_empty() {
        let mut first_warn = if path_verdict.decision == GuardDecision::Warn {
            Some((path_verdict.clone(), truncate_excerpt(path, 120)))
        } else {
            write_warn.clone()
        };
        for txt in texts {
            if let Some(v) = evaluate_secret_dlp_with_cfg(txt, cfg) {
                let ex = v
                    .matched_excerpt
                    .clone()
                    .unwrap_or_else(|| truncate_excerpt(path, 120));
                if v.decision == GuardDecision::Block {
                    return (v, ex);
                }
                if first_warn.is_none() {
                    first_warn = Some((v, ex));
                }
            }
            let trimmed = txt.trim();
            if (trimmed.starts_with('{') && trimmed.ends_with('}'))
                || (trimmed.starts_with('[') && trimmed.ends_with(']'))
            {
                if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
                    let mut json_candidates = Vec::new();
                    collect_json_dlp_inputs(&parsed, None, &mut json_candidates);
                    for candidate in &json_candidates {
                        if let Some(v) = evaluate_secret_dlp_with_cfg(candidate, cfg) {
                            let ex = v
                                .matched_excerpt
                                .clone()
                                .unwrap_or_else(|| truncate_excerpt(path, 120));
                            if v.decision == GuardDecision::Block {
                                return (v, ex);
                            }
                            if first_warn.is_none() {
                                first_warn = Some((v, ex));
                            }
                        }
                    }
                }
            }
        }
        if let Some(w) = first_warn {
            return w;
        }
    }

    if path_verdict.decision != GuardDecision::Allow {
        return (path_verdict, truncate_excerpt(path, 120));
    }
    if let Some(w) = write_warn {
        return w;
    }

    (path_verdict, truncate_excerpt(path, 120))
}

pub(super) fn evaluate_mcp_tool_args_with_dlp(
    tool_name: &str,
    args_val: &Value,
    cfg: &CageConfig,
) -> (GuardVerdict, String) {
    let mut candidates = Vec::new();
    collect_json_dlp_inputs(args_val, None, &mut candidates);
    let mut first_warn: Option<(GuardVerdict, String)> = None;

    for candidate in &candidates {
        if let Some(v) = evaluate_secret_dlp_with_cfg(candidate, cfg) {
            let ex = v.matched_excerpt.clone().unwrap_or_default();
            if v.decision == GuardDecision::Block {
                return (v, ex);
            }
            if first_warn.is_none() {
                first_warn = Some((v, ex));
            }
        }
    }

    if let Some(w) = first_warn {
        return w;
    }

    (
        GuardVerdict {
            decision: GuardDecision::Allow,
            rule_id: None,
            reason: format!("工具 '{tool_name}' 放行。"),
            matched_excerpt: None,
        },
        String::new(),
    )
}

pub fn evaluate_claude_hook_payload(raw_stdin: &str) -> Result<(bool, Option<String>, GuardVerdict)> {
    evaluate_hook_payload_with_options(raw_stdin, true)
}

pub fn evaluate_hook_payload_with_options(
    raw_stdin: &str,
    log_events: bool,
) -> Result<(bool, Option<String>, GuardVerdict)> {
    evaluate_hook_payload_with_event(raw_stdin, None, log_events)
}

pub fn evaluate_hook_payload_with_event(
    raw_stdin: &str,
    event_hint: Option<&str>,
    log_events: bool,
) -> Result<(bool, Option<String>, GuardVerdict)> {
    evaluate_hook_payload_with_event_in(raw_stdin, event_hint, log_events, None)
}

pub(super) struct HookRuleEval {
    effective_tool: String,
    is_cursor_hook: bool,
    effective_event_name: String,
    pub(super) verdict: GuardVerdict,
    raw_excerpt: String,
}

fn parse_hook_stdin_value(raw_stdin: &str, event_hint: Option<&str>) -> Result<Value> {
    if raw_stdin.trim().is_empty() && event_hint.is_some() {
        Ok(json!({}))
    } else {
        Ok(serde_json::from_str(raw_stdin)?)
    }
}

#[cfg(test)]
pub(super) fn evaluate_hook_rules_core(
    raw_stdin: &str,
    event_hint: Option<&str>,
    cfg: &CageConfig,
) -> Result<HookRuleEval> {
    let payload = parse_hook_stdin_value(raw_stdin, event_hint)?;
    Ok(evaluate_hook_rules_value(&payload, event_hint, cfg, true, false))
}

pub(super) fn evaluate_hook_rules_value(
    payload: &Value,
    event_hint: Option<&str>,
    cfg: &CageConfig,
    need_excerpt_on_allow: bool,
    allow_interactive_mcp_approval: bool,
) -> HookRuleEval {
    let cwd_owned = crate::trace::extract_hook_cwd(payload);
    let cwd = cwd_owned.as_deref();
    let tool_name = first_non_empty_str(payload, &["tool_name", "tool"]).unwrap_or("");
    let hook_event_name = payload
        .get("hook_event_name")
        .and_then(|v| v.as_str())
        .or(event_hint);
    let is_cursor_shell = tool_name.is_empty()
        && payload.get("command").and_then(|v| v.as_str()).is_some();
    let is_cursor_hook = is_cursor_shell
        || payload.get("conversation_id").is_some()
        || matches!(
            hook_event_name,
            Some("beforeShellExecution" | "beforeMCPExecution" | "stop")
        );
    let effective_event_name = hook_event_name.unwrap_or("PreToolUse").to_string();
    let repo_policy =
        cwd.and_then(|c| crate::policy::load_effective_policy_for_cwd_with_cfg(Path::new(c), cfg));

    let (effective_tool, mut verdict, raw_excerpt) = if is_cursor_shell {
        let cmd = payload.get("command").and_then(|v| v.as_str()).unwrap_or("");
        (
            "Cursor:beforeShellExecution".to_string(),
            evaluate_command_with_ctx(cmd, cwd, cfg, repo_policy.as_ref()),
            cmd.to_string(),
        )
    } else {
        let raw_input = first_non_null_value(payload, &["tool_input", "arguments", "input"]);
        let parsed_string_input: Option<Value> = raw_input
            .as_str()
            .and_then(|s| serde_json::from_str::<Value>(s).ok());
        let input = parsed_string_input.as_ref().unwrap_or(raw_input);

        let has_fallback_mcp_args = payload.get("arguments").is_some_and(|v| !v.is_null())
            || input.get("arguments").is_some_and(|v| !v.is_null())
            || input.get("tool_arguments").is_some_and(|v| !v.is_null())
            || input.get("params").is_some_and(|v| !v.is_null());

        let has_non_empty_mcp_server = MCP_SERVER_KEYS.iter().any(|k| {
            payload
                .get(*k)
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.trim().is_empty())
        });
        let is_explicit_mcp_event = effective_event_name.eq_ignore_ascii_case("beforeMCPExecution")
            || has_non_empty_mcp_server
            || tool_name.starts_with("mcp__")
            || tool_name.starts_with("mcp_")
            || tool_name.eq_ignore_ascii_case("use_mcp_tool")
            || tool_name.eq_ignore_ascii_case("call_mcp_tool");

        let eval_mcp = || -> (GuardVerdict, String) {
            let eff = if tool_name.is_empty() {
                "Cursor:beforeMCPExecution"
            } else {
                tool_name
            };
            let candidates = mcp_server_tool_candidates(eff, payload, input);
            let mut mcp_verdict: Option<(GuardVerdict, String)> = None;

            if let Some((_, ref spec, _)) = repo_policy {
                if spec.has_mcp_server_allowlist() {
                    let allows_wildcard = spec
                        .allowed_mcp_servers
                        .iter()
                        .any(|a| a.trim() == "*");
                    if !candidates.is_empty() {
                        let any_allowed = candidates
                            .iter()
                            .any(|(srv, _)| check_repo_allowed_mcp(srv, eff, spec).is_none());
                        if !any_allowed {
                            if let Some(mv) = check_repo_allowed_mcp(&candidates[0].0, eff, spec) {
                                mcp_verdict = Some((mv, truncate_excerpt(eff, 120)));
                            }
                        }
                    } else if !allows_wildcard {
                        mcp_verdict = Some((
                            GuardVerdict {
                                decision: GuardDecision::Block,
                                rule_id: Some("REPO-POLICY-MCP".into()),
                                reason: "仓级策略 .cage.toml 限制了 MCP 白名单，但无法识别目标 MCP 服务名"
                                    .into(),
                                matched_excerpt: Some(truncate_excerpt(eff, 120)),
                            },
                            truncate_excerpt(eff, 120),
                        ));
                    }
                }
            }

            let mut dlp_cached: Option<(GuardVerdict, String)> = None;
            let fallback_tool_only: Vec<(String, Option<String>)> =
                if candidates.is_empty() && !tool_name.trim().is_empty() {
                    vec![(String::new(), Some(tool_name.trim().to_string()))]
                } else {
                    Vec::new()
                };
            let rule_candidates = if !candidates.is_empty() {
                candidates.as_slice()
            } else {
                fallback_tool_only.as_slice()
            };
            if mcp_verdict.is_none() && !rule_candidates.is_empty() {
                let repo_spec = repo_policy.as_ref().map(|(_, s, _)| s);
                if !cfg.mcp_tool_rules.is_empty()
                    || repo_spec.is_some_and(|s| s.has_mcp_tool_rules())
                {
                    let mut strictest: Option<(
                        crate::policy::McpToolRuleMatch,
                        String,
                    )> = None;
                    for (srv, tool_opt) in rule_candidates {
                        let tool_label = tool_opt.as_deref().unwrap_or(eff);
                        let m = match repo_spec {
                            Some(spec) => crate::policy::evaluate_mcp_tool_rule_for_spec(
                                srv,
                                tool_label,
                                &cfg.mcp_tool_rules,
                                spec,
                            ),
                            None => crate::policy::evaluate_mcp_tool_rule(
                                srv,
                                tool_label,
                                &cfg.mcp_tool_rules,
                                &[],
                            ),
                        };
                        let target = if srv.is_empty() {
                            tool_label.to_string()
                        } else {
                            format!("{srv}::{tool_label}")
                        };
                        let replace = match &strictest {
                            None => true,
                            Some((prev, _)) => match (m.action, prev.action) {
                                (crate::policy::McpToolRuleAction::Deny, prev_a)
                                    if prev_a != crate::policy::McpToolRuleAction::Deny =>
                                {
                                    true
                                }
                                (
                                    crate::policy::McpToolRuleAction::Approve,
                                    crate::policy::McpToolRuleAction::Allow,
                                ) => true,
                                _ => false,
                            },
                        };
                        if replace {
                            strictest = Some((m, target));
                        }
                    }
                    if let Some((m, target)) = strictest {
                        if m.action == crate::policy::McpToolRuleAction::Deny {
                            mcp_verdict = Some((
                                GuardVerdict {
                                    decision: GuardDecision::Block,
                                    rule_id: Some("CAGE-GW-TOOL-DENY".into()),
                                    reason: format!(
                                        "命中 MCP 工具级防火墙拦截规则 · {}",
                                        m.matched_rule.as_deref().unwrap_or(&target)
                                    ),
                                    matched_excerpt: Some(truncate_excerpt(&target, 120)),
                                },
                                truncate_excerpt(&target, 120),
                            ));
                        } else if m.action == crate::policy::McpToolRuleAction::Approve {
                            let rule_desc = m.matched_rule.as_deref().unwrap_or(&target);
                            let is_pre_exec_event = matches!(
                                effective_event_name.to_ascii_lowercase().as_str(),
                                "pretooluse" | "beforetool" | "beforemcpexecution"
                            );
                            if !allow_interactive_mcp_approval || !is_pre_exec_event {
                                mcp_verdict = Some((
                                    GuardVerdict {
                                        decision: GuardDecision::Warn,
                                        rule_id: Some("CAGE-GW-TOOL-APPROVE".into()),
                                        reason: format!(
                                            "命中 MCP 工具审批规则 · {rule_desc} · 需人工审批确认"
                                        ),
                                        matched_excerpt: Some(truncate_excerpt(&target, 120)),
                                    },
                                    truncate_excerpt(&target, 120),
                                ));
                            } else {
                                let dlp_pre = evaluate_mcp_tool_args_with_dlp(eff, input, cfg);
                                if dlp_pre.0.decision == GuardDecision::Block {
                                    mcp_verdict = Some(dlp_pre);
                                } else {
                                    dlp_cached = Some(dlp_pre);
                                    let approved = if cfg.interactive_approval {
                                        let timeout_secs = cfg.approval_timeout_secs.clamp(5, 120);
                                        let now = Utc::now();
                                        let project = cwd
                                            .and_then(|c| {
                                                Path::new(c)
                                                    .file_name()
                                                    .and_then(|n| n.to_str())
                                            })
                                            .unwrap_or("Workspace")
                                            .to_string();
                                        let req = crate::approval::PendingApprovalRequest {
                                            request_id: crate::approval::generate_request_id(),
                                            agent: if is_cursor_hook {
                                                "Cursor"
                                            } else {
                                                "Claude Code"
                                            }
                                            .into(),
                                            project,
                                            cwd: cwd.map(redact_secrets_in_text),
                                            tool_name: target.clone(),
                                            summary: format!("请求调用 MCP 工具 `{target}`"),
                                            rule_verdict: Some(format!(
                                                "命中 MCP 工具审批规则 · {rule_desc}"
                                            )),
                                            created_at: now,
                                            expires_at: now
                                                + chrono::Duration::seconds(timeout_secs as i64),
                                        };
                                        matches!(
                                            crate::approval::request_interactive_approval(
                                                &req,
                                                std::time::Duration::from_secs(timeout_secs),
                                            ),
                                            Ok(Some(r))
                                                if r.decision
                                                    == crate::approval::ApprovalDecision::Allow
                                        )
                                    } else {
                                        false
                                    };
                                    if !approved {
                                        mcp_verdict = Some((
                                            GuardVerdict {
                                                decision: GuardDecision::Block,
                                                rule_id: Some("CAGE-GW-TOOL-APPROVE".into()),
                                                reason: format!(
                                                    "命中 MCP 工具审批规则 · {rule_desc} · 未获桌面端审批已拒绝"
                                                ),
                                                matched_excerpt: Some(truncate_excerpt(
                                                    &target, 120,
                                                )),
                                            },
                                            truncate_excerpt(&target, 120),
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if let Some(b) = mcp_verdict.as_ref().filter(|(v, _)| v.decision == GuardDecision::Block) {
                b.clone()
            } else {
                let dlp = dlp_cached.unwrap_or_else(|| evaluate_mcp_tool_args_with_dlp(eff, input, cfg));
                if dlp.0.decision == GuardDecision::Block {
                    dlp
                } else if let Some(w) = mcp_verdict {
                    w
                } else {
                    dlp
                }
            }
        };

        let eval_local_tool = || -> (GuardVerdict, String) {
            match tool_name {
            "Bash" | "bash" | "shell" | "run_command" | "run_shell_command" => {
                let cmd = first_non_empty_str(input, &["command", "cmd"]).unwrap_or("");
                (
                    evaluate_command_with_ctx(cmd, cwd, cfg, repo_policy.as_ref()),
                    cmd.to_string(),
                )
            }
            "Read"
            | "read"
            | "read_file"
            | "Write"
            | "write"
            | "write_file"
            | "create_file"
            | "write_to_file"
            | "Edit"
            | "edit"
            | "edit_file"
            | "MultiEdit"
            | "replace"
            | "replace_file_content"
            | "multi_replace_file_content"
            | "NotebookEdit"
            | "notebook_edit" => {
                let path = first_non_empty_str(
                    input,
                    &[
                        "file_path",
                        "absolute_path",
                        "path",
                        "notebook_path",
                        "TargetFile",
                        "target_file",
                    ],
                )
                .unwrap_or("");
                evaluate_file_tool_with_dlp(tool_name, input, path, cwd, cfg, repo_policy.as_ref())
            }
            "Grep" | "grep" | "grep_search" | "search_file_content" | "Glob" | "glob" | "read_many_files" => {
                let mut targets: Vec<String> = Vec::new();
                let mut base_dirs: Vec<String> = Vec::new();
                let mut sub_patterns: Vec<String> = Vec::new();
                for key in [
                    "path",
                    "file_path",
                    "absolute_path",
                    "directory",
                    "dir_path",
                    "SearchPath",
                    "TargetFile",
                    "glob",
                    "file_pattern",
                    "filePattern",
                    "pattern",
                ] {
                    if let Some(p) = input
                        .get(key)
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        if matches!(key, "path" | "directory" | "dir_path" | "SearchPath") {
                            base_dirs.push(p.to_string());
                        }
                        if matches!(key, "glob" | "file_pattern" | "filePattern" | "pattern")
                            && !p.starts_with('/')
                            && !p.starts_with('~')
                        {
                            sub_patterns.push(p.to_string());
                        }
                        if key != "pattern"
                            || p.contains('/')
                            || p.contains('\\')
                            || p.starts_with('.')
                            || p.starts_with('~')
                        {
                            targets.push(p.to_string());
                        }
                    }
                }
                for arr_key in ["paths", "include"] {
                    if let Some(arr) = input.get(arr_key).and_then(|v| v.as_array()) {
                        for item in arr {
                            if let Some(p) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                                if arr_key == "include" && !p.starts_with('/') && !p.starts_with('~') {
                                    sub_patterns.push(p.to_string());
                                }
                                targets.push(p.to_string());
                            }
                        }
                    }
                }
                if base_dirs.is_empty() {
                    if let Some(c) = cwd.map(str::trim).filter(|s| !s.is_empty()) {
                        base_dirs.push(c.to_string());
                        targets.push(c.to_string());
                    }
                }
                for base in &base_dirs {
                    for sub in &sub_patterns {
                        let clean_sub = sub.trim_start_matches("./");
                        if !clean_sub.is_empty() {
                            let joined = format!("{}/{}", base.trim_end_matches('/'), clean_sub);
                            targets.push(joined);
                        }
                    }
                }
                let mut first_warn: Option<(GuardVerdict, String)> = None;
                let mut blocked_res: Option<(GuardVerdict, String)> = None;
                for t in &targets {
                    let v = evaluate_search_dir_access_with_cfg(t, cwd, cfg);
                    if v.decision == GuardDecision::Block {
                        blocked_res = Some((v, truncate_excerpt(t, 120)));
                        break;
                    }
                    if v.decision == GuardDecision::Warn && first_warn.is_none() {
                        first_warn = Some((v, truncate_excerpt(t, 120)));
                    }
                }
                if let Some(b) = blocked_res {
                    b
                } else if let Some(w) = first_warn {
                    w
                } else {
                    (
                        GuardVerdict {
                            decision: GuardDecision::Allow,
                            rule_id: None,
                            reason: format!("工具 '{tool_name}' 放行。"),
                            matched_excerpt: None,
                        },
                        String::new(),
                    )
                }
            }
            "apply_patch" | "ApplyPatch" => {
                let patch = input
                    .get("input")
                    .and_then(|v| v.as_str())
                    .or_else(|| input.get("patch").and_then(|v| v.as_str()))
                    .or_else(|| input.as_str())
                    .or_else(|| raw_input.as_str())
                    .unwrap_or("");
                evaluate_apply_patch(patch, cwd, cfg, repo_policy.as_ref())
            }
            _ if has_fallback_mcp_args => eval_mcp(),
            _ => (
                GuardVerdict {
                    decision: GuardDecision::Allow,
                    rule_id: None,
                    reason: format!("工具 '{tool_name}' 放行。"),
                    matched_excerpt: None,
                },
                String::new(),
            ),
            }
        };
        let (v, ex) = if is_explicit_mcp_event {
            if is_builtin_local_tool_name(tool_name) {
                let local_res = eval_local_tool();
                if local_res.0.decision == GuardDecision::Block {
                    local_res
                } else {
                    let mcp_res = eval_mcp();
                    if mcp_res.0.decision == GuardDecision::Block
                        || (mcp_res.0.decision == GuardDecision::Warn
                            && local_res.0.decision == GuardDecision::Allow)
                    {
                        mcp_res
                    } else {
                        local_res
                    }
                }
            } else {
                eval_mcp()
            }
        } else {
            eval_local_tool()
        };
        let eff_name = if tool_name.is_empty() {
            "Cursor:beforeMCPExecution".to_string()
        } else {
            tool_name.to_string()
        };
        (eff_name, v, ex)
    };

    let has_repo_budget = repo_policy
        .as_ref()
        .map(|(_, spec, _)| {
            spec.daily_budget_usd.is_some_and(|v| v > 0.0)
                || spec.monthly_budget_usd.is_some_and(|v| v > 0.0)
        })
        .unwrap_or(false);
    let global_budget_active = !cfg.budget_guard_mode.eq_ignore_ascii_case("off");

    if verdict.decision != GuardDecision::Block && (global_budget_active || has_repo_budget) {
        let (today_usd, block_usd, month_usd) = cached_budget_spend_snapshot_full(cfg);
        if global_budget_active {
            let session_usd = if cfg.session_cost_warn_usd > 0.0 {
                payload
                    .get("transcript_path")
                    .and_then(|v| v.as_str())
                    .and_then(|tp| estimate_transcript_cost_usd(Path::new(tp), cfg))
            } else {
                None
            };
            if let Some(bv) = evaluate_budget_circuit_breaker_with_session(
                cfg,
                block_usd,
                month_usd,
                session_usd,
            ) {
                if bv.decision == GuardDecision::Block || verdict.decision == GuardDecision::Allow {
                    verdict = bv;
                }
            }
        }
        if verdict.decision != GuardDecision::Block {
            if let Some((_, ref spec, _)) = repo_policy {
                let repo_dec = if cfg.budget_guard_mode.eq_ignore_ascii_case("block") {
                    GuardDecision::Block
                } else {
                    GuardDecision::Warn
                };
                if let Some(daily_cap) = spec.daily_budget_usd.filter(|v| *v > 0.0) {
                    if today_usd >= daily_cap
                        && (repo_dec == GuardDecision::Block || verdict.decision == GuardDecision::Allow)
                    {
                        verdict = GuardVerdict {
                            decision: repo_dec,
                            rule_id: Some("REPO-POLICY-BUDGET".into()),
                            reason: format!(
                                "命中仓级策略 .cage.toml 日预算上限 · 今日 ${today_usd:.2} / ${daily_cap:.2}"
                            ),
                            matched_excerpt: Some(format!(
                                "today ${today_usd:.2} / ${daily_cap:.2}"
                            )),
                        };
                    }
                }
                if verdict.decision != GuardDecision::Block {
                    if let Some(monthly_cap) = spec.monthly_budget_usd.filter(|v| *v > 0.0) {
                        if month_usd >= monthly_cap
                            && (repo_dec == GuardDecision::Block
                                || verdict.decision == GuardDecision::Allow)
                        {
                            verdict = GuardVerdict {
                                decision: repo_dec,
                                rule_id: Some("REPO-POLICY-BUDGET".into()),
                                reason: format!(
                                    "命中仓级策略 .cage.toml 月预算上限 · 30天 ${month_usd:.2} / ${monthly_cap:.2}"
                                ),
                                matched_excerpt: Some(format!(
                                    "30d ${month_usd:.2} / ${monthly_cap:.2}"
                                )),
                            };
                        }
                    }
                }
            }
        }
    }

    let loop_mode = cfg.loop_guard_mode.trim().to_ascii_lowercase();
    if verdict.decision != GuardDecision::Block
        && !matches!(loop_mode.as_str(), "off" | "disabled" | "none")
        && !matches!(
            effective_event_name.as_str(),
            "PermissionRequest" | "UserPromptSubmit" | "Stop" | "stop"
        )
    {
        let agent_label = if is_cursor_hook {
            "Cursor"
        } else if effective_event_name.eq_ignore_ascii_case("BeforeTool") {
            "Gemini CLI"
        } else if payload.get("agent").and_then(|v| v.as_str()) == Some("codex") {
            "Codex CLI"
        } else {
            "Claude Code"
        };
        let input_for_fp = if is_cursor_shell {
            payload
                .get("command")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string()
        } else {
            payload
                .get("tool_input")
                .or_else(|| payload.get("arguments"))
                .or_else(|| payload.get("input"))
                .map(|v| v.to_string())
                .unwrap_or_default()
        };
        let (trace_srv, trace_tool) =
            crate::trace::extract_hook_server_and_tool(payload, &effective_tool, is_cursor_shell);
        let args_fp = crate::trace::fingerprint_text(&input_for_fp);
        let trace_override = std::env::var_os("CAGE_TOOL_TRACE_FILE").map(PathBuf::from);
        let loop_hit = match trace_override.as_deref() {
            Some(tp) => crate::trace::active_loop_alert_for_pretool_at(
                tp,
                cwd,
                agent_label,
                &trace_srv,
                &trace_tool,
                &args_fp,
            ),
            None => crate::trace::active_loop_alert_for_pretool(
                cwd,
                agent_label,
                &trace_srv,
                &trace_tool,
                &args_fp,
            ),
        };
        if let Some(alert) = loop_hit {
            let dec = if loop_mode == "block" {
                GuardDecision::Block
            } else {
                GuardDecision::Warn
            };
            if dec == GuardDecision::Block || verdict.decision == GuardDecision::Allow {
                verdict = GuardVerdict {
                    decision: dec,
                    rule_id: Some("CAGE-LOOP-BREAK".into()),
                    reason: format!(
                        "死循环熔断 · {} · 请修正参数或运行 cage trace reset 解除",
                        alert.detail
                    ),
                    matched_excerpt: Some(format!(
                        "{}::{} × {}",
                        alert.server, alert.tool, alert.repeat_count
                    )),
                };
            }
        }
    }

    let safe_excerpt = if verdict.decision != GuardDecision::Allow || need_excerpt_on_allow {
        let redacted_raw = redact_secrets_in_text(&raw_excerpt);
        let safe_source = if verdict.decision != GuardDecision::Allow
            && raw_excerpt.contains(['\'', '"', '\\'])
        {
            let norm = normalize_shell_words(&redacted_raw);
            let red_norm = redact_secrets_in_text(&norm);
            if red_norm != norm {
                red_norm
            } else {
                redacted_raw
            }
        } else {
            redacted_raw
        };
        truncate_excerpt(&safe_source, 120)
    } else {
        String::new()
    };
    verdict.matched_excerpt = verdict
        .matched_excerpt
        .take()
        .map(|s| redact_secrets_in_text(&s));

    HookRuleEval {
        effective_tool,
        is_cursor_hook,
        effective_event_name,
        verdict,
        raw_excerpt: safe_excerpt,
    }
}

pub(crate) fn evaluate_hook_payload_with_event_in(
    raw_stdin: &str,
    event_hint: Option<&str>,
    log_events: bool,
    attn_path: Option<&std::path::Path>,
) -> Result<(bool, Option<String>, GuardVerdict)> {
    let payload = parse_hook_stdin_value(raw_stdin, event_hint)?;
    let has_exec_fields = payload.get("command").is_some()
        || payload.get("tool_name").is_some()
        || payload.get("tool").is_some()
        || payload.get("tool_input").is_some()
        || payload.get("arguments").is_some();

    let cfg = load_config();
    let pre_eval = if has_exec_fields {
        Some(evaluate_hook_rules_value(&payload, event_hint, &cfg, false, log_events))
    } else {
        None
    };

    let force_block = pre_eval
        .as_ref()
        .is_some_and(|e| e.verdict.decision == GuardDecision::Block);

    let skip_attention = pre_eval.as_ref().is_some_and(|e| {
        matches!(
            e.effective_event_name.to_ascii_lowercase().as_str(),
            "pretooluse" | "beforetool" | "beforeshellexecution" | "beforemcpexecution"
        )
    });

    if !force_block && !skip_attention {
        if let Some(ev) = crate::attention::try_ingest_hook_value(&payload, event_hint, attn_path)? {
            return Ok((
                false,
                None,
                GuardVerdict {
                    decision: GuardDecision::Allow,
                    rule_id: None,
                    reason: format!("已记录提醒事件 · {}", ev.agent),
                    matched_excerpt: None,
                },
            ));
        }
    }

    let eval = match pre_eval {
        Some(e) => e,
        None => evaluate_hook_rules_value(&payload, event_hint, &cfg, false, log_events),
    };
    let verdict = eval.verdict;
    let effective_tool = eval.effective_tool;
    let is_cursor_hook = eval.is_cursor_hook;
    let effective_event_name = eval.effective_event_name;
    let safe_excerpt = eval.raw_excerpt;

    if log_events {
        let auto_mode = cfg.auto_checkpoint_mode.trim().to_ascii_lowercase();
        let hook_cwd = payload
            .get("cwd")
            .and_then(|v| v.as_str())
            .or_else(|| {
                payload
                    .get("workspace_roots")
                    .and_then(|v| v.as_array())
                    .and_then(|a| a.first())
                    .and_then(|v| v.as_str())
            });
        if let Some(dir) = hook_cwd.filter(|s| !s.trim().is_empty()) {
            let agent_name = if is_cursor_hook {
                "Cursor"
            } else {
                "Claude Code"
            };
            let trigger_risky = auto_mode == "risky" && verdict.decision == GuardDecision::Warn;
            let trigger_turn = auto_mode == "turn"
                && effective_event_name.eq_ignore_ascii_case("UserPromptSubmit");
            if trigger_risky || trigger_turn {
                let tag = if trigger_turn { "turn" } else { "risky" };
                let _ = crate::checkpoint::maybe_auto_checkpoint(
                    dir,
                    tag,
                    agent_name,
                    cfg.auto_checkpoint_keep,
                    60,
                );
            }
        }
    }

    if log_events && verdict.decision != GuardDecision::Allow {
        let _ = append_guard_event(&GuardEvent {
            timestamp: Utc::now(),
            tool_name: effective_tool.clone(),
            decision: verdict.decision,
            rule_id: verdict.rule_id.clone(),
            reason: verdict.reason.clone(),
            excerpt: safe_excerpt,
        });
    }

    let rule_id = verdict.rule_id.as_deref().unwrap_or("CAGE");
    let preview_suffix = verdict
        .matched_excerpt
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|s| format!(" · {s}"))
        .unwrap_or_default();
    let msg = format!("[{rule_id}] {}{preview_suffix}", verdict.reason);

    if verdict.decision == GuardDecision::Block {
        let deny_json = if is_cursor_hook {
            json!({
                "permission": "deny",
                "userMessage": msg,
                "agentMessage": msg,
            })
        } else {
            json!({
                "hookSpecificOutput": {
                    "hookEventName": effective_event_name,
                    "permissionDecision": "deny",
                    "permissionDecisionReason": msg
                },
                "decision": "deny",
                "permission": "deny",
                "reason": msg
            })
        };
        Ok((true, Some(deny_json.to_string()), verdict))
    } else if verdict.decision == GuardDecision::Warn {
        let warn_json = if is_cursor_hook {
            json!({
                "permission": "allow",
                "userMessage": msg,
                "agentMessage": msg,
            })
        } else {
            json!({
                "systemMessage": msg,
                "hookSpecificOutput": {
                    "hookEventName": effective_event_name,
                    "additionalContext": msg
                }
            })
        };
        Ok((false, Some(warn_json.to_string()), verdict))
    } else if is_cursor_hook {
        let allow_json = json!({ "permission": "allow" });
        Ok((false, Some(allow_json.to_string()), verdict))
    } else {
        Ok((false, None, verdict))
    }
}

pub fn evaluate_permission_request_hook(
    raw_stdin: &str,
    log_events: bool,
) -> Result<(bool, Option<String>, GuardVerdict)> {
    let cfg = load_config();
    evaluate_permission_request_hook_in(raw_stdin, log_events, &cfg, None, None, None)
}

pub(crate) fn evaluate_permission_request_hook_in(
    raw_stdin: &str,
    log_events: bool,
    cfg: &CageConfig,
    sock_path: Option<&Path>,
    attn_path: Option<&Path>,
    guard_log_path: Option<&Path>,
) -> Result<(bool, Option<String>, GuardVerdict)> {
    let payload = parse_hook_stdin_value(raw_stdin, Some("PermissionRequest"))?;
    let eval = evaluate_hook_rules_value(&payload, Some("PermissionRequest"), cfg, true, false);
    let verdict = eval.verdict;
    let effective_tool = eval.effective_tool;
    let safe_excerpt = eval.raw_excerpt;

    let write_guard_log = |ev: &GuardEvent| {
        if !log_events {
            return;
        }
        if let Some(gp) = guard_log_path {
            let _ = append_guard_event_at(gp, ev);
        } else {
            let _ = append_guard_event(ev);
        }
    };

    if verdict.decision == GuardDecision::Block {
        write_guard_log(&GuardEvent {
            timestamp: Utc::now(),
            tool_name: effective_tool,
            decision: verdict.decision,
            rule_id: verdict.rule_id.clone(),
            reason: verdict.reason.clone(),
            excerpt: safe_excerpt,
        });
        let rule_id = verdict.rule_id.as_deref().unwrap_or("CAGE");
        let preview_suffix = verdict
            .matched_excerpt
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|s| format!(" · {s}"))
            .unwrap_or_default();
        let msg = format!("[{rule_id}] {}{preview_suffix}", verdict.reason);
        let deny_json = json!({
            "hookSpecificOutput": {
                "hookEventName": "PermissionRequest",
                "decision": {
                    "behavior": "deny",
                    "message": msg
                }
            }
        });
        return Ok((true, Some(deny_json.to_string()), verdict));
    }

    if cfg.interactive_approval {
        let timeout_secs = cfg.approval_timeout_secs.clamp(5, 120);
        let cwd = payload
            .get("cwd")
            .and_then(|v| v.as_str())
            .map(redact_secrets_in_text);
        let project = payload
            .get("cwd")
            .and_then(|v| v.as_str())
            .and_then(|c| Path::new(c).file_name().and_then(|n| n.to_str()))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(redact_secrets_in_text)
            .unwrap_or_else(|| "Workspace".to_string());
        let agent = payload
            .get("agent")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(redact_secrets_in_text)
            .unwrap_or_else(|| "Claude Code".to_string());
        let tool_name = redact_secrets_in_text(&effective_tool);
        let summary = redact_secrets_in_text(&if safe_excerpt.is_empty() {
            payload
                .get("message")
                .and_then(|v| v.as_str())
                .map(redact_secrets_in_text)
                .unwrap_or_else(|| format!("请求执行 `{tool_name}`"))
        } else {
            safe_excerpt.clone()
        });
        let now = Utc::now();
        let req = crate::approval::PendingApprovalRequest {
            request_id: crate::approval::generate_request_id(),
            agent,
            project,
            cwd,
            tool_name,
            summary,
            rule_verdict: if verdict.decision == GuardDecision::Warn {
                Some(redact_secrets_in_text(&verdict.reason))
            } else {
                None
            },
            created_at: now,
            expires_at: now + chrono::Duration::seconds(timeout_secs as i64),
        };
        let timeout = std::time::Duration::from_secs(timeout_secs)
            + std::time::Duration::from_millis(750);
        let resp = match sock_path {
            Some(sp) => crate::approval::request_interactive_approval_at(sp, &req, timeout),
            None => crate::approval::request_interactive_approval(&req, timeout),
        };
        if let Ok(Some(msg)) = resp {
            match msg.decision {
                crate::approval::ApprovalDecision::Allow => {
                    if log_events && !cfg.auto_checkpoint_mode.eq_ignore_ascii_case("off") {
                        if let Some(ref dir) = req.cwd {
                            let _ = crate::checkpoint::maybe_auto_checkpoint(
                                dir,
                                "approval",
                                &req.agent,
                                cfg.auto_checkpoint_keep,
                                60,
                            );
                        }
                    }
                    let allow_json = json!({
                        "hookSpecificOutput": {
                            "hookEventName": "PermissionRequest",
                            "decision": {
                                "behavior": "allow"
                            }
                        }
                    });
                    return Ok((
                        false,
                        Some(allow_json.to_string()),
                        GuardVerdict {
                            decision: GuardDecision::Allow,
                            rule_id: Some("CAGE-APPROVAL".into()),
                            reason: "桌面端实时审批已放行".into(),
                            matched_excerpt: None,
                        },
                    ));
                }
                crate::approval::ApprovalDecision::Deny => {
                    let deny_reason = msg
                        .reason
                        .filter(|r| !r.trim().is_empty())
                        .unwrap_or_else(|| "已在 Cage 桌面端拒绝该权限请求".into());
                    write_guard_log(&GuardEvent {
                        timestamp: Utc::now(),
                        tool_name: effective_tool,
                        decision: GuardDecision::Block,
                        rule_id: Some("CAGE-APPROVAL".into()),
                        reason: deny_reason.clone(),
                        excerpt: safe_excerpt,
                    });
                    let deny_json = json!({
                        "hookSpecificOutput": {
                            "hookEventName": "PermissionRequest",
                            "decision": {
                                "behavior": "deny",
                                "message": deny_reason
                            }
                        }
                    });
                    return Ok((
                        false,
                        Some(deny_json.to_string()),
                        GuardVerdict {
                            decision: GuardDecision::Block,
                            rule_id: Some("CAGE-APPROVAL".into()),
                            reason: deny_reason,
                            matched_excerpt: None,
                        },
                    ));
                }
                crate::approval::ApprovalDecision::Timeout => {
                    if msg.timeout_source
                        == Some(crate::approval::ApprovalTimeoutSource::ServerExpired)
                        || msg.reason.as_deref() == Some("桌面端审批超时")
                    {
                        return Ok((false, None, verdict));
                    }
                }
            }
        }
    }

    let _ = crate::attention::try_ingest_hook_value(&payload, Some("PermissionRequest"), attn_path);
    Ok((false, None, verdict))
}
