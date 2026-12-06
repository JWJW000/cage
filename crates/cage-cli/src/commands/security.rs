use crate::cli::{CiCommands, Commands, GateCommands, GuardCommands, PolicyCommands, TraceCommands};
use crate::commands::print_json;
use crate::format;
use cage_core::audit::{fix_audit_finding, run_audit};
use cage_core::ci::{
    init_ci_workflow, render_github_annotations, render_pr_markdown, render_sarif, run_ci_check,
    CiCheckOptions,
};
use cage_core::diet::{analyze_context_diet_for_agent, apply_claudeignore_diet};
use cage_core::doctor::run_doctor;
use cage_core::git_gate::{run_pre_commit_gate, scan_git_diff_secrets};
use cage_core::guard::{
    claude_hook_status, evaluate_claude_hook_payload, evaluate_command_in_cwd,
    evaluate_hook_payload_with_event, evaluate_permission_request_hook, install_agent_hook,
    install_claude_hook, list_agent_hooks, list_guard_rules, read_guard_events,
    uninstall_agent_hook, uninstall_claude_hook, GuardDecision,
};
use cage_core::memory_sync::{
    get_pre_commit_git_hook_status, install_pre_commit_git_hook,
    uninstall_pre_commit_git_hook_with_dry_run,
};
use cage_core::policy::{
    init_repo_policy, inspect_repo_policy, revoke_repo_policy, trust_repo_policy,
};
use cage_core::skills_guard::{audit_repo_trust, scrub_repo_local_settings};
use cage_core::trace::{ingest_post_tool_hook, summarize_tool_traces};
use std::io::{self, Read};
use std::path::PathBuf;
use std::process;

fn extract_hook_event_name(raw: &str, explicit_hint: Option<&str>) -> Option<String> {
    if let Some(h) = explicit_hint.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(h.to_string());
    }
    serde_json::from_str::<serde_json::Value>(raw)
        .ok()
        .and_then(|v| {
            v.get("hook_event_name")
                .or_else(|| v.get("event"))
                .or_else(|| v.get("hook_event"))
                .and_then(|s| s.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
        })
}

fn is_permission_request_event(ev: &str) -> bool {
    matches!(
        ev.trim().to_ascii_lowercase().as_str(),
        "permissionrequest" | "permission_request" | "approval_wait"
    )
}

pub(crate) fn run(cmd: Commands, cwd: Option<&std::path::Path>) {
    let cwd = cwd.map(std::path::Path::to_path_buf);
    match cmd {
        Commands::Audit {
            cwd: target_cwd,
            repo_trust,
            scrub_local_settings,
            staged_secrets,
            base,
            fail,
            fix,
            dry_run,
            json,
        } => {
            let effective = target_cwd.or(cwd);
            if staged_secrets {
                let dir = effective
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| ".".into());
                match scan_git_diff_secrets(&dir, true, base.as_deref()) {
                    Ok(report) => {
                        if json {
                            print_json(&report);
                        } else if report.findings.is_empty() {
                            println!(
                                "Staged secret scan CLEAN ({} files scanned · mode: {})",
                                report.scanned_files, report.mode
                            );
                        } else {
                            println!(
                                "Staged secret scan FOUND {} issue(s) across {} files (mode: {}):",
                                report.findings.len(),
                                report.scanned_files,
                                report.mode
                            );
                            for f in &report.findings {
                                println!(
                                    "  [{:?}] {}:{} [{}] {} · {}",
                                    f.severity, f.file, f.line, f.rule_id, f.label, f.masked_preview
                                );
                            }
                        }
                        if fail && !report.findings.is_empty() {
                            process::exit(2);
                        }
                    }
                    Err(err) => {
                        eprintln!("Error: {err}");
                        process::exit(1);
                    }
                }
                return;
            }
            if scrub_local_settings {
                let dir = effective
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| ".".into());
                match scrub_repo_local_settings(&dir, dry_run) {
                    Ok(res) => {
                        if json {
                            print_json(&res);
                        } else {
                            println!("{}", res.message);
                            for p in &res.removed_previews {
                                println!("  - {p}");
                            }
                        }
                    }
                    Err(err) => {
                        eprintln!("Error: {err}");
                        process::exit(1);
                    }
                }
                return;
            }
            if repo_trust {
                let dir = effective
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| ".".into());
                match audit_repo_trust(&dir) {
                    Ok(report) => {
                        if json {
                            print_json(&report);
                        } else {
                            println!(
                                "Repo Trust: {} ({}/100) | Checked: {} files | Findings: {} | Local Secrets: {}",
                                report.trust_level,
                                report.score,
                                report.checked_files,
                                report.findings.len(),
                                report.scrubbable_local_secrets
                            );
                            for f in &report.findings {
                                println!("  [{:?}] {} · {} — {}", f.severity, f.file, f.title, f.detail);
                            }
                        }
                    }
                    Err(err) => {
                        eprintln!("Error: {err}");
                        process::exit(1);
                    }
                }
                return;
            }
            let report = run_audit(effective.as_deref());
            if fix {
                let mut results: Vec<serde_json::Value> = Vec::new();
                let mut had_error = false;
                for f in &report.findings {
                    if !matches!(
                        f.id.as_str(),
                        "AUD-PERM-01" | "AUD-SSH-01" | "AUD-ENV-01" | "AUD-KEY-01" | "AUD-DOCKER-01"
                    ) {
                        continue;
                    }
                    if dry_run {
                        results.push(serde_json::json!({
                            "id": f.id,
                            "target": f.target,
                            "dry_run": true,
                            "status": "would_fix",
                            "message": format!("Would apply deterministic fix for {} on {}", f.id, f.target),
                        }));
                    } else {
                        match fix_audit_finding(&f.id, &f.target) {
                            Ok(msg) => results.push(serde_json::json!({
                                "id": f.id,
                                "target": f.target,
                                "dry_run": false,
                                "status": "fixed",
                                "message": msg,
                            })),
                            Err(err) => {
                                had_error = true;
                                results.push(serde_json::json!({
                                    "id": f.id,
                                    "target": f.target,
                                    "dry_run": false,
                                    "status": "error",
                                    "message": err.to_string(),
                                }));
                            }
                        }
                    }
                }
                if json {
                    print_json(&serde_json::json!({
                        "report": report,
                        "fixes": results,
                    }));
                } else {
                    format::print_audit(&report);
                    if results.is_empty() {
                        println!("  No auto-fixable findings detected.");
                    } else {
                        for r in &results {
                            println!(
                                "  [{}] {} · {}",
                                r["status"].as_str().unwrap_or("-"),
                                r["id"].as_str().unwrap_or("-"),
                                r["message"].as_str().unwrap_or("-")
                            );
                        }
                    }
                    println!();
                }
                if had_error {
                    process::exit(1);
                }
            } else if json {
                print_json(&report);
            } else {
                format::print_audit(&report);
            }
        }
        Commands::Guard { action } => match action {
            GuardCommands::Check { command, json } => {
                let joined = command.join(" ");
                let cwd_str = cwd.as_ref().map(|p| p.display().to_string());
                let verdict = evaluate_command_in_cwd(&joined, cwd_str.as_deref());
                if json {
                    print_json(&verdict);
                } else {
                    format::print_guard_verdict(&joined, &verdict);
                }
                if verdict.decision == GuardDecision::Block {
                    process::exit(2);
                }
            }
            GuardCommands::Hook => {
                let buf = match read_hook_stdin_bounded() {
                    Ok(s) => s,
                    Err(msg) => emit_hook_fail_closed(&msg),
                };
                if buf.trim().is_empty() {
                    process::exit(0);
                }
                let has_ci = |needle: &[u8]| {
                    buf.as_bytes()
                        .windows(needle.len())
                        .any(|w| w.eq_ignore_ascii_case(needle))
                };
                let ev_name = if has_ci(b"permission") || has_ci(b"approval_wait") {
                    extract_hook_event_name(&buf, None)
                } else {
                    None
                };
                if let Some(ref ev) = ev_name {
                    if is_permission_request_event(ev) {
                        match evaluate_permission_request_hook(&buf, true) {
                            Ok((true, Some(out_json), verdict)) => {
                                println!("{out_json}");
                                let rid = verdict.rule_id.as_deref().unwrap_or("CAGE");
                                eprintln!("[{rid}] {}", verdict.reason);
                                process::exit(2);
                            }
                            Ok((_, Some(out_json), _)) => {
                                println!("{out_json}");
                                process::exit(0);
                            }
                            Ok(_) => process::exit(0),
                            Err(err) => {
                                eprintln!("cage guard hook parse warning: {err}");
                                process::exit(0);
                            }
                        }
                    }
                }
                match evaluate_claude_hook_payload(&buf) {
                    Ok((true, Some(out_json), verdict)) => {
                        println!("{out_json}");
                        let rid = verdict.rule_id.as_deref().unwrap_or("CAGE");
                        eprintln!("[{rid}] {}", verdict.reason);
                        process::exit(2);
                    }
                    Ok((_, Some(out_json), _)) => {
                        println!("{out_json}");
                        process::exit(0);
                    }
                    Ok(_) => process::exit(0),
                    Err(err) => {
                        eprintln!("cage guard hook parse warning: {err}");
                        process::exit(0);
                    }
                }
            }
            GuardCommands::Status { agent, json } => {
                if let Some(a) = agent {
                    let all_hooks = list_agent_hooks();
                    let hooks: Vec<_> = all_hooks
                        .iter()
                        .filter(|h| a == "all" || h.agent_id == a)
                        .cloned()
                        .collect();
                    if a != "all" && hooks.is_empty() {
                        let valid: Vec<&str> =
                            all_hooks.iter().map(|h| h.agent_id.as_str()).collect();
                        eprintln!(
                            "Unknown agent `{a}` (expected `all` or one of: {})",
                            valid.join(", ")
                        );
                        process::exit(1);
                    }
                    if json {
                        print_json(&hooks);
                    } else {
                        for h in &hooks {
                            println!(
                                "{:8} {:12} installed={:<5} {}",
                                h.agent_id, h.agent_name, h.installed, h.config_path
                            );
                        }
                    }
                } else {
                    let status = claude_hook_status();
                    if json {
                        print_json(&status);
                    } else {
                        format::print_hook_status(&status);
                    }
                }
            }
            GuardCommands::Install {
                agent,
                dry_run,
                bin,
                json,
            } => {
                if agent == "claude" && bin.is_some() {
                    match install_claude_hook(dry_run, bin.as_deref()) {
                        Ok(res) => {
                            if json {
                                print_json(&res);
                            } else {
                                format::print_hook_install(&res);
                            }
                        }
                        Err(err) => {
                            eprintln!("Error installing guard hook: {err}");
                            process::exit(1);
                        }
                    }
                } else if agent == "all" {
                    let mut results = Vec::new();
                    let mut had_error = false;
                    for a in ["claude", "codex", "cursor", "gemini"] {
                        match install_agent_hook(a, dry_run, bin.as_deref()) {
                            Ok(r) => results.push(r),
                            Err(err) => {
                                had_error = true;
                                eprintln!("Error installing guard hook ({a}): {err}");
                            }
                        }
                    }
                    if json {
                        print_json(&results);
                    } else {
                        for r in &results {
                            println!("{}", r.message);
                        }
                    }
                    if had_error {
                        process::exit(1);
                    }
                } else {
                    match install_agent_hook(&agent, dry_run, bin.as_deref()) {
                        Ok(res) => {
                            if json {
                                print_json(&res);
                            } else {
                                format::print_hook_install(&res);
                            }
                        }
                        Err(err) => {
                            eprintln!("Error installing guard hook: {err}");
                            process::exit(1);
                        }
                    }
                }
            }
            GuardCommands::Uninstall {
                agent,
                dry_run,
                json,
            } => {
                if agent == "all" {
                    let mut results = Vec::new();
                    let mut had_error = false;
                    for a in ["claude", "codex", "cursor", "gemini"] {
                        match uninstall_agent_hook(a, dry_run) {
                            Ok(r) => results.push(r),
                            Err(err) => {
                                had_error = true;
                                eprintln!("Error uninstalling guard hook ({a}): {err}");
                            }
                        }
                    }
                    if json {
                        print_json(&results);
                    } else {
                        for r in &results {
                            println!("{}", r.message);
                        }
                    }
                    if had_error {
                        process::exit(1);
                    }
                } else {
                    let res = if agent == "claude" {
                        uninstall_claude_hook(dry_run)
                    } else {
                        uninstall_agent_hook(&agent, dry_run)
                    };
                    match res {
                        Ok(r) => {
                            if json {
                                print_json(&r);
                            } else {
                                println!("{}", r.message);
                            }
                        }
                        Err(err) => {
                            eprintln!("Error uninstalling guard hook: {err}");
                            process::exit(1);
                        }
                    }
                }
            }
            GuardCommands::Rules { json } => {
                let rules = list_guard_rules();
                if json {
                    print_json(&rules);
                } else {
                    for r in &rules {
                        println!(
                            "{:10} {:6} {:22} {}",
                            r.id, r.current_mode, r.name, r.description
                        );
                    }
                }
            }
            GuardCommands::Events { limit, json } => {
                let events = read_guard_events(limit);
                if json {
                    print_json(&events);
                } else if events.is_empty() {
                    println!("No guardrail events recorded yet.");
                } else {
                    for e in &events {
                        println!(
                            "{} {:?} {:10} {} — {}",
                            e.timestamp.to_rfc3339(),
                            e.decision,
                            e.rule_id.as_deref().unwrap_or("-"),
                            e.tool_name,
                            e.excerpt
                        );
                    }
                }
            }
        },
        Commands::Hook { event } => {
            let ev_trimmed = event.trim();
            let is_non_blocking_lifecycle = is_post_tool_hook_event(ev_trimmed)
                || matches!(
                    ev_trimmed.to_ascii_lowercase().as_str(),
                    "stop" | "sessionend" | "session_end" | "afteragent" | "agent-turn-complete" | "notification"
                );
            let buf = match read_hook_stdin_bounded() {
                Ok(s) => s,
                Err(msg) => {
                    if is_non_blocking_lifecycle {
                        eprintln!("cage hook stdin warning: {msg}");
                        process::exit(0);
                    }
                    emit_hook_fail_closed(&msg);
                }
            };
            if is_post_tool_hook_event(ev_trimmed) {
                if let Ok(Some(alert)) = ingest_post_tool_hook(&buf, Some(ev_trimmed), None) {
                    let msg = serde_json::json!({
                        "systemMessage": format!(
                            "[cage loop-breaker] {} — {}",
                            alert.tool, alert.detail
                        )
                    });
                    println!("{msg}");
                }
                process::exit(0);
            }
            let effective_ev = extract_hook_event_name(&buf, Some(ev_trimmed));
            let ev_ref = effective_ev.as_deref().unwrap_or(ev_trimmed);
            let res = if is_permission_request_event(ev_ref) {
                evaluate_permission_request_hook(&buf, true)
            } else {
                evaluate_hook_payload_with_event(&buf, Some(ev_ref), true)
            };
            match res {
                Ok((true, Some(out_json), verdict)) => {
                    println!("{out_json}");
                    let rid = verdict.rule_id.as_deref().unwrap_or("CAGE");
                    eprintln!("[{rid}] {}", verdict.reason);
                    process::exit(2);
                }
                Ok((_, Some(out_json), _)) => {
                    println!("{out_json}");
                    process::exit(0);
                }
                Ok(_) => process::exit(0),
                Err(err) => {
                    eprintln!("cage hook parse warning: {err}");
                    process::exit(0);
                }
            }
        }
        Commands::Gate { action } => {
            let resolve_repo = |p: Option<PathBuf>| -> String {
                p.or_else(|| cwd.clone())
                    .map(|d| d.display().to_string())
                    .unwrap_or_else(|| ".".into())
            };
            match action {
                GateCommands::PreCommit {
                    path,
                    fail_on_broken_memory,
                    json,
                } => {
                    let repo = resolve_repo(path);
                    match run_pre_commit_gate(&repo, fail_on_broken_memory) {
                        Ok(rep) => {
                            if json {
                                print_json(&rep);
                            } else if rep.passed {
                                println!("Cage pre-commit gate PASSED ({} ms)", rep.latency_ms);
                                for w in &rep.warnings {
                                    println!("  [WARN] {w}");
                                }
                            } else {
                                eprintln!("Cage pre-commit gate BLOCKED ({} ms):", rep.latency_ms);
                                for r in &rep.blocked_reasons {
                                    eprintln!("  - {r}");
                                }
                                for f in &rep.secret_findings {
                                    eprintln!(
                                        "    [{}] {}:{} · {} ({})",
                                        f.rule_id, f.file, f.line, f.label, f.masked_preview
                                    );
                                }
                                for t in &rep.critical_trust_findings {
                                    eprintln!("    [{}] {} · {}", t.id, t.file, t.title);
                                }
                                for b in &rep.broken_memory_refs {
                                    eprintln!("    [BROKEN-MEM] {}", b.reason);
                                }
                                eprintln!("  (Use `CAGE_SKIP_HOOK=1 git commit` or inline `cage-allow-secret` to override intentionally.)");
                            }
                            if !rep.passed {
                                process::exit(2);
                            }
                        }
                        Err(err) => {
                            eprintln!("Gate error: {err}");
                            process::exit(1);
                        }
                    }
                }
                GateCommands::Install {
                    path,
                    fail_on_broken_memory,
                    dry_run,
                    json,
                } => {
                    let repo = resolve_repo(path);
                    match install_pre_commit_git_hook(&repo, fail_on_broken_memory, dry_run) {
                        Ok(res) => {
                            if json {
                                print_json(&res);
                            } else {
                                println!("{} ({})", res.message, res.hook_path);
                            }
                        }
                        Err(err) => {
                            eprintln!("Error: {err}");
                            process::exit(1);
                        }
                    }
                }
                GateCommands::Uninstall {
                    path,
                    dry_run,
                    json,
                } => {
                    let repo = resolve_repo(path);
                    match uninstall_pre_commit_git_hook_with_dry_run(&repo, dry_run) {
                        Ok(res) => {
                            if json {
                                print_json(&res);
                            } else {
                                println!("{} ({})", res.message, res.hook_path);
                            }
                        }
                        Err(err) => {
                            eprintln!("Error: {err}");
                            process::exit(1);
                        }
                    }
                }
                GateCommands::Status { path, json } => {
                    let repo = resolve_repo(path);
                    match get_pre_commit_git_hook_status(&repo) {
                        Ok(st) => {
                            if json {
                                print_json(&st);
                            } else {
                                println!(
                                    "Pre-commit gate: {} · hook={} · other_hooks={}",
                                    if st.installed { "INSTALLED" } else { "not installed" },
                                    st.hook_path,
                                    st.has_other_hooks
                                );
                            }
                        }
                        Err(err) => {
                            eprintln!("Error: {err}");
                            process::exit(1);
                        }
                    }
                }
            }
        }
        Commands::Trace {
            hours,
            limit,
            json,
            action,
        } => {
            if let Some(TraceCommands::Reset {
                cwd: reset_cwd,
                json: sub_json,
            }) = action
            {
                let eff_json = sub_json || json;
                let dir_opt = reset_cwd.map(|p| p.display().to_string());
                match cage_core::trace::record_loop_reset_marker(dir_opt.as_deref(), None) {
                    Ok(()) => {
                        if eff_json {
                            print_json(&serde_json::json!({
                                "ok": true,
                                "cwd": dir_opt,
                                "message": "已解除死循环熔断状态"
                            }));
                        } else {
                            println!("Runaway loop circuit breaker reset.");
                        }
                    }
                    Err(err) => {
                        eprintln!("Error: {err}");
                        process::exit(1);
                    }
                }
                return;
            }
            let rep = summarize_tool_traces(hours, limit);
            if json {
                print_json(&rep);
            } else {
                println!(
                    "Tool Trace ({}h): {} calls · {} errors · {} blocked ({}% err) · avg {} ms · ~{} tok",
                    rep.hours_window,
                    rep.total_calls,
                    rep.error_calls,
                    rep.blocked_calls,
                    rep.error_rate_pct,
                    rep.avg_latency_ms,
                    rep.total_response_tokens_est
                );
                if !rep.loop_alerts.is_empty() {
                    println!("Runaway Loop Alerts ({}):", rep.loop_alerts.len());
                    for a in &rep.loop_alerts {
                        println!(
                            "  [{}] {}/{} × {} — {}",
                            a.severity.to_ascii_uppercase(),
                            a.server,
                            a.tool,
                            a.repeat_count,
                            a.detail
                        );
                    }
                }
                for ev in &rep.recent_events {
                    println!(
                        "  {} [{}] {}/{} · {} ms · ~{} tok",
                        ev.timestamp.format("%H:%M:%S"),
                        ev.status,
                        ev.server,
                        ev.tool,
                        ev.latency_ms,
                        ev.response_tokens_est
                    );
                }
            }
        }
        Commands::Doctor { fix, json } => {
            let rep = run_doctor(fix);
            if json {
                print_json(&rep);
            } else {
                println!(
                    "Cage Doctor · Score {}/100 · {} ok · {} warn · {} fail{}",
                    rep.score,
                    rep.healthy_count,
                    rep.warn_count,
                    rep.fail_count,
                    if rep.fixed_count > 0 {
                        format!(" · {} fixed", rep.fixed_count)
                    } else {
                        String::new()
                    }
                );
                for c in &rep.checks {
                    let badge = match c.status.as_str() {
                        "ok" => "OK  ",
                        "warn" => "WARN",
                        _ => "FAIL",
                    };
                    println!("  [{badge}] {} — {}", c.title, c.detail);
                    if c.status != "ok" {
                        println!("         -> {}", c.remediation);
                    }
                }
            }
        }
        Commands::Diet {
            path,
            agent,
            write_claudeignore,
            dry_run,
            json,
        } => {
            let dir = path.or(cwd).unwrap_or_else(|| PathBuf::from("."));
            let dir_str = dir.display().to_string();
            match analyze_context_diet_for_agent(&dir_str, agent.as_deref()) {
                Ok(rep) => {
                    if write_claudeignore {
                        match apply_claudeignore_diet(
                            &dir_str,
                            &rep.suggested_claudeignore_patterns,
                            dry_run,
                        ) {
                            Ok(applied) => {
                                if json {
                                    print_json(&serde_json::json!({
                                        "report": rep,
                                        "claudeignore": applied,
                                    }));
                                } else {
                                    println!(
                                        "{} .claudeignore: {} added, {} skipped ({})",
                                        if applied.dry_run { "Preview" } else { "Updated" },
                                        applied.added_patterns.len(),
                                        applied.skipped_patterns.len(),
                                        applied.file_path
                                    );
                                }
                            }
                            Err(err) => {
                                eprintln!("Error: {err}");
                                process::exit(1);
                            }
                        }
                    } else if json {
                        print_json(&rep);
                    } else {
                        println!(
                            "Context Diet · {} · Grade {} · {} tokens ({:.1}% of 200K)",
                            rep.project_path,
                            rep.grade,
                            rep.cold_start_tokens_total,
                            rep.context_budget_pct
                        );
                        println!(
                            "  Instructions: {} tok ({} files) · MCP: {} tok · Skills: {} tok",
                            rep.instruction_tokens,
                            rep.instruction_files.len(),
                            rep.mcp_schema_tokens,
                            rep.skills_tokens
                        );
                        if agent.is_none() && !rep.by_agent.is_empty() {
                            let summary: Vec<String> = rep
                                .by_agent
                                .iter()
                                .filter(|a| a.total_tokens > 0)
                                .map(|a| format!("{}: {} tok ({})", a.agent_id, a.total_tokens, a.grade))
                                .collect();
                            if !summary.is_empty() {
                                println!("  Per Agent: {}", summary.join(" · "));
                            }
                        }
                        for r in &rep.recommendations {
                            println!(
                                "  [{}] {} (~{} tok) — {}",
                                r.priority.to_ascii_uppercase(),
                                r.title,
                                r.estimated_savings_tokens,
                                r.detail
                            );
                        }
                    }
                }
                Err(err) => {
                    eprintln!("Error: {err}");
                    process::exit(1);
                }
            }
        }
        Commands::Policy { action } => match action {
            PolicyCommands::Show { path, json } => {
                let dir = path.or(cwd).unwrap_or_else(|| PathBuf::from("."));
                match inspect_repo_policy(&dir.display().to_string()) {
                    Ok(rep) => {
                        if json {
                            print_json(&rep);
                        } else if !rep.exists {
                            println!("No .cage.toml found in {}.", rep.project_path);
                        } else {
                            println!(
                                "Repo Policy · {} · state={} · tightenings={} · stripped_relaxations={}",
                                rep.project_path,
                                rep.trust_state,
                                rep.applied_tightenings.len(),
                                rep.ignored_relaxations.len()
                            );
                            for t in &rep.applied_tightenings {
                                println!("  [APPLY] {t}");
                            }
                            for r in &rep.ignored_relaxations {
                                println!("  [STRIP] {r}");
                            }
                        }
                    }
                    Err(err) => {
                        eprintln!("Error: {err}");
                        process::exit(1);
                    }
                }
            }
            PolicyCommands::Init {
                path,
                preset,
                force,
                trust,
                json,
            } => {
                let dir = path.or(cwd).unwrap_or_else(|| PathBuf::from("."));
                match init_repo_policy(&dir.display().to_string(), &preset, force, trust) {
                    Ok(rep) => {
                        if json {
                            print_json(&rep);
                        } else {
                            println!(
                                "Initialized {} (preset={} · state={})",
                                rep.policy_path, preset, rep.trust_state
                            );
                        }
                    }
                    Err(err) => {
                        eprintln!("Error: {err}");
                        process::exit(1);
                    }
                }
            }
            PolicyCommands::Trust { path, force, json } => {
                let dir = path.or(cwd).unwrap_or_else(|| PathBuf::from("."));
                match trust_repo_policy(&dir.display().to_string(), force) {
                    Ok(rep) => {
                        if json {
                            print_json(&rep);
                        } else {
                            println!(
                                "Trusted .cage.toml for {} (sha256={})",
                                rep.project_path,
                                rep.sha256.as_deref().unwrap_or("-")
                            );
                        }
                    }
                    Err(err) => {
                        eprintln!("Error: {err}");
                        process::exit(1);
                    }
                }
            }
            PolicyCommands::Revoke { path, json } => {
                let dir = path.or(cwd).unwrap_or_else(|| PathBuf::from("."));
                match revoke_repo_policy(&dir.display().to_string()) {
                    Ok(rep) => {
                        if json {
                            print_json(&rep);
                        } else {
                            println!("Revoked .cage.toml trust for {}.", rep.project_path);
                        }
                    }
                    Err(err) => {
                        eprintln!("Error: {err}");
                        process::exit(1);
                    }
                }
            }
            PolicyCommands::Check {
                path,
                cmd,
                write,
                mcp,
                json,
            } => {
                let dir = path.or(cwd).unwrap_or_else(|| PathBuf::from("."));
                match cage_core::policy::evaluate_policy_check(
                    &dir.display().to_string(),
                    cmd.as_deref(),
                    write.as_deref(),
                    mcp.as_deref(),
                ) {
                    Ok(rep) => {
                        if json {
                            print_json(&rep);
                        } else {
                            println!(
                                "Policy Check · {} · trust={} · overall={}",
                                rep.project_path,
                                rep.trust_state,
                                rep.overall_decision.to_ascii_uppercase()
                            );
                            for c in &rep.checks {
                                println!(
                                    "  [{}] {} `{}` — {}",
                                    c.decision.to_ascii_uppercase(),
                                    c.kind,
                                    cage_core::guard::redact_secrets_in_text(&c.target),
                                    c.reason
                                );
                            }
                        }
                        if rep.overall_decision == "block" {
                            process::exit(2);
                        }
                    }
                    Err(err) => {
                        eprintln!("Error: {err}");
                        process::exit(1);
                    }
                }
            }
        },
        Commands::Ci { action } => match action {
            CiCommands::Check {
                path,
                base,
                staged,
                skip,
                fail_on,
                format: fmt,
                out,
                json,
            } => {
                let dir = path.or(cwd).unwrap_or_else(|| PathBuf::from("."));
                let eff_fmt = if json {
                    "json".to_string()
                } else {
                    fmt.trim().to_ascii_lowercase()
                };
                if !matches!(
                    eff_fmt.as_str(),
                    "json" | "sarif" | "markdown" | "md" | "github-annotations" | "annotations" | "text"
                ) {
                    eprintln!(
                        "Unsupported CI format: {eff_fmt} (expected: text | json | sarif | markdown | github-annotations)"
                    );
                    process::exit(1);
                }
                match run_ci_check(&CiCheckOptions {
                    repo_path: dir.display().to_string(),
                    base_ref: base,
                    staged,
                    skip_checks: skip,
                    fail_on,
                }) {
                    Ok(rep) => {
                        let rendered = match eff_fmt.as_str() {
                            "json" => serde_json::to_string_pretty(&rep).unwrap_or_else(|e| {
                                eprintln!("JSON serialization error: {e}");
                                process::exit(1);
                            }),
                            "sarif" => render_sarif(&rep),
                            "markdown" | "md" => render_pr_markdown(&rep),
                            "github-annotations" | "annotations" => render_github_annotations(&rep),
                            "text" => {
                                let badge = if rep.passed { "PASSED" } else { "BLOCKED" };
                                let mut buf = format!(
                                    "Cage CI Gate · {badge} · critical={} · high={} · medium={} · low={} · threshold={} · {}ms\n",
                                    rep.critical_count,
                                    rep.high_count,
                                    rep.medium_count,
                                    rep.low_count,
                                    rep.fail_on,
                                    rep.latency_ms
                                );
                                for e in &rep.engines {
                                    buf.push_str(&format!(
                                        "  [{:7}] {:8} findings={:<3} {}\n",
                                        e.status.to_ascii_uppercase(),
                                        e.engine,
                                        e.finding_count,
                                        e.detail
                                    ));
                                }
                                for f in &rep.findings {
                                    let loc = match (&f.file, f.line) {
                                        (Some(fp), Some(ln)) => format!(" {fp}:{ln}"),
                                        (Some(fp), None) => format!(" {fp}"),
                                        _ => String::new(),
                                    };
                                    buf.push_str(&format!(
                                        "  - [{:?} · {}]{} {} — {}\n",
                                        f.severity, f.rule_id, loc, f.title, f.detail
                                    ));
                                }
                                buf
                            }
                            other => {
                                eprintln!(
                                    "Unsupported CI format: {other} (expected: text | json | sarif | markdown | github-annotations)"
                                );
                                process::exit(1);
                            }
                        };

                        if let Some(out_path) = out {
                            let allowed_exts: &[&str] = match eff_fmt.as_str() {
                                "sarif" => &["sarif", "json"],
                                "json" => &["json"],
                                "markdown" | "md" => &["md", "markdown"],
                                _ => &["txt", "log", "md", "json", "sarif"],
                            };
                            let safe_out = match cage_core::system::validate_safe_cli_export_path(
                                &out_path,
                                allowed_exts,
                            ) {
                                Ok(p) => p,
                                Err(err) => {
                                    eprintln!("Error: {err}");
                                    process::exit(1);
                                }
                            };
                            if let Some(parent) = safe_out.parent() {
                                if !parent.as_os_str().is_empty() {
                                    if let Err(err) = std::fs::create_dir_all(parent) {
                                        eprintln!("Error creating directory {}: {err}", parent.display());
                                        process::exit(1);
                                    }
                                }
                            }
                            if let Err(err) = cage_core::system::write_private_export_file(
                                &safe_out,
                                rendered.as_bytes(),
                            ) {
                                eprintln!("Error writing {}: {err}", safe_out.display());
                                process::exit(1);
                            }
                            if eff_fmt == "json" {
                                println!("{rendered}");
                            } else {
                                println!(
                                    "Wrote Cage CI {} report to {} ({} bytes · {})",
                                    eff_fmt,
                                    safe_out.display(),
                                    rendered.len(),
                                    if rep.passed { "PASSED" } else { "BLOCKED" }
                                );
                            }
                        } else if !rendered.is_empty() {
                            print!("{rendered}");
                            if !rendered.ends_with('\n') {
                                println!();
                            }
                        }

                        if !rep.passed {
                            process::exit(2);
                        }
                    }
                    Err(err) => {
                        eprintln!("Error: {err}");
                        process::exit(1);
                    }
                }
            }
            CiCommands::Init {
                path,
                base,
                dry_run,
                json,
            } => {
                let dir = path.or(cwd).unwrap_or_else(|| PathBuf::from("."));
                match init_ci_workflow(&dir.display().to_string(), &base, dry_run) {
                    Ok(res) => {
                        if json {
                            print_json(&res);
                        } else {
                            println!("{}", res.message);
                            if dry_run {
                                println!("\n{}", res.yaml);
                            }
                        }
                    }
                    Err(err) => {
                        eprintln!("Error: {err}");
                        process::exit(1);
                    }
                }
            }
        },
        _ => unreachable!("routed to wrong command module"),
    }
}

const MAX_HOOK_STDIN_BYTES: usize = 8 * 1024 * 1024;

fn read_hook_stdin_bounded() -> std::result::Result<String, String> {
    let mut raw = Vec::new();
    let cap = (MAX_HOOK_STDIN_BYTES as u64).saturating_add(1);
    io::stdin()
        .lock()
        .take(cap)
        .read_to_end(&mut raw)
        .map_err(|e| format!("读取 hook stdin 失败: {e}"))?;
    if raw.len() > MAX_HOOK_STDIN_BYTES {
        return Err(format!(
            "hook stdin payload 超过安全上限 ({} MiB)，已按 fail-closed 拦截",
            MAX_HOOK_STDIN_BYTES / (1024 * 1024)
        ));
    }
    Ok(String::from_utf8_lossy(&raw).into_owned())
}

fn emit_hook_fail_closed(reason: &str) -> ! {
    let deny = serde_json::json!({
        "decision": "block",
        "reason": reason,
        "permission": "deny",
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    });
    println!("{deny}");
    eprintln!("[CAGE-HOOK-FAIL-CLOSED] {reason}");
    process::exit(2);
}

fn is_post_tool_hook_event(ev: &str) -> bool {
    let t = ev.trim();
    t.eq_ignore_ascii_case("PostToolUse")
        || t.eq_ignore_ascii_case("PostToolUseFailure")
        || t.eq_ignore_ascii_case("AfterTool")
        || t.eq_ignore_ascii_case("afterShellExecution")
        || t.eq_ignore_ascii_case("afterMCPExecution")
}
