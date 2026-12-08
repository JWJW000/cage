use crate::cli::{AttentionCommands, GateCommands, GuardCommands, SessionCommands};
use crate::format;
use cage_core::approval::{send_approval_resolution, ApprovalDecision};
use cage_core::attention::{
    acknowledge_attention_event, clear_attention_events, read_attention_events,
    try_ingest_hook_payload,
};
use cage_core::config::load_config;
use cage_core::git_gate::{run_pre_commit_gate, scan_git_diff_secrets};
use cage_core::guard::{
    evaluate_command, evaluate_hook_payload_with_event, evaluate_permission_request_hook,
    install_agent_hook, list_agent_hooks, read_guard_events, uninstall_agent_hook, GuardDecision,
};
use cage_core::sessions::{
    build_resume_command, default_handoff_path, generate_session_handoff,
    launch_handoff_for_worktree, scan_live_sessions, terminate_live_session, HandoffLaunchOptions,
};
use cage_core::system::launch_command_in_terminal;
use cage_core::transcripts::{
    export_session_transcript, replay_session_transcript, search_session_transcripts,
};
use cage_core::updater::{check_for_updates, install_latest_update};
use cage_core::{CageError, Result};
use colored::Colorize;
use std::io::Read;
use std::path::Path;

fn read_stdin_bounded(max_bytes: usize) -> String {
    let mut buf = Vec::new();
    let _ = std::io::stdin()
        .take(max_bytes as u64)
        .read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

pub(super) fn handle_sessions(
    minutes: u64,
    kill: Option<u32>,
    force: bool,
    dry_run: bool,
    parent_json: bool,
    action: Option<SessionCommands>,
) -> Result<()> {
    if let Some(pid) = kill {
        let msg = terminate_live_session(pid, force, dry_run)?;
        if parent_json {
            println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "ok": true, "pid": pid, "message": msg }))?);
        } else {
            println!("{} {msg}", "✓".bright_green().bold());
        }
        return Ok(());
    }

    match action {
        None => {
            let rep = scan_live_sessions(minutes);
            if parent_json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                format::print_live_sessions(&rep);
            }
            Ok(())
        }
        Some(SessionCommands::Search {
            query,
            days,
            agent,
            project,
            limit,
            json,
        }) => {
            let json = json || parent_json;
            let rep = search_session_transcripts(
                &query,
                project.as_deref(),
                agent.as_deref(),
                Some(days),
                limit,
            );
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "Found {} match(es) across {} files:",
                    rep.hits.len(),
                    rep.total_files_scanned
                );
                for h in &rep.hits {
                    println!(
                        "  [{}] {} ({}) — {}",
                        h.agent_name, h.session_id, h.project, h.snippet
                    );
                }
            }
            Ok(())
        }
        Some(SessionCommands::Replay {
            session,
            raw,
            limit,
            json,
        }) => {
            let json = json || parent_json;
            let rep = replay_session_transcript(&session, !raw, false, limit)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!("Session {} ({}) · {} turns", rep.session_id, rep.agent_name, rep.turns.len());
                for t in &rep.turns {
                    println!("  [{}] {}", t.role.bold(), t.text);
                }
            }
            Ok(())
        }
        Some(SessionCommands::Export {
            session,
            format: fmt,
            out,
            json,
        }) => {
            let json = json || parent_json;
            let res = export_session_transcript(&session, &fmt, true, false, out.as_deref())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                println!("{} {}", "✓".bright_green().bold(), res.summary);
                if let Some(ref path) = res.written_path {
                    println!("  written: {path}");
                }
            }
            Ok(())
        }
        Some(SessionCommands::Handoff {
            target,
            to,
            worktree,
            note,
            sandbox,
            launch,
            write,
            max_chars,
            json,
        }) => {
            let json = json || parent_json;
            if worktree || Path::new(&target).is_dir() {
                let res = launch_handoff_for_worktree(&HandoffLaunchOptions {
                    worktree_path: target,
                    session_ref: None,
                    target_agent: to,
                    extra_note: note,
                    sandbox_profile: sandbox,
                    terminal_id: None,
                    launch_terminal: launch,
                })?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&res)?);
                } else {
                    println!("{} {}", "✓".bright_green().bold(), res.message);
                    println!("  handoff: {}", res.handoff_file);
                    if !res.terminal_launched {
                        println!("  command: {}", res.launch_command.bright_cyan());
                    }
                }
                return Ok(());
            }

            let write_dest = match write {
                None => None,
                Some(Some(p)) => Some(p),
                Some(None) => default_handoff_path(&target),
            };
            let rep = generate_session_handoff(&target, &to, max_chars, write_dest.as_deref())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                format::print_handoff(&rep);
            }
            Ok(())
        }
        Some(SessionCommands::Resume {
            session,
            launch,
            terminal,
            json,
        }) => {
            let json = json || parent_json;
            let plan = build_resume_command(&session)?;
            if launch {
                if !plan.supported || plan.cwd.is_empty() {
                    return Err(CageError::Command(plan.note));
                }
                let cfg = load_config();
                let term_id = terminal.as_deref().unwrap_or(&cfg.preferred_terminal);
                let res = launch_command_in_terminal(term_id, Path::new(&plan.cwd), &plan.shell_command)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&res)?);
                } else {
                    println!("{} {}", "✓".bright_green().bold(), res.message);
                }
            } else if json {
                println!("{}", serde_json::to_string_pretty(&plan)?);
            } else {
                println!("{}", plan.shell_command);
            }
            Ok(())
        }
    }
}

pub(super) fn handle_guard(action: GuardCommands) -> Result<()> {
    match action {
        GuardCommands::Status { json } => {
            let hooks = list_agent_hooks();
            if json {
                println!("{}", serde_json::to_string_pretty(&hooks)?);
            } else {
                format::print_guard_status(&hooks);
            }
            Ok(())
        }
        GuardCommands::Install {
            agent,
            dry_run,
            json,
        } => {
            let res = install_agent_hook(&agent, dry_run, None)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                println!("{} {}", "✓".bright_green().bold(), res.message);
            }
            Ok(())
        }
        GuardCommands::Uninstall {
            agent,
            dry_run,
            json,
        } => {
            let res = uninstall_agent_hook(&agent, dry_run)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                println!("{} {}", "✓".bright_green().bold(), res.message);
            }
            Ok(())
        }
        GuardCommands::Check { command, json } => {
            let v = evaluate_command(&command);
            if json {
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                format::print_guard_verdict(&v);
            }
            if v.decision == GuardDecision::Block {
                std::process::exit(2);
            }
            Ok(())
        }
        GuardCommands::Hook { event } => {
            let raw = read_stdin_bounded(512 * 1024);
            let (blocked, stdout_opt, _) =
                evaluate_hook_payload_with_event(&raw, event.as_deref(), true)?;
            if let Some(out) = stdout_opt {
                println!("{out}");
            }
            if blocked {
                std::process::exit(2);
            }
            Ok(())
        }
        GuardCommands::Events { limit, json } => {
            let events = read_guard_events(limit);
            if json {
                println!("{}", serde_json::to_string_pretty(&events)?);
            } else {
                for e in &events {
                    println!("  [{}] {} — {}", e.timestamp.format("%H:%M:%S"), e.tool_name, e.reason);
                }
            }
            Ok(())
        }
    }
}

pub(super) fn handle_hook_event(event: &str) -> Result<()> {
    let raw = read_stdin_bounded(512 * 1024);
    let lower = event.trim().to_ascii_lowercase();
    if lower == "permissionrequest" {
        let (blocked, out_opt, _) = evaluate_permission_request_hook(&raw, true)?;
        if let Some(out) = out_opt {
            println!("{out}");
        }
        if blocked {
            std::process::exit(2);
        }
        return Ok(());
    }
    if matches!(
        lower.as_str(),
        "notification" | "stop" | "afteragent" | "subagentstop"
    ) {
        let _ = try_ingest_hook_payload(&raw, Some(event));
        return Ok(());
    }
    let (blocked, stdout_opt, _) = evaluate_hook_payload_with_event(&raw, Some(event), true)?;
    if let Some(out) = stdout_opt {
        println!("{out}");
    }
    if blocked {
        std::process::exit(2);
    }
    Ok(())
}

pub(super) fn handle_attention(action: AttentionCommands) -> Result<()> {
    match action {
        AttentionCommands::List { limit, json } => {
            let events = read_attention_events(limit);
            if json {
                println!("{}", serde_json::to_string_pretty(&events)?);
            } else if events.is_empty() {
                println!("No attention events.");
            } else {
                for e in &events {
                    println!(
                        "  [{}] {} · {} · {}",
                        if e.acknowledged { "ack" } else { "new" },
                        e.agent.bold(),
                        e.project,
                        e.message
                    );
                }
            }
            Ok(())
        }
        AttentionCommands::Ack { id, json } => {
            let ok = acknowledge_attention_event(&id)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "ok": ok, "id": id }))?);
            } else {
                println!("{} Acknowledged {id}", "✓".bright_green());
            }
            Ok(())
        }
        AttentionCommands::Clear { acked_only, json } => {
            let removed = clear_attention_events(acked_only)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "ok": true, "removed": removed }))?);
            } else {
                println!("{} Cleared {removed} attention event(s)", "✓".bright_green());
            }
            Ok(())
        }
        AttentionCommands::Approve {
            request_id,
            reason,
            json,
        } => {
            send_approval_resolution(&request_id, ApprovalDecision::Allow, reason.as_deref())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "ok": true, "request_id": request_id, "decision": "allow" }))?);
            } else {
                println!("{} Approved {request_id}", "✓".bright_green().bold());
            }
            Ok(())
        }
        AttentionCommands::Deny {
            request_id,
            reason,
            json,
        } => {
            send_approval_resolution(&request_id, ApprovalDecision::Deny, reason.as_deref())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "ok": true, "request_id": request_id, "decision": "deny" }))?);
            } else {
                println!("{} Denied {request_id}", "✗".bright_red().bold());
            }
            Ok(())
        }
    }
}

pub(super) fn handle_gate(action: GateCommands) -> Result<()> {
    match action {
        GateCommands::PreCommit { path, json } => {
            let dir = match path {
                Some(p) => p,
                None => std::env::current_dir()?,
            };
            let rep = run_pre_commit_gate(&dir.display().to_string())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                format::print_gate_report(&rep);
            }
            if !rep.passed {
                std::process::exit(2);
            }
            Ok(())
        }
        GateCommands::Secrets {
            path,
            base,
            fail,
            json,
        } => {
            let dir = match path {
                Some(p) => p,
                None => std::env::current_dir()?,
            };
            let rep = scan_git_diff_secrets(&dir.display().to_string(), base.is_none(), base.as_deref())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                format::print_secrets_report(&rep);
            }
            if fail && !rep.findings.is_empty() {
                std::process::exit(2);
            }
            Ok(())
        }
    }
}

pub(super) fn handle_update(install: bool, dry_run: bool, json: bool) -> Result<()> {
    if install {
        let res = install_latest_update(dry_run)?;
        if json {
            println!("{}", serde_json::to_string_pretty(&res)?);
        } else {
            println!("{} {}", "✓".bright_green().bold(), res.message);
        }
        return Ok(());
    }
    let info = check_for_updates()?;
    if json {
        println!("{}", serde_json::to_string_pretty(&info)?);
    } else if info.has_update {
        println!(
            "Update available: v{} → v{}",
            info.current_version, info.latest_version
        );
    } else {
        println!("Cage v{} is up to date.", info.current_version);
    }
    Ok(())
}
