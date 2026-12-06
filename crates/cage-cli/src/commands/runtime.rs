use crate::cli::{AttentionCommands, Cli, Commands, OrphansCommands, PresetCommands, SessionCommands};
use crate::commands::{print_json, validate_terminal_id};
use crate::{format, tui};
use cage_core::approval::{list_pending_approvals, send_approval_resolution, ApprovalDecision};
use cage_core::attention::{
    acknowledge_attention_event, clear_attention_events, read_attention_events,
};
use cage_core::checkpoint::create_checkpoint;
use cage_core::cleaner::{clean_caches, scan_caches};
use cage_core::collect_status;
use cage_core::config::{
    delete_launch_preset, load_config, save_config, upsert_launch_preset, LaunchPreset,
};
use cage_core::orphans::{cleanup_orphan_processes, scan_orphan_processes};
use cage_core::ports::{kill_port, scan_ports};
use cage_core::sandbox::{
    preview_sandbox_profile_with_options, run_sandboxed_command_with_options, SandboxEnvPolicy,
    SandboxProfileKind,
};
use cage_core::sessions::{
    build_resume_command, default_handoff_path, generate_session_handoff, scan_live_sessions,
    terminate_live_session,
};
use cage_core::system::launch_command_in_terminal;
use cage_core::transcripts::{
    export_session_transcript, replay_session_transcript, search_session_transcripts,
};
use cage_core::updater::{check_for_updates, install_latest_cli_update};
use clap::CommandFactory;
use std::io;
use std::path::PathBuf;
use std::process;

pub(crate) fn run(cmd: Commands, cwd: Option<&std::path::Path>) {
    let cwd = cwd.map(std::path::Path::to_path_buf);
    match cmd {
        Commands::Status { json } => {
            let mut snap = collect_status(cwd.as_deref());
            snap.config = snap.config.masked_for_output();
            if json {
                print_json(&snap);
            } else {
                format::print_status(&snap);
            }
        }
        Commands::Ports {
            all,
            kill,
            dry_run,
            force,
            json,
        } => {
            if let Some(port) = kill {
                match kill_port(port, dry_run, force) {
                    Ok(res) => {
                        if json {
                            print_json(&res);
                        } else {
                            format::print_kill_result(&res);
                        }
                    }
                    Err(err) => {
                        eprintln!("Error: {err}");
                        process::exit(1);
                    }
                }
                return;
            }

            match scan_ports(!all) {
                Ok(entries) => {
                    if json {
                        print_json(&entries);
                    } else {
                        format::print_ports(&entries, all);
                    }
                }
                Err(err) => {
                    eprintln!("Error scanning ports: {err}");
                    process::exit(1);
                }
            }
        }
        Commands::Update {
            install,
            dry_run,
            json,
        } => {
            if install || dry_run {
                match install_latest_cli_update(env!("CARGO_PKG_VERSION"), dry_run) {
                    Ok(res) => {
                        if json {
                            print_json(&res);
                        } else {
                            println!("{}", res.message);
                        }
                    }
                    Err(err) => {
                        eprintln!("Error: {err}");
                        process::exit(1);
                    }
                }
            } else {
                match check_for_updates() {
                    Ok(info) => {
                        if json {
                            print_json(&info);
                        } else if info.has_update {
                            println!(
                                "Update available: v{} -> v{} ({})\nAsset: {} ({} bytes)\nURL: {}",
                                info.current_version,
                                info.latest_version,
                                info.release_name,
                                info.asset_name.as_deref().unwrap_or("-"),
                                info.asset_size_bytes,
                                info.html_url
                            );
                        } else {
                            println!(
                                "Cage v{} is up to date (latest: v{}).",
                                info.current_version, info.latest_version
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
        Commands::Attention { action } => match action {
            AttentionCommands::List {
                limit,
                unacked,
                json,
            } => {
                let mut events = if unacked {
                    let mut all: Vec<_> = read_attention_events(0)
                        .into_iter()
                        .filter(|e| !e.acknowledged)
                        .collect();
                    if limit > 0 {
                        all.truncate(limit);
                    }
                    all
                } else {
                    read_attention_events(limit)
                };
                if !unacked && limit > 0 {
                    events.truncate(limit);
                }
                if json {
                    print_json(&events);
                } else {
                    format::print_attention_events(&events);
                }
            }
            AttentionCommands::Ack { id, json } => match acknowledge_attention_event(&id) {
                Ok(true) => {
                    if json {
                        print_json(&serde_json::json!({
                            "id": id,
                            "acknowledged": true,
                        }));
                    } else {
                        println!("Acknowledged attention event {id}");
                    }
                }
                Ok(false) => {
                    if json {
                        print_json(&serde_json::json!({
                            "id": id,
                            "acknowledged": false,
                            "error": "not found",
                        }));
                    } else {
                        eprintln!("Error: attention event '{id}' not found");
                    }
                    process::exit(1);
                }
                Err(err) => {
                    eprintln!("Error: {err}");
                    process::exit(1);
                }
            },
            AttentionCommands::Clear { acknowledged, json } => {
                match clear_attention_events(acknowledged) {
                    Ok(count) => {
                        if json {
                            print_json(&serde_json::json!({
                                "cleared": count,
                                "acknowledged_only": acknowledged,
                            }));
                        } else {
                            println!("Cleared {count} attention event(s)");
                        }
                    }
                    Err(err) => {
                        eprintln!("Error: {err}");
                        process::exit(1);
                    }
                }
            }
            AttentionCommands::Pending { json } => match list_pending_approvals() {
                Ok(items) => {
                    if json {
                        print_json(&items);
                    } else if items.is_empty() {
                        println!("No live pending approval requests.");
                    } else {
                        for item in &items {
                            println!(
                                "{}  {:<12} {:<16} {} — {}",
                                item.request_id,
                                item.agent,
                                item.project,
                                item.tool_name,
                                item.summary
                            );
                        }
                    }
                }
                Err(err) => {
                    eprintln!("Error: {err}");
                    process::exit(1);
                }
            },
            AttentionCommands::Approve {
                request_id,
                reason,
                json,
            } => {
                handle_attention_resolution(
                    &request_id,
                    ApprovalDecision::Allow,
                    "allow",
                    reason.as_deref(),
                    json,
                );
            }
            AttentionCommands::Deny {
                request_id,
                reason,
                json,
            } => {
                handle_attention_resolution(
                    &request_id,
                    ApprovalDecision::Deny,
                    "deny",
                    reason.as_deref(),
                    json,
                );
            }
        },
        Commands::Orphans {
            cleanup,
            dry_run,
            pids,
            json,
            action,
        } => {
            if let Some(OrphansCommands::Cleanup {
                pids: sub_pids,
                dry_run: sub_dry_run,
                json: sub_json,
            }) = action
            {
                let eff_pids = if sub_pids.is_empty() { pids } else { sub_pids };
                let eff_dry = dry_run || sub_dry_run;
                let eff_json = json || sub_json;
                let targeted = !eff_pids.is_empty();
                let arg = if targeted { Some(eff_pids) } else { None };
                match cleanup_orphan_processes(arg, eff_dry) {
                    Ok(res) => {
                        if eff_json {
                            print_json(&res);
                        } else {
                            format::print_orphan_cleanup(&res);
                        }
                        if targeted
                            && res.killed_pids.is_empty()
                            && res.targets.is_empty()
                            && !res.skipped.is_empty()
                        {
                            process::exit(1);
                        }
                    }
                    Err(err) => {
                        eprintln!("Error: {err}");
                        process::exit(1);
                    }
                }
            } else if cleanup || dry_run || !pids.is_empty() {
                let eff_dry = dry_run || !cleanup;
                let targeted = !pids.is_empty();
                let arg = if targeted { Some(pids) } else { None };
                match cleanup_orphan_processes(arg, eff_dry) {
                    Ok(res) => {
                        if json {
                            print_json(&res);
                        } else {
                            format::print_orphan_cleanup(&res);
                        }
                        if targeted
                            && res.killed_pids.is_empty()
                            && res.targets.is_empty()
                            && !res.skipped.is_empty()
                        {
                            process::exit(1);
                        }
                    }
                    Err(err) => {
                        eprintln!("Error: {err}");
                        process::exit(1);
                    }
                }
            } else {
                let orphans = scan_orphan_processes();
                if json {
                    print_json(&orphans);
                } else {
                    format::print_orphans(&orphans);
                }
            }
        }
        Commands::Sessions {
            minutes,
            kill,
            force,
            dry_run,
            json,
            action,
        } => {
            if let Some(sub) = action {
                match sub {
                    SessionCommands::Search {
                        query,
                        agent,
                        project,
                        days,
                        limit,
                        json: sub_json,
                    } => {
                        if let Some(ref ag) = agent {
                            let ag_lc = ag.trim().to_ascii_lowercase();
                            if !ag_lc.is_empty()
                                && !matches!(
                                    ag_lc.as_str(),
                                    "all" | "claude" | "codex" | "opencode" | "gemini" | "cursor"
                                )
                            {
                                eprintln!(
                                    "Error: unsupported agent filter `{ag}` (expected: all | claude | codex | opencode | gemini | cursor)"
                                );
                                process::exit(1);
                            }
                        }
                        let rep = search_session_transcripts(
                            &query,
                            agent.as_deref(),
                            project.as_deref(),
                            days.or(Some(30)),
                            limit,
                        );
                        if sub_json || json {
                            print_json(&rep);
                        } else if rep.hits.is_empty() {
                            println!(
                                "No matching sessions for `{}` ({} files scanned in {} ms).",
                                rep.query, rep.total_files_scanned, rep.latency_ms
                            );
                        } else {
                            println!(
                                "Session Search `{}`: {} hit(s) across {} files ({} ms)",
                                rep.query, rep.total_hits, rep.total_files_scanned, rep.latency_ms
                            );
                            for h in &rep.hits {
                                println!(
                                    "  [{}] {} · {} ({} matches) -> {}",
                                    h.session_id, h.agent_name, h.project, h.matched_turns, h.snippet
                                );
                            }
                        }
                    }
                    SessionCommands::Replay {
                        session_id,
                        no_redact,
                        anonymize_paths,
                        limit,
                        json: sub_json,
                    } => match replay_session_transcript(
                        &session_id,
                        !no_redact,
                        anonymize_paths,
                        limit,
                    ) {
                        Ok(rep) => {
                            if sub_json || json {
                                print_json(&rep);
                            } else {
                                println!(
                                    "Session Replay {} ({}) · {} · {} turns · ${:.4} (cache hit {}% · waste ${:.4})",
                                    rep.session_id,
                                    rep.agent_name,
                                    rep.project,
                                    rep.total_turns,
                                    rep.total_cost_usd,
                                    rep.cache_hit_pct,
                                    rep.total_wasted_usd
                                );
                                for t in &rep.turns {
                                    let waste = t
                                        .cache_waste_hint
                                        .as_deref()
                                        .map(|h| format!(" [WASTE +${:.4}: {h}]", t.cache_waste_usd))
                                        .unwrap_or_default();
                                    let preview: String = t
                                        .text
                                        .lines()
                                        .next()
                                        .unwrap_or("")
                                        .chars()
                                        .take(120)
                                        .collect();
                                    println!(
                                        "  #{:<3} {:9} ${:.4}{waste} | {preview}",
                                        t.turn_index, t.role, t.turn_cost_usd
                                    );
                                }
                            }
                        }
                        Err(err) => {
                            eprintln!("Error: {err}");
                            process::exit(1);
                        }
                    },
                    SessionCommands::Export {
                        session_id,
                        format: fmt,
                        no_redact,
                        anonymize_paths,
                        out,
                        json: sub_json,
                    } => {
                        let fmt_lc = fmt.trim().to_ascii_lowercase();
                        if !matches!(fmt_lc.as_str(), "md" | "markdown" | "html" | "htm") {
                            eprintln!(
                                "Error: unsupported export format `{fmt}` (expected: md | html)"
                            );
                            process::exit(1);
                        }
                        match export_session_transcript(
                            &session_id,
                            &fmt_lc,
                            !no_redact,
                            anonymize_paths,
                            out.as_deref(),
                        ) {
                            Ok(res) => {
                                if sub_json || json {
                                    print_json(&res);
                                } else if let Some(ref p) = res.written_path {
                                    println!("Exported {} transcript to {p} ({})", res.format, res.summary);
                                } else {
                                    println!("{}", res.content);
                                }
                            }
                            Err(err) => {
                                eprintln!("Error: {err}");
                                process::exit(1);
                            }
                        }
                    }
                    SessionCommands::Handoff {
                        session_ref,
                        target,
                        max_chars,
                        write,
                        json: sub_json,
                    } => {
                        let target_lc = target.trim().to_ascii_lowercase();
                        if !matches!(
                            target_lc.as_str(),
                            "claude"
                                | "claude-code"
                                | "codex"
                                | "codex-cli"
                                | "gemini"
                                | "gemini-cli"
                                | "opencode"
                                | "generic"
                        ) {
                            eprintln!(
                                "Error: unsupported handoff target `{target}` (expected: claude | codex | gemini | opencode | generic)"
                            );
                            process::exit(1);
                        }
                        let write_path: Option<PathBuf> = match write {
                            Some(Some(p)) if !p.as_os_str().is_empty() => Some(p),
                            Some(_) => match default_handoff_path(&session_ref) {
                                Some(p) => Some(p),
                                None => {
                                    eprintln!("Error: unable to determine default handoff path");
                                    process::exit(1);
                                }
                            },
                            None => None,
                        };
                        match generate_session_handoff(
                            &session_ref,
                            &target,
                            max_chars,
                            write_path.as_deref(),
                        ) {
                            Ok(rep) => {
                                if sub_json || json {
                                    print_json(&rep);
                                } else {
                                    format::print_session_handoff(&rep);
                                }
                            }
                            Err(err) => {
                                eprintln!("Error: {err}");
                                process::exit(1);
                            }
                        }
                    }
                    SessionCommands::Resume {
                        session_ref,
                        terminal,
                        dry_run,
                        json: sub_json,
                    } => {
                        let eff_term = match terminal {
                            Some(ref t) => match validate_terminal_id(t) {
                                Ok(valid) => Some(valid),
                                Err(err) => {
                                    eprintln!("Error: {err}");
                                    process::exit(1);
                                }
                            },
                            None => None,
                        };
                        let plan = match build_resume_command(&session_ref) {
                            Ok(p) => p,
                            Err(err) => {
                                eprintln!("Error: {err}");
                                process::exit(1);
                            }
                        };
                        let eff_json = sub_json || json;
                        if dry_run {
                            if eff_json {
                                print_json(&plan);
                            } else {
                                format::print_resume_plan(&plan, None);
                            }
                            return;
                        }
                        if !plan.supported {
                            if eff_json {
                                print_json(&plan);
                            } else {
                                eprintln!("Error: {}", plan.note);
                            }
                            process::exit(1);
                        }
                        let term_id = eff_term.unwrap_or_else(|| load_config().preferred_terminal);
                        let launch_cwd = if PathBuf::from(&plan.cwd).is_dir() {
                            PathBuf::from(&plan.cwd)
                        } else {
                            cwd.clone().unwrap_or_else(|| PathBuf::from("."))
                        };
                        match launch_command_in_terminal(&term_id, &launch_cwd, &plan.shell_command) {
                            Ok(launch_res) => {
                                if eff_json {
                                    print_json(&serde_json::json!({
                                        "plan": plan,
                                        "launch": launch_res,
                                    }));
                                } else {
                                    format::print_resume_plan(&plan, Some(&launch_res));
                                }
                            }
                            Err(err) => {
                                eprintln!("Error: {err}");
                                process::exit(1);
                            }
                        }
                    }
                }
                return;
            }
            if let Some(pid) = kill {
                match terminate_live_session(pid, force, dry_run) {
                    Ok(msg) => {
                        if json {
                            print_json(&serde_json::json!({ "ok": true, "pid": pid, "dry_run": dry_run, "message": msg }));
                        } else {
                            println!("{msg}");
                        }
                    }
                    Err(err) => {
                        eprintln!("Error: {err}");
                        process::exit(1);
                    }
                }
                return;
            }
            let report = scan_live_sessions(minutes);
            if json {
                print_json(&report);
            } else if report.sessions.is_empty() {
                println!("No active or recent coding-agent sessions in the last {minutes}m.");
            } else {
                println!(
                    "Live Sessions: total={} · working={} · waiting={} · stalled={}",
                    report.total_count,
                    report.working_count,
                    report.waiting_count,
                    report.stalled_count
                );
                for s in &report.sessions {
                    let safe_proj = cage_core::guard::redact_secrets_in_text(&s.project_name);
                    let safe_tool = s
                        .last_tool
                        .as_deref()
                        .map(cage_core::guard::redact_secrets_in_text);
                    println!(
                        "  [{:16}] {:12} {:18} ctx={:>3}% cost=${:.2} tool={} idle={}s",
                        s.state,
                        s.agent_name,
                        safe_proj,
                        s.context_pct,
                        s.session_cost_usd,
                        safe_tool.as_deref().unwrap_or("-"),
                        s.idle_secs
                    );
                }
            }
        }
        Commands::Run {
            profile,
            env_policy,
            pass_env,
            allow_write,
            preset,
            checkpoint,
            dry_run,
            json,
            command,
        } => {
            let loaded_preset: Option<LaunchPreset> = if let Some(ref pname) = preset {
                let cfg = load_config();
                match cfg
                    .launch_presets
                    .iter()
                    .find(|p| p.name.trim().eq_ignore_ascii_case(pname.trim()))
                    .cloned()
                {
                    Some(found) => Some(found),
                    None => {
                        eprintln!("Error: launch preset '{pname}' not found");
                        process::exit(1);
                    }
                }
            } else {
                None
            };

            let eff_profile_str = profile
                .or_else(|| loaded_preset.as_ref().map(|p| p.sandbox_profile.clone()))
                .unwrap_or_else(|| "workspace".to_string());
            let kind = match SandboxProfileKind::parse(&eff_profile_str) {
                Ok(k) => k,
                Err(err) => {
                    eprintln!("Error: {err}");
                    process::exit(1);
                }
            };

            let eff_env_policy = if let Some(ref pol) = env_policy {
                match SandboxEnvPolicy::parse(pol) {
                    Ok(p) => Some(p),
                    Err(err) => {
                        eprintln!("Error: {err}");
                        process::exit(1);
                    }
                }
            } else if let Some(ref p) = loaded_preset {
                if p.env_policy.trim().is_empty() {
                    None
                } else {
                    match SandboxEnvPolicy::parse(&p.env_policy) {
                        Ok(pol) => Some(pol),
                        Err(err) => {
                            eprintln!("Error: {err}");
                            process::exit(1);
                        }
                    }
                }
            } else {
                None
            };

            let mut eff_allow_write: Vec<PathBuf> = loaded_preset
                .as_ref()
                .map(|p| {
                    p.allow_write
                        .iter()
                        .filter(|s| !s.trim().is_empty())
                        .map(PathBuf::from)
                        .collect()
                })
                .unwrap_or_default();
            for p in allow_write {
                if !eff_allow_write.contains(&p) {
                    eff_allow_write.push(p);
                }
            }

            let mut eff_pass_env: Vec<String> = loaded_preset
                .as_ref()
                .map(|p| p.pass_env.clone())
                .unwrap_or_default();
            for v in pass_env {
                if !eff_pass_env.contains(&v) {
                    eff_pass_env.push(v);
                }
            }

            let mut eff_command = command;
            if !dry_run && eff_command.is_empty() {
                if let Some(ref p) = loaded_preset {
                    let preset_agent = p.agent.trim();
                    if !preset_agent.is_empty() {
                        eff_command.push(preset_agent.to_string());
                        if !p.prompt_prefix.trim().is_empty() {
                            eprintln!(
                                "Note: preset '{}' prompt_prefix is only applied via desktop/interactive templates; launching '{}'",
                                p.name, preset_agent
                            );
                        }
                    }
                }
            }

            let ws = cwd.unwrap_or_else(|| PathBuf::from("."));
            if dry_run || eff_command.is_empty() {
                let preview = preview_sandbox_profile_with_options(
                    kind,
                    &ws,
                    &eff_allow_write,
                    eff_env_policy,
                    &eff_pass_env,
                );
                if json {
                    print_json(&preview);
                } else {
                    format::print_sandbox_preview(&preview);
                }
                return;
            }
            let command = eff_command;
            if checkpoint {
                let ws_str = ws.display().to_string();
                let agent_hint = command.first().map(|s| s.as_str());
                match create_checkpoint(&ws_str, Some("pre-run"), agent_hint, true) {
                    Ok(res) => {
                        eprintln!(
                            "cage checkpoint captured: {} ({})",
                            res.checkpoint.id, res.checkpoint.label
                        );
                    }
                    Err(err) => {
                        eprintln!("cage checkpoint skipped: {err}");
                    }
                }
            }
            match run_sandboxed_command_with_options(
                kind,
                &ws,
                &eff_allow_write,
                eff_env_policy,
                &eff_pass_env,
                &command,
            ) {
                Ok(code) => process::exit(code),
                Err(err) => {
                    eprintln!("Error: {err}");
                    process::exit(1);
                }
            }
        }
        Commands::Clean {
            all,
            id,
            dry_run,
            json,
        } => {
            if !id.is_empty() {
                match clean_caches(&id, dry_run) {
                    Ok(res) => {
                        if json {
                            print_json(&res);
                        } else {
                            format::print_clean_result(&res);
                        }
                    }
                    Err(err) => {
                        eprintln!("Error: {err}");
                        process::exit(1);
                    }
                }
            } else if all || dry_run {
                let rep = scan_caches();
                let ids: Vec<String> = rep
                    .items
                    .iter()
                    .filter(|i| i.safe_default)
                    .map(|i| i.id.clone())
                    .collect();
                match clean_caches(&ids, dry_run) {
                    Ok(res) => {
                        if json {
                            print_json(&res);
                        } else {
                            format::print_clean_result(&res);
                        }
                    }
                    Err(err) => {
                        eprintln!("Error: {err}");
                        process::exit(1);
                    }
                }
            } else {
                let rep = scan_caches();
                if json {
                    print_json(&rep);
                } else {
                    format::print_cleaner_report(&rep);
                }
            }
        }
        Commands::Presets { action } => match action {
            PresetCommands::List { json } => {
                let cfg = load_config();
                if json {
                    print_json(&cfg.launch_presets);
                } else {
                    format::print_launch_presets(&cfg.launch_presets);
                }
            }
            PresetCommands::Add {
                name,
                agent,
                profile,
                env_policy,
                terminal,
                allow_write,
                pass_env,
                prompt_prefix,
                json,
            } => {
                let prof_kind = match SandboxProfileKind::parse(&profile) {
                    Ok(k) => k,
                    Err(err) => {
                        eprintln!("Error: {err}");
                        process::exit(1);
                    }
                };
                let eff_env = match env_policy {
                    Some(ref pol) => match SandboxEnvPolicy::parse(pol) {
                        Ok(p) => p.as_str().to_string(),
                        Err(err) => {
                            eprintln!("Error: {err}");
                            process::exit(1);
                        }
                    },
                    None => SandboxEnvPolicy::default_for_profile(prof_kind)
                        .as_str()
                        .to_string(),
                };
                let eff_term = match validate_terminal_id(&terminal) {
                    Ok(t) => t,
                    Err(err) => {
                        eprintln!("Error: {err}");
                        process::exit(1);
                    }
                };
                let eff_agent = agent.trim().to_ascii_lowercase();
                if !matches!(
                    eff_agent.as_str(),
                    "claude" | "codex" | "opencode" | "gemini" | "aider" | "zsh"
                ) {
                    eprintln!(
                        "Error: unsupported agent '{agent}' (expected: claude | codex | opencode | gemini | aider | zsh)"
                    );
                    process::exit(1);
                }
                let preset = LaunchPreset {
                    name,
                    agent: eff_agent,
                    sandbox_profile: prof_kind.as_str().to_string(),
                    env_policy: eff_env,
                    terminal_id: eff_term,
                    allow_write,
                    pass_env,
                    prompt_prefix,
                };
                let mut cfg = load_config();
                if let Err(err) = upsert_launch_preset(&mut cfg, preset.clone()) {
                    eprintln!("Error: {err}");
                    process::exit(1);
                }
                if let Err(err) = save_config(&cfg) {
                    eprintln!("Error: {err}");
                    process::exit(1);
                }
                if json {
                    let saved = cfg
                        .launch_presets
                        .iter()
                        .find(|p| p.name.trim().eq_ignore_ascii_case(preset.name.trim()))
                        .unwrap_or(&preset);
                    print_json(saved);
                } else {
                    println!("Saved launch preset '{}'.", preset.name.trim());
                }
            }
            PresetCommands::Remove { name, json } => {
                let mut cfg = load_config();
                let removed = delete_launch_preset(&mut cfg, &name);
                if removed {
                    if let Err(err) = save_config(&cfg) {
                        eprintln!("Error: {err}");
                        process::exit(1);
                    }
                    if json {
                        print_json(&serde_json::json!({
                            "name": name,
                            "removed": true,
                        }));
                    } else {
                        println!("Removed launch preset '{name}'.");
                    }
                } else {
                    if json {
                        print_json(&serde_json::json!({
                            "name": name,
                            "removed": false,
                            "error": "launch preset not found",
                        }));
                    } else {
                        eprintln!("Error: launch preset '{name}' not found");
                    }
                    process::exit(1);
                }
            }
        },
        Commands::Completions { shell } => {
            let mut cmd = Cli::command();
            clap_complete::generate(shell, &mut cmd, "cage", &mut io::stdout());
        }
        Commands::Tui => {
            if let Err(err) = tui::run_tui(cwd) {
                eprintln!("TUI error: {err}");
                process::exit(1);
            }
        }
        _ => unreachable!("routed to wrong command module"),
    }
}

fn handle_attention_resolution(
    request_id: &str,
    decision: ApprovalDecision,
    decision_str: &str,
    reason: Option<&str>,
    json: bool,
) {
    match send_approval_resolution(request_id, decision, reason) {
        Ok(true) => {
            if json {
                print_json(&serde_json::json!({
                    "ok": true,
                    "request_id": request_id,
                    "decision": decision_str,
                    "reason": reason,
                }));
            } else {
                format::print_approval_resolution(request_id, decision_str, true, reason);
            }
        }
        Ok(false) => {
            if json {
                print_json(&serde_json::json!({
                    "ok": false,
                    "request_id": request_id,
                    "decision": decision_str,
                    "error": "approval request not found, already resolved, or listener offline",
                }));
            } else {
                format::print_approval_resolution(request_id, decision_str, false, reason);
            }
            process::exit(1);
        }
        Err(err) => {
            eprintln!("Error: {err}");
            process::exit(1);
        }
    }
}
