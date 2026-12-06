use crate::cli::{CheckpointCommands, Commands, WorktreeCommands};
use crate::commands::{print_json, shell_quote_cli_arg, validate_terminal_id};
use crate::format;
use cage_core::checkpoint::{
    create_checkpoint, diff_checkpoint, list_checkpoints, prune_checkpoints, restore_checkpoint,
};
use cage_core::config::load_config;
use cage_core::sandbox::SandboxProfileKind;
use cage_core::system::{launch_command_in_terminal, resolve_preferred_terminal};
use cage_core::worktrees::{
    commit_worktree, create_agent_worktree, discard_worktree_changes, inspect_worktree_diff,
    preview_create_agent_worktree, prune_worktree, scan_worktrees, WorktreeCreateOptions,
};
use std::path::PathBuf;
use std::process;

pub(crate) fn run(cmd: Commands, cwd: Option<&std::path::Path>) {
    let cwd = cwd.map(std::path::Path::to_path_buf);
    match cmd {
        Commands::Worktrees {
            doctor,
            path,
            json,
            action,
        } => {
            if let Some(sub) = action {
                match sub {
                    WorktreeCommands::Prune {
                        path: wt_path,
                        force,
                        dry_run,
                        json: sub_json,
                    } => {
                        match prune_worktree(&wt_path, force, dry_run) {
                            Ok(res) => {
                                if sub_json || json {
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
                        return;
                    }
                    WorktreeCommands::Diff {
                        path: wt_path,
                        base,
                        no_untracked,
                        json: sub_json,
                    } => {
                        match inspect_worktree_diff(&wt_path, base.as_deref(), !no_untracked) {
                            Ok(rep) => {
                                if sub_json || json {
                                    print_json(&rep);
                                } else {
                                    format::print_worktree_diff(&rep);
                                }
                            }
                            Err(err) => {
                                eprintln!("Error: {err}");
                                process::exit(1);
                            }
                        }
                        return;
                    }
                    WorktreeCommands::Commit {
                        path: wt_path,
                        message,
                        all,
                        bypass_gate,
                        json: sub_json,
                    } => {
                        match commit_worktree(&wt_path, &message, all, bypass_gate) {
                            Ok(res) => {
                                if sub_json || json {
                                    print_json(&res);
                                } else {
                                    format::print_worktree_commit(&res);
                                }
                                if !res.ok {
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
                    WorktreeCommands::Discard {
                        path: wt_path,
                        files,
                        dry_run,
                        json: sub_json,
                    } => {
                        match discard_worktree_changes(&wt_path, &files, dry_run) {
                            Ok(res) => {
                                if sub_json || json {
                                    print_json(&res);
                                } else {
                                    format::print_worktree_discard(&res);
                                }
                            }
                            Err(err) => {
                                eprintln!("Error: {err}");
                                process::exit(1);
                            }
                        }
                        return;
                    }
                    WorktreeCommands::Create {
                        branch,
                        repo,
                        base,
                        copy_env,
                        allocate_port,
                        link_deps,
                        agent,
                        profile,
                        terminal,
                        dry_run,
                        json: sub_json,
                    } => {
                        let eff_terminal = match terminal {
                            Some(ref t) => match validate_terminal_id(t) {
                                Ok(valid) => Some(valid),
                                Err(err) => {
                                    eprintln!("Error: {err}");
                                    process::exit(1);
                                }
                            },
                            None => None,
                        };
                        let eff_profile = match profile {
                            Some(ref p) => match SandboxProfileKind::parse(p) {
                                Ok(kind) => Some(kind),
                                Err(err) => {
                                    eprintln!("Error: {err}");
                                    process::exit(1);
                                }
                            },
                            None => None,
                        };
                        let eff_agent_tokens = match agent {
                            Some(ref a) => match parse_safe_worktree_agent_tokens(a) {
                                Ok(toks) => Some(toks),
                                Err(msg) => {
                                    eprintln!("Error: {msg}");
                                    process::exit(1);
                                }
                            },
                            None => None,
                        };
                        let eff_agent = eff_agent_tokens.as_ref().map(|toks| {
                            toks.iter()
                                .map(|t| shell_quote_cli_arg(t))
                                .collect::<Vec<_>>()
                                .join(" ")
                        });
                        let repo_dir = repo
                            .or_else(|| path.clone())
                            .or_else(|| cwd.clone())
                            .unwrap_or_else(|| PathBuf::from("."));
                        let eff_json = sub_json || json;

                        let opts = WorktreeCreateOptions {
                            repo_path: repo_dir.display().to_string(),
                            branch,
                            base_ref: base,
                            copy_env,
                            allocate_port,
                            link_deps,
                        };
                        if dry_run {
                            match preview_create_agent_worktree(&opts) {
                                Ok(mut res) => {
                                    res.launched_terminal = eff_agent.as_ref().map(|_| {
                                        let pref = eff_terminal
                                            .clone()
                                            .unwrap_or_else(|| load_config().preferred_terminal);
                                        resolve_preferred_terminal(&pref)
                                            .map(|app| app.name)
                                            .unwrap_or(pref)
                                    });
                                    if eff_json {
                                        let mut val = serde_json::to_value(&res).unwrap_or_else(|e| {
                                            eprintln!("JSON serialization error: {e}");
                                            process::exit(1);
                                        });
                                        if let Some(obj) = val.as_object_mut() {
                                            obj.insert("dry_run".into(), serde_json::json!(true));
                                        }
                                        print_json(&val);
                                    } else {
                                        format::print_worktree_create(&res, true);
                                    }
                                }
                                Err(err) => {
                                    eprintln!("Error: {err}");
                                    process::exit(1);
                                }
                            }
                            return;
                        }
                        let resolved_term_id = if eff_agent.is_some() {
                            let term_id = eff_terminal
                                .unwrap_or_else(|| load_config().preferred_terminal);
                            if resolve_preferred_terminal(&term_id).is_none() {
                                let label = if term_id.trim().is_empty() {
                                    "auto"
                                } else {
                                    term_id.trim()
                                };
                                eprintln!(
                                    "Error: 未检测到可用的终端应用（{label}），已中止创建 worktree"
                                );
                                process::exit(1);
                            }
                            Some(term_id)
                        } else {
                            None
                        };
                        match create_agent_worktree(&opts) {
                            Ok(mut res) => {
                                if let Some(ref quoted_agent_cmd) = eff_agent {
                                    let launch_cmd = if let Some(prof_kind) = eff_profile {
                                        let cage_bin = std::env::current_exe()
                                            .ok()
                                            .map(|p| p.display().to_string())
                                            .unwrap_or_else(|| "cage".to_string());
                                        format!(
                                            "{} run --profile {} -- {}",
                                            shell_quote_cli_arg(&cage_bin),
                                            prof_kind.as_str(),
                                            quoted_agent_cmd
                                        )
                                    } else {
                                        quoted_agent_cmd.clone()
                                    };
                                    let term_id = resolved_term_id
                                        .unwrap_or_else(|| load_config().preferred_terminal);
                                    match launch_command_in_terminal(
                                        &term_id,
                                        std::path::Path::new(&res.worktree_path),
                                        &launch_cmd,
                                    ) {
                                        Ok(launch_res) => {
                                            res.launched_terminal = Some(launch_res.terminal_name);
                                        }
                                        Err(err) => {
                                            eprintln!(
                                                "Error launching terminal for created worktree `{}`: {err}",
                                                res.worktree_path
                                            );
                                            process::exit(1);
                                        }
                                    }
                                }
                                if eff_json {
                                    print_json(&res);
                                } else {
                                    format::print_worktree_create(&res, false);
                                }
                            }
                            Err(err) => {
                                eprintln!("Error: {err}");
                                process::exit(1);
                            }
                        }
                        return;
                    }
                    WorktreeCommands::List {
                        doctor: d,
                        path: p,
                        json: j,
                    } => {
                        let extra: Vec<PathBuf> = p.or(path).or(cwd).into_iter().collect();
                        let rep = scan_worktrees(&extra, d || doctor);
                        print_worktree_radar(&rep, d || doctor, j || json);
                        return;
                    }
                    WorktreeCommands::Doctor { path: p, json: j } => {
                        let extra: Vec<PathBuf> = p.or(path).or(cwd).into_iter().collect();
                        let rep = scan_worktrees(&extra, true);
                        print_worktree_radar(&rep, true, j || json);
                        return;
                    }
                }
            }
            let extra: Vec<PathBuf> = path.or(cwd).into_iter().collect();
            let rep = scan_worktrees(&extra, doctor);
            print_worktree_radar(&rep, doctor, json);
        }
        Commands::Checkpoint { action } => match action {
            CheckpointCommands::List { path, limit, json } => {
                let dir = path.or(cwd).unwrap_or_else(|| PathBuf::from("."));
                match list_checkpoints(&dir.display().to_string()) {
                    Ok(mut items) => {
                        items.truncate(limit);
                        if json {
                            print_json(&items);
                        } else if items.is_empty() {
                            println!("No shadow checkpoints found for {}.", dir.display());
                        } else {
                            println!("Shadow Checkpoints ({}):", items.len());
                            for cp in &items {
                                println!(
                                    "  {} · {} · branch {} · {} files · {}",
                                    cp.id,
                                    cp.created_at.format("%Y-%m-%d %H:%M:%S UTC"),
                                    cp.branch,
                                    cp.changed_files,
                                    cp.label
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
            CheckpointCommands::Create {
                path,
                label,
                agent,
                dedup,
                json,
            } => {
                let dir = path.or(cwd).unwrap_or_else(|| PathBuf::from("."));
                match create_checkpoint(
                    &dir.display().to_string(),
                    label.as_deref(),
                    Some(&agent),
                    dedup,
                ) {
                    Ok(res) => {
                        if json {
                            print_json(&res);
                        } else if res.deduplicated {
                            println!(
                                "Reused unchanged checkpoint {} ({} · branch {})",
                                res.checkpoint.id, res.checkpoint.label, res.checkpoint.branch
                            );
                        } else {
                            println!(
                                "Created checkpoint {} ({} · branch {} · {} files)",
                                res.checkpoint.id,
                                res.checkpoint.label,
                                res.checkpoint.branch,
                                res.checkpoint.changed_files
                            );
                        }
                    }
                    Err(err) => {
                        eprintln!("Error: {err}");
                        process::exit(1);
                    }
                }
            }
            CheckpointCommands::Diff {
                id,
                path,
                stat,
                json,
            } => {
                let dir = path.or(cwd).unwrap_or_else(|| PathBuf::from("."));
                match diff_checkpoint(&dir.display().to_string(), &id) {
                    Ok(rep) => {
                        if json {
                            print_json(&rep);
                        } else {
                            println!(
                                "Checkpoint Diff {} · {} files (+{} / -{})",
                                rep.checkpoint_id,
                                rep.changed_files.len(),
                                rep.additions,
                                rep.deletions
                            );
                            if stat {
                                for f in &rep.changed_files {
                                    println!("  {f}");
                                }
                            } else if !rep.patch.is_empty() {
                                println!("{}", rep.patch);
                            }
                        }
                    }
                    Err(err) => {
                        eprintln!("Error: {err}");
                        process::exit(1);
                    }
                }
            }
            CheckpointCommands::Restore {
                id,
                path,
                files,
                dry_run,
                json,
            } => {
                let dir = path.or(cwd).unwrap_or_else(|| PathBuf::from("."));
                match restore_checkpoint(&dir.display().to_string(), &id, &files, dry_run) {
                    Ok(res) => {
                        if json {
                            print_json(&res);
                        } else {
                            println!(
                                "{} checkpoint {} · {} file(s) restored · {} removed{}",
                                if res.dry_run { "Preview restore" } else { "Restored" },
                                res.checkpoint_id,
                                res.restored_files.len(),
                                res.removed_files.len(),
                                res.safety_checkpoint_id
                                    .as_deref()
                                    .map(|s| format!(" · safety snapshot {s}"))
                                    .unwrap_or_default()
                            );
                        }
                    }
                    Err(err) => {
                        eprintln!("Error: {err}");
                        process::exit(1);
                    }
                }
            }
            CheckpointCommands::Prune {
                path,
                keep,
                dry_run,
                json,
            } => {
                let dir = path.or(cwd).unwrap_or_else(|| PathBuf::from("."));
                match prune_checkpoints(&dir.display().to_string(), keep, dry_run) {
                    Ok(res) => {
                        if json {
                            print_json(&res);
                        } else {
                            println!(
                                "{} {} checkpoint(s), kept {}",
                                if res.dry_run { "Would prune" } else { "Pruned" },
                                res.removed_ids.len(),
                                res.kept_count
                            );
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

fn print_worktree_radar(rep: &cage_core::worktrees::WorktreeRadarReport, eff_doctor: bool, eff_json: bool) {
    if eff_json {
        print_json(rep);
        return;
    }
    println!(
        "Worktrees Radar: {} repos ({} multi-worktree) · {} worktrees · {} collisions ({} critical) · {} missing .env · {} prunable",
        rep.total_repos,
        rep.multi_worktree_repos,
        rep.total_worktrees,
        rep.collision_count,
        rep.critical_collisions,
        rep.missing_env_count,
        rep.prunable_count
    );
    for c in &rep.collisions {
        println!(
            "  [COLLISION:{}] {} · {} ({})",
            c.severity.to_ascii_uppercase(),
            c.repo_name,
            c.file_path,
            c.detail
        );
    }
    for repo in &rep.repos {
        if repo.worktrees.len() < 2 && !eff_doctor {
            continue;
        }
        println!("  Repo {} ({} worktrees):", repo.repo_name, repo.worktrees.len());
        for wt in &repo.worktrees {
            let bloat_mb = wt.bloat_bytes / (1024 * 1024);
            println!(
                "    - {:20} {:22} dirty={:<2} agents={} ports={} env_miss={}{}",
                wt.name,
                wt.branch,
                wt.dirty_count,
                wt.active_sessions.len(),
                wt.active_ports.len(),
                wt.missing_env_files.len(),
                if bloat_mb > 0 {
                    format!(" bloat={}MB", bloat_mb)
                } else {
                    String::new()
                }
            );
        }
    }
}

fn parse_safe_worktree_agent_tokens(raw: &str) -> std::result::Result<Vec<String>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    ';' | '|' | '&' | '$' | '`' | '<' | '>' | '(' | ')' | '{' | '}' | '\\' | '\'' | '"' | '*' | '?'
                )
        })
    {
        return Err(
            "invalid --agent command: shell metacharacters, quotes, and control characters are forbidden"
                .to_string(),
        );
    }
    let tokens: Vec<String> = trimmed.split_whitespace().map(str::to_string).collect();
    let Some(bin) = tokens.first() else {
        return Err("invalid --agent command: empty".to_string());
    };
    let bin_base = std::path::Path::new(bin)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(bin)
        .to_ascii_lowercase();
    if !matches!(
        bin_base.as_str(),
        "claude" | "codex" | "opencode" | "gemini" | "aider" | "cursor" | "zsh"
    ) {
        return Err(format!(
            "unsupported --agent executable '{bin}' (expected: claude | codex | opencode | gemini | aider | cursor | zsh)"
        ));
    }
    Ok(tokens)
}
