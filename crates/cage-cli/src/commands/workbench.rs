use crate::cli::{CheckpointCommands, Commands, RepoCommands, WorktreeCommands};
use crate::format;
use cage_core::checkpoint::{
    create_checkpoint, diff_checkpoint, list_checkpoints, prune_checkpoints, restore_checkpoint,
};
use cage_core::config::{add_pinned_repo, load_config, remove_pinned_repo};
use cage_core::ports::{kill_port, scan_ports};
use cage_core::sandbox::{
    preview_sandbox_profile_with_options, run_sandboxed_command_with_options, SandboxEnvPolicy,
    SandboxProfileKind,
};
use cage_core::worktrees::{
    commit_worktree, compare_worktree_file, create_agent_worktree, discard_worktree_changes,
    dispatch_agent_worktree, inspect_worktree_diff, land_worktree, preview_create_agent_worktree,
    preview_land_worktree, prune_worktree, scan_worktrees, sync_worktree_from_base,
    WorktreeCreateOptions, WorktreeDispatchOptions, WorktreeLandOptions,
};
use cage_core::{collect_workbench_for_cwd, CageError, Result};
use colored::Colorize;
use std::path::PathBuf;

fn resolve_target_dir(path: Option<PathBuf>) -> Result<String> {
    let dir = match path {
        Some(p) => p,
        None => std::env::current_dir()?,
    };
    Ok(dir.display().to_string())
}

pub(super) fn handle_status(json: bool) -> Result<()> {
    let cwd = std::env::current_dir().ok();
    let snap = collect_workbench_for_cwd(cwd.as_deref(), false);
    if json {
        println!("{}", serde_json::to_string_pretty(&snap)?);
    } else {
        format::print_workbench_status(&snap);
    }
    Ok(())
}

pub(super) fn handle_dispatch(cmd: Commands) -> Result<()> {
    let Commands::Dispatch {
        task,
        repo,
        branch,
        base,
        agent,
        prompt,
        sandbox,
        no_env,
        port,
        link_deps,
        no_checkpoint,
        terminal,
        no_launch,
        json,
    } = cmd
    else {
        unreachable!()
    };

    let repo_path = resolve_target_dir(repo)?;
    let res = dispatch_agent_worktree(&WorktreeDispatchOptions {
        repo_path,
        branch,
        task,
        base_ref: base,
        prompt,
        agent,
        sandbox_profile: sandbox,
        copy_env: !no_env,
        allocate_port: port,
        link_deps,
        create_checkpoint: !no_checkpoint,
        terminal_id: terminal,
        launch_terminal: !no_launch,
    })?;

    if json {
        println!("{}", serde_json::to_string_pretty(&res)?);
    } else {
        println!("{} {}", "✓".bright_green().bold(), res.message);
        println!("  worktree: {}", res.worktree.worktree_path);
        println!("  branch:   {}", res.worktree.branch.bold());
        if let Some(p) = res.worktree.allocated_port {
            println!("  port:     :{p}");
        }
        if let Some(ref c) = res.checkpoint_id {
            println!("  snapshot: {c}");
        }
        if !res.launch_command.is_empty() && !res.terminal_launched {
            println!("  command:  {}", res.launch_command.bright_cyan());
        }
    }
    Ok(())
}

pub(super) fn handle_worktrees(
    doctor: bool,
    path: Option<PathBuf>,
    parent_json: bool,
    action: Option<WorktreeCommands>,
) -> Result<()> {
    match action {
        None => {
            let extras: Vec<PathBuf> = path.into_iter().collect();
            let rep = scan_worktrees(&extras, doctor);
            if parent_json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                format::print_worktrees_report(&rep);
            }
            Ok(())
        }
        Some(WorktreeCommands::New {
            branch,
            repo,
            base,
            copy_env,
            port,
            link_deps,
            dry_run,
            json,
        }) => {
            let json = json || parent_json;
            let repo_path = resolve_target_dir(repo)?;
            let opts = WorktreeCreateOptions {
                repo_path,
                branch,
                base_ref: base,
                copy_env,
                allocate_port: port,
                link_deps,
            };
            let res = if dry_run {
                preview_create_agent_worktree(&opts)?
            } else {
                create_agent_worktree(&opts)?
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                println!("{} {}", "✓".bright_green().bold(), res.message);
            }
            Ok(())
        }
        Some(WorktreeCommands::Diff { path, base, json }) => {
            let json = json || parent_json;
            let target = resolve_target_dir(path)?;
            let rep = inspect_worktree_diff(&target, base.as_deref(), true)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                format::print_worktree_diff(&rep);
            }
            Ok(())
        }
        Some(WorktreeCommands::Compare {
            worktree_a,
            worktree_b,
            file,
            json,
        }) => {
            let json = json || parent_json;
            let rep = compare_worktree_file(
                &worktree_a.display().to_string(),
                &worktree_b.display().to_string(),
                &file,
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "\n{} {} ({} vs {})\n{}",
                    "Compare".bold().bright_cyan(),
                    rep.rel_path.bold(),
                    rep.branch_a,
                    rep.branch_b,
                    rep.cross_diff
                );
            }
            Ok(())
        }
        Some(WorktreeCommands::Commit {
            path,
            message,
            all,
            bypass_gate,
            json,
        }) => {
            let json = json || parent_json;
            let target = resolve_target_dir(path)?;
            let res = commit_worktree(&target, &message, all, bypass_gate)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else if res.ok {
                println!("{} {}", "✓".bright_green().bold(), res.message);
            } else {
                println!("{} {}", "✗".bright_red().bold(), res.message);
            }
            if !res.ok {
                std::process::exit(2);
            }
            Ok(())
        }
        Some(WorktreeCommands::Land {
            path,
            target,
            strategy,
            message,
            auto_commit,
            cleanup,
            delete_branch,
            dry_run,
            bypass_gate,
            json,
        }) => {
            let json = json || parent_json;
            let wt_dir = resolve_target_dir(path)?;
            if dry_run {
                let preview = preview_land_worktree(&wt_dir, target.as_deref(), &strategy)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&preview)?);
                } else {
                    format::print_land_preview(&preview);
                }
                if !preview.can_land {
                    std::process::exit(2);
                }
                return Ok(());
            }
            let res = land_worktree(&WorktreeLandOptions {
                worktree_path: wt_dir,
                target_branch: target,
                strategy,
                commit_message: message,
                auto_commit_dirty: auto_commit,
                cleanup_worktree: cleanup,
                delete_branch,
                bypass_gate,
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else if res.ok {
                println!("{} {}", "✓".bright_green().bold(), res.message);
            } else {
                println!("{} {}", "✗".bright_red().bold(), res.message);
                if !res.conflicting_files.is_empty() {
                    println!("  conflicts: {}", res.conflicting_files.join(", "));
                }
            }
            if !res.ok {
                std::process::exit(2);
            }
            Ok(())
        }
        Some(WorktreeCommands::Sync {
            path,
            base,
            mode,
            json,
        }) => {
            let json = json || parent_json;
            let wt_dir = resolve_target_dir(path)?;
            let res = sync_worktree_from_base(&wt_dir, base.as_deref(), &mode)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else if res.ok {
                println!("{} {}", "✓".bright_green().bold(), res.message);
            } else {
                println!("{} {}", "✗".bright_red().bold(), res.message);
                if !res.conflicting_files.is_empty() {
                    println!("  conflicts: {}", res.conflicting_files.join(", "));
                }
            }
            if !res.ok {
                std::process::exit(2);
            }
            Ok(())
        }
        Some(WorktreeCommands::Discard {
            path,
            files,
            dry_run,
            json,
        }) => {
            let json = json || parent_json;
            let target = resolve_target_dir(path)?;
            let res = discard_worktree_changes(&target, &files, dry_run)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                println!("{} {}", "✓".bright_green().bold(), res.message);
            }
            Ok(())
        }
        Some(WorktreeCommands::Prune {
            path,
            force,
            dry_run,
            json,
        }) => {
            let json = json || parent_json;
            let res = prune_worktree(&path.display().to_string(), force, dry_run)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                println!("{} {}", "✓".bright_green().bold(), res.message);
            }
            Ok(())
        }
    }
}

pub(super) fn handle_repo(action: RepoCommands) -> Result<()> {
    match action {
        RepoCommands::Pin { path, json } => {
            let cfg = add_pinned_repo(&path.display().to_string())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&cfg.pinned_repos)?);
            } else {
                println!("{} Pinned repository ({} total)", "✓".bright_green().bold(), cfg.pinned_repos.len());
            }
            Ok(())
        }
        RepoCommands::Unpin { path, json } => {
            let cfg = remove_pinned_repo(&path.display().to_string())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&cfg.pinned_repos)?);
            } else {
                println!("{} Removed repository ({} pinned)", "✓".bright_green().bold(), cfg.pinned_repos.len());
            }
            Ok(())
        }
        RepoCommands::List { json } => {
            let cfg = load_config();
            if json {
                println!("{}", serde_json::to_string_pretty(&cfg.pinned_repos)?);
            } else if cfg.pinned_repos.is_empty() {
                println!("No pinned repositories. Use `cage repo pin <path>`.");
            } else {
                for r in &cfg.pinned_repos {
                    println!("  {r}");
                }
            }
            Ok(())
        }
    }
}

pub(super) fn handle_checkpoint(action: CheckpointCommands) -> Result<()> {
    match action {
        CheckpointCommands::Create {
            path,
            label,
            dry_run,
            json,
        } => {
            let dir = resolve_target_dir(path)?;
            let res = create_checkpoint(&dir, label.as_deref(), Some("manual"), dry_run)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                println!("{} {} ({})", "✓".bright_green().bold(), res.message, res.checkpoint.id);
            }
            Ok(())
        }
        CheckpointCommands::List { path, limit, json } => {
            let dir = resolve_target_dir(path)?;
            let mut items = list_checkpoints(&dir)?;
            items.truncate(limit);
            if json {
                println!("{}", serde_json::to_string_pretty(&items)?);
            } else {
                format::print_checkpoints(&dir, &items);
            }
            Ok(())
        }
        CheckpointCommands::Diff { id, path, json } => {
            let dir = resolve_target_dir(path)?;
            let rep = diff_checkpoint(&dir, &id)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!("{}", rep.patch);
            }
            Ok(())
        }
        CheckpointCommands::Restore {
            id,
            path,
            files,
            dry_run,
            json,
        } => {
            let dir = resolve_target_dir(path)?;
            let res = restore_checkpoint(&dir, &id, &files, dry_run)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                println!("{} {}", "✓".bright_green().bold(), res.message);
            }
            Ok(())
        }
        CheckpointCommands::Prune {
            path,
            keep,
            dry_run,
            json,
        } => {
            let dir = resolve_target_dir(path)?;
            let res = prune_checkpoints(&dir, keep, dry_run)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                println!("{} {}", "✓".bright_green().bold(), res.message);
            }
            Ok(())
        }
    }
}

pub(super) fn handle_ports(
    all: bool,
    kill: Option<u16>,
    dry_run: bool,
    force: bool,
    json: bool,
) -> Result<()> {
    if let Some(port) = kill {
        let res = kill_port(port, force, dry_run)?;
        if json {
            println!("{}", serde_json::to_string_pretty(&res)?);
        } else {
            println!("{} {}", "✓".bright_green().bold(), res.message);
        }
        return Ok(());
    }
    let list = scan_ports(!all)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&list)?);
    } else {
        format::print_ports(&list);
    }
    Ok(())
}

pub(super) fn handle_run(cmd: Commands) -> Result<()> {
    let Commands::Run {
        profile,
        env_policy,
        pass_env,
        allow_write,
        checkpoint,
        dry_run,
        json,
        command,
    } = cmd
    else {
        unreachable!()
    };

    let prof = match profile.as_deref() {
        Some(p) => SandboxProfileKind::parse(p)?,
        None => SandboxProfileKind::Workspace,
    };
    let env_p = match env_policy.as_deref() {
        Some(e) => Some(SandboxEnvPolicy::parse(e)?),
        None => None,
    };
    let ws = std::env::current_dir()?;
    if dry_run {
        let preview =
            preview_sandbox_profile_with_options(prof, &ws, &allow_write, env_p, &pass_env);
        if json {
            println!("{}", serde_json::to_string_pretty(&preview)?);
        } else {
            println!("{}", preview.seatbelt_sbpl);
        }
        return Ok(());
    }
    if command.is_empty() {
        return Err(CageError::Command(
            "请提供要在沙箱中执行的命令，例如：cage run -- claude".into(),
        ));
    }
    if checkpoint {
        let _ = create_checkpoint(&ws.display().to_string(), Some("pre-run"), Some("auto"), false);
    }
    let code = run_sandboxed_command_with_options(prof, &ws, &allow_write, env_p, &pass_env, &command)?;
    if code != 0 {
        std::process::exit(code);
    }
    Ok(())
}
