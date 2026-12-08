mod sessions;
mod workbench;

use crate::cli::*;
use cage_core::Result;

pub(crate) fn command_wants_json(command: &Option<Commands>) -> bool {
    match command {
        None | Some(Commands::Tui | Commands::Completions { .. } | Commands::Hook { .. }) => false,
        Some(Commands::Status { json })
        | Some(Commands::Dispatch { json, .. })
        | Some(Commands::Ports { json, .. })
        | Some(Commands::Run { json, .. })
        | Some(Commands::Update { json, .. }) => *json,
        Some(Commands::Repo { action }) => match action {
            RepoCommands::Pin { json, .. }
            | RepoCommands::Unpin { json, .. }
            | RepoCommands::List { json } => *json,
        },
        Some(Commands::Wt { json, action, .. }) => match action {
            None => *json,
            Some(WorktreeCommands::New { json: a, .. })
            | Some(WorktreeCommands::Diff { json: a, .. })
            | Some(WorktreeCommands::Compare { json: a, .. })
            | Some(WorktreeCommands::Commit { json: a, .. })
            | Some(WorktreeCommands::Land { json: a, .. })
            | Some(WorktreeCommands::Sync { json: a, .. })
            | Some(WorktreeCommands::Discard { json: a, .. })
            | Some(WorktreeCommands::Prune { json: a, .. }) => *json || *a,
        },
        Some(Commands::Sessions { json, action, .. }) => match action {
            None => *json,
            Some(SessionCommands::Search { json: a, .. })
            | Some(SessionCommands::Replay { json: a, .. })
            | Some(SessionCommands::Export { json: a, .. })
            | Some(SessionCommands::Handoff { json: a, .. })
            | Some(SessionCommands::Resume { json: a, .. }) => *json || *a,
        },
        Some(Commands::Checkpoint { action }) => match action {
            CheckpointCommands::Create { json, .. }
            | CheckpointCommands::List { json, .. }
            | CheckpointCommands::Diff { json, .. }
            | CheckpointCommands::Restore { json, .. }
            | CheckpointCommands::Prune { json, .. } => *json,
        },
        Some(Commands::Guard { action }) => match action {
            GuardCommands::Status { json }
            | GuardCommands::Install { json, .. }
            | GuardCommands::Uninstall { json, .. }
            | GuardCommands::Check { json, .. }
            | GuardCommands::Events { json, .. } => *json,
            GuardCommands::Hook { .. } => false,
        },
        Some(Commands::Attention { action }) => match action {
            AttentionCommands::List { json, .. }
            | AttentionCommands::Ack { json, .. }
            | AttentionCommands::Clear { json, .. }
            | AttentionCommands::Approve { json, .. }
            | AttentionCommands::Deny { json, .. } => *json,
        },
        Some(Commands::Gate { action }) => match action {
            GateCommands::PreCommit { json, .. } | GateCommands::Secrets { json, .. } => *json,
        },
    }
}

pub(crate) fn dispatch_command(command: Option<Commands>) -> Result<()> {
    match command {
        None => workbench::handle_status(false),
        Some(Commands::Status { json }) => workbench::handle_status(json),
        Some(cmd @ Commands::Dispatch { .. }) => workbench::handle_dispatch(cmd),
        Some(Commands::Wt {
            doctor,
            path,
            json,
            action,
        }) => workbench::handle_worktrees(doctor, path, json, action),
        Some(Commands::Repo { action }) => workbench::handle_repo(action),
        Some(Commands::Checkpoint { action }) => workbench::handle_checkpoint(action),
        Some(Commands::Ports {
            all,
            kill,
            dry_run,
            force,
            json,
        }) => workbench::handle_ports(all, kill, dry_run, force, json),
        Some(cmd @ Commands::Run { .. }) => workbench::handle_run(cmd),
        Some(Commands::Sessions {
            minutes,
            kill,
            force,
            dry_run,
            json,
            action,
        }) => sessions::handle_sessions(minutes, kill, force, dry_run, json, action),
        Some(Commands::Guard { action }) => sessions::handle_guard(action),
        Some(Commands::Hook { event }) => sessions::handle_hook_event(&event),
        Some(Commands::Attention { action }) => sessions::handle_attention(action),
        Some(Commands::Gate { action }) => sessions::handle_gate(action),
        Some(Commands::Update {
            install,
            dry_run,
            json,
        }) => sessions::handle_update(install, dry_run, json),
        Some(Commands::Completions { shell }) => {
            use clap::CommandFactory;
            let mut cmd = Cli::command();
            clap_complete::generate(shell, &mut cmd, "cage", &mut std::io::stdout());
            Ok(())
        }
        Some(Commands::Tui) => crate::tui::run_tui(),
    }
}
