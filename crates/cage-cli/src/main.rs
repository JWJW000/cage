mod cli;
mod commands;
mod format;
mod tui;

use clap::Parser;
use cli::{Cli, Commands};
use std::io::{self, IsTerminal};

fn main() {
    let cli = Cli::parse();
    let cwd = std::env::current_dir().ok();

    let cmd = match cli.command {
        Some(c) => c,
        None => {
            if io::stdin().is_terminal() && io::stdout().is_terminal() {
                Commands::Tui
            } else {
                Commands::Status { json: false }
            }
        }
    };

    match cmd {
        Commands::Status { .. }
        | Commands::Ports { .. }
        | Commands::Update { .. }
        | Commands::Attention { .. }
        | Commands::Orphans { .. }
        | Commands::Sessions { .. }
        | Commands::Run { .. }
        | Commands::Clean { .. }
        | Commands::Presets { .. }
        | Commands::Completions { .. }
        | Commands::Tui => commands::runtime::run(cmd, cwd.as_deref()),

        Commands::Worktrees { .. } | Commands::Checkpoint { .. } => {
            commands::worktrees::run(cmd, cwd.as_deref())
        }

        Commands::Audit { .. }
        | Commands::Guard { .. }
        | Commands::Hook { .. }
        | Commands::Gate { .. }
        | Commands::Trace { .. }
        | Commands::Doctor { .. }
        | Commands::Diet { .. }
        | Commands::Policy { .. }
        | Commands::Ci { .. } => commands::security::run(cmd, cwd.as_deref()),

        Commands::Mcp { .. }
        | Commands::Agents { .. }
        | Commands::Skills { .. }
        | Commands::Llm { .. } => commands::mcp_agents::run(cmd, cwd.as_deref()),

        Commands::Memory { .. } => commands::memory::run(cmd, cwd.as_deref()),

        Commands::Cost { .. } | Commands::Quota { .. } | Commands::Report { .. } => {
            commands::billing::run(cmd, cwd.as_deref())
        }
    }
}
