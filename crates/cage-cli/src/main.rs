mod cli;
mod commands;
mod format;
mod tui;

use clap::Parser;
use colored::Colorize;

fn main() {
    let cli = cli::Cli::parse();
    let json_mode = commands::command_wants_json(&cli.command);
    if let Err(err) = commands::dispatch_command(cli.command) {
        if json_mode {
            println!(
                "{}",
                serde_json::to_string_pretty(&err.to_error_json()).unwrap_or_else(|_| {
                    format!("{{\"ok\":false,\"message\":{:?}}}", err.to_string())
                })
            );
        } else {
            eprintln!("{} {}", "cage error:".bright_red().bold(), err);
        }
        std::process::exit(1);
    }
}
