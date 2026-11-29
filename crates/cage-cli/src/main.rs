mod format;
mod tui;

use cage_core::agents::{discover_local_agents, uninstall_agent};
use cage_core::audit::run_audit;
use cage_core::collect_status;
use cage_core::cost::analyze_costs;
use cage_core::guard::{
    claude_hook_status, evaluate_claude_hook_payload, evaluate_command, install_claude_hook,
    GuardDecision,
};
use cage_core::mcp::{
    discover_skills_and_rules, list_mcp_servers, sync_mcp_servers, toggle_mcp_server,
    uninstall_mcp_server, uninstall_skill_or_rule,
};
use cage_core::memory::{get_memory_overview, inspect_project_memory};
use cage_core::ports::{kill_port, scan_ports};
use cage_core::updater::{check_for_updates, install_latest_update};
use clap::{Parser, Subcommand};
use std::io::{self, IsTerminal, Read};
use std::path::PathBuf;
use std::process;

#[derive(Parser)]
#[command(
    name = "cage",
    version,
    about = "Runtime guardian & dev control plane for the vibe-coding era",
    long_about = "Zero-telemetry Rust runtime guardian: manage dev ports, track offline AI token spend, audit MCP & telemetry exposure, and block destructive agent commands."
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// One-screen executive overview of dev ports, AI spend, and runtime security
    Status {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// List listening dev ports (with Git repo, framework, RAM) or safely free a port
    Ports {
        /// Include non-dev system and proxy listening ports
        #[arg(long)]
        all: bool,
        /// Terminate process(es) listening on the specified TCP port
        #[arg(long)]
        kill: Option<u16>,
        /// Preview port termination without sending any signals
        #[arg(long)]
        dry_run: bool,
        /// Allow escalating to SIGKILL or overriding protected-daemon safety check
        #[arg(long)]
        force: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Offline AI token & USD spend breakdown (Claude Code + Codex CLI)
    Cost {
        /// Rolling lookback window in days (default: 30)
        #[arg(long, default_value_t = 30)]
        days: u32,
        /// Include all historical logs regardless of age
        #[arg(long)]
        all: bool,
        /// Show cost breakdown grouped by project directory
        #[arg(long)]
        by_project: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Audit credentials, MCP configs, live AI telemetry connections, and Docker
    Audit {
        /// Workspace directory to inspect for unignored .env files (defaults to current dir)
        #[arg(long)]
        cwd: Option<PathBuf>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Active deterministic guardrail & Claude Code PreToolUse hook manager
    Guard {
        #[command(subcommand)]
        action: GuardCommands,
    },
    /// Inspect, enable/disable, sync, and uninstall MCP servers across local AI tools
    Mcp {
        #[command(subcommand)]
        action: McpCommands,
    },
    /// List and safely uninstall local AI agents (app bundles, CLIs, and optional config dirs)
    Agents {
        #[command(subcommand)]
        action: AgentCommands,
    },
    /// List and safely uninstall local Agent skills and global rule files
    Skills {
        #[command(subcommand)]
        action: SkillCommands,
    },
    /// Inspect project memories, verify against real repo files, and detect AI hallucinations/drift
    Memory {
        /// Optional project directory path (defaults to overview of all discovered projects)
        path: Option<String>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Check for Cage updates on GitHub Releases or download/install the latest verified release
    Update {
        /// Download, SHA256-verify, and install/stage the latest release
        #[arg(long)]
        install: bool,
        /// Preview update plan without downloading or modifying files
        #[arg(long)]
        dry_run: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Launch interactive multi-tab terminal dashboard
    Tui,
}

#[derive(Subcommand)]
enum McpCommands {
    /// List all enabled and disabled MCP servers across installed AI tools
    List {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Disable an MCP server losslessly (saves context tokens; creates automatic backup)
    Disable {
        /// MCP server name
        name: String,
        /// Tool config source: claude, codex, cursor, or antigravity
        #[arg(long)]
        source: String,
        /// Preview without writing config
        #[arg(long)]
        dry_run: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Re-enable a previously disabled MCP server
    Enable {
        /// MCP server name
        name: String,
        /// Tool config source: claude, codex, cursor, or antigravity
        #[arg(long)]
        source: String,
        /// Preview without writing config
        #[arg(long)]
        dry_run: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Additively sync missing MCP server entries from one tool to another
    Sync {
        /// Source tool: claude, codex, cursor, or antigravity
        #[arg(long)]
        from: String,
        /// Destination tool: claude, codex, cursor, or antigravity
        #[arg(long)]
        to: String,
        /// Preview without writing config
        #[arg(long)]
        dry_run: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Permanently remove an MCP server entry from its tool config (creates automatic backup)
    Uninstall {
        /// MCP server name
        name: String,
        /// Tool config source: claude, codex, antigravity, opencode, zcode, cursor, etc.
        #[arg(long)]
        source: String,
        /// Preview without modifying config
        #[arg(long)]
        dry_run: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum AgentCommands {
    /// Discover all installed AI agents on this Mac
    List {
        #[arg(long)]
        json: bool,
    },
    /// Safely uninstall an AI agent (moves app/files to ~/.config/cage/trash/agents/)
    Uninstall {
        /// Agent ID (e.g. cursor, zcode, codex, claude, opencode)
        agent_id: String,
        /// Also move agent-exclusive config/memory directories to Cage trash
        #[arg(long)]
        remove_config: bool,
        /// Preview uninstall plan without modifying files
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum SkillCommands {
    /// List all discovered local Agent skills and rules
    List {
        #[arg(long)]
        json: bool,
    },
    /// Safely uninstall a skill folder/symlink or rule file (recoverable in ~/.config/cage/trash/skills/)
    Uninstall {
        /// Path to the skill directory, SKILL.md, or rule file
        path: String,
        /// Preview without modifying files
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum GuardCommands {
    /// Test a shell command against cage's deterministic danger rules
    Check {
        /// Shell command string to evaluate
        #[arg(required = true, num_args = 1..)]
        command: Vec<String>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Internal stdin/stdout handler for Claude Code PreToolUse hook (exit 2 on block)
    Hook,
    /// Check whether the Claude Code PreToolUse hook is installed
    Status {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Safely register `cage guard hook` in ~/.claude/settings.json (creates backup)
    Install {
        /// Preview changes without modifying ~/.claude/settings.json
        #[arg(long)]
        dry_run: bool,
        /// Optional explicit binary path to write into settings.json (defaults to `cage`)
        #[arg(long)]
        bin: Option<String>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

fn main() {
    let cli = Cli::parse();
    let cwd = std::env::current_dir().ok();

    let cmd = match cli.command {
        Some(c) => c,
        None => {
            if io::stdout().is_terminal() {
                Commands::Tui
            } else {
                Commands::Status { json: false }
            }
        }
    };

    match cmd {
        Commands::Status { json } => {
            let snap = collect_status(cwd.as_deref());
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
        Commands::Cost {
            days,
            all,
            by_project,
            json,
        } => {
            let window = if all { None } else { Some(days) };
            let report = analyze_costs(window);
            if json {
                print_json(&report);
            } else {
                format::print_cost(&report, by_project);
            }
        }
        Commands::Audit {
            cwd: target_cwd,
            json,
        } => {
            let effective = target_cwd.or(cwd);
            let report = run_audit(effective.as_deref());
            if json {
                print_json(&report);
            } else {
                format::print_audit(&report);
            }
        }
        Commands::Guard { action } => match action {
            GuardCommands::Check { command, json } => {
                let joined = command.join(" ");
                let verdict = evaluate_command(&joined);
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
                let mut buf = String::new();
                if let Err(err) = io::stdin().read_to_string(&mut buf) {
                    eprintln!("cage guard hook stdin error: {err}");
                    process::exit(0);
                }
                if buf.trim().is_empty() {
                    process::exit(0);
                }
                match evaluate_claude_hook_payload(&buf) {
                    Ok((true, Some(out_json), _)) => {
                        println!("{out_json}");
                        process::exit(2);
                    }
                    Ok(_) => process::exit(0),
                    Err(err) => {
                        eprintln!("cage guard hook parse warning: {err}");
                        process::exit(0);
                    }
                }
            }
            GuardCommands::Status { json } => {
                let status = claude_hook_status();
                if json {
                    print_json(&status);
                } else {
                    format::print_hook_status(&status);
                }
            }
            GuardCommands::Install { dry_run, bin, json } => {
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
            }
        },
        Commands::Mcp { action } => match action {
            McpCommands::List { json } => {
                let servers = list_mcp_servers();
                if json {
                    print_json(&servers);
                } else {
                    format::print_mcp_list(&servers);
                }
            }
            McpCommands::Disable {
                name,
                source,
                dry_run,
                json,
            } => match toggle_mcp_server(&source, &name, false, dry_run) {
                Ok(res) => {
                    if json {
                        print_json(&res);
                    } else {
                        format::print_mcp_action(&res);
                    }
                }
                Err(err) => {
                    eprintln!("Error: {err}");
                    process::exit(1);
                }
            },
            McpCommands::Enable {
                name,
                source,
                dry_run,
                json,
            } => match toggle_mcp_server(&source, &name, true, dry_run) {
                Ok(res) => {
                    if json {
                        print_json(&res);
                    } else {
                        format::print_mcp_action(&res);
                    }
                }
                Err(err) => {
                    eprintln!("Error: {err}");
                    process::exit(1);
                }
            },
            McpCommands::Sync {
                from,
                to,
                dry_run,
                json,
            } => match sync_mcp_servers(&from, &to, dry_run) {
                Ok(res) => {
                    if json {
                        print_json(&res);
                    } else {
                        format::print_mcp_sync(&res);
                    }
                }
                Err(err) => {
                    eprintln!("Error: {err}");
                    process::exit(1);
                }
            },
            McpCommands::Uninstall {
                name,
                source,
                dry_run,
                json,
            } => match uninstall_mcp_server(&source, &name, dry_run) {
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
            },
        },
        Commands::Agents { action } => match action {
            AgentCommands::List { json } => {
                let agents = discover_local_agents();
                if json {
                    print_json(&agents);
                } else {
                    for a in &agents {
                        println!(
                            "{:18} {:20} {:8} mcp={:<2} skills={:<2} {}",
                            a.id,
                            a.name,
                            if a.running { "running" } else { "idle" },
                            a.mcp_count,
                            a.skills_count,
                            a.app_or_bin_path.as_deref().or(a.config_dir.as_deref()).unwrap_or("-")
                        );
                    }
                }
            }
            AgentCommands::Uninstall {
                agent_id,
                remove_config,
                dry_run,
                json,
            } => match uninstall_agent(&agent_id, remove_config, dry_run) {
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
            },
        },
        Commands::Skills { action } => match action {
            SkillCommands::List { json } => {
                let items = discover_skills_and_rules();
                if json {
                    print_json(&items);
                } else {
                    for it in &items {
                        println!(
                            "{:5} {:28} {:18} {}{}",
                            it.kind,
                            it.name,
                            it.source,
                            if it.is_symlink { "[symlink] " } else { "" },
                            it.uninstall_target
                        );
                    }
                }
            }
            SkillCommands::Uninstall {
                path,
                dry_run,
                json,
            } => match uninstall_skill_or_rule(&path, dry_run) {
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
            },
        },
        Commands::Memory { path, json } => match path {
            Some(p) => match inspect_project_memory(&p) {
                Ok(detail) => {
                    if json {
                        print_json(&detail);
                    } else {
                        println!(
                            "{} | score={} | sources={} | facts={} | hallucinations={} | conflicts={}",
                            detail.summary.name,
                            detail.summary.trust_score,
                            detail.summary.total_sources,
                            detail.summary.total_facts,
                            detail.summary.hallucinated_count,
                            detail.summary.conflict_count
                        );
                        for f in detail.facts.iter().take(15) {
                            println!("  [{}][{}] {} ({})", f.status, f.category, f.title, f.source_label);
                        }
                    }
                }
                Err(err) => {
                    eprintln!("Error: {err}");
                    process::exit(1);
                }
            },
            None => {
                let ov = get_memory_overview(&[]);
                if json {
                    print_json(&ov);
                } else {
                    for p in &ov.projects {
                        println!(
                            "{:28} score={:3} src={:2} facts={:2} hall={:2} conf={:2}",
                            p.name, p.trust_score, p.total_sources, p.total_facts, p.hallucinated_count, p.conflict_count
                        );
                    }
                }
            }
        },
        Commands::Update {
            install,
            dry_run,
            json,
        } => {
            if install || dry_run {
                match install_latest_update(dry_run) {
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
        Commands::Tui => {
            if let Err(err) = tui::run_tui(cwd) {
                eprintln!("TUI error: {err}");
                process::exit(1);
            }
        }
    }
}

fn print_json<T: serde::Serialize>(val: &T) {
    match serde_json::to_string_pretty(val) {
        Ok(s) => println!("{s}"),
        Err(err) => {
            eprintln!("JSON serialization error: {err}");
            process::exit(1);
        }
    }
}
