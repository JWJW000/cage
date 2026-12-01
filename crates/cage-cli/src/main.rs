mod format;
mod tui;

use cage_core::agents::{discover_local_agents, uninstall_agent};
use cage_core::attention::{
    acknowledge_attention_event, clear_attention_events, read_attention_events,
};
use cage_core::audit::{fix_audit_finding, run_audit};
use cage_core::collect_status;
use cage_core::config::{
    delete_model_pricing_override, load_config, upsert_model_pricing_override, ModelPricingOverride,
};
use cage_core::cost::{analyze_costs, default_cache_rates_for_pattern, export_cost_csv, export_cost_json};
use cage_core::guard::{
    claude_hook_status, evaluate_claude_hook_payload, evaluate_command,
    evaluate_hook_payload_with_event, install_agent_hook, install_claude_hook, list_agent_hooks,
    list_guard_rules, read_guard_events, uninstall_agent_hook, uninstall_claude_hook,
    GuardDecision,
};
use cage_core::orphans::{cleanup_orphan_processes, scan_orphan_processes};
use cage_core::quota::collect_subscription_quotas;
use cage_core::llm::{
    discover_local_sources, import_local_sources, mask_api_key, test_provider_model,
    LocalImportPick,
};
use cage_core::mcp::{
    discover_skills_and_rules, get_cage_mcp_status, list_mcp_server_specs, list_mcp_servers,
    register_cage_mcp_multi, sync_mcp_servers, toggle_mcp_server, uninstall_mcp_server,
    uninstall_skill_or_rule,
};
use cage_core::mcp_security::{
    default_pin_store_path, pin_mcp_server_with_options, probe_all_mcp_servers_with_options,
    probe_mcp_server_with_timeout, unpin_mcp_server_with_options,
};
use cage_core::mcp_server::serve_stdio;
use cage_core::memory::{
    export_project_graph_report, get_memory_overview, inspect_project_memory,
    refresh_project_memory_cache,
};
use cage_core::memory_fix::{batch_apply_memory_fixes, undo_memory_edit, BatchFixItem};
use cage_core::memory_graph::trace_code_impact;
use cage_core::memory_qa::query_project_memory;
use cage_core::memory_sync::{
    apply_canonical_rule_sync, get_memory_git_hook_status, install_memory_git_hook,
    preview_canonical_rule_sync, uninstall_memory_git_hook,
};
use cage_core::ports::{kill_port, scan_ports};
use cage_core::updater::{check_for_updates, install_latest_cli_update};
use clap::{Parser, Subcommand};
use std::io::{self, IsTerminal, Read};
use std::path::PathBuf;
use std::process;
use std::time::Duration;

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
    /// Offline AI token & USD spend breakdown, quotas, pricing overrides, and export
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
        /// Show live subscription quotas and reset countdowns
        #[arg(long)]
        quota: bool,
        /// Export billing data in csv or json format
        #[arg(long, value_name = "FORMAT")]
        export: Option<String>,
        /// Write exported billing data to a file path
        #[arg(long, value_name = "PATH")]
        output: Option<PathBuf>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
        #[command(subcommand)]
        action: Option<CostCommands>,
    },
    /// Show live subscription quotas, reset countdowns, and burn-rate status
    Quota {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Audit credentials, MCP configs, live AI telemetry connections, and Docker
    Audit {
        /// Workspace directory to inspect for unignored .env files (defaults to current dir)
        #[arg(long)]
        cwd: Option<PathBuf>,
        /// Automatically apply deterministic fixes for supported findings
        #[arg(long)]
        fix: bool,
        /// Preview auto-fixes without modifying files (used with --fix)
        #[arg(long)]
        dry_run: bool,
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
    /// Inspect project memories, verify against real repo files, ask questions, trace impact, sync rules, and fix/undo drift
    Memory {
        /// Optional project directory path (defaults to overview of all discovered projects)
        path: Option<String>,
        /// Ask a business or technical question across all project memories
        #[arg(long)]
        ask: Option<String>,
        /// Synthesize answer with configured LLM (used with --ask)
        #[arg(long)]
        ai: bool,
        /// Trace multi-hop blast radius for a relative file path or exported symbol name
        #[arg(long)]
        impact: Option<String>,
        /// Sync canonical instruction rules (e.g. AGENTS.md) to CLAUDE.md, GEMINI.md, Cursor, Copilot
        #[arg(long)]
        sync_rules: bool,
        /// Canonical source rule file for --sync-rules (defaults to AGENTS.md)
        #[arg(long)]
        from: Option<String>,
        /// Manage git post-commit auto-refresh hook: status | install | uninstall
        #[arg(long)]
        hook: Option<String>,
        /// Force-refresh project memory cache and tracked GRAPH_REPORT.md
        #[arg(long)]
        refresh_cache: bool,
        /// Apply all high-confidence deterministic fixes in the target project
        #[arg(long)]
        fix: bool,
        /// Preview fixes/sync/hook without writing files
        #[arg(long)]
        dry_run: bool,
        /// Undo a previous memory correction by its undo ID
        #[arg(long)]
        undo: Option<String>,
        /// Export Graphify-style project knowledge graph report (GRAPH_REPORT.md)
        #[arg(long)]
        graph_report: bool,
        /// Write GRAPH_REPORT.md to project root (used with --graph-report)
        #[arg(long)]
        write: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Manage LLM providers, discover/import from local AI apps (Magpie/Alma/CC Switch/Claude/Codex/OpenCode), and test connectivity
    Llm {
        #[command(subcommand)]
        action: LlmCommands,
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
    /// Inspect, acknowledge, or clear AI agent attention events
    Attention {
        #[command(subcommand)]
        action: AttentionCommands,
    },
    /// Scan and safely clean up orphaned ppid==1 MCP, headless browser, and agent helper processes
    Orphans {
        /// Terminate detected orphan processes
        #[arg(long)]
        cleanup: bool,
        /// Preview orphan cleanup without sending signals
        #[arg(long)]
        dry_run: bool,
        /// Target specific orphan PID(s)
        #[arg(long = "pid", value_name = "PID", action = clap::ArgAction::Append)]
        pids: Vec<u32>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
        #[command(subcommand)]
        action: Option<OrphansCommands>,
    },
    /// Handle an agent hook event payload from stdin
    Hook {
        /// Hook event name hint (e.g. PreToolUse, PermissionRequest, Notification, Stop, stop, AfterAgent)
        event: String,
    },
    /// Launch interactive multi-tab terminal dashboard
    Tui,
}

#[derive(Subcommand)]
enum AttentionCommands {
    /// List recorded agent attention events
    List {
        /// Maximum number of events to return
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// Show only unacknowledged events
        #[arg(long)]
        unacked: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Mark an attention event as acknowledged
    Ack {
        /// Attention event ID
        id: String,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Clear recorded attention events
    Clear {
        /// Only clear acknowledged events
        #[arg(long)]
        acknowledged: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum OrphansCommands {
    /// Safely clean up detected or targeted orphan processes
    Cleanup {
        /// Target specific orphan PID(s)
        #[arg(long = "pid", value_name = "PID", action = clap::ArgAction::Append)]
        pids: Vec<u32>,
        /// Preview orphan cleanup without sending signals
        #[arg(long)]
        dry_run: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum CostCommands {
    /// Manage custom model pricing overrides
    Pricing {
        #[command(subcommand)]
        action: PricingCommands,
    },
}

#[derive(Subcommand)]
enum PricingCommands {
    /// List configured custom model pricing overrides
    List {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Add or update a custom model pricing override (USD per 1M tokens)
    Set {
        /// Model name or pattern
        pattern: String,
        /// Input token price per 1M tokens in USD
        #[arg(long)]
        input: f64,
        /// Output token price per 1M tokens in USD
        #[arg(long)]
        output: f64,
        /// Cache read token price per 1M tokens in USD (defaults from built-in rates or 0.1x input)
        #[arg(long)]
        cache_read: Option<f64>,
        /// Cache write token price per 1M tokens in USD (defaults from built-in rates or 1.25x input)
        #[arg(long)]
        cache_write: Option<f64>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Remove a custom model pricing override
    Remove {
        /// Model pattern to remove
        pattern: String,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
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
    /// Run Cage's built-in local code-graph & verified-memory stdio MCP server (JSON-RPC 2.0)
    Serve,
    /// Register Cage's built-in stdio MCP server into Claude Code, Codex, Cursor, OpenCode, or Gemini CLI
    RegisterCage {
        /// Target client: claude | codex | cursor | opencode | gemini | antigravity | all
        #[arg(long, default_value = "all")]
        agent: String,
        /// Preview without modifying config
        #[arg(long)]
        dry_run: bool,
        /// Show registration status across clients without modifying config
        #[arg(long)]
        status: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Probe configured MCP servers live via JSON-RPC tools/list and verify schema pins
    Probe {
        /// Optional MCP server name filter
        name: Option<String>,
        /// Optional source filter (e.g. claude, codex, cursor, project-mcp)
        #[arg(long)]
        source: Option<String>,
        /// Project directory to scan for .mcp.json (defaults to current directory)
        #[arg(long)]
        cwd: Option<PathBuf>,
        /// Per-server probe timeout in seconds
        #[arg(long, default_value_t = 5)]
        timeout: u64,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Run full MCP supply-chain security scan (live tools/list, poisoning, shadowing, and pin verification)
    Scan {
        /// Project directory to scan for .mcp.json (defaults to current directory)
        #[arg(long)]
        cwd: Option<PathBuf>,
        /// Per-server probe timeout in seconds
        #[arg(long, default_value_t = 5)]
        timeout: u64,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Pin an MCP server's live tool schema SHA-256 digest to ~/.config/cage/mcp-pins.json
    Pin {
        /// MCP server name
        name: String,
        /// Tool config source ID (e.g. claude, codex, cursor, project-mcp)
        #[arg(long)]
        source: String,
        /// Project directory to scan for .mcp.json (defaults to current directory)
        #[arg(long)]
        cwd: Option<PathBuf>,
        /// Per-server probe timeout in seconds
        #[arg(long, default_value_t = 5)]
        timeout: u64,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Remove a saved MCP tool schema SHA-256 pin
    Unpin {
        /// MCP server name
        name: String,
        /// Tool config source ID
        #[arg(long)]
        source: String,
        /// Working directory for project-scoped MCP configs
        #[arg(long)]
        cwd: Option<PathBuf>,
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
enum LlmCommands {
    /// List configured LLM providers and active model routing
    List {
        #[arg(long)]
        json: bool,
    },
    /// Discover LLM providers configured in local apps (Magpie, Alma, CC Switch, Claude Code, Codex, OpenCode, Ollama/LM Studio, Env)
    Discover {
        #[arg(long)]
        json: bool,
    },
    /// Import discovered local LLM providers safely into ~/.config/cage/config.json (0600)
    Import {
        /// Optional source filter (e.g. magpie, alma, cc-switch, claude-code, codex, opencode, local-engines, env)
        #[arg(long)]
        source: Option<String>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Test connectivity and latency of a configured LLM provider
    Test {
        /// Optional provider ID (defaults to active default provider)
        provider_id: Option<String>,
        /// Optional specific model ID to test
        #[arg(long)]
        model: Option<String>,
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
    /// Check whether agent PreToolUse / beforeShellExecution guardrail hooks are installed
    Status {
        /// Optional agent filter: claude | codex | cursor | gemini | all
        #[arg(long)]
        agent: Option<String>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Safely register `cage guard hook` in Claude Code, Codex, Cursor, or Gemini CLI (creates backup)
    Install {
        /// Target agent: claude | codex | cursor | gemini | all
        #[arg(long, default_value = "claude")]
        agent: String,
        /// Preview changes without modifying config
        #[arg(long)]
        dry_run: bool,
        /// Optional explicit binary path to write into hook config
        #[arg(long)]
        bin: Option<String>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Remove `cage guard hook` from Claude Code, Codex, Cursor, or Gemini CLI
    Uninstall {
        /// Target agent: claude | codex | cursor | gemini | all
        #[arg(long, default_value = "claude")]
        agent: String,
        /// Preview changes without modifying config
        #[arg(long)]
        dry_run: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// List active guardrail rules and their block/warn/off modes
    Rules {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Show recent guardrail block/warn audit events
    Events {
        /// Maximum number of recent events to display
        #[arg(long, default_value_t = 20)]
        limit: usize,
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
            quota,
            export,
            output,
            json,
            action,
        } => {
            if let Some(CostCommands::Pricing { action }) = action {
                match action {
                    PricingCommands::List { json } => {
                        let cfg = load_config();
                        if json {
                            print_json(&cfg.custom_model_pricing);
                        } else {
                            format::print_pricing_overrides(&cfg.custom_model_pricing);
                        }
                    }
                    PricingCommands::Set {
                        pattern,
                        input,
                        output,
                        cache_read,
                        cache_write,
                        json,
                    } => {
                        let (default_cache_read, default_cache_write) =
                            default_cache_rates_for_pattern(&pattern, input);
                        let entry = ModelPricingOverride {
                            model_pattern: pattern,
                            input_per_m: input,
                            output_per_m: output,
                            cache_read_per_m: cache_read.unwrap_or(default_cache_read),
                            cache_write_per_m: cache_write.unwrap_or(default_cache_write),
                        };
                        match upsert_model_pricing_override(entry) {
                            Ok(updated) => {
                                if json {
                                    print_json(&updated.custom_model_pricing);
                                } else {
                                    format::print_pricing_overrides(&updated.custom_model_pricing);
                                }
                            }
                            Err(err) => {
                                eprintln!("Error: {err}");
                                process::exit(1);
                            }
                        }
                    }
                    PricingCommands::Remove { pattern, json } => {
                        match delete_model_pricing_override(&pattern) {
                            Ok(removed) => {
                                if json {
                                    print_json(&serde_json::json!({
                                        "pattern": pattern,
                                        "removed": removed,
                                    }));
                                } else if removed {
                                    println!("Removed pricing override: {pattern}");
                                } else {
                                    println!("No pricing override matched: {pattern}");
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

            if quota {
                let cfg = load_config();
                let quotas = collect_subscription_quotas(&cfg);
                if json {
                    print_json(&quotas);
                } else {
                    format::print_quotas(&quotas);
                }
                return;
            }

            let window = if all { None } else { Some(days) };
            let report = analyze_costs(window);

            if export.is_some() || output.is_some() {
                let fmt = export.unwrap_or_else(|| {
                    match output
                        .as_ref()
                        .and_then(|p| p.extension())
                        .and_then(|s| s.to_str())
                        .map(|s| s.to_ascii_lowercase())
                        .as_deref()
                    {
                        Some("csv") => "csv".to_string(),
                        _ => "json".to_string(),
                    }
                });
                let payload = match fmt.trim().to_ascii_lowercase().as_str() {
                    "csv" => export_cost_csv(&report),
                    "json" => match export_cost_json(&report) {
                        Ok(s) => format!("{s}\n"),
                        Err(err) => {
                            eprintln!("Export error: {err}");
                            process::exit(1);
                        }
                    },
                    other => {
                        eprintln!("Unsupported export format: {other} (expected: csv | json)");
                        process::exit(1);
                    }
                };
                if let Some(out_path) = output {
                    if let Err(err) = std::fs::write(&out_path, payload.as_bytes()) {
                        eprintln!("Error writing {}: {err}", out_path.display());
                        process::exit(1);
                    }
                    if json {
                        print_json(&serde_json::json!({
                            "ok": true,
                            "format": fmt.to_ascii_lowercase(),
                            "path": out_path.display().to_string(),
                            "bytes": payload.len(),
                        }));
                    } else {
                        println!("Exported {} bytes to {}", payload.len(), out_path.display());
                    }
                } else {
                    print!("{payload}");
                }
                return;
            }

            if json {
                print_json(&report);
            } else {
                format::print_cost(&report, by_project);
            }
        }
        Commands::Quota { json } => {
            let cfg = load_config();
            let quotas = collect_subscription_quotas(&cfg);
            if json {
                print_json(&quotas);
            } else {
                format::print_quotas(&quotas);
            }
        }
        Commands::Audit {
            cwd: target_cwd,
            fix,
            dry_run,
            json,
        } => {
            let effective = target_cwd.or(cwd);
            let report = run_audit(effective.as_deref());
            if fix {
                let mut results: Vec<serde_json::Value> = Vec::new();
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
                            Err(err) => results.push(serde_json::json!({
                                "id": f.id,
                                "target": f.target,
                                "dry_run": false,
                                "status": "error",
                                "message": err.to_string(),
                            })),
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
            } else if json {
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
                    let hooks: Vec<_> = list_agent_hooks()
                        .into_iter()
                        .filter(|h| a == "all" || h.agent_id == a)
                        .collect();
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
                    for a in ["claude", "codex", "cursor", "gemini"] {
                        if let Ok(r) = install_agent_hook(a, dry_run, bin.as_deref()) {
                            results.push(r);
                        }
                    }
                    if json {
                        print_json(&results);
                    } else {
                        for r in &results {
                            println!("{}", r.message);
                        }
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
                    for a in ["claude", "codex", "cursor", "gemini"] {
                        if let Ok(r) = uninstall_agent_hook(a, dry_run) {
                            results.push(r);
                        }
                    }
                    if json {
                        print_json(&results);
                    } else {
                        for r in &results {
                            println!("{}", r.message);
                        }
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
            McpCommands::Serve => {
                if let Err(err) = serve_stdio() {
                    eprintln!("cage mcp serve error: {err}");
                    process::exit(1);
                }
            }
            McpCommands::RegisterCage {
                agent,
                dry_run,
                status,
                json,
            } => {
                if status {
                    let st = get_cage_mcp_status();
                    if json {
                        print_json(&st);
                    } else {
                        println!("CLI binary: {} (found={})", st.cli_bin, st.cli_found);
                        for t in &st.targets {
                            println!(
                                "{:12} {:14} registered={:<5} enabled={:<5} {}",
                                t.agent_id, t.label, t.registered, t.enabled, t.config_path
                            );
                        }
                    }
                } else {
                    match register_cage_mcp_multi(&agent, dry_run) {
                        Ok(results) => {
                            if json {
                                print_json(&results);
                            } else {
                                for r in &results {
                                    println!("{}", r.message);
                                }
                            }
                        }
                        Err(err) => {
                            eprintln!("Error: {err}");
                            process::exit(1);
                        }
                    }
                }
            }
            McpCommands::Probe {
                name,
                source,
                cwd: target_cwd,
                timeout,
                json,
            } => {
                let effective = target_cwd.or(cwd);
                let pin_path = default_pin_store_path();
                let dur = Duration::from_secs(timeout.max(1));
                let specs: Vec<_> = list_mcp_server_specs(effective.as_deref())
                    .into_iter()
                    .filter(|s| {
                        let name_ok = name.as_ref().map(|n| &s.name == n).unwrap_or(true);
                        let src_ok = source
                            .as_ref()
                            .map(|src| {
                                s.source_id.eq_ignore_ascii_case(src)
                                    || s.source.eq_ignore_ascii_case(src)
                            })
                            .unwrap_or(true);
                        let enabled_ok = name.is_some() || s.enabled;
                        name_ok && src_ok && enabled_ok
                    })
                    .collect();
                let probes: Vec<_> = std::thread::scope(|sc| {
                    let handles: Vec<_> = specs
                        .iter()
                        .map(|sp| {
                            let pp = pin_path.as_deref();
                            sc.spawn(move || probe_mcp_server_with_timeout(sp, dur, pp))
                        })
                        .collect();
                    handles.into_iter().filter_map(|h| h.join().ok()).collect()
                });
                if json {
                    print_json(&probes);
                } else {
                    format::print_mcp_probe_results(&probes);
                }
            }
            McpCommands::Scan {
                cwd: target_cwd,
                timeout,
                json,
            } => {
                let effective = target_cwd.or(cwd);
                let pin_path = default_pin_store_path();
                let report = probe_all_mcp_servers_with_options(
                    effective.as_deref(),
                    Duration::from_secs(timeout.max(1)),
                    pin_path.as_deref(),
                );
                if json {
                    print_json(&report);
                } else {
                    format::print_mcp_security_report(&report);
                }
            }
            McpCommands::Pin {
                name,
                source,
                cwd: target_cwd,
                timeout,
                json,
            } => {
                let effective = target_cwd.or(cwd);
                let pin_path = default_pin_store_path();
                match pin_mcp_server_with_options(
                    &source,
                    &name,
                    effective.as_deref(),
                    Duration::from_secs(timeout.max(1)),
                    pin_path.as_deref(),
                ) {
                    Ok(rec) => {
                        if json {
                            print_json(&rec);
                        } else {
                            format::print_mcp_pin_record(&rec);
                        }
                    }
                    Err(err) => {
                        eprintln!("Error: {err}");
                        process::exit(1);
                    }
                }
            }
            McpCommands::Unpin {
                name,
                source,
                cwd: target_cwd,
                json,
            } => {
                let pin_path = default_pin_store_path();
                match unpin_mcp_server_with_options(
                    &source,
                    &name,
                    target_cwd.as_deref(),
                    pin_path.as_deref(),
                ) {
                    Ok(removed) => {
                        if json {
                            print_json(&serde_json::json!({
                                "source": source,
                                "name": name,
                                "removed": removed,
                            }));
                        } else if removed {
                            println!("Unpinned {source} · {name}");
                        } else {
                            println!("No pin found for {source} · {name}");
                        }
                    }
                    Err(err) => {
                        eprintln!("Error: {err}");
                        process::exit(1);
                    }
                }
            }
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
        Commands::Memory {
            path,
            ask,
            ai,
            impact,
            sync_rules,
            from,
            hook,
            refresh_cache,
            fix,
            dry_run,
            undo,
            graph_report,
            write,
            json,
        } => {
            let resolve_target = |p: &Option<String>| {
                p.clone().unwrap_or_else(|| {
                    cwd.as_ref()
                        .map(|d| d.display().to_string())
                        .unwrap_or_else(|| ".".into())
                })
            };
            if refresh_cache {
                let target = resolve_target(&path);
                match refresh_project_memory_cache(&target) {
                    Ok(detail) => {
                        if json {
                            print_json(&detail.summary);
                        } else {
                            println!(
                                "Refreshed {} · trust={}/100 · sources={} · facts={}",
                                detail.summary.name,
                                detail.summary.trust_score,
                                detail.summary.total_sources,
                                detail.summary.total_facts
                            );
                        }
                    }
                    Err(err) => {
                        eprintln!("Error: {err}");
                        process::exit(1);
                    }
                }
                return;
            }
            if let Some(target_sym) = impact {
                let target = resolve_target(&path);
                match trace_code_impact(&target, &target_sym) {
                    Ok(report) => {
                        if json {
                            print_json(&report);
                        } else {
                            println!(
                                "Target: {} | Risk: {} | Blast radius: {} (direct={} transitive={}) | GodNode={}",
                                report.query,
                                report.risk_level,
                                report.total_blast_radius,
                                report.direct_dependents.len(),
                                report.transitive_dependents.len(),
                                report.is_god_node
                            );
                            println!("Reason: {}", report.risk_reason);
                            if !report.matched_files.is_empty() {
                                println!("Matched: {}", report.matched_files.join(", "));
                            }
                            for n in &report.direct_dependents {
                                println!("  [hop 1] {} ({})", n.path, n.community_label);
                            }
                            for n in &report.transitive_dependents {
                                println!("  [hop {}] {} ({} via {})", n.hop, n.path, n.community_label, n.via);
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
            if sync_rules {
                let target = resolve_target(&path);
                if dry_run {
                    match preview_canonical_rule_sync(&target, from.as_deref()) {
                        Ok(plan) => {
                            if json {
                                print_json(&plan);
                            } else {
                                println!(
                                    "Canonical: {} (exists={}, {} lines)",
                                    plan.canonical_rel_path,
                                    plan.canonical_exists,
                                    plan.canonical_line_count
                                );
                                for t in &plan.targets {
                                    println!(
                                        "  {:8} {:32} status={:8} changed_lines={}",
                                        t.id, t.rel_path, t.status, t.changed_lines
                                    );
                                }
                            }
                        }
                        Err(err) => {
                            eprintln!("Error: {err}");
                            process::exit(1);
                        }
                    }
                } else {
                    match apply_canonical_rule_sync(&target, from.as_deref(), &[], false) {
                        Ok(res) => {
                            if json {
                                print_json(&res);
                            } else {
                                println!("{}", res.message);
                                if let Some(ref uid) = res.undo_id {
                                    println!("Undo ID: {uid}");
                                }
                            }
                        }
                        Err(err) => {
                            eprintln!("Error: {err}");
                            process::exit(1);
                        }
                    }
                }
                return;
            }
            if let Some(hook_action) = hook {
                let target = resolve_target(&path);
                match hook_action.as_str() {
                    "status" => match get_memory_git_hook_status(&target) {
                        Ok(st) => {
                            if json {
                                print_json(&st);
                            } else {
                                println!(
                                    "git_repo={} installed={} hook_path={} graph_report_tracked={}",
                                    st.is_git_repo,
                                    st.installed,
                                    st.hook_path,
                                    st.graph_report_tracked
                                );
                            }
                        }
                        Err(err) => {
                            eprintln!("Error: {err}");
                            process::exit(1);
                        }
                    },
                    "install" => match install_memory_git_hook(&target, dry_run) {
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
                    "uninstall" => match uninstall_memory_git_hook(&target) {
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
                    other => {
                        eprintln!("Unsupported --hook action: {other} (expected: status | install | uninstall)");
                        process::exit(1);
                    }
                }
                return;
            }
            if graph_report {
                let target = path.unwrap_or_else(|| {
                    cwd.as_ref()
                        .map(|d| d.display().to_string())
                        .unwrap_or_else(|| ".".into())
                });
                match export_project_graph_report(&target, write) {
                    Ok(res) => {
                        if json {
                            print_json(&res);
                        } else if write {
                            println!("{}", res.message);
                        } else {
                            println!("{}", res.markdown);
                        }
                    }
                    Err(err) => {
                        eprintln!("Error: {err}");
                        process::exit(1);
                    }
                }
                return;
            }
            if let Some(q) = ask {
                let target = path.unwrap_or_else(|| {
                    cwd.as_ref()
                        .map(|d| d.display().to_string())
                        .unwrap_or_else(|| ".".into())
                });
                match query_project_memory(&target, &q, ai) {
                    Ok(res) => {
                        if json {
                            print_json(&res);
                        } else {
                            println!(
                                "mode={} | docs={} | chunks={} | hits={} | {}ms",
                                res.mode,
                                res.total_docs_scanned,
                                res.total_chunks_scanned,
                                res.hits.len(),
                                res.latency_ms
                            );
                            if let Some(ref ans) = res.answer_md {
                                println!("\n{ans}\n");
                            }
                            for (i, h) in res.hits.iter().enumerate() {
                                println!(
                                    "[{}] {} · {} (L{}-L{}, score={}) matched={:?}",
                                    i + 1,
                                    h.source_label,
                                    h.heading,
                                    h.line_start,
                                    h.line_end,
                                    h.score,
                                    h.matched_terms
                                );
                                for l in h.snippet.lines().take(5) {
                                    println!("    {l}");
                                }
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
            if let Some(uid) = undo {
                match undo_memory_edit(&uid) {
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
                return;
            }
            if fix {
                let target = path.unwrap_or_else(|| {
                    cwd.as_ref()
                        .map(|d| d.display().to_string())
                        .unwrap_or_else(|| ".".into())
                });
                match inspect_project_memory(&target) {
                    Ok(detail) => {
                        let items: Vec<BatchFixItem> = detail
                            .facts
                            .iter()
                            .filter_map(|f| {
                                if f.dismissed || !f.editable {
                                    return None;
                                }
                                let ln = f.line_number?;
                                let sf = f.suggested_fix.as_ref()?;
                                if sf.confidence != "high" {
                                    return None;
                                }
                                Some(BatchFixItem {
                                    source_path: f.source_path.clone(),
                                    line_number: ln,
                                    new_line: sf.replacement_line.clone(),
                                })
                            })
                            .collect();
                        if items.is_empty() {
                            if json {
                                println!("{{\"ok\":true,\"changed_files\":[],\"diffs\":[],\"message\":\"没有可自动修复的高置信度漂移项\"}}");
                            } else {
                                println!("没有可自动修复的高置信度漂移项。");
                            }
                            return;
                        }
                        match batch_apply_memory_fixes(&detail.summary.path, &items, dry_run) {
                            Ok(res) => {
                                if json {
                                    print_json(&res);
                                } else {
                                    println!("{}", res.message);
                                    for d in &res.diffs {
                                        println!("  {}:{}", d.label, d.line_number);
                                        println!("    - {}", d.old_line);
                                        println!("    + {}", d.new_line);
                                    }
                                    if let Some(uid) = res.undo_id {
                                        println!("  undo: cage memory --undo {uid}");
                                    }
                                }
                            }
                            Err(err) => {
                                eprintln!("Error: {err}");
                                process::exit(1);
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
            match path {
                Some(p) => match inspect_project_memory(&p) {
                    Ok(detail) => {
                        if json {
                            print_json(&detail);
                        } else {
                            println!(
                                "{} | score={} | sources={} | facts={} | hallucinations={} | conflicts={} | auto_fixable={}",
                                detail.summary.name,
                                detail.summary.trust_score,
                                detail.summary.total_sources,
                                detail.summary.total_facts,
                                detail.summary.hallucinated_count,
                                detail.summary.conflict_count,
                                detail.auto_fixable_count
                            );
                            for f in detail.facts.iter().take(15) {
                                let fix_hint = f
                                    .suggested_fix
                                    .as_ref()
                                    .map(|sf| format!(" [fix: {} -> {}]", sf.old_token, sf.new_token))
                                    .unwrap_or_default();
                                println!(
                                    "  [{}][{}] {} ({}){}",
                                    f.status, f.category, f.title, f.source_label, fix_hint
                                );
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
                                p.name,
                                p.trust_score,
                                p.total_sources,
                                p.total_facts,
                                p.hallucinated_count,
                                p.conflict_count
                            );
                        }
                    }
                }
            }
        }
        Commands::Llm { action } => match action {
            LlmCommands::List { json } => {
                let cfg = load_config();
                if json {
                    // Never print raw API keys to stdout
                    let mut masked = cfg.llm_hub.clone();
                    for p in &mut masked.providers {
                        p.api_key = mask_api_key(&p.api_key);
                    }
                    print_json(&masked);
                } else if cfg.llm_hub.providers.is_empty() {
                    println!("No LLM providers configured. Run `cage llm discover` to import from local apps.");
                } else {
                    for p in &cfg.llm_hub.providers {
                        let enabled_models = p.models.iter().filter(|m| m.enabled).count();
                        println!(
                            "{} {:20} {:16} {:36} key={} ({} models)",
                            if p.enabled { "●" } else { "○" },
                            p.id,
                            p.protocol,
                            p.base_url,
                            mask_api_key(&p.api_key),
                            enabled_models
                        );
                    }
                    if let Some(ref d) = cfg.llm_hub.default_model {
                        println!("Default: {} / {}", d.provider_id, d.model_id);
                    }
                }
            }
            LlmCommands::Discover { json } => {
                let cfg = load_config();
                let sources = discover_local_sources(&cfg);
                if json {
                    print_json(&sources);
                } else {
                    for s in &sources {
                        if !s.found {
                            continue;
                        }
                        println!("== {} ({}) ==", s.name, s.path);
                        if let Some(ref err) = s.error {
                            println!("  [error] {err}");
                        }
                        for it in &s.items {
                            let tag = if let Some(ref sk) = it.skip_reason {
                                format!("skip: {sk}")
                            } else {
                                it.status.clone()
                            };
                            println!(
                                "  [{}] {:24} {:16} {} ({}, {} models)",
                                tag,
                                it.name,
                                it.protocol,
                                it.base_url,
                                it.key_hint,
                                it.models.len()
                            );
                        }
                    }
                }
            }
            LlmCommands::Import { source, json } => {
                let cfg = load_config();
                let sources = discover_local_sources(&cfg);
                let mut picks = Vec::new();
                for s in &sources {
                    if let Some(ref filter) = source {
                        if s.id != *filter {
                            continue;
                        }
                    }
                    for it in &s.items {
                        if it.skip_reason.is_none()
                            && it.off_reason.is_none()
                            && it.status == "new"
                        {
                            picks.push(LocalImportPick {
                                source_id: s.id.clone(),
                                ref_id: it.ref_id.clone(),
                                mode: "add".into(),
                            });
                        }
                    }
                }
                match import_local_sources(&picks) {
                    Ok(mut res) => {
                        for p in &mut res.config.llm_hub.providers {
                            p.api_key = mask_api_key(&p.api_key);
                        }
                        if json {
                            print_json(&res);
                        } else {
                            println!(
                                "Imported {} provider(s) (skipped {}): {}",
                                res.imported_count,
                                res.skipped_count,
                                res.added_names.join(", ")
                            );
                        }
                    }
                    Err(err) => {
                        eprintln!("Error: {err}");
                        process::exit(1);
                    }
                }
            }
            LlmCommands::Test {
                provider_id,
                model,
                json,
            } => {
                let cfg = load_config();
                let target_id = provider_id.or_else(|| {
                    cfg.llm_hub
                        .default_model
                        .as_ref()
                        .map(|m| m.provider_id.clone())
                });
                let Some(prov) = target_id
                    .as_deref()
                    .and_then(|id| cfg.llm_hub.providers.iter().find(|p| p.id == id))
                    .or_else(|| cfg.llm_hub.providers.iter().find(|p| p.enabled))
                else {
                    eprintln!("Error: no matching LLM provider found.");
                    process::exit(1);
                };
                let res = test_provider_model(prov, model.as_deref());
                if json {
                    print_json(&res);
                } else if res.ok {
                    println!(
                        "OK: {} / {} ({} ms) -> {}",
                        prov.name, res.model_id, res.latency_ms, res.reply_preview
                    );
                } else {
                    eprintln!(
                        "FAILED: {} ({}) — {}",
                        res.error.as_deref().unwrap_or("unknown"),
                        res.resolved_url,
                        res.diagnostic_hint
                    );
                    process::exit(1);
                }
            }
        },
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
            } else if cleanup {
                let targeted = !pids.is_empty();
                let arg = if targeted { Some(pids) } else { None };
                match cleanup_orphan_processes(arg, dry_run) {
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
        Commands::Hook { event } => {
            let mut buf = String::new();
            if let Err(err) = io::stdin().read_to_string(&mut buf) {
                eprintln!("cage hook stdin error: {err}");
                process::exit(0);
            }
            match evaluate_hook_payload_with_event(&buf, Some(&event), true) {
                Ok((true, Some(out_json), _)) => {
                    println!("{out_json}");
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
