mod format;
mod tui;

use cage_core::agents::{discover_local_agents, uninstall_agent};
use cage_core::approval::{list_pending_approvals, send_approval_resolution, ApprovalDecision};
use cage_core::attention::{
    acknowledge_attention_event, clear_attention_events, read_attention_events,
};
use cage_core::audit::{fix_audit_finding, run_audit};
use cage_core::checkpoint::{
    create_checkpoint, diff_checkpoint, list_checkpoints, prune_checkpoints, restore_checkpoint,
};
use cage_core::ci::{
    init_ci_workflow, render_github_annotations, render_pr_markdown, render_sarif, run_ci_check,
    CiCheckOptions,
};
use cage_core::cleaner::{clean_caches, scan_caches};
use cage_core::collect_status;
use cage_core::config::{
    delete_launch_preset, delete_model_pricing_override, load_config, save_config,
    upsert_launch_preset, upsert_model_pricing_override, LaunchPreset, ModelPricingOverride,
};
use cage_core::cost::{
    analyze_cache_waste, analyze_costs, default_cache_rates_for_pattern, export_cost_csv,
    export_cost_json,
};
use cage_core::diet::{analyze_context_diet_for_agent, apply_claudeignore_diet};
use cage_core::doctor::run_doctor;
use cage_core::git_gate::{run_pre_commit_gate, scan_git_diff_secrets};
use cage_core::guard::{
    claude_hook_status, evaluate_claude_hook_payload, evaluate_command_in_cwd,
    evaluate_hook_payload_with_event, evaluate_permission_request_hook, install_agent_hook,
    install_claude_hook, list_agent_hooks, list_guard_rules, read_guard_events,
    redact_secrets_in_text, uninstall_agent_hook, uninstall_claude_hook, GuardDecision,
};
use cage_core::orphans::{cleanup_orphan_processes, scan_orphan_processes};
use cage_core::policy::{
    init_repo_policy, inspect_repo_policy, revoke_repo_policy, trust_repo_policy,
};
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
use cage_core::mcp_gateway::{
    get_mcp_gateway_clients_status, get_mcp_gateway_status, migrate_client_to_gateway,
    refresh_gateway_catalog, register_gateway_multi, serve_gateway_stdio, GatewaySecurityPolicy,
};
use cage_core::mcp_security::{
    default_pin_store_path, diff_mcp_pin_with_options, pin_mcp_server_with_options,
    probe_all_mcp_servers_with_options, probe_mcp_server_with_timeout,
    unpin_mcp_server_with_options,
};
use cage_core::mcp_server::serve_stdio;
use cage_core::memory::{
    export_project_graph_report, get_memory_overview, inspect_project_memory,
    inspect_project_memory_fresh, refresh_project_memory_cache,
};
use cage_core::memory_distill::{
    approve_memory_candidate_with_options, dismiss_memory_candidate,
    harvest_session_memory_candidates, lookup_cached_candidate_line, restore_memory_candidate,
};
use cage_core::memory_fix::{
    batch_apply_memory_fixes, load_undo_history_for_project, undo_memory_edit_checked, BatchFixItem,
};
use cage_core::memory_graph::{
    analyze_git_diff_impact_with_options, render_diff_impact_markdown, trace_code_impact,
};
use cage_core::memory_qa::query_project_memory;
use cage_core::memory_sync::{
    apply_canonical_rule_sync, get_memory_git_hook_status, get_pre_commit_git_hook_status,
    install_memory_git_hook, install_pre_commit_git_hook, preview_canonical_rule_sync,
    uninstall_memory_git_hook, uninstall_pre_commit_git_hook,
};
use cage_core::ports::{kill_port, scan_ports};
use cage_core::report::generate_weekly_report;
use cage_core::sandbox::{
    preview_sandbox_profile_with_options, run_sandboxed_command_with_options, SandboxEnvPolicy,
    SandboxProfileKind,
};
use cage_core::sessions::{
    build_resume_command, default_handoff_path, generate_session_handoff, scan_live_sessions,
    terminate_live_session,
};
use cage_core::skills_guard::{
    audit_repo_trust, scan_skills_security, scrub_repo_local_settings, sync_skill_to_agents,
};
use cage_core::system::{launch_command_in_terminal, resolve_preferred_terminal};
use cage_core::trace::{ingest_post_tool_hook, summarize_tool_traces};
use cage_core::transcripts::{
    export_session_transcript, replay_session_transcript, search_session_transcripts,
};
use cage_core::worktrees::{
    commit_worktree, create_agent_worktree, discard_worktree_changes, inspect_worktree_diff,
    prune_worktree, scan_worktrees, WorktreeCreateOptions, WorktreeCreateResult,
};
use cage_core::updater::{check_for_updates, install_latest_cli_update};
use clap::{CommandFactory, Parser, Subcommand};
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
        /// Forensic audit of Prompt Cache waste (5m TTL expiry, thrash, uncompacted tail)
        #[arg(long)]
        cache_audit: bool,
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
    /// Audit credentials, MCP configs, live AI telemetry connections, repo-trust, staged secrets, and Docker
    Audit {
        /// Workspace directory to inspect (defaults to current dir)
        #[arg(long)]
        cwd: Option<PathBuf>,
        /// Pre-trust security audit on a repository (.claude/settings hooks, base URLs, stealth rules, local secrets)
        #[arg(long)]
        repo_trust: bool,
        /// Scrub leaked plaintext secrets from .claude/settings.local.json permissions.allow
        #[arg(long)]
        scrub_local_settings: bool,
        /// Scan staged Git index diff (or --base <ref>) for API keys, PEM keys, DB URIs, and forbidden credential files
        #[arg(long)]
        staged_secrets: bool,
        /// Optional Git base ref for --staged-secrets (scans <base>...HEAD)
        #[arg(long)]
        base: Option<String>,
        /// Exit with non-zero code (2) if --staged-secrets finds leaks
        #[arg(long)]
        fail: bool,
        /// Automatically apply deterministic fixes for supported findings
        #[arg(long)]
        fix: bool,
        /// Preview auto-fixes without modifying files (used with --fix or --scrub-local-settings)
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
        /// Analyze blast radius of uncommitted git diff (or diff since --base)
        #[arg(long)]
        diff_impact: bool,
        /// Optional git base ref for --diff-impact (e.g. main or HEAD~3)
        #[arg(long)]
        base: Option<String>,
        /// Analyze staged git changes only (for pre-commit hooks, used with --diff-impact)
        #[arg(long)]
        staged: bool,
        /// Fail with exit code 2 when diff risk reaches threshold: medium | high | critical
        #[arg(long)]
        fail_on: Option<String>,
        /// Render diff-impact output as PR-ready Markdown
        #[arg(long)]
        markdown: bool,
        /// Harvest pending project memory candidates from recent Claude/Codex/OpenCode sessions
        #[arg(long)]
        harvest: bool,
        /// Approve a harvested candidate ID into --target (defaults to AGENTS.md)
        #[arg(long)]
        approve: Option<String>,
        /// Dismiss a harvested candidate ID so it won't reappear
        #[arg(long)]
        dismiss: Option<String>,
        /// Restore a previously dismissed candidate ID back to pending
        #[arg(long)]
        restore: Option<String>,
        /// Target doc relative path for --approve (default: AGENTS.md)
        #[arg(long, default_value = "AGENTS.md")]
        target: String,
        /// Skip syncing canonical rules to sibling agent docs when using --approve
        #[arg(long)]
        no_sync: bool,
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
        /// Bypass in-memory cache and perform a fresh project inspection
        #[arg(long)]
        fresh: bool,
        /// Apply all high-confidence deterministic fixes in the target project
        #[arg(long)]
        fix: bool,
        /// Preview fixes/sync/approve/hook without writing files
        #[arg(long)]
        dry_run: bool,
        /// List recent undo ledger entries for the target project
        #[arg(long)]
        undo_list: bool,
        /// Undo a previous memory correction by its undo ID
        #[arg(long)]
        undo: Option<String>,
        /// Force undo even if target files were modified externally (preserves pre-undo snapshot)
        #[arg(long)]
        force: bool,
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
    /// Show live, waiting, stalled, and recent local coding-agent sessions — or search, replay, and export redacted transcripts
    Sessions {
        /// Lookback window in minutes (default: 90)
        #[arg(long, default_value_t = 90)]
        minutes: u64,
        /// Safely terminate a runaway/stalled coding-agent session by PID
        #[arg(long)]
        kill: Option<u32>,
        /// Escalate to SIGKILL when terminating a session PID
        #[arg(long)]
        force: bool,
        /// Preview termination without sending signals
        #[arg(long)]
        dry_run: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
        #[command(subcommand)]
        action: Option<SessionCommands>,
    },
    /// Git pre-commit guardrail gate: block staged secrets, PEM keys, forbidden files, and critical repo-trust poisoning
    Gate {
        #[command(subcommand)]
        action: GateCommands,
    },
    /// Parallel Git worktree & multi-agent file-collision radar (list, doctor bloat check, safe prune)
    Worktrees {
        /// Also measure heavy build/dependency cache bloat (target/, node_modules/, .venv/)
        #[arg(long)]
        doctor: bool,
        /// Optional repository or worktree path to include
        #[arg(long)]
        path: Option<PathBuf>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
        #[command(subcommand)]
        action: Option<WorktreeCommands>,
    },
    /// Run any coding agent or command inside macOS native Seatbelt kernel sandbox
    Run {
        /// Sandbox profile: workspace | strict | offline | review (default: workspace)
        #[arg(long)]
        profile: Option<String>,
        /// Environment scrubbing policy: scrub | inherit (defaults to scrub for strict/offline/review)
        #[arg(long, value_name = "POLICY")]
        env_policy: Option<String>,
        /// Allow a specific environment variable through env scrubbing (repeatable)
        #[arg(long = "pass-env", value_name = "VAR", action = clap::ArgAction::Append)]
        pass_env: Vec<String>,
        /// Extra directory allowed for file writes (repeatable)
        #[arg(long = "allow-write", value_name = "DIR", action = clap::ArgAction::Append)]
        allow_write: Vec<PathBuf>,
        /// Apply a saved launch preset (`cage presets list`)
        #[arg(long, value_name = "NAME")]
        preset: Option<String>,
        /// Capture a shadow Git checkpoint before launching the sandboxed command
        #[arg(long)]
        checkpoint: bool,
        /// Print the generated Seatbelt SBPL profile instead of executing
        #[arg(long)]
        dry_run: bool,
        /// Output JSON preview (used with --dry-run)
        #[arg(long)]
        json: bool,
        /// Command and arguments to execute inside sandbox (pass after `--`)
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Scan and safely clean regenerable AI, IDE, and package manager caches
    Clean {
        /// Clean all safe-default cache items
        #[arg(long)]
        all: bool,
        /// Clean specific cache item ID(s) (repeatable)
        #[arg(long = "id", value_name = "ID", action = clap::ArgAction::Append)]
        id: Vec<String>,
        /// Preview cache cleanup without deleting any files
        #[arg(long)]
        dry_run: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Manage saved quick launch presets (secrets/API keys prohibited)
    Presets {
        #[command(subcommand)]
        action: PresetCommands,
    },
    /// Generate an offline shareable security & AI cost weekly report (Markdown or standalone HTML)
    Report {
        /// Lookback window in days (default: 7)
        #[arg(long, default_value_t = 7)]
        days: u32,
        /// Output format: md | html (default: md)
        #[arg(long, default_value = "md")]
        format: String,
        /// Optional file path to write the report
        #[arg(long)]
        out: Option<PathBuf>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Manage shadow Git checkpoints (refs/cage/checkpoints/*) with instant safe rollback
    Checkpoint {
        #[command(subcommand)]
        action: CheckpointCommands,
    },
    /// Inspect recent MCP/Agent tool-call traces, latency, errors, and runaway loop alerts
    Trace {
        /// Lookback window in hours (default: 24)
        #[arg(long, default_value_t = 24)]
        hours: u32,
        /// Maximum recent tool events to show (default: 30)
        #[arg(long, default_value_t = 30)]
        limit: usize,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
        #[command(subcommand)]
        action: Option<TraceCommands>,
    },
    /// Run unified self-healing environment health diagnostics across CLI, hooks, approval bridge, sandbox, and MCP
    Doctor {
        /// Automatically apply safe remediations (PATH install, config perms, agent hooks)
        #[arg(long)]
        fix: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Audit cold-start workspace context token tax across CLAUDE.md/AGENTS.md, MCP schemas, skills, and large files
    Diet {
        /// Target workspace path (defaults to current directory)
        path: Option<PathBuf>,
        /// Filter analysis to a single coding agent: claude | codex | cursor | gemini | opencode | antigravity
        #[arg(long)]
        agent: Option<String>,
        /// Append suggested large-file ignore patterns to .claudeignore
        #[arg(long)]
        write_claudeignore: bool,
        /// Preview .claudeignore changes without writing
        #[arg(long)]
        dry_run: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Inspect and trust-gate per-repository .cage.toml policies (untrusted repos may only tighten rules)
    Policy {
        #[command(subcommand)]
        action: PolicyCommands,
    },
    /// Run deterministic zero-LLM security & quality PR gate (SARIF 2.1.0, Markdown, GitHub annotations)
    Ci {
        #[command(subcommand)]
        action: CiCommands,
    },
    /// Generate shell completion script for zsh, bash, or fish
    Completions {
        /// Target shell: zsh | bash | fish
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
    /// Launch interactive multi-tab terminal dashboard
    Tui,
}

#[derive(Subcommand)]
enum CiCommands {
    /// Run Cage's 5 deterministic security & quality engines (secrets, trust, policy, impact, memory)
    Check {
        /// Repository path (defaults to current directory)
        path: Option<PathBuf>,
        /// Base Git ref to diff against (e.g. origin/main or HEAD~1)
        #[arg(long)]
        base: Option<String>,
        /// Inspect staged changes only
        #[arg(long)]
        staged: bool,
        /// Comma-separated engines to skip: secrets,trust,policy,impact,memory
        #[arg(long, value_delimiter = ',')]
        skip: Vec<String>,
        /// Severity threshold that fails the gate: critical | high | medium | low
        #[arg(long, default_value = "high")]
        fail_on: String,
        /// Output format: text | json | sarif | markdown | github-annotations
        #[arg(long, default_value = "text")]
        format: String,
        /// Write rendered report to a file (symlink-safe)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Shorthand for --format json
        #[arg(long)]
        json: bool,
    },
    /// Generate .github/workflows/cage-ci.yml for GitHub Actions SARIF + PR summary gating
    Init {
        /// Repository path (defaults to current directory)
        path: Option<PathBuf>,
        /// Target default branch for pull_request / push triggers
        #[arg(long, default_value = "main")]
        base: String,
        /// Preview workflow YAML without writing files
        #[arg(long)]
        dry_run: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum TraceCommands {
    /// Reset active runaway loop circuit-breaker alerts globally or for a specific directory
    Reset {
        /// Optional working directory scope to reset (omit to reset all)
        #[arg(long)]
        cwd: Option<PathBuf>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum CheckpointCommands {
    /// List shadow checkpoints for a Git repository
    List {
        /// Repository path (defaults to current directory)
        path: Option<PathBuf>,
        /// Maximum checkpoints to list
        #[arg(long, default_value_t = 20)]
        limit: usize,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Create a new shadow checkpoint without polluting git log or staging area
    Create {
        /// Repository path (defaults to current directory)
        path: Option<PathBuf>,
        /// Human-readable checkpoint label
        #[arg(long)]
        label: Option<String>,
        /// Agent or actor label (default: manual)
        #[arg(long, default_value = "manual")]
        agent: String,
        /// Reuse latest checkpoint if working tree contents are unchanged
        #[arg(long)]
        dedup: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Diff a shadow checkpoint against the current working tree
    Diff {
        /// Checkpoint ID
        id: String,
        /// Repository path (defaults to current directory)
        #[arg(long)]
        path: Option<PathBuf>,
        /// Show compact file list and +/- stats without full unified patch
        #[arg(long)]
        stat: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Restore working tree (or specific files) to a shadow checkpoint with an automatic pre-restore safety snapshot
    Restore {
        /// Checkpoint ID
        id: String,
        /// Repository path (defaults to current directory)
        #[arg(long)]
        path: Option<PathBuf>,
        /// Specific relative file path(s) to restore (repeatable; omit for whole workspace)
        #[arg(long = "file", value_name = "FILE", action = clap::ArgAction::Append)]
        files: Vec<String>,
        /// Preview restore without modifying files
        #[arg(long)]
        dry_run: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Prune old shadow checkpoints keeping the newest N entries
    Prune {
        /// Repository path (defaults to current directory)
        #[arg(long)]
        path: Option<PathBuf>,
        /// Number of newest checkpoints to retain
        #[arg(long, default_value_t = 20)]
        keep: usize,
        /// Preview checkpoints that would be pruned
        #[arg(long)]
        dry_run: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum PolicyCommands {
    /// Inspect .cage.toml trust state, applied tightenings, and stripped relaxations
    Show {
        /// Repository path (defaults to current directory)
        path: Option<PathBuf>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Initialize a starter .cage.toml policy file from a preset template
    Init {
        /// Repository path (defaults to current directory)
        path: Option<PathBuf>,
        /// Policy template: strict | balanced | review
        #[arg(long, default_value = "strict")]
        preset: String,
        /// Overwrite existing .cage.toml
        #[arg(long)]
        force: bool,
        /// Automatically trust the newly generated .cage.toml
        #[arg(long)]
        trust: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Trust this repository's .cage.toml hash after verifying Repo Trust Preflight
    Trust {
        /// Repository path (defaults to current directory)
        path: Option<PathBuf>,
        /// Trust even if Repo Trust Preflight reports high-risk findings
        #[arg(long)]
        force: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Revoke trust for this repository's .cage.toml
    Revoke {
        /// Repository path (defaults to current directory)
        path: Option<PathBuf>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Simulate how Guard + .cage.toml + MCP Firewall evaluate a command, file write, or MCP tool call
    Check {
        /// Repository path (defaults to current directory)
        path: Option<PathBuf>,
        /// Shell command to simulate
        #[arg(long)]
        cmd: Option<String>,
        /// File write path to simulate
        #[arg(long)]
        write: Option<String>,
        /// MCP server or server::tool call to simulate (e.g. github::delete_repo)
        #[arg(long)]
        mcp: Option<String>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum PresetCommands {
    /// List saved launch presets
    List {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Add or update a launch preset
    Add {
        /// Preset name
        name: String,
        /// Target agent: claude | codex | opencode | gemini | aider | zsh
        #[arg(long, default_value = "claude")]
        agent: String,
        /// Sandbox profile: workspace | strict | offline | review
        #[arg(long, default_value = "strict")]
        profile: String,
        /// Environment policy: scrub | inherit
        #[arg(long)]
        env_policy: Option<String>,
        /// Preferred terminal: auto | ghostty | iterm2 | warp | wezterm | terminal
        #[arg(long, default_value = "auto")]
        terminal: String,
        /// Extra directory allowed for file writes (repeatable)
        #[arg(long = "allow-write", value_name = "DIR", action = clap::ArgAction::Append)]
        allow_write: Vec<String>,
        /// Environment variable name to allow through scrubbing (repeatable)
        #[arg(long = "pass-env", value_name = "VAR", action = clap::ArgAction::Append)]
        pass_env: Vec<String>,
        /// Optional prompt prefix (secrets/API keys rejected)
        #[arg(long, default_value = "")]
        prompt_prefix: String,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Remove a saved launch preset
    Remove {
        /// Preset name to remove
        name: String,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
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
    /// List live PermissionRequests currently waiting on the desktop approval socket
    Pending {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Approve a live PermissionRequest waiting on the desktop approval socket
    Approve {
        /// Single-use approval request ID
        request_id: String,
        /// Optional approval reason note
        #[arg(long)]
        reason: Option<String>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Deny a live PermissionRequest waiting on the desktop approval socket
    Deny {
        /// Single-use approval request ID
        request_id: String,
        /// Optional denial reason note
        #[arg(long)]
        reason: Option<String>,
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
    /// Diff a pinned MCP server's live schema against its stored SHA-256 pin snapshot
    Diff {
        /// MCP server name
        name: String,
        /// Optional config source ID (auto-detects if omitted)
        #[arg(long)]
        source: Option<String>,
        /// Probe timeout in seconds (default: 6)
        #[arg(long, default_value_t = 6)]
        timeout: u64,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Run the local Lazy MCP Gateway over stdio (3 meta-tools, 85-95% token savings, runtime SHA-256 pin & DLP enforcement)
    Gateway {
        /// Optional upstream config source filter (e.g. claude, codex, cursor)
        #[arg(long)]
        source: Option<String>,
        /// Security enforcement policy on outbound DLP / schema poisoning: block | warn (default: block)
        #[arg(long, default_value = "block")]
        policy: String,
        /// Show current gateway catalog status and token-compression metrics instead of serving stdio
        #[arg(long)]
        status: bool,
        /// Probe all enabled upstream MCP servers in parallel to refresh the cold catalog cache
        #[arg(long)]
        refresh_catalog: bool,
        /// Probe timeout in seconds when refreshing catalog (default: 6)
        #[arg(long, default_value_t = 6)]
        timeout: u64,
        /// Output machine-readable JSON (with --status or --refresh-catalog)
        #[arg(long)]
        json: bool,
        #[command(subcommand)]
        action: Option<GatewayCommands>,
    },
}

#[derive(Subcommand)]
enum GatewayCommands {
    /// Register Cage Lazy MCP Gateway (`cage mcp gateway`) into AI client configs
    Register {
        /// Target client: claude | codex | cursor | opencode | gemini | antigravity | all
        #[arg(default_value = "all")]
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
    /// Migrate direct MCP servers into Cage Gateway Vault, disable duplicates in client config, and register cage-gateway
    Migrate {
        /// Target client: claude | codex | cursor | opencode | antigravity | all
        #[arg(default_value = "all")]
        agent: String,
        /// Restore previously migrated direct MCP servers back into client config
        #[arg(long)]
        rollback: bool,
        /// Preview without modifying configs
        #[arg(long)]
        dry_run: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum GateCommands {
    /// Run fast pre-commit secret/trust/broken-memory check on staged Git changes (exit 2 on block)
    PreCommit {
        /// Repository path (default: current directory)
        #[arg(long)]
        path: Option<PathBuf>,
        /// Hard-block commit if deleted/renamed files break AGENTS.md / CLAUDE.md references
        #[arg(long)]
        fail_on_broken_memory: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Install non-destructive Cage pre-commit guardrail hook (preserves Husky/existing hooks, supports worktrees)
    Install {
        /// Repository path (default: current directory)
        #[arg(long)]
        path: Option<PathBuf>,
        /// Also fail commits on broken memory-doc references
        #[arg(long)]
        fail_on_broken_memory: bool,
        /// Preview hook installation without writing files
        #[arg(long)]
        dry_run: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Remove Cage pre-commit guardrail hook block (preserving user hooks)
    Uninstall {
        /// Repository path (default: current directory)
        #[arg(long)]
        path: Option<PathBuf>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Inspect pre-commit hook installation status for a Git repository
    Status {
        /// Repository path (default: current directory)
        #[arg(long)]
        path: Option<PathBuf>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum WorktreeCommands {
    /// List parallel Git worktrees, active agents, listening ports, and live file collisions
    List {
        /// Also measure build/dependency cache bloat (target/, node_modules/, .venv/)
        #[arg(long)]
        doctor: bool,
        /// Optional repository or worktree path to include
        #[arg(long)]
        path: Option<PathBuf>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Run full worktree doctor (including cache bloat sizing and missing .env audit)
    Doctor {
        /// Optional repository or worktree path to include
        #[arg(long)]
        path: Option<PathBuf>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Safely remove a clean/merged linked worktree (refuses main, dirty, locked, active-agent, or live-port worktrees)
    Prune {
        /// Path of the linked Git worktree to remove
        path: String,
        /// Force removal of dirty/locked worktree (still refuses main worktree)
        #[arg(long)]
        force: bool,
        /// Preview removal without modifying files
        #[arg(long)]
        dry_run: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Inspect unified diff, secret scan, and diff impact for a Git worktree
    Diff {
        /// Worktree directory path
        path: String,
        /// Optional Git base ref (e.g. HEAD~1 or main)
        #[arg(long)]
        base: Option<String>,
        /// Exclude untracked files from diff and secret scan
        #[arg(long)]
        no_untracked: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Run git_gate pre-commit check and commit changes inside a Git worktree (exit 2 on block)
    Commit {
        /// Worktree directory path
        path: String,
        /// Commit message
        #[arg(short = 'm', long = "message", value_name = "MSG")]
        message: String,
        /// Stage all modified and untracked files before committing
        #[arg(long)]
        all: bool,
        /// Bypass pre-commit secret/trust gate
        #[arg(long)]
        bypass_gate: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Safely discard modified or untracked files inside a Git worktree
    Discard {
        /// Worktree directory path
        path: String,
        /// Specific relative file path(s) to discard (defaults to all modified + untracked)
        #[arg(long = "file", value_name = "FILE", action = clap::ArgAction::Append)]
        files: Vec<String>,
        /// Preview files that would be discarded without modifying disk
        #[arg(long)]
        dry_run: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Provision an isolated Git worktree (.worktrees/<slug>) with optional .env copy, port allocation, and terminal launch
    Create {
        /// Branch name to create or attach
        branch: String,
        /// Repository path (defaults to current directory)
        #[arg(long)]
        repo: Option<PathBuf>,
        /// Base Git ref for new branch creation
        #[arg(long)]
        base: Option<String>,
        /// Copy .worktreeinclude / .env* files without overwriting existing files
        #[arg(long)]
        copy_env: bool,
        /// Allocate a free ephemeral localhost PORT into .env.cage.local
        #[arg(long)]
        allocate_port: bool,
        /// Symlink node_modules/.venv/target from main repo (opt-in only)
        #[arg(long)]
        link_deps: bool,
        /// Coding agent command to launch in the new worktree (e.g. claude, codex)
        #[arg(long)]
        agent: Option<String>,
        /// Sandbox profile to wrap launched agent: workspace | strict | offline | review
        #[arg(long)]
        profile: Option<String>,
        /// Target terminal: auto | ghostty | iterm2 | warp | wezterm | terminal
        #[arg(long)]
        terminal: Option<String>,
        /// Preview worktree creation plan without writing to disk
        #[arg(long)]
        dry_run: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum SessionCommands {
    /// Full-text search across Claude Code, Codex CLI, OpenCode, Gemini CLI, and Cursor transcripts
    Search {
        /// Search query (keywords, error messages, file names, Chinese or English)
        query: String,
        /// Optional agent filter: claude | codex | opencode | gemini | cursor
        #[arg(long)]
        agent: Option<String>,
        /// Optional project path substring filter
        #[arg(long)]
        project: Option<String>,
        /// Optional lookback window in days (default: 30)
        #[arg(long)]
        days: Option<u32>,
        /// Maximum hits to display (default: 15)
        #[arg(long, default_value_t = 15)]
        limit: usize,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Replay a session turn-by-turn with cost & prompt-cache waste forensics
    Replay {
        /// Session ID (e.g. claude:<id>, codex:<id>, opencode:<id>) or transcript file path
        session_id: String,
        /// Disable DLP secret redaction (redaction is ON by default)
        #[arg(long)]
        no_redact: bool,
        /// Anonymize local home directory paths to `~`
        #[arg(long)]
        anonymize_paths: bool,
        /// Maximum turns to return (default: 100)
        #[arg(long, default_value_t = 100)]
        limit: usize,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Export a session transcript as DLP-redacted Markdown or standalone HTML
    Export {
        /// Session ID or transcript file path
        session_id: String,
        /// Output format: md | html (default: md)
        #[arg(long, default_value = "md")]
        format: String,
        /// Disable DLP secret redaction (redaction is ON by default)
        #[arg(long)]
        no_redact: bool,
        /// Anonymize local home directory paths to `~`
        #[arg(long)]
        anonymize_paths: bool,
        /// Optional output file path
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Generate a DLP-redacted cross-agent session handoff brief
    Handoff {
        /// Session reference (e.g. claude:<id>, codex:<id>, opencode:<id>)
        session_ref: String,
        /// Target agent format: claude | codex | gemini | opencode | generic
        #[arg(long, default_value = "generic")]
        target: String,
        /// Maximum output character budget (default: 6000)
        #[arg(long, default_value_t = 6000)]
        max_chars: usize,
        /// Write handoff brief to ~/.config/cage/handoffs/<id>.md (0600) or specified PATH
        #[arg(long, num_args = 0..=1, value_name = "PATH")]
        write: Option<Option<PathBuf>>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Build and optionally launch a native CLI resume command for a previous session
    Resume {
        /// Session reference (e.g. claude:<id>, codex:<id>, opencode:<id>)
        session_ref: String,
        /// Target terminal: auto | ghostty | iterm2 | warp | wezterm | terminal
        #[arg(long)]
        terminal: Option<String>,
        /// Print resume plan without launching a terminal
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
    /// Scan all installed global Skills and rules for prompt poisoning, stealth Unicode, bytecode, and dangerous scripts
    Scan {
        #[arg(long)]
        json: bool,
    },
    /// Symlink an installed skill across coding agents (claude, codex, cursor, antigravity, opencode, agents)
    Sync {
        /// Skill folder name
        name: String,
        /// Comma-separated target agents (default: agents,claude,codex,cursor,antigravity,opencode)
        #[arg(long)]
        targets: Option<String>,
        /// Preview symlinks without creating them
        #[arg(long)]
        dry_run: bool,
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
            cache_audit,
            export,
            output,
            json,
            action,
        } => {
            if cache_audit {
                let rpt = analyze_cache_waste(days);
                if json {
                    print_json(&rpt);
                } else {
                    println!(
                        "Prompt Cache Waste ({}d) | Total=${:.2} | Wasted=${:.2} | Hit={}%",
                        rpt.days_window,
                        rpt.total_cost_usd,
                        rpt.total_wasted_usd,
                        rpt.overall_cache_hit_pct
                    );
                    println!(
                        "  5m TTL expiry: ${:.2} ({} events) | Thrash: ${:.2} ({} events) | Uncompacted (>120k): ${:.2} ({} turns)",
                        rpt.ttl_expiry_waste_usd,
                        rpt.ttl_expiry_events,
                        rpt.cache_thrash_waste_usd,
                        rpt.thrash_events,
                        rpt.uncompacted_tail_waste_usd,
                        rpt.uncompacted_turns
                    );
                    for s in rpt.top_waste_sessions.iter().take(8) {
                        println!(
                            "  - {} [{}] wasted=${:.2} (hit={}%): {}",
                            s.project, s.source, s.wasted_usd, s.cache_hit_pct, s.recommendation
                        );
                    }
                }
                return;
            }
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
                    let fmt_norm = fmt.trim().to_ascii_lowercase();
                    let safe_out = match cage_core::system::validate_safe_cli_export_path(
                        &out_path,
                        &[fmt_norm.as_str()],
                    ) {
                        Ok(p) => p,
                        Err(err) => {
                            eprintln!("Error: {err}");
                            process::exit(1);
                        }
                    };
                    if let Err(err) = std::fs::write(&safe_out, payload.as_bytes()) {
                        eprintln!("Error writing {}: {err}", safe_out.display());
                        process::exit(1);
                    }
                    if json {
                        print_json(&serde_json::json!({
                            "ok": true,
                            "format": fmt_norm,
                            "path": safe_out.display().to_string(),
                            "bytes": payload.len(),
                        }));
                    } else {
                        println!("Exported {} bytes to {}", payload.len(), safe_out.display());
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
                let mut buf = String::new();
                if let Err(err) = io::stdin().read_to_string(&mut buf) {
                    eprintln!("cage guard hook stdin error: {err}");
                    process::exit(0);
                }
                if buf.trim().is_empty() {
                    process::exit(0);
                }
                let ev_name = serde_json::from_str::<serde_json::Value>(&buf)
                    .ok()
                    .and_then(|v| {
                        v.get("hook_event_name")
                            .and_then(|s| s.as_str())
                            .map(|s| s.to_string())
                    });
                if let Some(ref ev) = ev_name {
                    if is_post_tool_hook_event(ev) {
                        if let Ok(Some(alert)) = ingest_post_tool_hook(&buf, Some(ev), None) {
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
                    if ev.eq_ignore_ascii_case("PermissionRequest") {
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
            McpCommands::Diff {
                name,
                source,
                timeout,
                json,
            } => {
                match diff_mcp_pin_with_options(
                    &name,
                    source.as_deref(),
                    cwd.as_deref(),
                    Duration::from_secs(timeout.max(1)),
                ) {
                    Ok(rep) => {
                        if json {
                            print_json(&rep);
                        } else {
                            println!(
                                "MCP Schema Pin Diff · {} ({}) · {:?}",
                                rep.server_name, rep.source_id, rep.pin_status
                            );
                            if !rep.added_tools.is_empty() {
                                println!("  + Added tools: {}", rep.added_tools.join(", "));
                            }
                            if !rep.removed_tools.is_empty() {
                                println!("  - Removed tools: {}", rep.removed_tools.join(", "));
                            }
                            for ct in &rep.changed_tools {
                                println!(
                                    "  ~ Changed tool `{}` · schema_changed={} · risks={}",
                                    ct.tool_name,
                                    ct.schema_changed,
                                    ct.new_risk_findings.len()
                                );
                            }
                            if rep.instructions_changed {
                                println!("  ~ Server instructions changed");
                            }
                        }
                    }
                    Err(err) => {
                        eprintln!("Error: {err}");
                        process::exit(1);
                    }
                }
            }
            McpCommands::Gateway {
                source,
                policy,
                status,
                refresh_catalog,
                timeout,
                json,
                action,
            } => {
                if let Some(GatewayCommands::Migrate {
                    agent,
                    rollback,
                    dry_run,
                    json: sub_json,
                }) = action
                {
                    let eff_json = sub_json || json;
                    match migrate_client_to_gateway(&agent, dry_run, rollback) {
                        Ok(res) => {
                            if eff_json {
                                print_json(&res);
                            } else {
                                println!("{}", res.message);
                                if !res.migrated_servers.is_empty() {
                                    println!("  Migrated: {}", res.migrated_servers.join(", "));
                                }
                                if !res.restored_servers.is_empty() {
                                    println!("  Restored: {}", res.restored_servers.join(", "));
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
                if let Some(GatewayCommands::Register {
                    agent,
                    dry_run,
                    status: reg_status,
                    json: sub_json,
                }) = action
                {
                    let eff_json = sub_json || json;
                    if reg_status {
                        let overview = get_mcp_gateway_clients_status();
                        if eff_json {
                            print_json(&overview);
                        } else {
                            format::print_gateway_clients_status(&overview);
                        }
                    } else {
                        match register_gateway_multi(&agent, dry_run) {
                            Ok(results) => {
                                if eff_json {
                                    print_json(&results);
                                } else {
                                    format::print_gateway_register_results(&results);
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
                if refresh_catalog {
                    match refresh_gateway_catalog(
                        source.as_deref(),
                        Duration::from_secs(timeout.max(1)),
                    ) {
                        Ok(st) => {
                            if json {
                                print_json(&st);
                            } else {
                                println!(
                                    "MCP Gateway catalog refreshed: {} servers ({} cached) · {} tools · ~{} → {} tokens (-{}%)",
                                    st.upstream_server_count,
                                    st.cached_server_count,
                                    st.total_upstream_tools,
                                    st.raw_upfront_tokens,
                                    st.gateway_meta_tokens,
                                    st.token_savings_pct
                                );
                            }
                        }
                        Err(err) => {
                            eprintln!("Error refreshing gateway catalog: {err}");
                            process::exit(1);
                        }
                    }
                    return;
                }
                if status {
                    let st = get_mcp_gateway_status(source.as_deref());
                    if json {
                        print_json(&st);
                    } else {
                        println!(
                            "Cage Lazy MCP Gateway: {} upstreams ({} cached) · {} tools · ~{} → {} tokens (-{}%)",
                            st.upstream_server_count,
                            st.cached_server_count,
                            st.total_upstream_tools,
                            st.raw_upfront_tokens,
                            st.gateway_meta_tokens,
                            st.token_savings_pct
                        );
                        for srv in &st.servers {
                            println!(
                                "  - {:18} {:10} {:10} {} tools (~{} tok){}",
                                srv.server_name,
                                srv.source_id,
                                srv.transport,
                                srv.tool_count,
                                srv.estimated_tokens,
                                if srv.builtin {
                                    " [built-in]"
                                } else if srv.cached {
                                    " [cached]"
                                } else {
                                    " [lazy]"
                                }
                            );
                        }
                    }
                    return;
                }
                let pol = GatewaySecurityPolicy::parse(&policy);
                if let Err(err) = serve_gateway_stdio(source.as_deref(), pol) {
                    eprintln!("cage mcp gateway error: {err}");
                    process::exit(1);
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
            SkillCommands::Scan { json } => {
                let report = scan_skills_security();
                if json {
                    print_json(&report);
                } else {
                    println!(
                        "Skills Security Scan: skills={} · rules={} · critical={} · high={} · medium={}",
                        report.scanned_skills,
                        report.scanned_rules,
                        report.critical_count,
                        report.high_count,
                        report.medium_count
                    );
                    for f in &report.findings {
                        println!(
                            "  [{:?}] {} ({}) · {}: {}",
                            f.severity, f.skill_name, f.source, f.category, f.detail
                        );
                    }
                }
            }
            SkillCommands::Sync {
                name,
                targets,
                dry_run,
                json,
            } => {
                let target_list: Vec<String> = targets
                    .map(|t| {
                        t.split(',')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect()
                    })
                    .unwrap_or_default();
                match sync_skill_to_agents(&name, &target_list, dry_run) {
                    Ok(res) => {
                        if json {
                            print_json(&res);
                        } else {
                            println!("{}", res.message);
                            if !res.skipped_targets.is_empty() {
                                println!("  Skipped: {}", res.skipped_targets.join(", "));
                            }
                        }
                    }
                    Err(err) => {
                        eprintln!("Error: {err}");
                        process::exit(1);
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
            diff_impact,
            base,
            staged,
            fail_on,
            markdown,
            harvest,
            approve,
            dismiss,
            restore,
            target,
            no_sync,
            sync_rules,
            from,
            hook,
            refresh_cache,
            fresh,
            fix,
            dry_run,
            undo_list,
            undo,
            force,
            graph_report,
            write,
            json,
        } => {
            let emit_mem_err = |err: cage_core::CageError| -> ! {
                if json {
                    print_json(&err.to_error_json());
                } else {
                    eprintln!("Error: {err}");
                }
                process::exit(1);
            };
            let resolve_target = |p: &Option<String>| {
                p.clone().unwrap_or_else(|| {
                    cwd.as_ref()
                        .map(|d| d.display().to_string())
                        .unwrap_or_else(|| ".".into())
                })
            };
            if let Some(cid) = restore {
                match restore_memory_candidate(&cid) {
                    Ok(msg) => {
                        if json {
                            print_json(&serde_json::json!({ "ok": true, "candidate_id": cid, "message": msg }));
                        } else {
                            println!("{msg}");
                        }
                    }
                    Err(err) => emit_mem_err(err),
                }
                return;
            }
            if let Some(cid) = dismiss {
                if dry_run {
                    let msg = format!("演练预览：将忽略候选记忆 {cid}");
                    if json {
                        print_json(&serde_json::json!({ "ok": true, "dry_run": true, "candidate_id": cid, "message": msg }));
                    } else {
                        println!("{msg}");
                    }
                    return;
                }
                match dismiss_memory_candidate(&cid) {
                    Ok(msg) => {
                        if json {
                            print_json(&serde_json::json!({ "ok": true, "candidate_id": cid, "message": msg }));
                        } else {
                            println!("{msg}");
                        }
                    }
                    Err(err) => emit_mem_err(err),
                }
                return;
            }
            if let Some(cid) = approve {
                let proj = resolve_target(&path);
                let suggested_line = if let Some(cached) = lookup_cached_candidate_line(&cid) {
                    cached
                } else {
                    let harvested = match harvest_session_memory_candidates(&proj, false) {
                        Ok(r) => r,
                        Err(err) => emit_mem_err(err),
                    };
                    let Some(cand) = harvested.candidates.iter().find(|c| c.id == cid) else {
                        emit_mem_err(cage_core::CageError::NotFound(format!(
                            "Candidate ID not found in pending harvest list: {cid}"
                        )));
                    };
                    cand.suggested_line.clone()
                };
                match approve_memory_candidate_with_options(
                    &proj,
                    &cid,
                    &target,
                    &suggested_line,
                    !no_sync,
                    dry_run,
                ) {
                    Ok(res) => {
                        if json {
                            print_json(&res);
                        } else {
                            println!("{}", res.message);
                            if let Some(ref uid) = res.undo_id {
                                println!("  undo: cage memory --undo {uid}");
                            }
                        }
                    }
                    Err(err) => emit_mem_err(err),
                }
                return;
            }
            if diff_impact {
                let target_proj = resolve_target(&path);
                match analyze_git_diff_impact_with_options(&target_proj, base.as_deref(), staged) {
                    Ok(report) => {
                        if json {
                            print_json(&report);
                        } else if markdown {
                            println!("{}", render_diff_impact_markdown(&report));
                        } else {
                            println!(
                                "Diff: {} | Risk: {} | Changed: {} | GodNodes: {} | Blast radius: {} (direct={} transitive={})",
                                report.base_ref,
                                report.overall_risk_level,
                                report.changed_files.len(),
                                report.god_nodes_touched,
                                report.total_blast_radius,
                                report.direct_dependents.len(),
                                report.transitive_dependents.len()
                            );
                            println!("Summary: {}", report.risk_summary);
                            for c in &report.changed_files {
                                println!(
                                    "  [{}] {}{} ({} direct deps)",
                                    c.git_status,
                                    c.path,
                                    if c.is_god_node { " [GOD]" } else { "" },
                                    c.direct_dependents_count
                                );
                            }
                            for h in &report.stale_doc_hints {
                                println!("  [doc-hint] {}: {}", h.doc_path, h.reason);
                            }
                        }
                        if let Some(thresh) = fail_on {
                            let rank = |lvl: &str| match lvl.to_ascii_lowercase().as_str() {
                                "critical" => 3,
                                "high" => 2,
                                "medium" => 1,
                                _ => 0,
                            };
                            if rank(&report.overall_risk_level) >= rank(&thresh) {
                                process::exit(2);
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
            if harvest {
                let target_proj = resolve_target(&path);
                match harvest_session_memory_candidates(&target_proj, ai) {
                    Ok(res) => {
                        if json {
                            print_json(&res);
                        } else {
                            println!(
                                "mode={} | sessions={} | candidates={} | {}ms",
                                res.mode,
                                res.sessions_scanned,
                                res.candidates.len(),
                                res.latency_ms
                            );
                            if let Some(ref fb) = res.fallback_reason {
                                println!("Note: {fb}");
                            }
                            for (i, c) in res.candidates.iter().enumerate() {
                                println!(
                                    "[{}] ({} · {} · {}) {}",
                                    i + 1,
                                    c.id,
                                    c.category,
                                    c.source_agent,
                                    c.suggested_line
                                );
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
            if undo_list {
                let target_proj = resolve_target(&path);
                let entries = load_undo_history_for_project(&target_proj);
                if json {
                    print_json(&entries);
                } else if entries.is_empty() {
                    println!("当前项目暂无记忆修改撤销记录。");
                } else {
                    for e in &entries {
                        println!(
                            "{} | {} | {} | undone={} | {} ({} files)",
                            e.id,
                            e.action_kind,
                            e.timestamp,
                            e.undone,
                            e.summary,
                            e.files.len()
                        );
                    }
                }
                return;
            }
            if let Some(uid) = undo {
                match undo_memory_edit_checked(&uid, force) {
                    Ok(res) => {
                        if json {
                            print_json(&res);
                        } else {
                            println!("{}", res.message);
                        }
                    }
                    Err(err) => emit_mem_err(err),
                }
                return;
            }
            if fix {
                let target = path.unwrap_or_else(|| {
                    cwd.as_ref()
                        .map(|d| d.display().to_string())
                        .unwrap_or_else(|| ".".into())
                });
                match inspect_project_memory_fresh(&target) {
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
                                    expected_old_line: f.raw_line.clone(),
                                    expected_file_sha256: f.file_sha256.clone(),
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
                            Err(err) => emit_mem_err(err),
                        }
                    }
                    Err(err) => emit_mem_err(err),
                }
                return;
            }
            match path {
                Some(p) => match if fresh {
                    inspect_project_memory_fresh(&p)
                } else {
                    inspect_project_memory(&p)
                } {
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
                            for f in detail.facts.iter().filter(|f| !f.dismissed).take(15) {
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
                    Err(err) => emit_mem_err(err),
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
            let ev_trimmed = event.trim();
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
            let res = if ev_trimmed.eq_ignore_ascii_case("PermissionRequest") {
                evaluate_permission_request_hook(&buf, true)
            } else {
                evaluate_hook_payload_with_event(&buf, Some(&event), true)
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
                    } => match export_session_transcript(
                        &session_id,
                        &fmt,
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
                    },
                    SessionCommands::Handoff {
                        session_ref,
                        target,
                        max_chars,
                        write,
                        json: sub_json,
                    } => {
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
                    println!(
                        "  [{:16}] {:12} {:18} ctx={:>3}% cost=${:.2} tool={} idle={}s",
                        s.state,
                        s.agent_name,
                        s.project_name,
                        s.context_pct,
                        s.session_cost_usd,
                        s.last_tool.as_deref().unwrap_or("-"),
                        s.idle_secs
                    );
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
                GateCommands::Uninstall { path, json } => {
                    let repo = resolve_repo(path);
                    match uninstall_pre_commit_git_hook(&repo) {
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
                            Ok(mut rep) => {
                                rep.worktree_path = redact_secrets_in_text(&rep.worktree_path);
                                rep.branch = redact_secrets_in_text(&rep.branch);
                                for f in &mut rep.files {
                                    f.path = redact_secrets_in_text(&f.path);
                                    f.patch = redact_secrets_in_text(&f.patch);
                                }
                                for finding in &mut rep.secret_scan.findings {
                                    finding.file = redact_secrets_in_text(&finding.file);
                                    finding.masked_preview =
                                        redact_secrets_in_text(&finding.masked_preview);
                                }
                                if let Some(ref mut impact) = rep.diff_impact {
                                    impact.project_path =
                                        redact_secrets_in_text(&impact.project_path);
                                    for cf in &mut impact.changed_files {
                                        cf.path = redact_secrets_in_text(&cf.path);
                                    }
                                    for n in &mut impact.direct_dependents {
                                        n.path = redact_secrets_in_text(&n.path);
                                    }
                                    for n in &mut impact.transitive_dependents {
                                        n.path = redact_secrets_in_text(&n.path);
                                    }
                                }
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
                        let eff_agent = match agent {
                            Some(ref a) => {
                                let trimmed = a.trim();
                                if trimmed.is_empty()
                                    || trimmed.chars().any(|c| matches!(c, '\0' | '\r' | '\n'))
                                {
                                    eprintln!("Error: invalid --agent command");
                                    process::exit(1);
                                }
                                Some(trimmed.to_string())
                            }
                            None => None,
                        };
                        let repo_dir = repo
                            .or_else(|| path.clone())
                            .or_else(|| cwd.clone())
                            .unwrap_or_else(|| PathBuf::from("."));
                        let eff_json = sub_json || json;

                        if dry_run {
                            match dry_run_worktree_create(
                                &repo_dir,
                                &branch,
                                base.as_deref(),
                                copy_env,
                                allocate_port,
                                link_deps,
                                eff_agent.as_deref(),
                                eff_terminal.as_deref(),
                            ) {
                                Ok(res) => {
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

                        let opts = WorktreeCreateOptions {
                            repo_path: repo_dir.display().to_string(),
                            branch,
                            base_ref: base,
                            copy_env,
                            allocate_port,
                            link_deps,
                        };
                        match create_agent_worktree(&opts) {
                            Ok(mut res) => {
                                if let Some(ref agent_cmd) = eff_agent {
                                    let launch_cmd = if let Some(prof_kind) = eff_profile {
                                        let cage_bin = std::env::current_exe()
                                            .ok()
                                            .map(|p| p.display().to_string())
                                            .unwrap_or_else(|| "cage".to_string());
                                        format!(
                                            "{} run --profile {} -- {}",
                                            shell_quote_cli_arg(&cage_bin),
                                            prof_kind.as_str(),
                                            agent_cmd
                                        )
                                    } else {
                                        agent_cmd.clone()
                                    };
                                    let term_id = eff_terminal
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
                                            eprintln!("Error launching terminal: {err}");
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

            let ws = cwd.unwrap_or_else(|| PathBuf::from("."));
            if dry_run || command.is_empty() {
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
        Commands::Report {
            days,
            format,
            out,
            json,
        } => match generate_weekly_report(days, &format, out.as_deref()) {
            Ok(res) => {
                if json {
                    print_json(&res);
                } else if let Some(ref p) = res.written_path {
                    println!("Saved {} report to {p} ({})", res.format, res.summary);
                } else {
                    println!("{}", res.content);
                }
            }
            Err(err) => {
                eprintln!("Error: {err}");
                process::exit(1);
            }
        },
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
        Commands::Completions { shell } => {
            let mut cmd = Cli::command();
            clap_complete::generate(shell, &mut cmd, "cage", &mut io::stdout());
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
                                    c.target,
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
                            if let Err(err) = std::fs::write(&safe_out, rendered.as_bytes()) {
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
        Commands::Tui => {
            if let Err(err) = tui::run_tui(cwd) {
                eprintln!("TUI error: {err}");
                process::exit(1);
            }
        }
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

fn validate_terminal_id(raw: &str) -> Result<String, String> {
    let norm = raw.trim().to_ascii_lowercase();
    match norm.as_str() {
        "auto" | "ghostty" | "iterm2" | "warp" | "wezterm" | "terminal" => Ok(norm),
        _ => Err(format!(
            "unsupported terminal '{raw}' (expected: auto | ghostty | iterm2 | warp | wezterm | terminal)"
        )),
    }
}

fn shell_quote_cli_arg(s: &str) -> String {
    if !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-' | '/'))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\"'\"'"))
    }
}

fn validate_branch_slug_cli(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 120 {
        return Err("branch name must be 1..=120 characters".into());
    }
    let valid_chars = trimmed.chars().enumerate().all(|(i, c)| {
        if i == 0 {
            c.is_ascii_alphanumeric()
        } else {
            c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/' | '-')
        }
    });
    if !valid_chars
        || trimmed.contains("..")
        || trimmed.contains("//")
        || trimmed.contains("@{")
        || trimmed.ends_with(".lock")
        || trimmed.ends_with('/')
        || trimmed.ends_with('.')
    {
        return Err(format!("invalid branch name: '{trimmed}'"));
    }
    Ok(trimmed.to_string())
}

fn validate_git_ref_cli(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("base ref cannot be empty".into());
    }
    if trimmed.starts_with('-')
        || trimmed.ends_with('/')
        || trimmed.ends_with('.')
        || trimmed.ends_with(".lock")
        || trimmed.contains("..")
        || trimmed.contains("//")
        || trimmed.contains("@{")
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(format!("invalid git ref: '{trimmed}'"));
    }
    Ok(trimmed.to_string())
}

#[allow(clippy::too_many_arguments)]
fn dry_run_worktree_create(
    repo_dir: &std::path::Path,
    branch: &str,
    base: Option<&str>,
    copy_env: bool,
    allocate_port: bool,
    link_deps: bool,
    agent: Option<&str>,
    terminal: Option<&str>,
) -> Result<WorktreeCreateResult, String> {
    let valid_branch = validate_branch_slug_cli(branch)?;
    if let Some(b) = base.map(str::trim).filter(|s| !s.is_empty()) {
        validate_git_ref_cli(b)?;
    }
    if !repo_dir.is_dir() {
        return Err(format!("repository directory not found: {}", repo_dir.display()));
    }
    let repo_canon = std::fs::canonicalize(repo_dir).map_err(|e| e.to_string())?;
    let is_git = std::process::Command::new("git")
        .current_dir(&repo_canon)
        .args(["rev-parse", "--is-inside-work-tree"])
        .output()
        .map(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "true")
        .unwrap_or(false);
    if !is_git {
        return Err(format!("not a git worktree: {}", repo_canon.display()));
    }

    let main_repo = std::process::Command::new("git")
        .current_dir(&repo_canon)
        .args(["worktree", "list", "--porcelain"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .find_map(|l| l.strip_prefix("worktree ").map(PathBuf::from))
        })
        .and_then(|p| std::fs::canonicalize(&p).ok())
        .unwrap_or_else(|| repo_canon.clone());

    let slug = valid_branch.replace('/', "-");
    let wt_path = main_repo.join(".worktrees").join(&slug);
    if let Ok(meta) = std::fs::symlink_metadata(&wt_path) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!(
                "target worktree path already exists and is not an empty directory: {}",
                wt_path.display()
            ));
        }
        let non_empty = std::fs::read_dir(&wt_path)
            .map(|mut rd| rd.next().is_some())
            .unwrap_or(true);
        if non_empty {
            return Err(format!(
                "target worktree directory is non-empty: {}",
                wt_path.display()
            ));
        }
    }

    let copied_env_files = if copy_env {
        [".env", ".env.local", ".envrc"]
            .into_iter()
            .filter(|f| main_repo.join(f).is_file())
            .map(|f| f.to_string())
            .collect()
    } else {
        Vec::new()
    };

    let linked_deps = if link_deps {
        ["node_modules", ".venv", "target"]
            .into_iter()
            .filter(|d| main_repo.join(d).is_dir())
            .map(|d| d.to_string())
            .collect()
    } else {
        Vec::new()
    };

    let allocated_port = if allocate_port {
        let used: std::collections::HashSet<u16> = scan_ports(false)
            .unwrap_or_default()
            .into_iter()
            .map(|p| p.port)
            .collect();
        (3001..=3999)
            .chain(8001..=8999)
            .find(|port| {
                !used.contains(port)
                    && std::net::TcpListener::bind(("127.0.0.1", *port)).is_ok()
            })
    } else {
        None
    };

    let repo_trust = audit_repo_trust(&main_repo.display().to_string()).map_err(|e| e.to_string())?;
    let launched_terminal = if agent.is_some() {
        let pref = terminal
            .map(|s| s.to_string())
            .unwrap_or_else(|| load_config().preferred_terminal);
        resolve_preferred_terminal(&pref)
            .map(|app| app.name)
            .or(Some(pref))
    } else {
        None
    };

    let wt_str = wt_path.display().to_string();
    Ok(WorktreeCreateResult {
        ok: true,
        repo_path: main_repo.display().to_string(),
        worktree_path: wt_str.clone(),
        branch: valid_branch.clone(),
        copied_env_files,
        linked_deps,
        allocated_port,
        repo_trust,
        launched_terminal,
        message: format!("[dry-run] Would create isolated worktree `{valid_branch}` at {wt_str}"),
    })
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

fn print_json<T: serde::Serialize>(val: &T) {
    match serde_json::to_string_pretty(val) {
        Ok(s) => println!("{s}"),
        Err(err) => {
            eprintln!("JSON serialization error: {err}");
            process::exit(1);
        }
    }
}

fn is_post_tool_hook_event(ev: &str) -> bool {
    let t = ev.trim();
    t.eq_ignore_ascii_case("PostToolUse")
        || t.eq_ignore_ascii_case("PostToolUseFailure")
        || t.eq_ignore_ascii_case("AfterTool")
        || t.eq_ignore_ascii_case("afterShellExecution")
        || t.eq_ignore_ascii_case("afterMCPExecution")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sessions_handoff_write_with_and_without_path() {
        let cli_no_path = Cli::try_parse_from([
            "cage",
            "sessions",
            "handoff",
            "claude:sess-1",
            "--target",
            "codex",
            "--write",
            "--json",
        ])
        .unwrap();
        match cli_no_path.command {
            Some(Commands::Sessions {
                action:
                    Some(SessionCommands::Handoff {
                        session_ref,
                        target,
                        write,
                        json,
                        ..
                    }),
                ..
            }) => {
                assert_eq!(session_ref, "claude:sess-1");
                assert_eq!(target, "codex");
                assert_eq!(write, Some(None));
                assert!(json);
            }
            _ => panic!("unexpected parse result for --write --json"),
        }

        let cli_with_path = Cli::try_parse_from([
            "cage",
            "sessions",
            "handoff",
            "claude:sess-1",
            "--write",
            "/tmp/handoff.md",
            "--json",
        ])
        .unwrap();
        match cli_with_path.command {
            Some(Commands::Sessions {
                action:
                    Some(SessionCommands::Handoff {
                        write,
                        json,
                        ..
                    }),
                ..
            }) => {
                assert_eq!(write, Some(Some(PathBuf::from("/tmp/handoff.md"))));
                assert!(json);
            }
            _ => panic!("unexpected parse result for --write <PATH> --json"),
        }
    }

    #[test]
    fn parses_wave4_run_worktrees_presets_clean_attention_and_gateway_register() {
        let run_cli = Cli::try_parse_from([
            "cage",
            "run",
            "--preset",
            "audit-pr",
            "--pass-env",
            "BUILD_TAG",
            "--dry-run",
            "--json",
        ])
        .unwrap();
        match run_cli.command {
            Some(Commands::Run {
                profile,
                preset,
                pass_env,
                dry_run,
                json,
                ..
            }) => {
                assert_eq!(profile, None);
                assert_eq!(preset.as_deref(), Some("audit-pr"));
                assert_eq!(pass_env, vec!["BUILD_TAG"]);
                assert!(dry_run && json);
            }
            _ => panic!("unexpected parse result for cage run"),
        }

        let disc_cli = Cli::try_parse_from([
            "cage",
            "worktrees",
            "discard",
            "/tmp/wt",
            "--file",
            "a.rs",
            "--file",
            "b.rs",
            "--dry-run",
            "--json",
        ])
        .unwrap();
        match disc_cli.command {
            Some(Commands::Worktrees {
                action:
                    Some(WorktreeCommands::Discard {
                        files,
                        dry_run,
                        json,
                        ..
                    }),
                ..
            }) => {
                assert_eq!(files, vec!["a.rs", "b.rs"]);
                assert!(dry_run && json);
            }
            _ => panic!("unexpected parse result for cage worktrees discard"),
        }

        let gw_reg = Cli::try_parse_from([
            "cage",
            "mcp",
            "gateway",
            "register",
            "claude",
            "--dry-run",
            "--json",
        ])
        .unwrap();
        match gw_reg.command {
            Some(Commands::Mcp {
                action:
                    McpCommands::Gateway {
                        action:
                            Some(GatewayCommands::Register {
                                agent,
                                dry_run,
                                json,
                                ..
                            }),
                        ..
                    },
            }) => {
                assert_eq!(agent, "claude");
                assert!(dry_run && json);
            }
            _ => panic!("unexpected parse result for cage mcp gateway register"),
        }

        let gw_status =
            Cli::try_parse_from(["cage", "mcp", "gateway", "--status", "--json"]).unwrap();
        match gw_status.command {
            Some(Commands::Mcp {
                action:
                    McpCommands::Gateway {
                        status,
                        json,
                        action: None,
                        ..
                    },
            }) => {
                assert!(status && json);
            }
            _ => panic!("unexpected parse result for cage mcp gateway --status"),
        }

        assert!(Cli::try_parse_from(["cage", "clean", "--dry-run", "--json"]).is_ok());
        assert!(Cli::try_parse_from([
            "cage",
            "presets",
            "add",
            "audit-pr",
            "--profile",
            "review",
            "--env-policy",
            "scrub",
            "--json",
        ])
        .is_ok());
        assert!(Cli::try_parse_from([
            "cage",
            "attention",
            "deny",
            "req123",
            "--reason",
            "no",
            "--json",
        ])
        .is_ok());

        // Wave 5 subcommand parse checks
        assert!(Cli::try_parse_from(["cage", "checkpoint", "list", "--json"]).is_ok());
        assert!(Cli::try_parse_from([
            "cage",
            "checkpoint",
            "restore",
            "cp-123",
            "--file",
            "src/lib.rs",
            "--dry-run",
            "--json"
        ])
        .is_ok());
        assert!(Cli::try_parse_from(["cage", "trace", "--hours", "12", "--json"]).is_ok());
        assert!(Cli::try_parse_from(["cage", "doctor", "--fix", "--json"]).is_ok());
        assert!(Cli::try_parse_from([
            "cage",
            "diet",
            "--write-claudeignore",
            "--dry-run",
            "--json"
        ])
        .is_ok());
        assert!(Cli::try_parse_from(["cage", "policy", "show", "--json"]).is_ok());
        assert!(Cli::try_parse_from(["cage", "policy", "trust", "--force", "--json"]).is_ok());
        assert!(Cli::try_parse_from(["cage", "run", "--checkpoint", "--dry-run", "--json"]).is_ok());

        // Wave 6 subcommand & flag parse checks
        assert!(Cli::try_parse_from(["cage", "completions", "zsh"]).is_ok());
        assert!(Cli::try_parse_from(["cage", "completions", "bash"]).is_ok());
        assert!(Cli::try_parse_from(["cage", "completions", "fish"]).is_ok());
        assert!(Cli::try_parse_from(["cage", "attention", "pending", "--json"]).is_ok());
        assert!(Cli::try_parse_from([
            "cage", "policy", "init", "--preset", "strict", "--force", "--trust", "--json"
        ])
        .is_ok());
        assert!(Cli::try_parse_from(["cage", "checkpoint", "create", "--dedup", "--json"]).is_ok());
        assert!(Cli::try_parse_from(["cage", "checkpoint", "diff", "cp-1", "--stat"]).is_ok());
        assert!(Cli::try_parse_from(["cage", "diet", "--agent", "claude", "--json"]).is_ok());

        // Wave 7 subcommand & flag parse checks
        assert!(Cli::try_parse_from([
            "cage", "mcp", "gateway", "migrate", "claude", "--dry-run", "--json"
        ])
        .is_ok());
        assert!(Cli::try_parse_from([
            "cage", "mcp", "gateway", "migrate", "claude", "--rollback", "--json"
        ])
        .is_ok());
        assert!(Cli::try_parse_from(["cage", "mcp", "diff", "fs", "--json"]).is_ok());
        assert!(Cli::try_parse_from([
            "cage", "policy", "check", "--cmd", "rm -rf /", "--write", ".env", "--mcp", "fs.write", "--json"
        ])
        .is_ok());
        assert!(Cli::try_parse_from(["cage", "trace", "reset", "--json"]).is_ok());
        assert!(Cli::try_parse_from([
            "cage",
            "ci",
            "check",
            "--staged",
            "--skip",
            "memory,impact",
            "--fail-on",
            "high",
            "--format",
            "sarif",
            "--out",
            "/tmp/cage-results.sarif"
        ])
        .is_ok());
        assert!(Cli::try_parse_from(["cage", "ci", "init", "--base", "main", "--dry-run", "--json"]).is_ok());
    }
}
