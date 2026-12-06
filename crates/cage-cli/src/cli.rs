use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "cage",
    version,
    about = "Runtime guardian & dev control plane for the vibe-coding era",
    long_about = "Zero-telemetry Rust runtime guardian: manage dev ports, track offline AI token spend, audit MCP & telemetry exposure, and block destructive agent commands."
)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) command: Option<Commands>,
}

#[derive(Subcommand)]
pub(crate) enum Commands {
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
pub(crate) enum CiCommands {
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
pub(crate) enum TraceCommands {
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
pub(crate) enum CheckpointCommands {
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
pub(crate) enum PolicyCommands {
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
pub(crate) enum PresetCommands {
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
pub(crate) enum AttentionCommands {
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
pub(crate) enum OrphansCommands {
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
pub(crate) enum CostCommands {
    /// Manage custom model pricing overrides
    Pricing {
        #[command(subcommand)]
        action: PricingCommands,
    },
}

#[derive(Subcommand)]
pub(crate) enum PricingCommands {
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
pub(crate) enum McpCommands {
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
pub(crate) enum GatewayCommands {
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
pub(crate) enum GateCommands {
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
        /// Preview hook removal without modifying files
        #[arg(long)]
        dry_run: bool,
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
pub(crate) enum WorktreeCommands {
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
pub(crate) enum SessionCommands {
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
pub(crate) enum AgentCommands {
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
pub(crate) enum SkillCommands {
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
pub(crate) enum LlmCommands {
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
        /// Preview providers that would be imported without modifying config
        #[arg(long)]
        dry_run: bool,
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
pub(crate) enum GuardCommands {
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
