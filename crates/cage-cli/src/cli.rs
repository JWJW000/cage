use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "cage",
    version,
    about = "Multi-Agent Parallel Workbench — isolated Git worktrees, collision radar, cross-Agent handoff & atomic landing",
    long_about = "Local, zero-telemetry Rust workbench for parallel AI coding agents: dispatch isolated worktrees, detect cross-worktree file collisions, hand off context across Claude/Codex/Gemini/OpenCode, snapshot/rollback instantly, and squash-land cleanly to main."
)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) command: Option<Commands>,
}

#[derive(Subcommand)]
pub(crate) enum Commands {
    /// Executive overview of parallel worktrees, active coding agents, collisions, and dev ports
    Status {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// One-command parallel task launcher: create isolated worktree + .env + port + checkpoint + launch Agent
    Dispatch {
        /// Task description or short goal (auto-slugifies branch name if --branch omitted)
        task: String,
        /// Target Git repository path (defaults to current directory)
        #[arg(long)]
        repo: Option<PathBuf>,
        /// Explicit branch name (e.g. feat/oauth-pkce)
        #[arg(long)]
        branch: Option<String>,
        /// Base Git ref to branch from
        #[arg(long)]
        base: Option<String>,
        /// Coding agent to launch: claude | codex | gemini | opencode | cursor | none
        #[arg(long, default_value = "claude")]
        agent: String,
        /// Optional explicit initial prompt (defaults to task text)
        #[arg(long)]
        prompt: Option<String>,
        /// Optional macOS Seatbelt sandbox profile: off | workspace | strict | offline | review
        #[arg(long)]
        sandbox: Option<String>,
        /// Skip copying .env / .env.local from main repo
        #[arg(long)]
        no_env: bool,
        /// Allocate a conflict-free local dev port in .env.local
        #[arg(long)]
        port: bool,
        /// Symlink heavy dependency directories (node_modules, .venv) from main repo
        #[arg(long)]
        link_deps: bool,
        /// Skip creating initial shadow checkpoint
        #[arg(long)]
        no_checkpoint: bool,
        /// Preferred macOS terminal ID (auto | ghostty | iterm2 | warp | wezterm | terminal)
        #[arg(long)]
        terminal: Option<String>,
        /// Create worktree & task brief without opening a terminal window
        #[arg(long)]
        no_launch: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Manage parallel Git worktrees: list, create, diff, compare collisions, commit, land, discard, prune
    #[command(alias = "worktrees")]
    Wt {
        /// Also measure heavy dependency cache bloat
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
    /// Manage pinned Git repositories shown in the Workbench sidebar
    Repo {
        #[command(subcommand)]
        action: RepoCommands,
    },
    /// Live parallel coding-agent sessions: list, search, replay, export, cross-Agent handoff & resume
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
    /// Shadow Git checkpoints (refs/cage/checkpoints/*) with instant safe rollback
    Checkpoint {
        #[command(subcommand)]
        action: CheckpointCommands,
    },
    /// Run any coding agent or command inside macOS native Seatbelt kernel sandbox
    Run {
        /// Sandbox profile: workspace | strict | offline | review (default: workspace)
        #[arg(long)]
        profile: Option<String>,
        /// Environment scrubbing policy: scrub | inherit
        #[arg(long, value_name = "POLICY")]
        env_policy: Option<String>,
        /// Allow a specific environment variable through env scrubbing (repeatable)
        #[arg(long = "pass-env", value_name = "VAR", action = clap::ArgAction::Append)]
        pass_env: Vec<String>,
        /// Extra directory allowed for file writes (repeatable)
        #[arg(long = "allow-write", value_name = "DIR", action = clap::ArgAction::Append)]
        allow_write: Vec<PathBuf>,
        /// Capture a shadow Git checkpoint before launching
        #[arg(long)]
        checkpoint: bool,
        /// Print generated Seatbelt SBPL profile instead of executing
        #[arg(long)]
        dry_run: bool,
        /// Output JSON preview (used with --dry-run)
        #[arg(long)]
        json: bool,
        /// Command and arguments to execute inside sandbox (pass after `--`)
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// List listening local dev ports or safely free a port
    Ports {
        /// Include non-dev listening ports
        #[arg(long)]
        all: bool,
        /// Terminate process(es) listening on the specified TCP port
        #[arg(long)]
        kill: Option<u16>,
        /// Preview termination without sending signals
        #[arg(long)]
        dry_run: bool,
        /// Escalate to SIGKILL or override protected-daemon check
        #[arg(long)]
        force: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Deterministic safety net & coding-agent hook manager (Claude/Codex/Cursor/Gemini/OpenCode)
    Guard {
        #[command(subcommand)]
        action: GuardCommands,
    },
    /// Fast stdin hook receiver for agent PreToolUse / PermissionRequest / Notification / Stop events
    Hook {
        /// Hook event name hint
        event: String,
    },
    /// Inspect, acknowledge, or approve/deny live agent attention & approval requests
    Attention {
        #[command(subcommand)]
        action: AttentionCommands,
    },
    /// Fast staged/diff secret leak pre-commit gate
    Gate {
        #[command(subcommand)]
        action: GateCommands,
    },
    /// Check for Cage updates on GitHub Releases or install latest verified release
    Update {
        /// Download, SHA256-verify, and install latest release
        #[arg(long)]
        install: bool,
        /// Preview update plan without downloading
        #[arg(long)]
        dry_run: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Generate shell completion script for zsh, bash, or fish
    Completions {
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
    /// Launch interactive 3-tab Workbench terminal dashboard
    Tui,
}

#[derive(Subcommand)]
pub(crate) enum RepoCommands {
    /// Pin a local Git repository to the Workbench sidebar
    Pin {
        path: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Remove a pinned repository from the Workbench sidebar
    Unpin {
        path: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// List pinned repositories
    List {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum WorktreeCommands {
    /// Create an isolated linked worktree for a branch
    New {
        branch: String,
        #[arg(long)]
        repo: Option<PathBuf>,
        #[arg(long)]
        base: Option<String>,
        #[arg(long)]
        copy_env: bool,
        #[arg(long)]
        port: bool,
        #[arg(long)]
        link_deps: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
    /// Inspect structured per-file diff & secret scan in a worktree
    Diff {
        path: Option<PathBuf>,
        #[arg(long)]
        base: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Compare the exact same colliding file across two parallel worktrees
    Compare {
        worktree_a: PathBuf,
        worktree_b: PathBuf,
        file: String,
        #[arg(long)]
        json: bool,
    },
    /// Secret-gated commit inside a worktree
    Commit {
        path: Option<PathBuf>,
        #[arg(short = 'm', long)]
        message: String,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        bypass_gate: bool,
        #[arg(long)]
        json: bool,
    },
    /// Squash/merge a linked worktree branch back into target base branch with conflict preflight & auto checkpoint
    Land {
        path: Option<PathBuf>,
        /// Target branch (defaults to repo default branch, e.g. main)
        #[arg(long)]
        target: Option<String>,
        /// Merge strategy: squash | merge | ff-only (default: squash)
        #[arg(long, default_value = "squash")]
        strategy: String,
        /// Commit message for squash or merge commit
        #[arg(short = 'm', long)]
        message: Option<String>,
        /// Auto-commit uncommitted dirty changes inside worktree before landing
        #[arg(long)]
        auto_commit: bool,
        /// Remove the linked worktree after successful landing
        #[arg(long)]
        cleanup: bool,
        /// Delete the merged feature branch (requires --cleanup)
        #[arg(long)]
        delete_branch: bool,
        /// Preview conflict & secret preflight without mutating Git state
        #[arg(long)]
        dry_run: bool,
        /// Bypass secret gate check
        #[arg(long)]
        bypass_gate: bool,
        #[arg(long)]
        json: bool,
    },
    /// Safely sync a linked worktree with latest commits from base branch (pre-checks conflicts & auto-checkpoints)
    Sync {
        path: Option<PathBuf>,
        /// Base branch to sync from (defaults to repo default branch, e.g. main)
        #[arg(long)]
        base: Option<String>,
        /// Sync mode: merge | rebase (default: merge)
        #[arg(long, default_value = "merge")]
        mode: String,
        #[arg(long)]
        json: bool,
    },
    /// Safely discard uncommitted changes in a worktree (creates automatic safety checkpoint first)
    Discard {
        path: Option<PathBuf>,
        #[arg(long = "file", value_name = "PATH", action = clap::ArgAction::Append)]
        files: Vec<String>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
    /// Safely remove a linked worktree
    Prune {
        path: PathBuf,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum SessionCommands {
    /// Search local coding-agent transcripts
    Search {
        query: String,
        #[arg(long, default_value_t = 30)]
        days: u32,
        #[arg(long)]
        agent: Option<String>,
        #[arg(long)]
        project: Option<String>,
        #[arg(long, default_value_t = 25)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Replay a coding-agent session with secrets redacted
    Replay {
        session: String,
        #[arg(long)]
        raw: bool,
        #[arg(long, default_value_t = 120)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Export a redacted session transcript to Markdown or HTML
    Export {
        session: String,
        #[arg(long, default_value = "md")]
        format: String,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Cross-Agent handoff: generate redacted context brief & optionally launch target Agent in terminal
    Handoff {
        /// Session ID (or worktree path when --worktree is passed)
        target: String,
        /// Target coding agent: claude | codex | gemini | opencode
        #[arg(long, default_value = "codex")]
        to: String,
        /// Treat target as a worktree directory path and write git-excluded .cage-handoff.md
        #[arg(long)]
        worktree: bool,
        /// Optional note appended to handoff brief
        #[arg(long)]
        note: Option<String>,
        /// Optional Seatbelt sandbox profile when launching target Agent
        #[arg(long)]
        sandbox: Option<String>,
        /// Launch target Agent immediately inside terminal (requires --worktree)
        #[arg(long)]
        launch: bool,
        /// Write handoff Markdown to a custom path
        #[arg(long)]
        write: Option<Option<PathBuf>>,
        #[arg(long, default_value_t = 10000)]
        max_chars: usize,
        #[arg(long)]
        json: bool,
    },
    /// Print or launch native CLI resume command for a session
    Resume {
        session: String,
        #[arg(long)]
        launch: bool,
        #[arg(long)]
        terminal: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum CheckpointCommands {
    Create {
        path: Option<PathBuf>,
        #[arg(long)]
        label: Option<String>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
    List {
        path: Option<PathBuf>,
        #[arg(long, default_value_t = 30)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    Diff {
        id: String,
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    Restore {
        id: String,
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long = "file", value_name = "PATH", action = clap::ArgAction::Append)]
        files: Vec<String>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
    Prune {
        path: Option<PathBuf>,
        #[arg(long, default_value_t = 20)]
        keep: usize,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum GuardCommands {
    Status {
        #[arg(long)]
        json: bool,
    },
    Install {
        #[arg(long, default_value = "claude")]
        agent: String,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
    Uninstall {
        #[arg(long, default_value = "claude")]
        agent: String,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
    Check {
        command: String,
        #[arg(long)]
        json: bool,
    },
    Hook {
        #[arg(long)]
        event: Option<String>,
    },
    Events {
        #[arg(long, default_value_t = 30)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum AttentionCommands {
    List {
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    Ack {
        id: String,
        #[arg(long)]
        json: bool,
    },
    Clear {
        #[arg(long)]
        acked_only: bool,
        #[arg(long)]
        json: bool,
    },
    Approve {
        request_id: String,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        json: bool,
    },
    Deny {
        request_id: String,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum GateCommands {
    /// Run fast staged secret/PEM/forbidden-file pre-commit check
    PreCommit {
        path: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Scan staged or base-ref Git diff for leaked secrets
    Secrets {
        path: Option<PathBuf>,
        #[arg(long)]
        base: Option<String>,
        #[arg(long)]
        fail: bool,
        #[arg(long)]
        json: bool,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn parses_workbench_dispatch_wt_land_and_handoff() {
        let cli = Cli::try_parse_from([
            "cage",
            "dispatch",
            "Refactor OAuth PKCE",
            "--agent",
            "codex",
            "--sandbox",
            "workspace",
            "--port",
            "--no-launch",
            "--json",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Some(Commands::Dispatch {
                ref agent,
                port: true,
                no_launch: true,
                json: true,
                ..
            }) if agent == "codex"
        ));

        let land = Cli::try_parse_from([
            "cage",
            "wt",
            "land",
            "/tmp/wt1",
            "--strategy",
            "squash",
            "--auto-commit",
            "--cleanup",
            "--delete-branch",
            "--json",
        ])
        .unwrap();
        assert!(matches!(
            land.command,
            Some(Commands::Wt {
                action: Some(WorktreeCommands::Land {
                    auto_commit: true,
                    cleanup: true,
                    delete_branch: true,
                    json: true,
                    ..
                }),
                ..
            })
        ));
    }
}
