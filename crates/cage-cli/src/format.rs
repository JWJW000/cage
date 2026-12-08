use cage_core::checkpoint::CheckpointItem;
use cage_core::git_gate::{PreCommitGateReport, StagedSecretsReport};
use cage_core::guard::{AgentHookInfo, GuardDecision, GuardVerdict};
use cage_core::ports::PortEntry;
use cage_core::sessions::{LiveSessionsReport, SessionHandoffReport};
use cage_core::worktrees::{WorktreeDiffReport, WorktreeLandPreview, WorktreeRadarReport};
use cage_core::WorkbenchSnapshot;
use colored::Colorize;

pub fn fmt_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.1} GB", b / GB)
    } else if b >= MB {
        format!("{:.0} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

pub fn print_workbench_status(snap: &WorkbenchSnapshot) {
    println!(
        "\n{}  {}",
        "CAGE".bold().bright_cyan(),
        "Multi-Agent Parallel Workbench".dimmed()
    );
    println!(
        "  {} {} repos · {} worktrees · {} running · {} waiting · {} collisions · {} ports",
        "●".bright_green(),
        snap.worktrees.total_repos,
        snap.worktrees.total_worktrees,
        snap.live_sessions.working_count,
        snap.live_sessions.waiting_count,
        snap.worktrees.collision_count,
        snap.ports.len()
    );

    if !snap.worktrees.collisions.is_empty() {
        println!("\n{}", "⚡ Cross-Worktree File Collisions".bold().bright_red());
        for c in &snap.worktrees.collisions {
            println!("  {} {}  {}", "!".bright_red().bold(), c.file_path.bold(), c.detail.dimmed());
        }
    }

    println!("\n{}", "Workspaces".bold());
    if snap.worktrees.repos.is_empty() {
        println!("  {}", "No Git repositories detected. Run `cage repo pin <path>` or `cage dispatch`.".dimmed());
    } else {
        for repo in &snap.worktrees.repos {
            println!("  {} {}", repo.repo_name.bold().bright_white(), repo.main_worktree_path.dimmed());
            for wt in &repo.worktrees {
                let agent_badge = wt
                    .active_sessions
                    .first()
                    .map(|s| format!(" [{} · {}]", s.agent_name, s.state))
                    .unwrap_or_default();
                let port_badge = wt
                    .active_ports
                    .first()
                    .map(|p| format!(" :{}", p.port))
                    .unwrap_or_default();
                let col_badge = if wt.colliding_files.is_empty() {
                    String::new()
                } else {
                    format!(" ⚡{} conflict", wt.colliding_files.len())
                };
                let ahead = if wt.ahead_count > 0 {
                    format!(" ↑{}", wt.ahead_count)
                } else {
                    String::new()
                };
                println!(
                    "    {} {:<26} {} files{}{}{}{}",
                    if wt.is_main { "◆".cyan() } else { "├─".dimmed() },
                    wt.branch.bold(),
                    wt.dirty_count,
                    ahead.bright_green(),
                    agent_badge.bright_cyan(),
                    port_badge.bright_yellow(),
                    col_badge.bright_red()
                );
            }
        }
    }
    println!();
}

pub fn print_worktrees_report(rep: &WorktreeRadarReport) {
    println!(
        "\n{} · {} repos · {} worktrees · {} collisions",
        "Worktrees".bold().bright_cyan(),
        rep.total_repos,
        rep.total_worktrees,
        rep.collision_count
    );
    for repo in &rep.repos {
        println!("  {} ({})", repo.repo_name.bold(), repo.main_worktree_path.dimmed());
        for wt in &repo.worktrees {
            let role = if wt.is_main { "main" } else { "linked" };
            let col = if wt.colliding_files.is_empty() {
                String::new()
            } else {
                format!(" ⚡{}", wt.colliding_files.len())
            };
            println!(
                "    [{role:<6}] {:<24} ↑{} dirty:{} {} {}",
                wt.branch.bold(),
                wt.ahead_count,
                wt.dirty_count,
                col.bright_red(),
                wt.path.dimmed()
            );
        }
    }
    if !rep.collisions.is_empty() {
        println!("\n{}", "Collisions".bold().bright_red());
        for c in &rep.collisions {
            println!("  [{}] {} — {}", c.severity, c.file_path.bold(), c.detail);
        }
    }
    println!();
}

pub fn print_worktree_diff(rep: &WorktreeDiffReport) {
    println!(
        "\n{} {} ({}) · {} files · +{} -{}",
        "Diff".bold().bright_cyan(),
        rep.branch.bold(),
        rep.base_ref.dimmed(),
        rep.total_files,
        rep.total_additions.to_string().bright_green(),
        rep.total_deletions.to_string().bright_red()
    );
    for f in &rep.files {
        println!(
            "  [{}] {:<40} +{} -{}",
            f.status,
            f.path.bold(),
            f.additions,
            f.deletions
        );
    }
    if !rep.secret_scan.findings.is_empty() {
        println!(
            "  {} {} secret finding(s) detected",
            "!".bright_red().bold(),
            rep.secret_scan.findings.len()
        );
    }
    println!();
}

pub fn print_land_preview(p: &WorktreeLandPreview) {
    println!(
        "\n{} {} → {} ({})",
        "Land Preview".bold().bright_cyan(),
        p.source_branch.bold(),
        p.target_branch.bold(),
        p.strategy
    );
    println!(
        "  ahead: {} · behind: {} · dirty: {} · target clean: {}",
        p.commits_ahead, p.commits_behind, p.dirty_count, p.target_worktree_clean
    );
    if !p.conflicting_files.is_empty() {
        println!("  {} Conflicts: {}", "!".bright_red().bold(), p.conflicting_files.join(", "));
    }
    if !p.block_reasons.is_empty() {
        for r in &p.block_reasons {
            println!("  {} {}", "✗".bright_red(), r);
        }
    } else {
        println!("  {} Ready to land ({})", "✓".bright_green(), p.suggested_commit_message);
    }
    println!();
}

pub fn print_live_sessions(rep: &LiveSessionsReport) {
    println!(
        "\n{} · {} working · {} waiting · {} stalled · {} total",
        "Sessions".bold().bright_cyan(),
        rep.working_count,
        rep.waiting_count,
        rep.stalled_count,
        rep.total_count
    );
    for s in &rep.sessions {
        println!(
            "  [{:<16}] {:<12} {:<20} {} {}",
            s.state,
            s.agent_name.bold(),
            s.project_name,
            s.git_branch.as_deref().unwrap_or("-").dimmed(),
            s.id.dimmed()
        );
    }
    println!();
}

pub fn print_handoff(rep: &SessionHandoffReport) {
    println!(
        "\n{} {} → {} ({})",
        "Handoff".bold().bright_cyan(),
        rep.source_agent,
        rep.target_agent.bold(),
        rep.project_name
    );
    if let Some(ref p) = rep.written_path {
        println!("  written: {p}");
    }
    println!("\n{}\n", rep.prompt_markdown);
}

pub fn print_checkpoints(repo_path: &str, checkpoints: &[CheckpointItem]) {
    println!(
        "\n{} · {} ({})",
        "Checkpoints".bold().bright_cyan(),
        checkpoints.len(),
        repo_path.dimmed()
    );
    for c in checkpoints {
        println!(
            "  {}  {:<24} {:<8} {} files  {}",
            c.id.bold(),
            c.label,
            c.agent,
            c.changed_files,
            c.created_at.format("%Y-%m-%d %H:%M:%S").to_string().dimmed()
        );
    }
    println!();
}

pub fn print_ports(ports: &[PortEntry]) {
    println!("\n{} · {} listening", "Ports".bold().bright_cyan(), ports.len());
    for p in ports {
        println!(
            "  :{:<6} {:<16} PID {:<7} {:>8}  {}",
            p.port.to_string().bold().bright_yellow(),
            p.framework,
            p.pid,
            fmt_bytes(p.memory_bytes),
            p.cwd.as_deref().unwrap_or("-").dimmed()
        );
    }
    println!();
}

pub fn print_guard_status(hooks: &[AgentHookInfo]) {
    println!("\n{}", "Guard & Attention Hooks".bold().bright_cyan());
    for h in hooks {
        let state = if h.installed {
            "installed".bright_green()
        } else {
            "off".dimmed()
        };
        println!("  {:<14} {:<10} {}", h.agent_name.bold(), state, h.config_path.dimmed());
    }
    println!();
}

pub fn print_guard_verdict(v: &GuardVerdict) {
    let label = match v.decision {
        GuardDecision::Allow => "ALLOW".bright_green().bold(),
        GuardDecision::Warn => "WARN".bright_yellow().bold(),
        GuardDecision::Block => "BLOCK".bright_red().bold(),
    };
    println!(
        "{label} {} {}",
        v.rule_id.as_deref().unwrap_or("-"),
        v.reason
    );
}

pub fn print_gate_report(rep: &PreCommitGateReport) {
    if rep.passed {
        println!("{} Pre-commit gate passed ({}ms)", "✓".bright_green().bold(), rep.latency_ms);
    } else {
        println!("{} Pre-commit gate blocked ({}ms)", "✗".bright_red().bold(), rep.latency_ms);
        for r in &rep.blocked_reasons {
            println!("  - {r}");
        }
        for f in &rep.secret_findings {
            println!("  - {}:{} [{}] {}", f.file, f.line, f.rule_id, f.label);
        }
    }
}

pub fn print_secrets_report(rep: &StagedSecretsReport) {
    if rep.findings.is_empty() {
        println!("{} No secrets found ({} files scanned)", "✓".bright_green(), rep.scanned_files);
    } else {
        println!("{} {} secret finding(s):", "✗".bright_red(), rep.findings.len());
        for f in &rep.findings {
            println!("  - {}:{} [{}] {} ({})", f.file, f.line, f.rule_id, f.label, f.masked_preview);
        }
    }
}
