use cage_core::attention::{AttentionEvent, AttentionKind};
use cage_core::audit::{AuditReport, Severity};
use cage_core::cleaner::{CleanResult, CleanerReport};
use cage_core::config::{LaunchPreset, ModelPricingOverride};
use cage_core::cost::CostReport;
use cage_core::guard::{
    redact_secrets_in_text, GuardDecision, GuardVerdict, HookInstallResult, HookStatus,
};
use cage_core::mcp::{CageMcpStatusOverview, ManagedMcpServer, McpActionResult, McpSyncResult};
use cage_core::mcp_security::{McpPinRecord, McpPinStatus, McpProbeResult, McpSecurityReport};
use cage_core::orphans::{OrphanCleanupResult, OrphanProcess};
use cage_core::ports::{KillResult, PortEntry};
use cage_core::quota::SubscriptionQuota;
use cage_core::sandbox::SandboxProfilePreview;
use cage_core::sessions::{ResumePlan, SessionHandoffReport};
use cage_core::system::TerminalLaunchResult;
use cage_core::worktrees::{
    WorktreeCommitResult, WorktreeCreateResult, WorktreeDiffReport, WorktreeDiscardResult,
};
use cage_core::StatusSnapshot;
use colored::*;

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.1} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

pub fn format_tokens(tokens: u64) -> String {
    if tokens >= 1_000_000 {
        format!("{:.2}M", tokens as f64 / 1_000_000.0)
    } else if tokens >= 1_000 {
        format!("{:.1}K", tokens as f64 / 1_000.0)
    } else {
        tokens.to_string()
    }
}

pub fn format_usd(amount: f64) -> String {
    if amount >= 0.01 || amount == 0.0 {
        format!("${amount:.2}")
    } else {
        format!("${amount:.4}")
    }
}

fn bar(ratio: f64, width: usize) -> String {
    let filled = ((ratio.clamp(0.0, 1.0)) * width as f64).round() as usize;
    let empty = width.saturating_sub(filled);
    format!("{}{}", "█".repeat(filled), "░".repeat(empty))
}

fn char_display_width(ch: char) -> usize {
    let mut buf = [0u8; 4];
    ratatui::text::Span::raw(&*ch.encode_utf8(&mut buf)).width()
}

fn str_display_width(s: &str) -> usize {
    s.chars().map(char_display_width).sum()
}

fn truncate(s: &str, max_width: usize) -> String {
    if max_width == 0 {
        return String::new();
    }
    if str_display_width(s) <= max_width {
        return s.to_string();
    }
    let limit = max_width.saturating_sub(1);
    let mut out = String::new();
    let mut used = 0usize;
    for ch in s.chars() {
        let cw = char_display_width(ch);
        if used + cw > limit {
            break;
        }
        out.push(ch);
        used += cw;
    }
    out.push('…');
    out
}

fn pad_right_width(s: &str, width: usize) -> String {
    let truncated = truncate(s, width);
    let pad = width.saturating_sub(str_display_width(&truncated));
    if pad == 0 {
        truncated
    } else {
        format!("{truncated}{}", " ".repeat(pad))
    }
}

pub fn print_status(snap: &StatusSnapshot) {
    println!(
        "\n{}  {}",
        " CAGE ".on_bright_cyan().black().bold(),
        "Runtime Guardian & Dev Control Plane".bold()
    );
    println!("{}", "─".repeat(72).dimmed());

    let grade_colored = match snap.audit.grade.as_str() {
        "A" => snap.audit.grade.green().bold(),
        "B" => snap.audit.grade.cyan().bold(),
        "C" => snap.audit.grade.yellow().bold(),
        _ => snap.audit.grade.red().bold(),
    };

    let armed_agents: Vec<&str> = snap
        .agent_hooks
        .iter()
        .filter(|h| h.installed)
        .map(|h| h.agent_name.as_str())
        .collect();
    let guard_badge = if !armed_agents.is_empty() {
        format!("ARMED ({})", armed_agents.join(" · "))
            .green()
            .bold()
    } else if snap.guard_installed {
        "ARMED (Claude Code)".green().bold()
    } else {
        "NOT INSTALLED (run `cage guard install`)".yellow()
    };

    println!(
        "  {:<18} {} dev port(s) listening ({} total) · RAM {}",
        "Dev Runtime:".dimmed(),
        snap.dev_port_count.to_string().bright_white().bold(),
        snap.ports.len(),
        format_bytes(snap.total_dev_memory_bytes).cyan()
    );
    println!(
        "  {:<18} {} active AI/MCP proc(s) · {} configured MCP server(s)",
        "AI Footprint:".dimmed(),
        snap.audit.ai_processes.len().to_string().bright_white().bold(),
        snap.audit.mcp_servers.len().to_string().bright_white().bold()
    );
    println!(
        "  {:<18} 7d {} ({} turns)  ·  30d {} (saved {} via cache)",
        "AI Token Spend:".dimmed(),
        format_usd(snap.cost_7d.total.cost_usd).bright_yellow().bold(),
        snap.cost_7d.total.turns,
        format_usd(snap.cost_30d.total.cost_usd).yellow(),
        format_usd(snap.cost_30d.total.cache_savings_usd).green()
    );
    println!(
        "  {:<18} Grade {} ({}/100) · {} finding(s)",
        "Security Audit:".dimmed(),
        grade_colored,
        snap.audit.score,
        snap.audit.findings.len()
    );
    println!("  {:<18} {}", "Active Guard:".dimmed(), guard_badge);

    if snap.audit.docker.available {
        println!(
            "  {:<18} {} running · {} stopped container(s)",
            "Docker:".dimmed(),
            snap.audit.docker.running_containers,
            snap.audit.docker.stopped_containers
        );
    }

    let trace_rep = cage_core::trace::summarize_tool_traces(1, 20);
    let trace_summary = if !trace_rep.loop_alerts.is_empty() {
        format!(
            "{} call(s)/1h · {} LOOP ALERT(S)",
            trace_rep.total_calls,
            trace_rep.loop_alerts.len()
        )
        .red()
        .bold()
    } else {
        format!("{} call(s)/1h · no loop alerts", trace_rep.total_calls).green()
    };
    println!("  {:<18} {}", "Tool Trace:".dimmed(), trace_summary);

    if let Ok(cwd) = std::env::current_dir() {
        let cwd_str = cwd.display().to_string();
        if let Some(pol_root) = cage_core::policy::find_repo_policy_root(&cwd) {
            if let Ok(pol) = cage_core::policy::inspect_repo_policy(&pol_root.display().to_string())
            {
                let pol_badge = match pol.trust_state.as_str() {
                    "trusted" => format!(
                        "trusted · {} tightening(s)",
                        pol.applied_tightenings.len()
                    )
                    .green(),
                    "tampered" => "TAMPERED (relaxations stripped)".red().bold(),
                    _ => format!(
                        "untrusted · {} tightening(s) · {} stripped",
                        pol.applied_tightenings.len(),
                        pol.ignored_relaxations.len()
                    )
                    .yellow(),
                };
                println!("  {:<18} {}", "Repo Policy:".dimmed(), pol_badge);
            }
        }
        if let Ok(ckpts) = cage_core::checkpoint::list_checkpoints(&cwd_str) {
            if let Some(latest) = ckpts.first() {
                println!(
                    "  {:<18} {} ({} total · {})",
                    "Checkpoints:".dimmed(),
                    latest.id.cyan(),
                    ckpts.len(),
                    truncate(&latest.label, 32).dimmed()
                );
            }
        }
    }

    let dev_ports: Vec<&PortEntry> = snap.ports.iter().filter(|p| p.is_dev).take(5).collect();
    if !dev_ports.is_empty() {
        println!("\n  {}", "Active Dev Ports (top 5)".bold().underline());
        for p in dev_ports {
            let repo = p
                .git_repo
                .as_deref()
                .or(p.cwd.as_deref())
                .unwrap_or("-");
            println!(
                "    :{:<5} {:<15} {:>8}  PID {:<6} {}",
                p.port.to_string().bright_cyan().bold(),
                truncate(&p.framework, 15),
                format_bytes(p.memory_bytes).dimmed(),
                p.pid,
                truncate(repo, 30).dimmed()
            );
        }
    }

    if !snap.audit.findings.is_empty() {
        println!("\n  {}", "Top Audit Findings".bold().underline());
        for f in snap.audit.findings.iter().take(4) {
            println!("    {} {}", severity_badge(f.severity), f.title);
        }
    }

    println!(
        "\n  {}  {}  |  {}  |  {}  |  {}\n",
        "Next:".dimmed(),
        "cage ports".cyan(),
        "cage cost".cyan(),
        "cage audit".cyan(),
        "cage tui".cyan()
    );
}

pub fn print_ports(entries: &[PortEntry], show_all: bool) {
    let label = if show_all {
        "All Listening TCP Ports"
    } else {
        "Listening Developer Ports (use --all for system/proxy ports)"
    };
    println!("\n{} {}", "⚡".bright_cyan(), label.bold());
    println!("{}", "─".repeat(92).dimmed());

    if entries.is_empty() {
        println!("  {}", "No matching listening ports found.".dimmed());
        println!();
        return;
    }

    println!(
        "  {:<7} {:<7} {:<16} {:<14} {:>9}  {}",
        "PORT".bold(),
        "PID".bold(),
        "FRAMEWORK".bold(),
        "PROCESS".bold(),
        "RAM".bold(),
        "REPO / WORKDIR".bold()
    );

    for p in entries {
        let loc = p
            .git_repo
            .as_deref()
            .map(|r| format!("git:{r}"))
            .or_else(|| p.cwd.clone())
            .unwrap_or_else(|| "-".to_string());

        let fw_colored = if p.is_dev {
            truncate(&p.framework, 16).green()
        } else {
            truncate(&p.framework, 16).dimmed()
        };

        println!(
            "  :{:<6} {:<7} {:<16} {:<14} {:>9}  {}",
            p.port.to_string().bright_cyan().bold(),
            p.pid,
            fw_colored,
            truncate(&p.process_name, 14),
            format_bytes(p.memory_bytes),
            truncate(&loc, 36).dimmed()
        );
    }

    println!(
        "\n  {} Run `cage ports --kill <PORT> --dry-run` to preview freeing a port.\n",
        "Tip:".dimmed()
    );
}

pub fn print_kill_result(res: &KillResult) {
    if res.dry_run {
        println!("\n{} {}", "[DRY-RUN]".yellow().bold(), res.message);
    } else {
        println!("\n{} {}", "[OK]".green().bold(), res.message);
    }
    for t in &res.targets {
        println!(
            "  -> :{:<5} PID {:<6} {} ({}) RAM {}",
            t.port,
            t.pid,
            t.process_name.bold(),
            t.framework,
            format_bytes(t.memory_bytes)
        );
    }
    println!();
}

pub fn print_cost(report: &CostReport, by_project: bool) {
    let window = match report.days_window {
        Some(d) => format!("Last {d} Days"),
        None => "All Time".to_string(),
    };
    println!(
        "\n{} {} ({} log files scanned, 100% offline)",
        "💰".bright_yellow(),
        format!("AI Coding Token & Cost Report — {window}").bold(),
        report.files_scanned
    );
    println!("{}", "─".repeat(86).dimmed());

    println!(
        "  {:<18} {}   ({} turns · {} total tokens)",
        "Estimated Spend:".dimmed(),
        format_usd(report.total.cost_usd).bright_yellow().bold(),
        report.total.turns,
        format_tokens(report.total.total_tokens()).bright_white()
    );
    println!(
        "  {:<18} In {} · Cache-W {} · Cache-R {} · Out {}",
        "Token Split:".dimmed(),
        format_tokens(report.total.input_tokens),
        format_tokens(report.total.cache_write_tokens),
        format_tokens(report.total.cache_read_tokens).cyan(),
        format_tokens(report.total.output_tokens).magenta()
    );
    println!(
        "  {:<18} {} saved via prompt caching",
        "Cache Savings:".dimmed(),
        format_usd(report.total.cache_savings_usd).green().bold()
    );

    if !report.by_source.is_empty() {
        println!("\n  {}", "Breakdown by Agent".bold().underline());
        println!(
            "  {:<20} {:>8} {:>8} {:>10} {:>10} {:>11}",
            "AGENT".bold(),
            "SESSIONS".bold(),
            "TURNS".bold(),
            "CACHE-R".bold(),
            "OUT".bold(),
            "COST".bold()
        );
        for s in &report.by_source {
            println!(
                "  {:<20} {:>8} {:>8} {:>10} {:>10} {:>11}",
                truncate(&s.source, 20),
                s.sessions,
                s.usage.turns,
                format_tokens(s.usage.cache_read_tokens).cyan(),
                format_tokens(s.usage.output_tokens).magenta(),
                format_usd(s.usage.cost_usd).yellow()
            );
        }
    }

    if !report.by_model.is_empty() {
        println!("\n  {}", "Breakdown by Model".bold().underline());
        println!(
            "  {:<13} {:<26} {:>7} {:>10} {:>10} {:>11}",
            "SOURCE".bold(),
            "MODEL".bold(),
            "TURNS".bold(),
            "TOKENS".bold(),
            "CACHE-R".bold(),
            "EST. USD".bold()
        );
        for row in &report.by_model {
            let model_name = if row.estimated_pricing {
                format!("{}*", row.model)
            } else {
                row.model.clone()
            };
            println!(
                "  {:<13} {:<26} {:>7} {:>10} {:>10} {:>11}",
                truncate(&row.source, 13).dimmed(),
                truncate(&model_name, 26),
                row.usage.turns,
                format_tokens(row.usage.total_tokens()),
                format_tokens(row.usage.cache_read_tokens).cyan(),
                format_usd(row.usage.cost_usd).yellow()
            );
        }
    }

    if by_project && !report.by_project.is_empty() {
        println!("\n  {}", "Breakdown by Project".bold().underline());
        let max_cost = report
            .by_project
            .iter()
            .map(|p| p.usage.cost_usd)
            .fold(0.0f64, f64::max)
            .max(0.0001);
        for row in report.by_project.iter().take(12) {
            let b = bar(row.usage.cost_usd / max_cost, 16);
            println!(
                "  {} {} {:>10}  ({} turns)",
                pad_right_width(&row.project, 24),
                b.cyan(),
                format_usd(row.usage.cost_usd).yellow(),
                row.usage.turns
            );
        }
    }

    if !report.by_day.is_empty() {
        println!("\n  {}", "Recent Daily Spend".bold().underline());
        let recent: Vec<_> = report.by_day.iter().rev().take(10).collect();
        let max_day = recent
            .iter()
            .map(|d| d.usage.cost_usd)
            .fold(0.0f64, f64::max)
            .max(0.0001);
        for row in recent.into_iter().rev() {
            let b = bar(row.usage.cost_usd / max_day, 20);
            println!(
                "  {}  {}  {:>9}  ({} tokens)",
                row.date.dimmed(),
                b.bright_yellow(),
                format_usd(row.usage.cost_usd),
                format_tokens(row.usage.total_tokens()).dimmed()
            );
        }
    }

    for note in &report.notes {
        println!("\n  {} {}", "Note:".dimmed(), note.dimmed());
    }
    println!();
}

pub fn print_audit(report: &AuditReport) {
    let grade_colored = match report.grade.as_str() {
        "A" => report.grade.green().bold(),
        "B" => report.grade.cyan().bold(),
        "C" => report.grade.yellow().bold(),
        _ => report.grade.red().bold(),
    };

    println!(
        "\n{} {} — Grade {} ({}/100)",
        "🛡".bright_green(),
        "Runtime & AI Security Audit".bold(),
        grade_colored,
        report.score
    );
    println!("{}", "─".repeat(88).dimmed());

    if report.findings.is_empty() {
        println!("  {} No security or hygiene issues detected.", "✓".green().bold());
    } else {
        println!("  {}", format!("Findings ({})", report.findings.len()).bold().underline());
        for f in &report.findings {
            println!(
                "\n  {} [{}] {}",
                severity_badge(f.severity),
                f.id.dimmed(),
                f.title.bold()
            );
            println!("      Target: {}", f.target.cyan());
            println!("      Detail: {}", f.detail.dimmed());
            println!("      Fix:    {}", f.remediation.green());
        }
    }

    println!(
        "\n  {}",
        format!("Configured MCP Servers ({})", report.mcp_servers.len())
            .bold()
            .underline()
    );
    if report.mcp_servers.is_empty() {
        println!("  {}", "  No local MCP servers discovered in standard config paths.".dimmed());
    } else {
        for s in &report.mcp_servers {
            let flags = if s.risk_flags.is_empty() {
                "clean".green().to_string()
            } else {
                s.risk_flags.join(", ").yellow().to_string()
            };
            println!(
                "    {:<16} {:<18} [{}]  {}  ({})",
                truncate(&s.source, 16).dimmed(),
                truncate(&s.name, 18).bold(),
                s.transport,
                truncate(&s.command_or_url, 28).dimmed(),
                flags
            );
        }
    }

    println!(
        "\n  {}",
        format!("Live AI & MCP Processes ({})", report.ai_processes.len())
            .bold()
            .underline()
    );
    if report.ai_processes.is_empty() {
        println!("  {}", "  No active Claude/Cursor/Codex/Ollama/MCP processes detected.".dimmed());
    } else {
        for p in &report.ai_processes {
            let tel = if p.telemetry_flags.is_empty() {
                format!("{} ext conn(s)", p.outbound_endpoints.len()).dimmed().to_string()
            } else {
                format!("TELEMETRY: {}", p.telemetry_flags.join(", "))
                    .red()
                    .bold()
                    .to_string()
            };
            println!(
                "    PID {:<6} {:<20} {:<22} {:>9}  {}",
                p.pid,
                truncate(&p.name, 20).bold(),
                truncate(&p.kind, 22).cyan(),
                format_bytes(p.memory_bytes),
                tel
            );
        }
    }
    println!();
}

pub fn print_guard_verdict(command: &str, verdict: &GuardVerdict) {
    let badge = match verdict.decision {
        GuardDecision::Block => " BLOCK ".on_red().white().bold(),
        GuardDecision::Warn => " WARN  ".on_yellow().black().bold(),
        GuardDecision::Allow => " ALLOW ".on_green().black().bold(),
    };
    let safe_cmd = cage_core::guard::redact_secrets_in_text(command);
    println!("\n  {}  {}", badge, safe_cmd.bold());
    if let Some(id) = &verdict.rule_id {
        println!("  Rule:   {}", id.yellow().bold());
    }
    println!("  Reason: {}", verdict.reason);
    if let Some(ex) = &verdict.matched_excerpt {
        println!("  Match:  {}", ex.red());
    }
    println!();
}

pub fn print_hook_status(status: &HookStatus) {
    println!("\n  Claude Code PreToolUse Guard");
    println!("  Settings: {}", status.settings_path.dimmed());
    if status.installed {
        println!("  Status:   {}", "ARMED".green().bold());
        if let Some(cmd) = &status.hook_command {
            println!("  Command:  {}", cmd.cyan());
        }
    } else {
        println!("  Status:   {}", "NOT INSTALLED".yellow().bold());
        println!("  Install:  {}", "cage guard install --dry-run".cyan());
    }
    println!();
}

pub fn print_hook_install(res: &HookInstallResult) {
    let prefix = if res.dry_run {
        "[DRY-RUN]".yellow().bold()
    } else {
        "[OK]".green().bold()
    };
    println!("\n  {} {}", prefix, res.message);
    println!("  Settings: {}", res.settings_path.dimmed());
    println!("  Command:  {}", res.hook_command.cyan());
    if let Some(bak) = &res.backup_path {
        println!("  Backup:   {}", bak.green());
    }
    println!();
}

pub fn print_mcp_list(servers: &[ManagedMcpServer]) {
    println!(
        "\n{} {} ({} total)",
        "🔌".bright_cyan(),
        "Managed MCP Servers Across AI Tools".bold(),
        servers.len()
    );
    println!("{}", "─".repeat(94).dimmed());

    if servers.is_empty() {
        println!("  {}", "No MCP servers found in Claude Code, Codex CLI, Cursor, or Antigravity.".dimmed());
        println!();
        return;
    }

    println!(
        "  {:<8} {:<13} {:<18} {:<10} {:<26} {}",
        "STATE".bold(),
        "SOURCE".bold(),
        "NAME".bold(),
        "TYPE".bold(),
        "COMMAND / URL".bold(),
        "RISK".bold()
    );

    for s in servers {
        let state = if s.enabled {
            "  ON  ".on_green().black().bold()
        } else {
            "  OFF ".on_bright_black().white()
        };
        let risk = if s.risk_flags.is_empty() {
            "clean".green().to_string()
        } else {
            s.risk_flags.join(", ").yellow().to_string()
        };
        println!(
            "  {}  {:<13} {:<18} {:<10} {:<26} {}",
            state,
            truncate(&s.source, 13).dimmed(),
            truncate(&s.name, 18).bold(),
            truncate(&s.transport, 10),
            truncate(&s.command_or_url, 26).dimmed(),
            risk
        );
    }

    println!(
        "\n  {} `cage mcp disable <name> --source claude --dry-run`  |  `cage mcp sync --from claude --to cursor --dry-run`\n",
        "Tip:".dimmed()
    );
}

pub fn print_mcp_action(res: &McpActionResult) {
    let prefix = if res.dry_run {
        "[DRY-RUN]".yellow().bold()
    } else {
        "[OK]".green().bold()
    };
    println!("\n  {} {}", prefix, res.message);
    println!("  Config: {}", res.config_path.dimmed());
    if let Some(bak) = &res.backup_path {
        println!("  Backup: {}", bak.green());
    }
    println!();
}

pub fn print_mcp_sync(res: &McpSyncResult) {
    let prefix = if res.dry_run {
        "[DRY-RUN]".yellow().bold()
    } else {
        "[OK]".green().bold()
    };
    println!("\n  {} {}", prefix, res.message);
    println!("  Target:  {}", res.target_path.dimmed());
    if !res.added.is_empty() {
        println!("  Added:   {}", res.added.join(", ").green());
    }
    if !res.skipped_existing.is_empty() {
        println!("  Skipped: {} (already present)", res.skipped_existing.join(", ").dimmed());
    }
    if let Some(bak) = &res.backup_path {
        println!("  Backup:  {}", bak.green());
    }
    println!();
}

fn severity_badge(sev: Severity) -> ColoredString {
    match sev {
        Severity::Critical => " CRIT ".on_red().white().bold(),
        Severity::High => " HIGH ".on_bright_red().white().bold(),
        Severity::Medium => " MED  ".on_yellow().black().bold(),
        Severity::Low => " LOW  ".on_blue().white().bold(),
        Severity::Info => " INFO ".on_bright_black().white(),
    }
}

pub fn print_mcp_probe_results(probes: &[McpProbeResult]) {
    println!(
        "\n{} {} · {}",
        "🔍".bright_cyan(),
        "MCP Live Probe".bold(),
        probes.len()
    );
    println!("{}", "─".repeat(94).dimmed());

    if probes.is_empty() {
        println!("  {}", "No matching MCP servers found.".dimmed());
        println!();
        return;
    }

    for p in probes {
        let reach = if p.reachable {
            "ONLINE".green().bold()
        } else {
            "OFFLINE".red().bold()
        };
        let pin = match &p.pin_status {
            McpPinStatus::Unpinned => "unpinned".dimmed().to_string(),
            McpPinStatus::Pinned => "pinned".green().to_string(),
            McpPinStatus::Tampered { .. } => "TAMPERED".red().bold().to_string(),
            McpPinStatus::PinStoreCorrupted { .. } => "PIN_STORE_ERR".red().bold().to_string(),
        };
        let risk_count: usize = p.tools.iter().map(|t| t.risk_findings.len()).sum();
        println!(
            "  {}  {:<14} {:<18} {} · {} tools · {} · {} risks",
            reach,
            truncate(&p.source, 14).dimmed(),
            truncate(&p.server_name, 18).bold(),
            p.transport,
            p.tools.len(),
            pin,
            risk_count
        );
        if let Some(ref err) = p.error {
            let safe_err = cage_core::guard::redact_secrets_in_text(err);
            println!("      {}", truncate(&safe_err, 84).dimmed());
        }
    }
    println!();
}

pub fn print_mcp_security_report(report: &McpSecurityReport) {
    print_mcp_probe_results(&report.probes);

    if let Some(ref store_err) = report.pin_store_error {
        println!("  {} {}", "Pin Store Error:".red().bold(), store_err);
        println!();
    }

    if !report.poisoning_findings.is_empty() {
        println!("  {}", format!("Tool Poisoning · {}", report.poisoning_findings.len()).bold().underline());
        for pf in &report.poisoning_findings {
            println!(
                "    {} [{}] {} · {} :: {}",
                severity_badge(pf.finding.severity),
                pf.finding.rule_id.dimmed(),
                pf.server_name.bold(),
                pf.tool_name.cyan(),
                pf.finding.detail
            );
        }
        println!();
    }

    if !report.shadowing_conflicts.is_empty() {
        println!("  {}", format!("Tool Shadowing · {}", report.shadowing_conflicts.len()).bold().underline());
        for sc in &report.shadowing_conflicts {
            println!(
                "    {} {} · {}",
                severity_badge(sc.severity),
                sc.tool_name.bold(),
                sc.servers.join(" , ").dimmed()
            );
            println!("      {}", sc.detail.dimmed());
        }
        println!();
    }

    if report.poisoning_findings.is_empty() && report.shadowing_conflicts.is_empty() {
        println!("  {} No tool poisoning or shadowing conflicts detected.\n", "✓".green().bold());
    }
}

pub fn print_mcp_pin_record(rec: &McpPinRecord) {
    println!(
        "\n  {} Pinned {} · {} · {} tools · {}",
        "[OK]".green().bold(),
        rec.source_id.dimmed(),
        rec.server_name.bold(),
        rec.tool_hashes.len(),
        truncate(&rec.schema_bundle_sha256, 16).cyan()
    );
    println!();
}

pub fn format_countdown(secs: u64) -> String {
    if secs == 0 {
        return "0s".to_string();
    }
    let d = secs / 86400;
    let h = (secs % 86400) / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if d > 0 {
        format!("{d}d {h}h")
    } else if h > 0 {
        format!("{h}h {m}m")
    } else if m > 0 {
        format!("{m}m {s}s")
    } else {
        format!("{s}s")
    }
}

pub fn print_quotas(quotas: &[SubscriptionQuota]) {
    println!(
        "\n{} {} · {}",
        "⏱".bright_cyan(),
        "Subscription Quotas".bold(),
        quotas.len()
    );
    println!("{}", "─".repeat(94).dimmed());

    if quotas.is_empty() {
        println!(
            "  {}",
            "No local subscription quota or active usage window detected.".dimmed()
        );
        println!();
        return;
    }

    for q in quotas {
        let ratio = (q.used_pct / 100.0).clamp(0.0, 1.0);
        let b = bar(ratio, 14);
        let status_colored = if q.burn_rate_status.starts_with("exceeds") {
            q.burn_rate_status.red().bold()
        } else if q.burn_rate_status.starts_with("warning") {
            q.burn_rate_status.yellow().bold()
        } else {
            q.burn_rate_status.green()
        };
        println!(
            "  {:<13} {:<14} {:<4} {} {:>5.1}% used · {:>5.1}% left · reset {} · {}",
            truncate(&q.provider, 13).bold(),
            truncate(&q.plan, 14).dimmed(),
            truncate(&q.window_label, 4).cyan(),
            b.cyan(),
            q.used_pct,
            q.remaining_pct,
            format_countdown(q.reset_in_secs).bright_white(),
            status_colored
        );
    }
    println!();
}

pub fn print_pricing_overrides(overrides: &[ModelPricingOverride]) {
    println!(
        "\n{} {} · {}",
        "💲".bright_yellow(),
        "Custom Model Pricing".bold(),
        overrides.len()
    );
    println!("{}", "─".repeat(88).dimmed());

    if overrides.is_empty() {
        println!("  {}", "No custom model pricing overrides configured.".dimmed());
        println!();
        return;
    }

    println!(
        "  {:<28} {:>10} {:>10} {:>11} {:>11}",
        "PATTERN".bold(),
        "INPUT/1M".bold(),
        "OUTPUT/1M".bold(),
        "CACHE-R/1M".bold(),
        "CACHE-W/1M".bold()
    );
    for ov in overrides {
        println!(
            "  {:<28} {:>10} {:>10} {:>11} {:>11}",
            truncate(&ov.model_pattern, 28).bold(),
            format_usd(ov.input_per_m).yellow(),
            format_usd(ov.output_per_m).yellow(),
            format_usd(ov.cache_read_per_m).cyan(),
            format_usd(ov.cache_write_per_m).dimmed()
        );
    }
    println!();
}

pub fn print_attention_events(events: &[AttentionEvent]) {
    let unacked = events.iter().filter(|e| !e.acknowledged).count();
    println!(
        "\n{} {} · {} · {} unacked",
        "🔔".bright_yellow(),
        "Agent Attention Events".bold(),
        events.len(),
        unacked
    );
    println!("{}", "─".repeat(92).dimmed());

    if events.is_empty() {
        println!("  {}", "No attention events recorded.".dimmed());
        println!();
        return;
    }

    for ev in events {
        let kind_badge = match ev.event_type {
            AttentionKind::ApprovalWait => " WAIT ".on_yellow().black().bold(),
            AttentionKind::TaskCompleted => " DONE ".on_green().black().bold(),
        };
        let state = if ev.acknowledged {
            "ack".dimmed()
        } else {
            "new".bright_yellow().bold()
        };
        println!(
            "  {}  {:<12} {:<14} {:<14} {}  {}",
            kind_badge,
            truncate(&ev.agent, 12).bold(),
            truncate(&ev.project, 14).cyan(),
            truncate(&ev.id, 14).dimmed(),
            state,
            truncate(&ev.message, 40)
        );
    }
    println!();
}

pub fn print_orphans(orphans: &[OrphanProcess]) {
    let total_kb: u64 = orphans.iter().map(|o| o.memory_kb).sum();
    println!(
        "\n{} {} · {} · {}",
        "🧹".bright_cyan(),
        "Orphan Processes".bold(),
        orphans.len(),
        format_bytes(total_kb * 1024)
    );
    println!("{}", "─".repeat(92).dimmed());

    if orphans.is_empty() {
        println!("  {}", "No orphan AI or MCP processes detected.".dimmed());
        println!();
        return;
    }

    println!(
        "  {:<8} {:<17} {:<20} {:>9}  {}",
        "PID".bold(),
        "CATEGORY".bold(),
        "PROCESS".bold(),
        "RAM".bold(),
        "COMMAND".bold()
    );
    for o in orphans {
        println!(
            "  {:<8} {:<17} {:<20} {:>9}  {}",
            o.pid.to_string().bright_cyan().bold(),
            truncate(&o.category, 17).yellow(),
            truncate(&o.name, 20).bold(),
            format_bytes(o.memory_kb * 1024),
            truncate(&o.cmd, 38).dimmed()
        );
    }
    println!();
}

pub fn print_orphan_cleanup(res: &OrphanCleanupResult) {
    let prefix = if res.dry_run {
        "[DRY-RUN]".yellow().bold()
    } else {
        "[OK]".green().bold()
    };
    println!("\n  {} {}", prefix, res.message);
    for t in &res.targets {
        println!(
            "    -> PID {:<7} {} · {} · {}",
            t.pid,
            t.name.bold(),
            t.category.cyan(),
            format_bytes(t.memory_kb * 1024)
        );
    }
    for s in &res.skipped {
        println!("    -- PID {:<7} {}", s.pid, s.reason.dimmed());
    }
    println!();
}

pub fn print_worktree_diff(report: &WorktreeDiffReport) {
    println!(
        "\n{} {} · {} (base: {})",
        "Δ".bright_cyan().bold(),
        format!("Worktree Diff — {}", report.branch).bold(),
        report.worktree_path.dimmed(),
        report.base_ref.cyan()
    );
    println!("{}", "─".repeat(92).dimmed());
    println!(
        "  Files: {} · +{} -{}{}",
        report.total_files,
        report.total_additions.to_string().green(),
        report.total_deletions.to_string().red(),
        if report.truncated_total { " (truncated)" } else { "" }
    );
    if report.secret_scan.findings.is_empty() {
        println!("  Secret Scan: {}", "CLEAN".green().bold());
    } else {
        println!(
            "  Secret Scan: {} ({} finding(s))",
            "RISK".red().bold(),
            report.secret_scan.findings.len()
        );
        for f in &report.secret_scan.findings {
            println!(
                "    [{:?}] {}:{} [{}] {} · {}",
                f.severity, f.file, f.line, f.rule_id, f.label, f.masked_preview
            );
        }
    }
    if let Some(ref impact) = report.diff_impact {
        println!(
            "  Diff Impact: {} · blast radius {}",
            impact.overall_risk_level.yellow(),
            impact.total_blast_radius
        );
    }
    if report.files.is_empty() {
        println!("  {}", "Working tree is clean.".dimmed());
    } else {
        for file in &report.files {
            let mut flags = Vec::new();
            if file.is_binary {
                flags.push("binary");
            }
            if file.truncated {
                flags.push("truncated");
            }
            let flag_str = if flags.is_empty() {
                String::new()
            } else {
                format!(" [{}]", flags.join(", "))
            };
            println!(
                "\n  [{}] {} (+{} -{}){}",
                file.status.cyan().bold(),
                redact_secrets_in_text(&file.path).bold(),
                file.additions,
                file.deletions,
                flag_str.dimmed()
            );
            if !file.patch.is_empty() && !file.is_binary {
                for line in file.patch.lines().take(60) {
                    let safe = redact_secrets_in_text(line);
                    if safe.starts_with('+') && !safe.starts_with("+++") {
                        println!("    {}", safe.green());
                    } else if safe.starts_with('-') && !safe.starts_with("---") {
                        println!("    {}", safe.red());
                    } else if safe.starts_with("@@") {
                        println!("    {}", safe.cyan());
                    } else {
                        println!("    {}", safe.dimmed());
                    }
                }
            }
        }
    }
    println!();
}

pub fn print_worktree_commit(res: &WorktreeCommitResult) {
    let badge = if res.ok {
        "[OK]".green().bold()
    } else {
        "[BLOCKED]".red().bold()
    };
    println!("\n  {} {} ({})", badge, res.message, res.branch.cyan());
    if let Some(ref sha) = res.commit_sha {
        println!("  Commit: {}", sha.green());
    }
    for reason in &res.gate_report.blocked_reasons {
        println!("    - {}", reason.red());
    }
    for f in &res.gate_report.secret_findings {
        println!(
            "    [{}] {}:{} · {} ({})",
            f.rule_id, f.file, f.line, f.label, f.masked_preview
        );
    }
    println!();
}

pub fn print_worktree_discard(res: &WorktreeDiscardResult) {
    let badge = if res.dry_run {
        "[DRY-RUN]".yellow().bold()
    } else {
        "[OK]".green().bold()
    };
    println!("\n  {} {}", badge, res.message);
    for f in &res.discarded_files {
        println!("    - {}", f.dimmed());
    }
    println!();
}

pub fn print_worktree_create(res: &WorktreeCreateResult, dry_run: bool) {
    let badge = if dry_run {
        "[DRY-RUN]".yellow().bold()
    } else {
        "[OK]".green().bold()
    };
    println!("\n  {} {}", badge, res.message);
    println!("  Repo:      {}", res.repo_path.dimmed());
    println!("  Worktree:  {}", res.worktree_path.cyan());
    println!("  Branch:    {}", res.branch.bold());
    if let Some(port) = res.allocated_port {
        println!("  Port:      :{}", port.to_string().green().bold());
    }
    if !res.copied_env_files.is_empty() {
        println!("  Env Files: {}", res.copied_env_files.join(", "));
    }
    if !res.linked_deps.is_empty() {
        println!("  Linked:    {}", res.linked_deps.join(", "));
    }
    println!(
        "  RepoTrust: {} ({}/100 · {} finding(s))",
        res.repo_trust.trust_level, res.repo_trust.score, res.repo_trust.findings.len()
    );
    if let Some(ref term) = res.launched_terminal {
        println!("  Terminal:  {}", term.cyan());
    }
    println!();
}

pub fn print_sandbox_preview(preview: &SandboxProfilePreview) {
    println!(
        "\n  Sandbox Profile: {} | Workspace: {} | Network: {} | Env: {} | OS Support: {}",
        preview.profile.bold(),
        preview.workspace.dimmed(),
        preview.network_mode.cyan(),
        preview.env_policy.yellow(),
        preview.supported_on_os
    );
    if !preview.stripped_env_keys.is_empty() {
        println!(
            "  Stripped Env Keys ({}): {}",
            preview.stripped_env_keys.len(),
            preview.stripped_env_keys.join(", ").dimmed()
        );
    }
    if !preview.allowed_write_paths.is_empty() {
        println!(
            "  Allowed Writes: {}",
            preview.allowed_write_paths.join(", ").dimmed()
        );
    }
    if !preview.denied_workspace_writes.is_empty() {
        println!(
            "  Denied Workspace Writes: {}",
            preview.denied_workspace_writes.join(", ").red()
        );
    }
    println!("\n{}", preview.seatbelt_sbpl);
}

pub fn print_session_handoff(report: &SessionHandoffReport) {
    println!(
        "\n{} Session Handoff ({} -> {}) · {} · {} chars (redacted={})",
        "↪".bright_cyan().bold(),
        report.source_agent.bold(),
        report.target_agent.cyan().bold(),
        report.project_name,
        report.char_count,
        report.redacted
    );
    if let Some(ref p) = report.written_path {
        println!("  Written: {}", p.green());
    }
    println!("{}", "─".repeat(88).dimmed());
    println!("{}", redact_secrets_in_text(&report.prompt_markdown));
    println!();
}

pub fn print_resume_plan(plan: &ResumePlan, launch: Option<&TerminalLaunchResult>) {
    let badge = if plan.supported {
        "[READY]".green().bold()
    } else {
        "[UNSUPPORTED]".yellow().bold()
    };
    println!(
        "\n  {} Session {} ({})",
        badge,
        plan.session_id.bold(),
        plan.agent_id.cyan()
    );
    println!("  CWD:     {}", plan.cwd.dimmed());
    if !plan.shell_command.is_empty() {
        println!("  Command: {}", plan.shell_command.green());
    }
    println!("  Note:    {}", plan.note.dimmed());
    if let Some(l) = launch {
        println!("  Launch:  {} ({})", l.terminal_name.cyan(), l.message);
    }
    println!();
}

pub fn print_approval_resolution(
    request_id: &str,
    decision: &str,
    ok: bool,
    reason: Option<&str>,
) {
    if ok {
        println!(
            "\n  {} Approval {} -> {} (request_id={})",
            "[OK]".green().bold(),
            decision.to_ascii_uppercase().bold(),
            request_id.cyan(),
            request_id
        );
        if let Some(r) = reason {
            println!("  Reason: {}", r.dimmed());
        }
        println!();
    } else {
        eprintln!(
            "\n  {} Failed to resolve approval request_id={} ({})\n",
            "[ERR]".red().bold(),
            request_id,
            decision
        );
    }
}

pub fn print_cleaner_report(report: &CleanerReport) {
    println!(
        "\n{} Cache Scanner · Total {} · Safe Default {}",
        "🧹".bright_cyan(),
        format_bytes(report.total_reclaimable_bytes).bold(),
        format_bytes(report.safe_reclaimable_bytes).green().bold()
    );
    println!("{}", "─".repeat(92).dimmed());
    if report.items.is_empty() {
        println!("  {}", "No reclaimable caches discovered.".dimmed());
        println!();
        return;
    }
    for item in &report.items {
        let safe_tag = if item.safe_default {
            "SAFE".green()
        } else {
            "OPT ".yellow()
        };
        println!(
            "  {} {:<20} {:>9}  {:<10} {}",
            safe_tag,
            truncate(&item.id, 20).bold(),
            format_bytes(item.size_bytes),
            truncate(&item.category, 10).dimmed(),
            truncate(&item.name, 42)
        );
    }
    println!(
        "\n  {} Run `cage clean --all --dry-run` to preview safe cleanup.\n",
        "Tip:".dimmed()
    );
}

pub fn print_clean_result(res: &CleanResult) {
    let badge = if res.dry_run {
        "[DRY-RUN]".yellow().bold()
    } else {
        "[OK]".green().bold()
    };
    println!(
        "\n  {} {} (freed {})",
        badge,
        res.message,
        format_bytes(res.freed_bytes).green().bold()
    );
    if !res.cleaned_ids.is_empty() {
        println!("  Cleaned: {}", res.cleaned_ids.join(", ").cyan());
    }
    for s in &res.skipped {
        println!("  Skipped: {}", s.dimmed());
    }
    println!();
}

pub fn print_launch_presets(presets: &[LaunchPreset]) {
    println!(
        "\n{} {} · {}",
        "⚡".bright_cyan(),
        "Saved Launch Presets".bold(),
        presets.len()
    );
    println!("{}", "─".repeat(88).dimmed());
    if presets.is_empty() {
        println!(
            "  {}",
            "No launch presets saved. Run `cage presets add <NAME>` to create one.".dimmed()
        );
        println!();
        return;
    }
    for p in presets {
        println!(
            "  {} agent={:<10} profile={:<10} env={:<8} term={}",
            pad_right_width(&p.name, 18).bold(),
            p.agent.cyan(),
            p.sandbox_profile.yellow(),
            p.env_policy,
            p.terminal_id.dimmed()
        );
    }
    println!();
}

pub fn print_gateway_register_results(results: &[McpActionResult]) {
    println!("\n{} MCP Gateway Registration", "🔌".bright_cyan());
    println!("{}", "─".repeat(88).dimmed());
    for r in results {
        let badge = if r.dry_run {
            "[DRY-RUN]".yellow().bold()
        } else {
            "[OK]".green().bold()
        };
        println!("  {} {}", badge, r.message);
        println!("    Config: {}", r.config_path.dimmed());
    }
    println!();
}

pub fn print_gateway_clients_status(overview: &CageMcpStatusOverview) {
    println!(
        "\n  CLI binary: {} (found={})",
        overview.cli_bin, overview.cli_found
    );
    for t in &overview.targets {
        println!(
            "  {:12} {:14} registered={:<5} enabled={:<5} {}",
            t.agent_id, t.label, t.registered, t.enabled, t.config_path
        );
    }
    println!();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phase23_cjk_display_width_truncate_and_pad_right_stay_within_columns() {
        let s = "项目管理与安全控制面板";
        let t = truncate(s, 10);
        assert!(
            str_display_width(&t) <= 10,
            "truncated CJK display width {} exceeded 10: {t:?}",
            str_display_width(&t)
        );
        assert!(t.ends_with('…'));

        let padded = pad_right_width("中文abc", 12);
        assert_eq!(str_display_width(&padded), 12);
        assert_eq!(pad_right_width("abcdef", 4), "abc…");
        assert_eq!(str_display_width(&pad_right_width(s, 10)), 10);
    }
}
