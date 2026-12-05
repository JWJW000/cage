use crate::cli::{CheckpointCommands, Commands, WorktreeCommands};
use crate::commands::{print_json, shell_quote_cli_arg, validate_terminal_id};
use crate::format;
use cage_core::checkpoint::{
    create_checkpoint, diff_checkpoint, list_checkpoints, prune_checkpoints, restore_checkpoint,
};
use cage_core::config::load_config;
use cage_core::guard::redact_secrets_in_text;
use cage_core::ports::scan_ports;
use cage_core::sandbox::SandboxProfileKind;
use cage_core::skills_guard::audit_repo_trust;
use cage_core::system::{launch_command_in_terminal, resolve_preferred_terminal};
use cage_core::worktrees::{
    commit_worktree, create_agent_worktree, discard_worktree_changes, inspect_worktree_diff,
    prune_worktree, scan_worktrees, WorktreeCreateOptions, WorktreeCreateResult,
};
use std::path::PathBuf;
use std::process;

pub(crate) fn run(cmd: Commands, cwd: Option<&std::path::Path>) {
    let cwd = cwd.map(std::path::Path::to_path_buf);
    match cmd {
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
                        let eff_agent_tokens = match agent {
                            Some(ref a) => match parse_safe_worktree_agent_tokens(a) {
                                Ok(toks) => Some(toks),
                                Err(msg) => {
                                    eprintln!("Error: {msg}");
                                    process::exit(1);
                                }
                            },
                            None => None,
                        };
                        let eff_agent = eff_agent_tokens.as_ref().map(|toks| {
                            toks.iter()
                                .map(|t| shell_quote_cli_arg(t))
                                .collect::<Vec<_>>()
                                .join(" ")
                        });
                        let repo_dir = repo
                            .or_else(|| path.clone())
                            .or_else(|| cwd.clone())
                            .unwrap_or_else(|| PathBuf::from("."));
                        let eff_json = sub_json || json;

                        if dry_run {
                            match dry_run_worktree_create(&WorktreeDryRunPlan {
                                repo_dir: &repo_dir,
                                branch: &branch,
                                base: base.as_deref(),
                                copy_env,
                                allocate_port,
                                link_deps,
                                agent: eff_agent.as_deref(),
                                terminal: eff_terminal.as_deref(),
                            }) {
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
                                if let Some(ref quoted_agent_cmd) = eff_agent {
                                    let launch_cmd = if let Some(prof_kind) = eff_profile {
                                        let cage_bin = std::env::current_exe()
                                            .ok()
                                            .map(|p| p.display().to_string())
                                            .unwrap_or_else(|| "cage".to_string());
                                        format!(
                                            "{} run --profile {} -- {}",
                                            shell_quote_cli_arg(&cage_bin),
                                            prof_kind.as_str(),
                                            quoted_agent_cmd
                                        )
                                    } else {
                                        quoted_agent_cmd.clone()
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
        _ => unreachable!("routed to wrong command module"),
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

struct WorktreeDryRunPlan<'a> {
    repo_dir: &'a std::path::Path,
    branch: &'a str,
    base: Option<&'a str>,
    copy_env: bool,
    allocate_port: bool,
    link_deps: bool,
    agent: Option<&'a str>,
    terminal: Option<&'a str>,
}

fn dry_run_worktree_create(plan: &WorktreeDryRunPlan<'_>) -> Result<WorktreeCreateResult, String> {
    let WorktreeDryRunPlan {
        repo_dir,
        branch,
        base,
        copy_env,
        allocate_port,
        link_deps,
        agent,
        terminal,
    } = *plan;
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

fn parse_safe_worktree_agent_tokens(raw: &str) -> std::result::Result<Vec<String>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    ';' | '|' | '&' | '$' | '`' | '<' | '>' | '(' | ')' | '{' | '}' | '\\' | '\'' | '"' | '*' | '?'
                )
        })
    {
        return Err(
            "invalid --agent command: shell metacharacters, quotes, and control characters are forbidden"
                .to_string(),
        );
    }
    let tokens: Vec<String> = trimmed.split_whitespace().map(str::to_string).collect();
    let Some(bin) = tokens.first() else {
        return Err("invalid --agent command: empty".to_string());
    };
    let bin_base = std::path::Path::new(bin)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(bin)
        .to_ascii_lowercase();
    if !matches!(
        bin_base.as_str(),
        "claude" | "codex" | "opencode" | "gemini" | "aider" | "cursor" | "zsh"
    ) {
        return Err(format!(
            "unsupported --agent executable '{bin}' (expected: claude | codex | opencode | gemini | aider | cursor | zsh)"
        ));
    }
    Ok(tokens)
}
