use super::create::{create_agent_worktree, ensure_git_info_exclude, WorktreeCreateOptions, WorktreeCreateResult};
use super::*;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WorktreeDispatchOptions {
    pub repo_path: String,
    /// Optional explicit branch name; if empty, auto-slugified from `task`.
    pub branch: Option<String>,
    /// Short task title or description used to name the branch and seed the agent.
    pub task: String,
    pub base_ref: Option<String>,
    /// Optional initial prompt passed directly to the launched coding agent.
    pub prompt: Option<String>,
    /// "claude" | "codex" | "gemini" | "opencode" | "cursor" | "none"
    pub agent: String,
    /// Optional Seatbelt sandbox profile: "off" | "workspace" | "strict" | "offline" | "review"
    pub sandbox_profile: Option<String>,
    pub copy_env: bool,
    pub allocate_port: bool,
    pub link_deps: bool,
    pub create_checkpoint: bool,
    pub terminal_id: Option<String>,
    pub launch_terminal: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorktreeDispatchResult {
    pub ok: bool,
    pub worktree: WorktreeCreateResult,
    pub agent: String,
    pub sandbox_profile: Option<String>,
    pub launch_command: String,
    pub checkpoint_id: Option<String>,
    pub task_file: Option<String>,
    pub terminal_launched: bool,
    pub terminal_name: Option<String>,
    pub message: String,
}

fn shell_single_quote(raw: &str) -> String {
    if !raw.is_empty()
        && raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-' | '/'))
    {
        raw.to_string()
    } else {
        format!("'{}'", raw.replace('\'', "'\"'\"'"))
    }
}

/// Turn a free-form task description into a safe Git branch slug like `agent/fix-ws-reconnect`.
pub fn slugify_task_branch(raw_task: &str) -> String {
    let mut slug = String::new();
    let mut prev_dash = false;
    for ch in raw_task.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if matches!(ch, ' ' | '-' | '_' | '/' | '.') && !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
        if slug.len() >= 40 {
            break;
        }
    }
    let clean = slug.trim_matches('-');
    if clean.is_empty() {
        let ts = Utc::now().format("%m%d-%H%M%S");
        format!("agent/task-{ts}")
    } else {
        format!("agent/{clean}")
    }
}

pub(crate) fn build_agent_launch_command(
    agent: &str,
    prompt: Option<&str>,
    sandbox_profile: Option<&str>,
    allocated_port: Option<u16>,
) -> Result<String> {
    let agent_norm = agent.trim().to_ascii_lowercase();
    let prompt_clean = prompt
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.replace(['\r', '\n', '\0'], " "));
    if let Some(ref p) = prompt_clean {
        if p.chars().any(|c| c.is_control()) {
            return Err(CageError::SafetyBlocked("任务提示词包含非法控制字符".into()));
        }
    }

    let base_cmd = match agent_norm.as_str() {
        "" | "none" => String::new(),
        "claude" | "claude-code" => match prompt_clean {
            Some(ref p) => format!("claude {}", shell_single_quote(p)),
            None => "claude".to_string(),
        },
        "codex" | "codex-cli" => match prompt_clean {
            Some(ref p) => format!("codex {}", shell_single_quote(p)),
            None => "codex".to_string(),
        },
        "gemini" | "gemini-cli" => match prompt_clean {
            Some(ref p) => format!("gemini -i {}", shell_single_quote(p)),
            None => "gemini".to_string(),
        },
        "opencode" => match prompt_clean {
            Some(ref p) => format!("opencode --prompt {}", shell_single_quote(p)),
            None => "opencode".to_string(),
        },
        "cursor" => "cursor .".to_string(),
        other => {
            return Err(CageError::SafetyBlocked(format!(
                "不支持的 Agent `{other}`（可选：claude | codex | gemini | opencode | cursor | none）"
            )));
        }
    };

    if base_cmd.is_empty() {
        return Ok(String::new());
    }

    let sb_norm = sandbox_profile
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "off" && s != "none");

    let wrapped = if let Some(ref prof) = sb_norm {
        let kind = crate::sandbox::SandboxProfileKind::parse(prof)?;
        let cage_bin = crate::guard::resolve_cage_cli_command();
        format!(
            "{} run --profile {} -- {base_cmd}",
            shell_single_quote(&cage_bin),
            kind.as_str()
        )
    } else {
        base_cmd
    };

    if let Some(port) = allocated_port {
        Ok(format!("PORT={port} {wrapped}"))
    } else {
        Ok(wrapped)
    }
}

/// One-click parallel task dispatcher:
/// creates an isolated Git worktree, copies `.env*`, allocates a conflict-free port,
/// captures an initial shadow checkpoint, writes git-excluded `.cage-task.md`,
/// and optionally launches the selected coding Agent directly in the user's terminal.
pub fn dispatch_agent_worktree(opts: &WorktreeDispatchOptions) -> Result<WorktreeDispatchResult> {
    let branch = opts
        .branch
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| slugify_task_branch(&opts.task));

    let agent_norm = {
        let a = opts.agent.trim().to_ascii_lowercase();
        if a.is_empty() {
            "claude".to_string()
        } else {
            a
        }
    };

    let sb_norm = opts
        .sandbox_profile
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "off" && s != "none");
    if let Some(ref prof) = sb_norm {
        crate::sandbox::SandboxProfileKind::parse(prof)?;
    }

    let effective_prompt = opts
        .prompt
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let t = opts.task.trim();
            (!t.is_empty()).then_some(t)
        });

    let mut worktree = create_agent_worktree(&WorktreeCreateOptions {
        repo_path: opts.repo_path.clone(),
        branch: branch.clone(),
        base_ref: opts.base_ref.clone(),
        copy_env: opts.copy_env,
        allocate_port: opts.allocate_port,
        link_deps: opts.link_deps,
    })?;

    let wt_path = PathBuf::from(&worktree.worktree_path);
    let mut task_file: Option<String> = None;
    if let Some(prompt_text) = effective_prompt {
        if let Some(common_dir) = git_common_dir(&wt_path) {
            let _ = ensure_git_info_exclude(&common_dir, &[".cage-task.md", ".cage-handoff.md"]);
        }
        let brief_path = wt_path.join(".cage-task.md");
        let redacted = crate::guard::redact_secrets_in_text(prompt_text);
        let body = format!(
            "# Task · {branch}\n\n{redacted}\n"
        );
        if crate::system::write_private_export_file(&brief_path, body.as_bytes()).is_ok() {
            task_file = Some(brief_path.display().to_string());
        }
    }

    let checkpoint_id = if opts.create_checkpoint {
        crate::checkpoint::create_checkpoint(
            &worktree.worktree_path,
            Some(&format!("start:{branch}")),
            Some("auto"),
            false,
        )
        .ok()
        .map(|r| r.checkpoint.id)
    } else {
        None
    };

    let launch_command = build_agent_launch_command(
        &agent_norm,
        effective_prompt,
        sb_norm.as_deref(),
        worktree.allocated_port,
    )?;

    let mut terminal_launched = false;
    let mut terminal_name: Option<String> = None;
    if opts.launch_terminal && !launch_command.is_empty() {
        let cfg = crate::config::load_config();
        let term_id = opts
            .terminal_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&cfg.preferred_terminal);
        match crate::system::launch_command_in_terminal(term_id, &wt_path, &launch_command) {
            Ok(res) => {
                terminal_launched = res.launched;
                terminal_name = Some(res.terminal_name.clone());
                worktree.launched_terminal = Some(res.terminal_name);
            }
            Err(e) => {
                return Err(e);
            }
        }
    }

    let msg = if terminal_launched {
        format!(
            "已创建 `{branch}` 并在 {} 启动 {agent_norm}",
            terminal_name.as_deref().unwrap_or("终端")
        )
    } else {
        format!("已创建并行工作区 `{branch}`")
    };

    Ok(WorktreeDispatchResult {
        ok: true,
        worktree,
        agent: agent_norm,
        sandbox_profile: sb_norm,
        launch_command,
        checkpoint_id,
        task_file,
        terminal_launched,
        terminal_name,
        message: msg,
    })
}
