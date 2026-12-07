use crate::commands::spawn_blocking_res;
use crate::tray::expand_tilde_path;
use cage_core::config::{
    delete_launch_preset as core_delete_launch_preset, load_config,
    upsert_launch_preset as core_upsert_launch_preset, CageConfig, LaunchPreset,
};
use cage_core::guard::resolve_cage_cli_bin;
use cage_core::sandbox::{SandboxEnvPolicy, SandboxProfileKind};
use cage_core::system::{launch_command_in_terminal, list_available_terminals, InstalledApp};

pub(crate) fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

pub(crate) fn build_sandbox_cli_command(
    profile: &str,
    agent: &str,
    env_policy: Option<&str>,
    allow_write: &[String],
    pass_env: &[String],
) -> Result<String, String> {
    let kind = SandboxProfileKind::parse(profile).map_err(|e| e.to_string())?;
    let agent_clean = agent.trim().to_ascii_lowercase();
    let allowed_agent = match agent_clean.as_str() {
        "claude" | "codex" | "opencode" | "gemini" | "aider" | "zsh" => agent_clean,
        other => return Err(format!("不支持的沙箱启动目标：{other}")),
    };
    let parsed_env = match env_policy.map(str::trim).filter(|s| !s.is_empty()) {
        Some(ep) => Some(SandboxEnvPolicy::parse(ep).map_err(|e| e.to_string())?),
        None => None,
    };

    let cli_bin = resolve_cage_cli_bin()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "cage".to_string());

    let mut parts = vec![
        shell_single_quote(&cli_bin),
        "run".to_string(),
        "--profile".to_string(),
        kind.as_str().to_string(),
    ];
    if let Some(ep) = parsed_env {
        parts.push("--env-policy".to_string());
        parts.push(ep.as_str().to_string());
    }
    if kind != SandboxProfileKind::Review {
        for raw_dir in allow_write {
            let trimmed = raw_dir.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.chars().any(|c| matches!(c, '\0' | '\r' | '\n')) {
                return Err("额外可写目录包含非法控制字符".into());
            }
            let expanded = expand_tilde_path(trimmed);
            parts.push("--allow-write".to_string());
            parts.push(shell_single_quote(&expanded.display().to_string()));
        }
    }
    for raw_var in pass_env {
        let var = raw_var.trim();
        if var.is_empty() {
            continue;
        }
        if var.contains('=') || !var.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(format!("非法的环境变量白名单名称：{var}"));
        }
        parts.push("--pass-env".to_string());
        parts.push(var.to_string());
    }
    parts.push("--".to_string());
    parts.push(allowed_agent);
    Ok(parts.join(" "))
}

pub(crate) fn should_create_sandbox_checkpoint(
    profile: &str,
    checkpoint: Option<bool>,
    auto_checkpoint_mode: &str,
) -> bool {
    let should_ckpt = checkpoint.unwrap_or(!auto_checkpoint_mode.eq_ignore_ascii_case("off"));
    let is_review = matches!(
        SandboxProfileKind::parse(profile),
        Ok(SandboxProfileKind::Review)
    );
    should_ckpt && !is_review
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn launch_sandbox_terminal(
    profile: String,
    workspace: String,
    agent: String,
    env_policy: Option<String>,
    allow_write: Option<Vec<String>>,
    terminal: Option<String>,
    pass_env: Option<Vec<String>>,
    checkpoint: Option<bool>,
) -> Result<String, String> {
    spawn_blocking_res("启动沙箱终端异常", move || -> Result<String, String> {
        let ws = expand_tilde_path(workspace.trim());
        if !ws.is_dir() {
            return Err(format!("所选工作区目录不存在：{}", ws.display()));
        }
        let allow_list = allow_write.unwrap_or_default();
        let pass_list = pass_env.unwrap_or_default();
        let cmd_str = build_sandbox_cli_command(
            &profile,
            &agent,
            env_policy.as_deref(),
            &allow_list,
            &pass_list,
        )?;
        let cfg = load_config();
        if should_create_sandbox_checkpoint(&profile, checkpoint, &cfg.auto_checkpoint_mode) {
            let _ = cage_core::checkpoint::maybe_auto_checkpoint(
                &ws.display().to_string(),
                "sandbox",
                &agent,
                cfg.auto_checkpoint_keep,
                60,
            );
        }
        let term_id = terminal
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(cfg.preferred_terminal.as_str());
        let res = launch_command_in_terminal(term_id, &ws, &cmd_str).map_err(|e| e.to_string())?;
        Ok(res.message)
    })
    .await
}

#[tauri::command]
pub(crate) async fn get_available_terminals_cmd() -> Result<Vec<InstalledApp>, String> {
    tauri::async_runtime::spawn_blocking(list_available_terminals)
        .await
        .map_err(|e| format!("读取可用终端列表异常: {e}"))
}

#[tauri::command]
pub(crate) async fn upsert_launch_preset_cmd(preset: LaunchPreset) -> Result<CageConfig, String> {
    spawn_blocking_res("保存启动预设失败", move || -> Result<CageConfig, String> {
        let cfg = cage_core::config::update_config_atomic(|cfg| {
            core_upsert_launch_preset(cfg, preset)
        })
        .map_err(|e| e.to_string())?;
        Ok(cfg.masked_for_output())
    })
    .await
}

#[tauri::command]
pub(crate) async fn delete_launch_preset_cmd(name: String) -> Result<CageConfig, String> {
    spawn_blocking_res("删除启动预设失败", move || -> Result<CageConfig, String> {
        let cfg = cage_core::config::update_config_atomic(|cfg| {
            if !core_delete_launch_preset(cfg, &name) {
                return Err(cage_core::CageError::SafetyBlocked(format!(
                    "未找到启动预设：{name}"
                )));
            }
            Ok(())
        })
        .map_err(|e| e.to_string())?;
        Ok(cfg.masked_for_output())
    })
    .await
}
