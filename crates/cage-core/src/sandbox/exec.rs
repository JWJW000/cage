use super::profile::{
    merge_repo_policy_into_sandbox, preview_sandbox_profile_in_with_env_and_denies,
    SandboxPreviewOpts,
};
use super::{scrub_environment, SandboxEnvPolicy, SandboxProfileKind};
use crate::{CageError, Result};
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::{Command, Stdio};

/// Execute `command` inside macOS native Seatbelt (`sandbox-exec`) using the specified profile.
/// Returns the child process exit code.
pub fn run_sandboxed_command(
    profile: SandboxProfileKind,
    workspace: &Path,
    extra_write_paths: &[PathBuf],
    command: &[String],
) -> Result<i32> {
    run_sandboxed_command_with_options(
        profile,
        workspace,
        extra_write_paths,
        None,
        &[],
        command,
    )
}

pub fn run_sandboxed_command_with_options(
    profile: SandboxProfileKind,
    workspace: &Path,
    extra_write_paths: &[PathBuf],
    env_policy: Option<SandboxEnvPolicy>,
    pass_env: &[String],
    command: &[String],
) -> Result<i32> {
    if command.is_empty() {
        return Err(CageError::Command("请提供要在沙箱中执行的命令，例如：`cage run -- claude`".into()));
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (profile, workspace, extra_write_paths, env_policy, pass_env);
        Err(CageError::Command(
            "当前平台不支持 macOS Seatbelt (sandbox-exec) 内核沙箱".into(),
        ))
    }
    #[cfg(target_os = "macos")]
    {
        let sb_bin = Path::new("/usr/bin/sandbox-exec");
        if !sb_bin.is_file() {
            return Err(CageError::NotFound(
                "未找到 /usr/bin/sandbox-exec，无法启动 macOS 内核沙箱".into(),
            ));
        }
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("/"));
        let host_cfg = crate::config::load_config();
        let _ = crate::config::write_runtime_policy_snapshot(&host_cfg);
        let policy_ctx = crate::policy::load_effective_policy_for_cwd(workspace);
        let (eff_profile, eff_writes, eff_env, eff_pass_env, eff_denies) =
            merge_repo_policy_into_sandbox(
                &home,
                profile,
                workspace,
                extra_write_paths,
                env_policy,
                pass_env,
                policy_ctx,
            );
        let host_env: Vec<(String, String)> = std::env::vars().collect();
        let preview = preview_sandbox_profile_in_with_env_and_denies(
            &home,
            eff_profile,
            workspace,
            SandboxPreviewOpts {
                extra_write_paths: &eff_writes,
                env_policy: Some(eff_env),
                pass_env: &eff_pass_env,
                host_env: &host_env,
                extra_denied_write_paths: &eff_denies,
            },
        );
        let (mut filtered_env, _) = scrub_environment(&host_env, eff_env, &eff_pass_env);
        // Never leak Cage approval admin/socket or hook-bypass override env vars into sandboxed children.
        // In Offline/Review profiles, also strip inherited proxy vars (unless explicitly passed) so
        // localhost proxy listeners cannot be abused as covert outbound network tunnels.
        let strip_proxies = matches!(
            eff_profile,
            SandboxProfileKind::Offline | SandboxProfileKind::Review
        );
        filtered_env.retain(|(k, _)| {
            if matches!(
                k.as_str(),
                "CAGE_APPROVAL_SOCK"
                    | "CAGE_APPROVAL_ADMIN_SOCK"
                    | "CAGE_APPROVAL_ADMIN_TOKEN_FILE"
                    | "CAGE_APPROVAL_ADMIN_TOKEN"
                    | "CAGE_SKIP_HOOK"
                    | "CAGE_TOOL_TRACE_FILE"
                    | "DOCKER_HOST"
            ) {
                return false;
            }
            if strip_proxies
                && matches!(
                    k.to_ascii_uppercase().as_str(),
                    "HTTP_PROXY" | "HTTPS_PROXY" | "ALL_PROXY" | "FTP_PROXY"
                )
                && !eff_pass_env.iter().any(|p| p.trim() == k)
            {
                return false;
            }
            true
        });

        // Pass SBPL inline via `-p` so SIGINT/SIGTERM never leaves orphaned temp `.sb` files behind.
        let status = Command::new(sb_bin)
            .arg("-p")
            .arg(&preview.seatbelt_sbpl)
            .arg("--")
            .args(command)
            .current_dir(workspace)
            .env_clear()
            .envs(filtered_env)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()?;
        Ok(status.code().unwrap_or(1))
    }
}
