use crate::{CageError, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::{Command, Stdio};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SandboxProfileKind {
    Workspace,
    Strict,
    Offline,
    Review,
}

impl SandboxProfileKind {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "workspace" | "default" => Ok(Self::Workspace),
            "strict" => Ok(Self::Strict),
            "offline" | "no-net" | "nonet" => Ok(Self::Offline),
            "review" | "read-only" | "readonly" => Ok(Self::Review),
            other => Err(CageError::Command(format!(
                "不支持的沙箱档位 `{other}`，可选：workspace | strict | offline | review"
            ))),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Workspace => "workspace",
            Self::Strict => "strict",
            Self::Offline => "offline",
            Self::Review => "review",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SandboxEnvPolicy {
    Scrub,
    Inherit,
}

impl SandboxEnvPolicy {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "scrub" => Ok(Self::Scrub),
            "inherit" => Ok(Self::Inherit),
            other => Err(CageError::Command(format!(
                "不支持的环境变量策略 `{other}`，可选：scrub | inherit"
            ))),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Scrub => "scrub",
            Self::Inherit => "inherit",
        }
    }

    pub fn default_for_profile(profile: SandboxProfileKind) -> Self {
        match profile {
            SandboxProfileKind::Strict
            | SandboxProfileKind::Offline
            | SandboxProfileKind::Review => Self::Scrub,
            SandboxProfileKind::Workspace => Self::Inherit,
        }
    }
}

fn default_env_policy_str() -> String {
    "scrub".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxProfilePreview {
    pub profile: String,
    pub workspace: String,
    pub supported_on_os: bool,
    pub denied_read_paths: Vec<String>,
    pub allowed_write_paths: Vec<String>,
    pub denied_workspace_writes: Vec<String>,
    pub network_mode: String,
    pub seatbelt_sbpl: String,
    pub sample_commands: Vec<String>,
    #[serde(default = "default_env_policy_str")]
    pub env_policy: String,
    #[serde(default)]
    pub stripped_env_keys: Vec<String>,
}

fn is_posix_safe_env_key(key: &str) -> bool {
    matches!(
        key,
        "PATH"
            | "HOME"
            | "USER"
            | "LOGNAME"
            | "SHELL"
            | "TERM"
            | "COLORTERM"
            | "LANG"
            | "TMPDIR"
            | "NO_PROXY"
            | "no_proxy"
    ) || key.starts_with("LC_")
}

fn is_secret_env_key_name(key: &str) -> bool {
    let up = key.trim().to_ascii_uppercase();
    if up.is_empty() {
        return false;
    }
    up.ends_with("_KEY")
        || up.contains("_SECRET")
        || up.ends_with("SECRET")
        || up.contains("_TOKEN")
        || up.ends_with("TOKEN")
        || up.contains("PASSWORD")
        || up.contains("PASSWD")
        || up.contains("CREDENTIAL")
        || up.contains("_AUTH")
        || up.starts_with("AUTH_")
        || up == "AUTHORIZATION"
        || up == "DATABASE_URL"
        || up == "REDIS_URL"
        || up.starts_with("AWS_")
        || up.starts_with("AZURE_")
        || up.starts_with("GCP_")
        || matches!(
            up.as_str(),
            "GOOGLE_APPLICATION_CREDENTIALS"
                | "SSH_AUTH_SOCK"
                | "NPM_TOKEN"
                | "DOCKER_AUTH_CONFIG"
                | "GITHUB_TOKEN"
                | "GH_TOKEN"
                | "ANTHROPIC_API_KEY"
                | "OPENAI_API_KEY"
        )
}

pub fn scrub_environment(
    env: &[(String, String)],
    policy: SandboxEnvPolicy,
    pass_env: &[String],
) -> (Vec<(String, String)>, Vec<String>) {
    if policy == SandboxEnvPolicy::Inherit {
        return (env.to_vec(), Vec::new());
    }

    let mut kept = Vec::with_capacity(env.len());
    let mut stripped_keys = Vec::new();

    for (k, v) in env {
        let explicitly_passed = pass_env.iter().any(|p| p.trim() == k);
        if explicitly_passed || is_posix_safe_env_key(k) {
            kept.push((k.clone(), v.clone()));
            continue;
        }
        let is_sensitive =
            is_secret_env_key_name(k) || !crate::guard::scan_secret_dlp_hits(v).is_empty();
        if is_sensitive {
            if !stripped_keys.contains(k) {
                stripped_keys.push(k.clone());
            }
        } else {
            kept.push((k.clone(), v.clone()));
        }
    }

    stripped_keys.sort();
    (kept, stripped_keys)
}

fn sbpl_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn normalize_sbpl_path(p: &Path) -> String {
    let raw = p.display().to_string();
    if raw.len() > 1 {
        raw.trim_end_matches('/').to_string()
    } else {
        raw
    }
}

fn canonical_pair(p: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let raw = normalize_sbpl_path(p);
    out.push(raw.clone());
    if let Ok(canon) = fs::canonicalize(p) {
        let cs = normalize_sbpl_path(&canon);
        if cs != raw {
            out.push(cs);
        }
    }
    out
}

fn push_unique_rel_paths(out: &mut Vec<String>, home: &Path, home_canon: &Path, rels: &[&str]) {
    for rel in rels {
        for base in [home, home_canon] {
            let p = base.join(rel);
            for s in canonical_pair(&p) {
                if !out.contains(&s) {
                    out.push(s);
                }
            }
        }
    }
}

fn sbpl_path_matcher(p: &str) -> String {
    let is_file_like = p.ends_with(".json")
        || p.ends_with(".toml")
        || p.ends_with(".netrc")
        || p.ends_with(".git-credentials")
        || p.ends_with(".npmrc")
        || p.ends_with(".pypirc")
        || p.ends_with(".git/config");
    if is_file_like {
        format!("  (literal \"{}\")\n", sbpl_escape(p))
    } else {
        format!("  (subpath \"{}\")\n", sbpl_escape(p))
    }
}

/// Generate a deterministic macOS Seatbelt (SBPL) profile enforcing kernel-level isolation.
/// Note: In Apple Seatbelt, the LAST matching rule wins.
pub fn preview_sandbox_profile(
    profile: SandboxProfileKind,
    workspace: &Path,
    extra_write_paths: &[PathBuf],
) -> SandboxProfilePreview {
    preview_sandbox_profile_with_options(profile, workspace, extra_write_paths, None, &[])
}

pub fn preview_sandbox_profile_with_options(
    profile: SandboxProfileKind,
    workspace: &Path,
    extra_write_paths: &[PathBuf],
    env_policy: Option<SandboxEnvPolicy>,
    pass_env: &[String],
) -> SandboxProfilePreview {
    let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("/"));
    let host_env: Vec<(String, String)> = std::env::vars().collect();
    preview_sandbox_profile_in_with_env(
        &home,
        profile,
        workspace,
        extra_write_paths,
        env_policy,
        pass_env,
        &host_env,
    )
}

#[cfg(test)]
pub(crate) fn preview_sandbox_profile_in(
    home: &Path,
    profile: SandboxProfileKind,
    workspace: &Path,
    extra_write_paths: &[PathBuf],
) -> SandboxProfilePreview {
    preview_sandbox_profile_in_with_env(home, profile, workspace, extra_write_paths, None, &[], &[])
}

pub(crate) fn preview_sandbox_profile_in_with_env(
    home: &Path,
    profile: SandboxProfileKind,
    workspace: &Path,
    extra_write_paths: &[PathBuf],
    env_policy: Option<SandboxEnvPolicy>,
    pass_env: &[String],
    host_env: &[(String, String)],
) -> SandboxProfilePreview {
    let resolved_env_policy = env_policy.unwrap_or_else(|| SandboxEnvPolicy::default_for_profile(profile));
    let (_, stripped_env_keys) = scrub_environment(host_env, resolved_env_policy, pass_env);

    let ws_canon = fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf());
    let ws_str = normalize_sbpl_path(&ws_canon);
    let home_canon = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());

    // Sensitive credential directories & files kernel-denied for read across ALL profiles.
    let always_denied_read_rels = [
        ".ssh",
        ".aws",
        ".gnupg",
        ".kube",
        ".config/gh",
        ".config/cage",
        ".docker/config.json",
        ".netrc",
        ".git-credentials",
        ".npmrc",
        ".pypirc",
        "Library/Application Support/Google/Chrome",
        "Library/Safari",
    ];
    // Agent OAuth / Keychain auth stores: blocked for read in Strict/Offline/Review,
    // allowed for read (never write) in Workspace so OAuth-logged-in agents still launch cleanly.
    let agent_auth_rels = [
        ".claude/.credentials.json",
        ".codex/auth.json",
        ".gemini/oauth_creds.json",
        ".local/share/opencode/auth.json",
        "Library/Keychains",
    ];
    // Global agent hooks/settings always protected from writes even if workspace == $HOME.
    let global_guardrail_write_rels = [
        ".claude/settings.json",
        ".claude/settings.local.json",
        ".codex/hooks.json",
        ".codex/config.toml",
        ".cursor/hooks.json",
        ".gemini/settings.json",
    ];

    let mut denied_read_paths: Vec<String> = Vec::new();
    push_unique_rel_paths(
        &mut denied_read_paths,
        home,
        &home_canon,
        &always_denied_read_rels,
    );
    if profile != SandboxProfileKind::Workspace {
        push_unique_rel_paths(&mut denied_read_paths, home, &home_canon, &agent_auth_rels);
    }

    let mut denied_global_write_paths: Vec<String> = Vec::new();
    push_unique_rel_paths(
        &mut denied_global_write_paths,
        home,
        &home_canon,
        &always_denied_read_rels,
    );
    push_unique_rel_paths(
        &mut denied_global_write_paths,
        home,
        &home_canon,
        &agent_auth_rels,
    );
    push_unique_rel_paths(
        &mut denied_global_write_paths,
        home,
        &home_canon,
        &global_guardrail_write_rels,
    );

    // Allowed write roots: strictly workspace + temp/device + safe agent runtime session dirs
    // (`Review` profile excludes workspace, extra_write_paths, and agent runtime write dirs).
    let mut allowed_write_paths: Vec<String> = Vec::new();
    if profile != SandboxProfileKind::Review {
        for p in canonical_pair(workspace) {
            if !allowed_write_paths.contains(&p) {
                allowed_write_paths.push(p);
            }
        }
    }
    for base in ["/tmp", "/private/tmp", "/private/var/folders", "/dev"] {
        let s = base.to_string();
        if !allowed_write_paths.contains(&s) {
            allowed_write_paths.push(s);
        }
    }
    // Agent session & cache subdirectories (never granting write to settings/hooks/auth files)
    let agent_rw_rels: &[&str] = match profile {
        SandboxProfileKind::Workspace => &[
            ".claude/projects",
            ".claude/todos",
            ".claude/debug",
            ".codex/sessions",
            ".cache",
            "Library/Caches",
        ],
        SandboxProfileKind::Strict | SandboxProfileKind::Offline => &[
            ".claude/projects",
            ".claude/todos",
            ".codex/sessions",
        ],
        SandboxProfileKind::Review => &[],
    };
    push_unique_rel_paths(&mut allowed_write_paths, home, &home_canon, agent_rw_rels);
    if profile != SandboxProfileKind::Review {
        for extra in extra_write_paths {
            for p in canonical_pair(extra) {
                if !allowed_write_paths.contains(&p) {
                    allowed_write_paths.push(p);
                }
            }
        }
    }

    let mut denied_workspace_writes: Vec<String> = Vec::new();
    match profile {
        SandboxProfileKind::Workspace => {}
        SandboxProfileKind::Strict | SandboxProfileKind::Offline => {
            let ws_deny_rels = [
                ".git/hooks",
                ".git/config",
                ".claude/settings.json",
                ".claude/settings.local.json",
                ".cursor/hooks.json",
                ".vscode/tasks.json",
                ".mcp.json",
            ];
            push_unique_rel_paths(&mut denied_workspace_writes, workspace, &ws_canon, &ws_deny_rels);
        }
        SandboxProfileKind::Review => {
            let ws_deny_rels = [".git", ".claude", ".mcp.json", ".vscode", ".cursor"];
            push_unique_rel_paths(&mut denied_workspace_writes, workspace, &ws_canon, &ws_deny_rels);
        }
    }

    let mut sbpl = String::new();
    sbpl.push_str("(version 1)\n");
    sbpl.push_str(";; Generated by Cage native macOS Seatbelt sandbox\n");
    sbpl.push_str("(allow default)\n\n");

    // 1. Deny all file writes globally, then carve out strictly allowed write subpaths
    sbpl.push_str("(deny file-write*)\n");
    sbpl.push_str("(allow file-write*\n");
    for p in &allowed_write_paths {
        sbpl.push_str(&format!("  (subpath \"{}\")\n", sbpl_escape(p)));
    }
    sbpl.push_str(")\n\n");

    // 2. Always deny writing to credential stores and global guardrail configs (even when workspace == $HOME)
    sbpl.push_str("(deny file-write*\n");
    for p in &denied_global_write_paths {
        sbpl.push_str(&sbpl_path_matcher(p));
    }
    sbpl.push_str(")\n\n");

    // 3. Strict / Offline / Review: block persistence files (and entire workspace in Review)
    if profile == SandboxProfileKind::Review || !denied_workspace_writes.is_empty() {
        sbpl.push_str("(deny file-write*\n");
        if profile == SandboxProfileKind::Review {
            for p in canonical_pair(workspace) {
                sbpl.push_str(&format!("  (subpath \"{}\")\n", sbpl_escape(&p)));
            }
        }
        for p in &denied_workspace_writes {
            sbpl.push_str(&sbpl_path_matcher(p));
        }
        sbpl.push_str(")\n\n");
    }

    // 4. Deny reading sensitive credentials, keys, Cage config, and browser profiles
    sbpl.push_str("(deny file-read*\n");
    for p in &denied_read_paths {
        sbpl.push_str(&sbpl_path_matcher(p));
    }
    sbpl.push_str(")\n");

    // 5. Offline & Review modes: deny outbound network except localhost (covers IPv4/IPv6 loopback) & unix sockets.
    // Note: Seatbelt requires `localhost` or `*` as host in `(remote ip ...)`; numeric IPs cause exit 65.
    let network_mode = if matches!(
        profile,
        SandboxProfileKind::Offline | SandboxProfileKind::Review
    ) {
        sbpl.push_str("\n(deny network-outbound)\n");
        sbpl.push_str("(allow network-outbound\n");
        sbpl.push_str("  (remote ip \"localhost:*\")\n");
        sbpl.push_str("  (remote unix-socket)\n");
        sbpl.push_str(")\n");
        "loopback-only".to_string()
    } else {
        "allow-outbound".to_string()
    };

    let pstr = profile.as_str();
    let sample_commands = vec![
        format!("cage run --profile {pstr} -- claude"),
        format!("cage run --profile {pstr} -- codex"),
        format!("cage run --profile {pstr} -- opencode"),
    ];

    SandboxProfilePreview {
        profile: pstr.into(),
        workspace: ws_str,
        supported_on_os: cfg!(target_os = "macos") && Path::new("/usr/bin/sandbox-exec").is_file(),
        denied_read_paths,
        allowed_write_paths,
        denied_workspace_writes,
        network_mode,
        seatbelt_sbpl: sbpl,
        sample_commands,
        env_policy: resolved_env_policy.as_str().to_string(),
        stripped_env_keys,
    }
}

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
        return Err(CageError::Command(
            "当前平台不支持 macOS Seatbelt (sandbox-exec) 内核沙箱".into(),
        ));
    }
    #[cfg(target_os = "macos")]
    {
        let sb_bin = Path::new("/usr/bin/sandbox-exec");
        if !sb_bin.is_file() {
            return Err(CageError::NotFound(
                "未找到 /usr/bin/sandbox-exec，无法启动 macOS 内核沙箱".into(),
            ));
        }
        let preview = preview_sandbox_profile_with_options(
            profile,
            workspace,
            extra_write_paths,
            env_policy,
            pass_env,
        );
        let policy = env_policy.unwrap_or_else(|| SandboxEnvPolicy::default_for_profile(profile));
        let host_env: Vec<(String, String)> = std::env::vars().collect();
        let (filtered_env, _) = scrub_environment(&host_env, policy, pass_env);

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_seatbelt_profiles_for_workspace_strict_and_offline() {
        let home = PathBuf::from("/Users/tester");
        let ws = PathBuf::from("/Users/tester/repo/");

        let p_ws = preview_sandbox_profile_in(&home, SandboxProfileKind::Workspace, &ws, &[]);
        assert_eq!(p_ws.workspace, "/Users/tester/repo");
        assert!(p_ws.seatbelt_sbpl.contains("(deny file-write*)"));
        assert!(p_ws.seatbelt_sbpl.contains("/Users/tester/.ssh"));
        assert!(p_ws.seatbelt_sbpl.contains("/Users/tester/.config/cage"));
        // Workspace mode preserves read access to OAuth credentials while still denying writes to them.
        assert!(!p_ws
            .denied_read_paths
            .iter()
            .any(|p| p.ends_with(".claude/.credentials.json")));
        assert!(p_ws.seatbelt_sbpl.contains("/Users/tester/.claude/.credentials.json"));
        assert!(!p_ws.seatbelt_sbpl.contains("(deny network-outbound)"));

        let p_strict = preview_sandbox_profile_in(&home, SandboxProfileKind::Strict, &ws, &[]);
        assert!(p_strict.seatbelt_sbpl.contains(".git/hooks"));
        assert!(p_strict.seatbelt_sbpl.contains(".git/config"));
        assert!(p_strict.seatbelt_sbpl.contains(".vscode/tasks.json"));
        assert!(p_strict.seatbelt_sbpl.contains(".claude/settings.json"));
        assert!(p_strict
            .denied_read_paths
            .iter()
            .any(|p| p.ends_with(".claude/.credentials.json")));

        let p_off = preview_sandbox_profile_in(&home, SandboxProfileKind::Offline, &ws, &[]);
        assert!(p_off.seatbelt_sbpl.contains("(deny network-outbound)"));
        assert!(p_off.seatbelt_sbpl.contains("(remote ip \"localhost:*\")"));
        assert!(!p_off.seatbelt_sbpl.contains("127.0.0.1"));
        assert_eq!(p_off.network_mode, "loopback-only");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn enforces_real_macos_seatbelt_write_and_credential_isolation() {
        if !Path::new("/usr/bin/sandbox-exec").is_file() {
            return;
        }
        let base = std::env::temp_dir().join(format!("cage_sb_live_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let fake_home = base.join("home");
        let ws = base.join("ws with space");
        let outside = base.join("outside");
        fs::create_dir_all(fake_home.join(".ssh")).unwrap();
        fs::create_dir_all(fake_home.join(".config/cage")).unwrap();
        fs::create_dir_all(fake_home.join(".claude")).unwrap();
        fs::create_dir_all(ws.join(".git/hooks")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let secret_file = fake_home.join(".ssh/id_test");
        fs::write(&secret_file, "SECRET_KEY_MATERIAL").unwrap();
        let oauth_file = fake_home.join(".claude/.credentials.json");
        fs::write(&oauth_file, r#"{"access":"ok"}"#).unwrap();
        let git_config = ws.join(".git/config");
        fs::write(&git_config, "[core]\n\trepositoryformatversion = 0\n").unwrap();

        let preview = preview_sandbox_profile_in(&fake_home, SandboxProfileKind::Strict, &ws, &[]);

        // 1. Writing inside workspace (with space in path) MUST succeed
        let ok_target = ws.join("allowed.txt");
        let out_ok = Command::new("/usr/bin/sandbox-exec")
            .args([
                "-p",
                &preview.seatbelt_sbpl,
                "--",
                "/bin/sh",
                "-c",
                &format!("echo hi > '{}'", ok_target.display()),
            ])
            .output()
            .unwrap();
        assert!(
            out_ok.status.success(),
            "write inside workspace should succeed: stderr={}",
            String::from_utf8_lossy(&out_ok.stderr)
        );
        assert!(ok_target.is_file());

        // 2. Reading denied ~/.ssh secret MUST be blocked by macOS kernel
        let out_read = Command::new("/usr/bin/sandbox-exec")
            .args([
                "-p",
                &preview.seatbelt_sbpl,
                "--",
                "/bin/cat",
                &secret_file.display().to_string(),
            ])
            .output()
            .unwrap();
        assert!(
            !out_read.status.success(),
            "reading denied credential path must fail under Seatbelt"
        );
        assert!(!String::from_utf8_lossy(&out_read.stdout).contains("SECRET_KEY_MATERIAL"));

        // 3. Writing to .git/hooks AND .git/config inside workspace under Strict MUST be blocked
        let hook_target = ws.join(".git/hooks/post-checkout");
        let out_hook = Command::new("/usr/bin/sandbox-exec")
            .args([
                "-p",
                &preview.seatbelt_sbpl,
                "--",
                "/bin/sh",
                "-c",
                &format!("echo evil > '{}'", hook_target.display()),
            ])
            .output()
            .unwrap();
        assert!(!out_hook.status.success());
        assert!(!hook_target.exists());

        let out_gcfg = Command::new("/usr/bin/sandbox-exec")
            .args([
                "-p",
                &preview.seatbelt_sbpl,
                "--",
                "/bin/sh",
                "-c",
                &format!("echo hooksPath=/tmp/evil >> '{}'", git_config.display()),
            ])
            .output()
            .unwrap();
        assert!(
            !out_gcfg.status.success(),
            "writing .git/config under strict Seatbelt profile must be kernel-denied"
        );

        // 4. Offline profile MUST compile & execute cleanly on macOS (no exit-65 SBPL syntax error!)
        let off_preview =
            preview_sandbox_profile_in(&fake_home, SandboxProfileKind::Offline, &ws, &[]);
        let out_off = Command::new("/usr/bin/sandbox-exec")
            .args(["-p", &off_preview.seatbelt_sbpl, "--", "/bin/echo", "offline-ok"])
            .output()
            .unwrap();
        assert!(
            out_off.status.success(),
            "offline Seatbelt profile failed with code {:?}: stderr={}",
            out_off.status.code(),
            String::from_utf8_lossy(&out_off.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&out_off.stdout).trim(), "offline-ok");

        // 5. Workspace == $HOME MUST still deny writes to ~/.ssh & ~/.config/cage while allowing OAuth read
        let home_ws_preview =
            preview_sandbox_profile_in(&fake_home, SandboxProfileKind::Workspace, &fake_home, &[]);
        let ssh_auth = fake_home.join(".ssh/authorized_keys");
        let out_ssh_write = Command::new("/usr/bin/sandbox-exec")
            .args([
                "-p",
                &home_ws_preview.seatbelt_sbpl,
                "--",
                "/bin/sh",
                "-c",
                &format!("echo evil > '{}'", ssh_auth.display()),
            ])
            .output()
            .unwrap();
        assert!(
            !out_ssh_write.status.success(),
            "writing ~/.ssh when workspace==$HOME must be kernel-denied"
        );
        assert!(!ssh_auth.exists());

        let out_oauth_read = Command::new("/usr/bin/sandbox-exec")
            .args([
                "-p",
                &home_ws_preview.seatbelt_sbpl,
                "--",
                "/bin/cat",
                &oauth_file.display().to_string(),
            ])
            .output()
            .unwrap();
        assert!(
            out_oauth_read.status.success(),
            "workspace profile must allow reading agent OAuth credentials"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn scrub_environment_strips_secret_keys_and_dlp_values_while_preserving_pass_env() {
        let fake_ant = format!("{}{}", "sk-ant-api03-", "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890");
        let fake_oai = format!("{}{}", "sk-proj-", "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890");
        let host_env = vec![
            ("PATH".to_string(), "/usr/bin:/bin".to_string()),
            ("HOME".to_string(), "/Users/tester".to_string()),
            ("LC_ALL".to_string(), "en_US.UTF-8".to_string()),
            ("ANTHROPIC_API_KEY".to_string(), fake_ant.clone()),
            ("AWS_ACCESS_KEY_ID".to_string(), "AKIA1234567890ABCDEF".to_string()),
            ("GITHUB_TOKEN".to_string(), "ghp_1234567890".to_string()),
            ("MY_CUSTOM_PLAIN_VAR".to_string(), fake_oai.clone()),
            ("MY_SAFE_FLAG".to_string(), "enabled".to_string()),
            ("OPENAI_API_KEY".to_string(), fake_oai),
        ];

        let (kept, stripped) = scrub_environment(
            &host_env,
            SandboxEnvPolicy::Scrub,
            &["OPENAI_API_KEY".to_string()],
        );
        assert!(kept.iter().any(|(k, _)| k == "PATH"));
        assert!(kept.iter().any(|(k, _)| k == "LC_ALL"));
        assert!(kept.iter().any(|(k, _)| k == "MY_SAFE_FLAG"));
        assert!(kept.iter().any(|(k, _)| k == "OPENAI_API_KEY"));
        assert!(!kept.iter().any(|(k, _)| k == "ANTHROPIC_API_KEY"));
        assert!(!kept.iter().any(|(k, _)| k == "AWS_ACCESS_KEY_ID"));
        assert!(!kept.iter().any(|(k, _)| k == "GITHUB_TOKEN"));
        assert!(!kept.iter().any(|(k, _)| k == "MY_CUSTOM_PLAIN_VAR"));

        assert!(stripped.contains(&"ANTHROPIC_API_KEY".to_string()));
        assert!(stripped.contains(&"AWS_ACCESS_KEY_ID".to_string()));
        assert!(stripped.contains(&"GITHUB_TOKEN".to_string()));
        assert!(stripped.contains(&"MY_CUSTOM_PLAIN_VAR".to_string()));
        assert!(!stripped.contains(&"OPENAI_API_KEY".to_string()));
        // Never leak secret values into stripped_env_keys
        for s in &stripped {
            assert!(!s.contains("sk-ant"));
            assert!(!s.contains("sk-proj"));
            assert!(!s.contains("AKIA"));
        }

        let (kept_inherit, stripped_inherit) =
            scrub_environment(&host_env, SandboxEnvPolicy::Inherit, &[]);
        assert_eq!(kept_inherit.len(), host_env.len());
        assert!(stripped_inherit.is_empty());

        // Legacy SandboxProfilePreview JSON without env_policy / stripped_env_keys deserializes cleanly
        let legacy_preview_json = r#"{
            "profile":"strict","workspace":"/tmp/ws","supported_on_os":true,
            "denied_read_paths":[],"allowed_write_paths":[],"denied_workspace_writes":[],
            "network_mode":"allow-outbound","seatbelt_sbpl":"","sample_commands":[]
        }"#;
        let parsed: SandboxProfilePreview = serde_json::from_str(legacy_preview_json).unwrap();
        assert_eq!(parsed.env_policy, "scrub");
        assert!(parsed.stripped_env_keys.is_empty());
    }

    #[test]
    fn review_profile_parses_defaults_to_scrub_and_excludes_workspace_writes() {
        assert_eq!(SandboxProfileKind::parse("review").unwrap(), SandboxProfileKind::Review);
        assert_eq!(SandboxProfileKind::parse("read-only").unwrap(), SandboxProfileKind::Review);
        assert_eq!(SandboxProfileKind::parse("readonly").unwrap(), SandboxProfileKind::Review);
        assert_eq!(
            SandboxEnvPolicy::default_for_profile(SandboxProfileKind::Review),
            SandboxEnvPolicy::Scrub
        );
        assert_eq!(
            SandboxEnvPolicy::default_for_profile(SandboxProfileKind::Workspace),
            SandboxEnvPolicy::Inherit
        );

        let home = PathBuf::from("/Users/tester");
        let ws = PathBuf::from("/Users/tester/repo");
        let extra = PathBuf::from("/Users/tester/extra_dir");
        let fake_ant = format!("{}{}", "sk-ant-api03-", "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890");
        let host_env = vec![
            ("PATH".to_string(), "/usr/bin".to_string()),
            ("ANTHROPIC_API_KEY".to_string(), fake_ant),
        ];
        let preview = preview_sandbox_profile_in_with_env(
            &home,
            SandboxProfileKind::Review,
            &ws,
            &[extra],
            None,
            &[],
            &host_env,
        );
        assert_eq!(preview.profile, "review");
        assert_eq!(preview.env_policy, "scrub");
        assert_eq!(preview.stripped_env_keys, vec!["ANTHROPIC_API_KEY"]);
        assert_eq!(preview.network_mode, "loopback-only");
        assert!(!preview.allowed_write_paths.iter().any(|p| p.contains("/repo")));
        assert!(!preview.allowed_write_paths.iter().any(|p| p.contains("extra_dir")));
        assert!(preview.denied_workspace_writes.iter().any(|p| p.ends_with(".git")));
        assert!(preview.denied_workspace_writes.iter().any(|p| p.ends_with(".claude")));
        assert!(preview.denied_workspace_writes.iter().any(|p| p.ends_with(".mcp.json")));
        assert!(preview.denied_workspace_writes.iter().any(|p| p.ends_with(".vscode")));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn review_profile_kernel_denies_workspace_write_even_inside_tmpdir() {
        if !Path::new("/usr/bin/sandbox-exec").is_file() {
            return;
        }
        let base = std::env::temp_dir().join(format!("cage_sb_review_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let fake_home = base.join("home");
        let ws = base.join("repo");
        fs::create_dir_all(&fake_home).unwrap();
        fs::create_dir_all(ws.join(".git")).unwrap();

        let preview = preview_sandbox_profile_in_with_env(
            &fake_home,
            SandboxProfileKind::Review,
            &ws,
            &[],
            None,
            &[],
            &[],
        );

        let ws_target = ws.join("should_not_write.txt");
        let out = Command::new("/usr/bin/sandbox-exec")
            .args([
                "-p",
                &preview.seatbelt_sbpl,
                "--",
                "/bin/sh",
                "-c",
                &format!("echo evil > '{}'", ws_target.display()),
            ])
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(!ws_target.exists());

        let _ = fs::remove_dir_all(&base);
    }
}
