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

    pub fn strictness_rank(self) -> u8 {
        match self {
            Self::Workspace => 1,
            Self::Strict => 2,
            Self::Offline => 3,
            Self::Review => 4,
        }
    }

    pub fn max_strict(self, other: Self) -> Self {
        if other.strictness_rank() > self.strictness_rank() {
            other
        } else {
            self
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

pub(crate) fn is_secret_env_key_name(key: &str) -> bool {
    let up = key.trim().to_ascii_uppercase();
    if up.is_empty() {
        return false;
    }
    up.ends_with("_KEY")
        || up.ends_with("_APIKEY")
        || up.ends_with("_PWD")
        || up.ends_with("_PAT")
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
                | "CAGE_APPROVAL_SOCK"
                | "CAGE_APPROVAL_ADMIN_SOCK"
                | "CAGE_APPROVAL_ADMIN_TOKEN_FILE"
                | "CAGE_APPROVAL_ADMIN_TOKEN"
        )
}

fn is_proxy_env_with_creds(key: &str, value: &str) -> bool {
    let up = key.trim().to_ascii_uppercase();
    matches!(
        up.as_str(),
        "HTTP_PROXY" | "HTTPS_PROXY" | "ALL_PROXY" | "FTP_PROXY"
    ) && value.contains('@')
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
        let is_sensitive = is_secret_env_key_name(k)
            || is_proxy_env_with_creds(k, v)
            || !crate::guard::scan_secret_dlp_hits(v).is_empty();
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
    let mut collapsed = String::with_capacity(raw.len());
    let mut prev_slash = false;
    for ch in raw.chars() {
        if ch == '/' {
            if !prev_slash {
                collapsed.push('/');
                prev_slash = true;
            }
        } else {
            prev_slash = false;
            collapsed.push(ch);
        }
    }
    if collapsed.len() > 1 {
        collapsed.trim_end_matches('/').to_string()
    } else {
        collapsed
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
        || p.ends_with(".sock")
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

fn collect_protected_parent_dirs(
    denied_paths: &[String],
    ws_roots: &[String],
) -> Vec<String> {
    let mut parents: Vec<String> = Vec::new();
    for root in ws_roots {
        if !root.is_empty() && !parents.contains(root) {
            parents.push(root.clone());
        }
    }
    for raw in denied_paths {
        let mut cur = Path::new(raw);
        while let Some(parent) = cur.parent() {
            let ps = normalize_sbpl_path(parent);
            if ps.is_empty() || ps == "/" {
                break;
            }
            let is_ws_root = ws_roots.iter().any(|r| r == &ps);
            let inside_ws = ws_roots
                .iter()
                .any(|r| ps.starts_with(&format!("{r}/")));
            if is_ws_root {
                if !parents.contains(&ps) {
                    parents.push(ps);
                }
                break;
            }
            if inside_ws {
                if !parents.contains(&ps) {
                    parents.push(ps);
                }
                cur = parent;
            } else {
                // e.g. policy_root/.cage.toml when workspace is a subdirectory of policy_root:
                // protect the enclosing policy_root directory against rename as well.
                if raw.ends_with("/.cage.toml") && !parents.contains(&ps) {
                    parents.push(ps);
                }
                break;
            }
        }
    }
    parents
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

fn expand_home_path(raw: &str, home: &Path) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed == "~" {
        return home.to_path_buf();
    }
    if let Some(rest) = trimmed.strip_prefix("~/") {
        return home.join(rest);
    }
    PathBuf::from(trimmed)
}

/// Merge repository `.cage.toml` policy monotonically onto caller-requested sandbox options.
/// Tightenings (`strict`/`offline`/`review`, `scrub`, `protected_write_paths`) ALWAYS apply;
/// relaxations (`allowed_write_paths`, `pass_env`, `inherit`) apply ONLY when the repo is trusted.
fn merge_repo_policy_into_sandbox(
    home: &Path,
    profile: SandboxProfileKind,
    workspace: &Path,
    extra_write_paths: &[PathBuf],
    env_policy: Option<SandboxEnvPolicy>,
    pass_env: &[String],
    policy_ctx: Option<(PathBuf, crate::policy::RepoPolicySpec, String)>,
) -> (
    SandboxProfileKind,
    Vec<PathBuf>,
    SandboxEnvPolicy,
    Vec<String>,
    Vec<PathBuf>,
) {
    let mut eff_profile = profile;
    let mut eff_writes = extra_write_paths.to_vec();
    let mut eff_pass_env = pass_env.to_vec();
    let mut eff_denies: Vec<PathBuf> = Vec::new();
    let mut eff_env = env_policy.unwrap_or_else(|| SandboxEnvPolicy::default_for_profile(profile));

    if let Some((policy_root, repo_policy, trust_state)) = policy_ctx {
        let trusted = trust_state == "trusted";

        if let Some(ref prof_str) = repo_policy.sandbox_profile {
            if let Ok(repo_prof) = SandboxProfileKind::parse(prof_str) {
                let next_prof = eff_profile.max_strict(repo_prof);
                if next_prof != eff_profile {
                    eff_profile = next_prof;
                    if env_policy.is_none() {
                        eff_env = SandboxEnvPolicy::default_for_profile(eff_profile);
                    }
                }
            }
        }

        if let Some(ref ep_str) = repo_policy.env_policy {
            if ep_str.eq_ignore_ascii_case("scrub") {
                // Scrub is monotonic tightening and always overrides Inherit
                eff_env = SandboxEnvPolicy::Scrub;
            } else if ep_str.eq_ignore_ascii_case("inherit")
                && trusted
                && env_policy.is_none()
                && eff_profile == SandboxProfileKind::Workspace
            {
                eff_env = SandboxEnvPolicy::Inherit;
            }
        }

        // Always protect the enclosing repo's `.cage.toml` even when workspace is a subdirectory.
        let policy_toml = policy_root.join(".cage.toml");
        if !eff_denies.contains(&policy_toml) {
            eff_denies.push(policy_toml);
        }

        // Protected write paths are ALWAYS enforced as kernel write denies (trusted or untrusted)
        for rel in &repo_policy.protected_write_paths {
            let clean = rel.trim().trim_end_matches('/');
            if !clean.is_empty() {
                eff_denies.push(policy_root.join(clean));
                let ws_rel = workspace.join(clean);
                if !eff_denies.contains(&ws_rel) {
                    eff_denies.push(ws_rel);
                }
            }
        }

        // Relaxations ONLY when trusted
        if trusted {
            if eff_profile != SandboxProfileKind::Review {
                for allowed in &repo_policy.allowed_write_paths {
                    if crate::policy::is_hard_denied_allowed_write_path(allowed).is_some() {
                        continue;
                    }
                    let p = expand_home_path(allowed, home);
                    if !eff_writes.contains(&p) {
                        eff_writes.push(p);
                    }
                }
            }
            for key in &repo_policy.pass_env {
                let k = key.trim();
                if !k.is_empty() && !eff_pass_env.iter().any(|x| x == k) {
                    eff_pass_env.push(k.to_string());
                }
            }
        }
    }

    (eff_profile, eff_writes, eff_env, eff_pass_env, eff_denies)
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
    preview_sandbox_profile_in_with_env_and_denies(
        &home,
        eff_profile,
        workspace,
        &eff_writes,
        Some(eff_env),
        &eff_pass_env,
        &host_env,
        &eff_denies,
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

#[cfg(test)]
pub(crate) fn preview_sandbox_profile_in_with_env(
    home: &Path,
    profile: SandboxProfileKind,
    workspace: &Path,
    extra_write_paths: &[PathBuf],
    env_policy: Option<SandboxEnvPolicy>,
    pass_env: &[String],
    host_env: &[(String, String)],
) -> SandboxProfilePreview {
    preview_sandbox_profile_in_with_env_and_denies(
        home,
        profile,
        workspace,
        extra_write_paths,
        env_policy,
        pass_env,
        host_env,
        &[],
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn preview_sandbox_profile_in_with_env_and_denies(
    home: &Path,
    profile: SandboxProfileKind,
    workspace: &Path,
    extra_write_paths: &[PathBuf],
    env_policy: Option<SandboxEnvPolicy>,
    pass_env: &[String],
    host_env: &[(String, String)],
    extra_denied_write_paths: &[PathBuf],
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
        ".docker/run/docker.sock",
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
    // Global agent hooks/settings & shell/git persistence targets always protected from writes.
    let global_guardrail_write_rels = [
        ".claude/settings.json",
        ".claude/settings.local.json",
        ".codex/hooks.json",
        ".codex/config.toml",
        ".cursor/hooks.json",
        ".gemini/settings.json",
        ".gitconfig",
        ".config/git",
        ".config/fish",
        ".zshenv",
        ".zshrc",
        ".zprofile",
        ".zlogin",
        ".zlogout",
        ".bashrc",
        ".bash_profile",
        ".bash_login",
        ".profile",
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
        for sock in ["/var/run/docker.sock", "/private/var/run/docker.sock"] {
            let s = sock.to_string();
            if !denied_read_paths.contains(&s) {
                denied_read_paths.push(s);
            }
        }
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
    if profile != SandboxProfileKind::Workspace {
        for sock in ["/var/run/docker.sock", "/private/var/run/docker.sock"] {
            let s = sock.to_string();
            if !denied_global_write_paths.contains(&s) {
                denied_global_write_paths.push(s);
            }
        }
    }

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
            let expanded = expand_home_path(&extra.display().to_string(), home);
            for p in canonical_pair(&expanded) {
                if p.is_empty() || p == "/" {
                    continue;
                }
                if !allowed_write_paths.contains(&p) {
                    allowed_write_paths.push(p);
                }
            }
        }
    }

    let mut denied_workspace_writes: Vec<String> = Vec::new();
    // Always protect `.cage.toml` against agent self-tampering across ALL profiles (including Workspace).
    push_unique_rel_paths(
        &mut denied_workspace_writes,
        workspace,
        &ws_canon,
        &[".cage.toml"],
    );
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
    for extra_deny in extra_denied_write_paths {
        for p in canonical_pair(extra_deny) {
            if !denied_workspace_writes.contains(&p) {
                denied_workspace_writes.push(p);
            }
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

    // 3. Strict / Offline / Review: block persistence files (and entire workspace in Review),
    // and block unlinking/renaming intermediate parent directories (e.g. `mv .git .git_tmp`) so
    // protected child files cannot be bypassed via directory rename.
    let ws_roots = canonical_pair(workspace);
    let protected_parents = collect_protected_parent_dirs(&denied_workspace_writes, &ws_roots);
    if profile == SandboxProfileKind::Review || !denied_workspace_writes.is_empty() {
        sbpl.push_str("(deny file-write*\n");
        if profile == SandboxProfileKind::Review {
            for p in &ws_roots {
                sbpl.push_str(&format!("  (subpath \"{}\")\n", sbpl_escape(p)));
            }
        }
        for p in &denied_workspace_writes {
            sbpl.push_str(&sbpl_path_matcher(p));
        }
        sbpl.push_str(")\n");
        if !protected_parents.is_empty() {
            sbpl.push_str("(deny file-write-unlink file-write-create\n");
            for dir in &protected_parents {
                sbpl.push_str(&format!("  (literal \"{}\")\n", sbpl_escape(dir)));
            }
            sbpl.push_str(")\n");
        }
        sbpl.push('\n');
    }

    // 4. Deny reading sensitive credentials, keys, Cage config, and browser profiles
    sbpl.push_str("(deny file-read*\n");
    for p in &denied_read_paths {
        sbpl.push_str(&sbpl_path_matcher(p));
    }
    sbpl.push_str(")\n");

    // 4b. Permit narrow IPC access to Cage's own Hook-only approval socket & read-only policy/pin/budget
    // snapshots (including `file-read-metadata` so lstat/metadata works inside Seatbelt) while keeping
    // `config.json`, `approval-admin.sock`, and `approval-admin.token` strictly kernel-denied.
    {
        let mut ro_snapshot_paths = Vec::new();
        push_unique_rel_paths(
            &mut ro_snapshot_paths,
            home,
            &home_canon,
            &[
                ".config/cage/budget-cache.json",
                ".config/cage/runtime-policy-snapshot.json",
                ".config/cage/mcp-pins.json",
                ".config/cage/trusted-policies.json",
                ".config/cage/mcp-gateway-catalog.json",
            ],
        );
        sbpl.push_str("\n(allow file-read-data file-read-metadata\n");
        for p in &ro_snapshot_paths {
            sbpl.push_str(&format!("  (literal \"{}\")\n", sbpl_escape(p)));
        }
        sbpl.push_str(")\n");

        if matches!(
            profile,
            SandboxProfileKind::Workspace | SandboxProfileKind::Strict
        ) {
            let mut sock_paths = Vec::new();
            push_unique_rel_paths(
                &mut sock_paths,
                home,
                &home_canon,
                &[".config/cage/approval.sock"],
            );
            sbpl.push_str("(allow file-read-data file-read-metadata file-write-data\n");
            for p in &sock_paths {
                sbpl.push_str(&format!("  (literal \"{}\")\n", sbpl_escape(p)));
            }
            sbpl.push_str(")\n");
        }
    }

    // 5. Network & Unix socket hardening:
    // - Always deny connecting to Cage's operator-only `approval-admin.sock`.
    // - In Strict / Offline / Review, deny Docker daemon sockets & inherited SSH_AUTH_SOCK.
    // - In Offline / Review, deny all outbound IP except localhost and block mDNSResponder socket.
    let mut denied_unix_sockets: Vec<String> = Vec::new();
    push_unique_rel_paths(
        &mut denied_unix_sockets,
        home,
        &home_canon,
        &[".config/cage/approval-admin.sock"],
    );
    if profile != SandboxProfileKind::Workspace {
        for sock in ["/var/run/docker.sock", "/private/var/run/docker.sock"] {
            let s = sock.to_string();
            if !denied_unix_sockets.contains(&s) {
                denied_unix_sockets.push(s);
            }
        }
        push_unique_rel_paths(
            &mut denied_unix_sockets,
            home,
            &home_canon,
            &[".docker/run/docker.sock"],
        );
        if let Some((_, ssh_sock)) = host_env.iter().find(|(k, _)| k == "SSH_AUTH_SOCK") {
            let s = ssh_sock.trim();
            if s.starts_with('/') {
                for p in canonical_pair(Path::new(s)) {
                    if !denied_unix_sockets.contains(&p) {
                        denied_unix_sockets.push(p);
                    }
                }
            }
        }
    }
    let network_mode = if matches!(
        profile,
        SandboxProfileKind::Offline | SandboxProfileKind::Review
    ) {
        sbpl.push_str("\n(deny network-outbound)\n");
        sbpl.push_str("(allow network-outbound\n");
        sbpl.push_str("  (remote ip \"localhost:*\")\n");
        sbpl.push_str("  (remote unix-socket)\n");
        sbpl.push_str(")\n");
        for sock in ["/var/run/mDNSResponder", "/private/var/run/mDNSResponder"] {
            let s = sock.to_string();
            if !denied_unix_sockets.contains(&s) {
                denied_unix_sockets.push(s);
            }
        }
        "loopback-only".to_string()
    } else {
        "allow-outbound".to_string()
    };

    if !denied_unix_sockets.is_empty() {
        sbpl.push_str("(deny network-outbound\n");
        for sock in &denied_unix_sockets {
            sbpl.push_str(&format!(
                "  (remote unix-socket (path-literal \"{}\"))\n",
                sbpl_escape(sock)
            ));
        }
        sbpl.push_str(")\n");
    }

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
            &eff_writes,
            Some(eff_env),
            &eff_pass_env,
            &host_env,
            &eff_denies,
        );
        let (mut filtered_env, _) = scrub_environment(&host_env, eff_env, &eff_pass_env);
        // Never leak Cage approval admin/socket override env vars into sandboxed child processes.
        filtered_env.retain(|(k, _)| {
            !matches!(
                k.as_str(),
                "CAGE_APPROVAL_SOCK"
                    | "CAGE_APPROVAL_ADMIN_SOCK"
                    | "CAGE_APPROVAL_ADMIN_TOKEN_FILE"
                    | "CAGE_APPROVAL_ADMIN_TOKEN"
            )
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

    #[test]
    fn repo_policy_merges_monotonically_and_protects_cage_toml_even_in_workspace() {
        let base = std::env::temp_dir().join(format!("cage_sb_policy_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let home = base.join("home");
        let ws = base.join("repo");
        let extra_cache = base.join("cache");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(ws.join("infra")).unwrap();
        fs::create_dir_all(&extra_cache).unwrap();

        let repo_spec = crate::policy::RepoPolicySpec {
            sandbox_profile: Some("strict".into()),
            env_policy: Some("scrub".into()),
            protected_write_paths: vec!["infra/".into()],
            allowed_write_paths: vec![extra_cache.display().to_string()],
            pass_env: vec!["BUILD_TAG".into()],
            ..Default::default()
        };

        // Untrusted: strict + scrub + protected_write_paths apply; allowed_write_paths & pass_env do NOT
        let (p1, w1, e1, pe1, d1) = merge_repo_policy_into_sandbox(
            &home,
            SandboxProfileKind::Workspace,
            &ws,
            &[],
            Some(SandboxEnvPolicy::Inherit),
            &[],
            Some((ws.clone(), repo_spec.clone(), "untrusted".into())),
        );
        assert_eq!(p1, SandboxProfileKind::Strict);
        assert_eq!(e1, SandboxEnvPolicy::Scrub);
        assert!(w1.is_empty());
        assert!(pe1.is_empty());
        assert!(d1.iter().any(|p| p.ends_with("infra")));

        // Trusted: unlocks safe allowed_write_paths & pass_env while still protecting infra & .cage.toml
        let (p2, w2, e2, pe2, d2) = merge_repo_policy_into_sandbox(
            &home,
            SandboxProfileKind::Workspace,
            &ws,
            &[],
            None,
            &[],
            Some((ws.clone(), repo_spec, "trusted".into())),
        );
        assert_eq!(p2, SandboxProfileKind::Strict);
        assert_eq!(e2, SandboxEnvPolicy::Scrub);
        assert_eq!(w2, vec![extra_cache]);
        assert_eq!(pe2, vec!["BUILD_TAG"]);
        assert!(d2.iter().any(|p| p.ends_with("infra")));

        // Workspace profile ALWAYS denies writes to .cage.toml
        let prev_ws = preview_sandbox_profile_in_with_env_and_denies(
            &home,
            SandboxProfileKind::Workspace,
            &ws,
            &[],
            None,
            &[],
            &[],
            &d2,
        );
        assert!(prev_ws
            .denied_workspace_writes
            .iter()
            .any(|p| p.ends_with(".cage.toml")));
        assert!(prev_ws
            .denied_workspace_writes
            .iter()
            .any(|p| p.ends_with("infra")));
        assert!(prev_ws.seatbelt_sbpl.contains(".cage.toml"));

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn seatbelt_blocks_parent_dir_rename_bypass_and_allows_policy_snapshot_metadata() {
        if !Path::new("/usr/bin/sandbox-exec").is_file() {
            return;
        }
        let base = std::env::temp_dir().join(format!("cage_sb_w7_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let fake_home = base.join("home");
        let ws = base.join("repo");
        fs::create_dir_all(fake_home.join(".config/cage")).unwrap();
        fs::create_dir_all(ws.join(".git/hooks")).unwrap();
        fs::write(ws.join(".git/config"), "[core]\n\tbare = false\n").unwrap();
        fs::write(fake_home.join(".config/cage/config.json"), r#"{"api_key":"SECRET"}"#).unwrap();
        fs::write(
            fake_home.join(".config/cage/approval-admin.token"),
            "deadbeef",
        )
        .unwrap();
        fs::write(
            fake_home.join(".config/cage/runtime-policy-snapshot.json"),
            r#"{"budget_guard_mode":"warn"}"#,
        )
        .unwrap();
        fs::write(
            fake_home.join(".config/cage/budget-cache.json"),
            r#"{"today_usd":1.5,"block_usd":1.5,"month_usd":1.5,"updated_at_secs":1700000000}"#,
        )
        .unwrap();

        let preview = preview_sandbox_profile_in(
            &fake_home,
            SandboxProfileKind::Strict,
            &ws,
            &[PathBuf::from("~/extra_ok")],
        );
        assert!(
            preview
                .allowed_write_paths
                .iter()
                .any(|p| p.ends_with("home/extra_ok")),
            "expected ~/ expansion on extra_write_paths"
        );

        // 1. Parent-directory rename attack `mv .git .git_tmp` MUST be kernel-denied!
        let out_mv = Command::new("/usr/bin/sandbox-exec")
            .args([
                "-p",
                &preview.seatbelt_sbpl,
                "--",
                "/bin/sh",
                "-c",
                &format!("mv '{}/.git' '{}/.git_tmp'", ws.display(), ws.display()),
            ])
            .output()
            .unwrap();
        assert!(
            !out_mv.status.success(),
            "renaming .git directory under Strict Seatbelt must be kernel-denied"
        );
        assert!(ws.join(".git/config").is_file());

        // 2. Normal git index writes inside .git/ STILL succeed
        let out_git_ok = Command::new("/usr/bin/sandbox-exec")
            .args([
                "-p",
                &preview.seatbelt_sbpl,
                "--",
                "/bin/sh",
                "-c",
                &format!("echo ok > '{}/.git/index_test'", ws.display()),
            ])
            .output()
            .unwrap();
        assert!(
            out_git_ok.status.success(),
            "creating normal file inside .git/ should still succeed: stderr={}",
            String::from_utf8_lossy(&out_git_ok.stderr)
        );

        // 3. Carve-out metadata + read on runtime-policy-snapshot.json & budget-cache.json SUCCEED
        let snap_path = fake_home.join(".config/cage/runtime-policy-snapshot.json");
        let out_snap = Command::new("/usr/bin/sandbox-exec")
            .args([
                "-p",
                &preview.seatbelt_sbpl,
                "--",
                "/bin/sh",
                "-c",
                &format!("test -f '{}' && cat '{}'", snap_path.display(), snap_path.display()),
            ])
            .output()
            .unwrap();
        assert!(
            out_snap.status.success()
                && String::from_utf8_lossy(&out_snap.stdout).contains("budget_guard_mode"),
            "policy snapshot must be stat+readable inside Seatbelt: stderr={}",
            String::from_utf8_lossy(&out_snap.stderr)
        );

        // 4. config.json and approval-admin.token remain strictly kernel-denied
        for secret in ["config.json", "approval-admin.token"] {
            let sp = fake_home.join(".config/cage").join(secret);
            let out_sec = Command::new("/usr/bin/sandbox-exec")
                .args([
                    "-p",
                    &preview.seatbelt_sbpl,
                    "--",
                    "/bin/cat",
                    &sp.display().to_string(),
                ])
                .output()
                .unwrap();
            assert!(
                !out_sec.status.success(),
                "{secret} must remain unreadable inside Seatbelt"
            );
        }

        let _ = fs::remove_dir_all(&base);
    }
}
