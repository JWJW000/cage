use super::{scrub_environment, SandboxEnvPolicy, SandboxProfileKind, SandboxProfilePreview};
use std::fs;
use std::path::{Path, PathBuf};

pub(crate) fn sbpl_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\0' | '\r' | '\n' => continue,
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            _ => out.push(ch),
        }
    }
    out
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
    if let Some(canon) = crate::system::canonicalize_deepest_existing(p) {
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

struct WorktreeGitProtection {
    protect_dot_git: bool,
    extra_paths: Vec<PathBuf>,
}

fn push_git_protected_subpaths(extra: &mut Vec<PathBuf>, dir: &Path) {
    for rel in ["hooks", "config", "config.worktree", "commondir"] {
        extra.push(dir.join(rel));
    }
}

fn resolve_git_pointer_path(base: &Path, raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains(['\0', '\r']) {
        return None;
    }
    let path = PathBuf::from(trimmed);
    Some(if path.is_absolute() {
        path
    } else {
        base.join(path)
    })
}

fn push_git_commondir_protected_paths(extra: &mut Vec<PathBuf>, git_dir: &Path) {
    let commondir_file = git_dir.join("commondir");
    if let Some(mut cf) = crate::system::open_regular_nofollow(&commondir_file) {
        use std::io::Read;
        let mut cd_raw = String::new();
        let _ = cf.by_ref().take(4096).read_to_string(&mut cd_raw);
        if let Some(resolved_cd) =
            resolve_git_pointer_path(git_dir, cd_raw.lines().next().unwrap_or(""))
        {
            push_git_protected_subpaths(extra, &resolved_cd);
        }
    }
}

fn resolve_repo_hooks_path(workspace: &Path, home: &Path) -> Option<PathBuf> {
    let raw = ["worktree", "local"]
        .into_iter()
        .find_map(|scope| {
            let mut args = vec!["config", "--includes"];
            if scope == "worktree" {
                args.push("--worktree");
            } else {
                args.push("--local");
            }
            args.extend(["--get", "core.hooksPath"]);
            let out = crate::system::safe_git_cmd(workspace).args(args).output().ok()?;
            if !out.status.success() {
                return None;
            }
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            (!s.is_empty() && s != "/dev/null").then_some(s)
        })?;
    let p = expand_home_path(&raw, home);
    if p.is_absolute() {
        Some(p)
    } else {
        Some(workspace.join(p))
    }
}

fn collect_nested_dot_git_paths(workspace: &Path) -> Vec<PathBuf> {
    const MAX_DEPTH: usize = 6;
    const MAX_ENTRIES: usize = 4096;
    let mut found = Vec::new();
    let mut visited = 0usize;
    let mut stack = vec![(workspace.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            visited += 1;
            if visited > MAX_ENTRIES {
                return found;
            }
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            if depth > 0 && name.eq_ignore_ascii_case(".git") {
                found.push(p);
                continue;
            }
            if meta.file_type().is_symlink() || !meta.is_dir() {
                continue;
            }
            if depth == 0 && name.eq_ignore_ascii_case(".git") {
                continue;
            }
            if matches!(
                name.as_str(),
                "node_modules" | "target" | ".venv" | "venv" | "dist" | "build"
            ) {
                continue;
            }
            if depth < MAX_DEPTH {
                stack.push((p, depth + 1));
            }
        }
    }
    found
}

fn resolve_worktree_git_protected_paths(workspace: &Path, home: &Path) -> WorktreeGitProtection {
    let hooks_path = resolve_repo_hooks_path(workspace, home);
    let dot_git = workspace.join(".git");
    let Ok(meta) = fs::symlink_metadata(&dot_git) else {
        return WorktreeGitProtection {
            protect_dot_git: false,
            extra_paths: hooks_path.into_iter().collect(),
        };
    };
    if meta.is_dir() && !meta.file_type().is_symlink() {
        let mut extra = Vec::new();
        push_git_commondir_protected_paths(&mut extra, &dot_git);
        if let Some(hp) = hooks_path {
            extra.push(hp);
        }
        return WorktreeGitProtection {
            protect_dot_git: false,
            extra_paths: extra,
        };
    }
    let mut extra = Vec::new();
    if let Some(hp) = hooks_path {
        extra.push(hp);
    }
    if meta.file_type().is_symlink() || !meta.is_file() {
        return WorktreeGitProtection {
            protect_dot_git: true,
            extra_paths: extra,
        };
    }
    let Some(mut f) = crate::system::open_regular_nofollow(&dot_git) else {
        return WorktreeGitProtection {
            protect_dot_git: true,
            extra_paths: extra,
        };
    };
    let mut raw = String::new();
    use std::io::Read;
    let _ = f.by_ref().take(4096).read_to_string(&mut raw);
    for line in raw.lines() {
        if let Some(rest) = line.trim().strip_prefix("gitdir:") {
            let Some(resolved_gd) = resolve_git_pointer_path(workspace, rest) else {
                continue;
            };
            push_git_protected_subpaths(&mut extra, &resolved_gd);
            push_git_commondir_protected_paths(&mut extra, &resolved_gd);
            break;
        }
    }
    WorktreeGitProtection {
        protect_dot_git: true,
        extra_paths: extra,
    }
}

fn collect_protected_parent_dirs(
    protected_targets: &[String],
    allowed_write_roots: &[String],
    ws_roots: &[String],
) -> Vec<String> {
    let mut parents: Vec<String> = Vec::new();
    for root in ws_roots {
        if !root.is_empty() && root != "/" && !parents.contains(root) {
            parents.push(root.clone());
        }
    }
    let is_inside_root = |ps: &str, roots: &[String]| -> bool {
        roots
            .iter()
            .any(|r| !r.is_empty() && r != "/" && ps.starts_with(&format!("{r}/")))
    };
    let is_exact_root = |ps: &str, roots: &[String]| -> bool {
        roots.iter().any(|r| !r.is_empty() && r == ps)
    };

    for raw in protected_targets {
        let mut cur = Path::new(raw);
        while let Some(parent) = cur.parent() {
            let ps = normalize_sbpl_path(parent);
            if ps.is_empty() || ps == "/" {
                break;
            }
            if is_exact_root(&ps, ws_roots) {
                if !parents.contains(&ps) {
                    parents.push(ps.clone());
                }
                // Continue walking upward if ws_root itself lies strictly inside an allowed write root
                // (e.g. Review workspace at /private/tmp/work/repo under /private/tmp).
                if is_inside_root(&ps, allowed_write_roots) {
                    cur = parent;
                    continue;
                }
                break;
            }
            if is_inside_root(&ps, ws_roots) || is_inside_root(&ps, allowed_write_roots) {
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
pub(super) fn merge_repo_policy_into_sandbox(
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
                eff_env = SandboxEnvPolicy::Scrub;
            } else if ep_str.eq_ignore_ascii_case("inherit")
                && trusted
                && env_policy.is_none()
                && eff_profile == SandboxProfileKind::Workspace
            {
                eff_env = SandboxEnvPolicy::Inherit;
            }
        }

        let policy_toml = policy_root.join(".cage.toml");
        if !eff_denies.contains(&policy_toml) {
            eff_denies.push(policy_toml);
        }

        let same_ws_as_policy_root = match (fs::canonicalize(workspace), fs::canonicalize(&policy_root)) {
            (Ok(a), Ok(b)) => a == b,
            _ => workspace == policy_root,
        };
        for rel in &repo_policy.protected_write_paths {
            let clean = rel.trim().trim_end_matches('/');
            if !clean.is_empty() {
                let pol_rel = policy_root.join(clean);
                if !eff_denies.contains(&pol_rel) {
                    eff_denies.push(pol_rel);
                }
                if same_ws_as_policy_root {
                    let ws_rel = workspace.join(clean);
                    if !eff_denies.contains(&ws_rel) {
                        eff_denies.push(ws_rel);
                    }
                }
            }
        }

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
        SandboxPreviewOpts {
            extra_write_paths: &eff_writes,
            env_policy: Some(eff_env),
            pass_env: &eff_pass_env,
            host_env: &host_env,
            extra_denied_write_paths: &eff_denies,
        },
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
        SandboxPreviewOpts {
            extra_write_paths,
            env_policy,
            pass_env,
            host_env,
            extra_denied_write_paths: &[],
        },
    )
}

pub(crate) struct SandboxPreviewOpts<'a> {
    pub(crate) extra_write_paths: &'a [PathBuf],
    pub(crate) env_policy: Option<SandboxEnvPolicy>,
    pub(crate) pass_env: &'a [String],
    pub(crate) host_env: &'a [(String, String)],
    pub(crate) extra_denied_write_paths: &'a [PathBuf],
}

pub(crate) fn preview_sandbox_profile_in_with_env_and_denies(
    home: &Path,
    profile: SandboxProfileKind,
    workspace: &Path,
    opts: SandboxPreviewOpts<'_>,
) -> SandboxProfilePreview {
    let SandboxPreviewOpts {
        extra_write_paths,
        env_policy,
        pass_env,
        host_env,
        extra_denied_write_paths,
    } = opts;
    let resolved_env_policy = env_policy.unwrap_or_else(|| SandboxEnvPolicy::default_for_profile(profile));
    let (_, stripped_env_keys) = scrub_environment(host_env, resolved_env_policy, pass_env);

    let ws_canon = fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf());
    let ws_str = normalize_sbpl_path(&ws_canon);
    let home_canon = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());

    const CONTAINER_SOCKET_RELS: &[&str] = &[
        ".docker/run",
        ".orbstack/run",
        ".colima",
        ".rd",
        ".lima",
        ".local/share/containers",
    ];
    let push_unique_canonical_pair = |out: &mut Vec<String>, path: &Path| {
        for p in canonical_pair(path) {
            if !out.contains(&p) {
                out.push(p);
            }
        }
    };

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
        ".claude.json",
        "Library/Keychains",
    ];
    let global_guardrail_write_rels = [
        ".claude/settings.json",
        ".claude/settings.local.json",
        ".claude.json",
        ".codex/hooks.json",
        ".codex/config.toml",
        ".cursor/hooks.json",
        ".gemini/settings.json",
        ".config/opencode",
        "Library/Application Support/Claude",
        "Library/Application Support/Code",
        "Library/Application Support/Cursor",
        "Library/Application Support/Windsurf",
        ".local/bin",
        "Library/LaunchAgents",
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
    push_unique_rel_paths(
        &mut denied_read_paths,
        home,
        &home_canon,
        CONTAINER_SOCKET_RELS,
    );
    if profile != SandboxProfileKind::Workspace {
        push_unique_rel_paths(&mut denied_read_paths, home, &home_canon, &agent_auth_rels);
    }
    for sock in ["/var/run/docker.sock", "/private/var/run/docker.sock"] {
        push_unique_canonical_pair(&mut denied_read_paths, Path::new(sock));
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
        CONTAINER_SOCKET_RELS,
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
    for sock in ["/var/run/docker.sock", "/private/var/run/docker.sock"] {
        push_unique_canonical_pair(&mut denied_global_write_paths, Path::new(sock));
    }
    let docker_host_sock: Option<String> = host_env
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("DOCKER_HOST"))
        .and_then(|(_, v)| {
            let trimmed = v.trim();
            let raw = trimmed.strip_prefix("unix://").unwrap_or(trimmed);
            raw.starts_with('/').then(|| raw.to_string())
        });
    if let Some(ref sock) = docker_host_sock {
        push_unique_canonical_pair(&mut denied_read_paths, Path::new(sock));
        push_unique_canonical_pair(&mut denied_global_write_paths, Path::new(sock));
    }
    let has_explicit_admin_sock = host_env
        .iter()
        .any(|(k, v)| k == "CAGE_APPROVAL_ADMIN_SOCK" && !v.trim().is_empty());
    let custom_approval_sock: Option<String> = host_env
        .iter()
        .find(|(k, _)| k == "CAGE_APPROVAL_SOCK")
        .map(|(_, v)| v.trim().to_string())
        .filter(|s| s.starts_with('/'));
    let deny_custom_approval_sock_connect = custom_approval_sock.is_some()
        && (!has_explicit_admin_sock
            || matches!(
                profile,
                SandboxProfileKind::Offline | SandboxProfileKind::Review
            ));
    for (env_k, env_v) in host_env {
        if matches!(
            env_k.as_str(),
            "CAGE_APPROVAL_ADMIN_SOCK" | "CAGE_APPROVAL_ADMIN_TOKEN_FILE"
        ) {
            let trimmed = env_v.trim();
            if trimmed.starts_with('/') {
                for p in canonical_pair(Path::new(trimmed)) {
                    if !denied_read_paths.contains(&p) {
                        denied_read_paths.push(p.clone());
                    }
                    if !denied_global_write_paths.contains(&p) {
                        denied_global_write_paths.push(p);
                    }
                }
            }
        }
    }
    if let Some(ref custom_sock) = custom_approval_sock {
        for p in canonical_pair(Path::new(custom_sock)) {
            if !denied_global_write_paths.contains(&p) {
                denied_global_write_paths.push(p.clone());
            }
            if deny_custom_approval_sock_connect && !denied_read_paths.contains(&p) {
                denied_read_paths.push(p);
            }
        }
    }
    if profile != SandboxProfileKind::Workspace {
        if let Some((_, ssh_sock)) = host_env.iter().find(|(k, _)| k == "SSH_AUTH_SOCK") {
            let s = ssh_sock.trim();
            if s.starts_with('/') {
                let sp = Path::new(s);
                for p in canonical_pair(sp) {
                    if !denied_read_paths.contains(&p) {
                        denied_read_paths.push(p.clone());
                    }
                    if !denied_global_write_paths.contains(&p) {
                        denied_global_write_paths.push(p);
                    }
                }
                if let Some(parent) = sp.parent() {
                    let ps = parent.to_string_lossy();
                    if ps.starts_with("/private/tmp/com.apple.launchd.")
                        || ps.starts_with("/tmp/com.apple.launchd.")
                    {
                        for p in canonical_pair(parent) {
                            if !denied_read_paths.contains(&p) {
                                denied_read_paths.push(p.clone());
                            }
                            if !denied_global_write_paths.contains(&p) {
                                denied_global_write_paths.push(p);
                            }
                        }
                    }
                }
            }
        }
    }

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
                ".git/config.worktree",
                ".git/commondir",
                ".git/worktrees",
                ".git/modules",
                ".claude/settings.json",
                ".claude/settings.local.json",
                ".codex/config.toml",
                ".codex/hooks.json",
                ".gemini/settings.json",
                ".cursor/hooks.json",
                ".cursor/mcp.json",
                ".vscode/tasks.json",
                ".vscode/settings.json",
                ".vscode/mcp.json",
                ".mcp.json",
            ];
            push_unique_rel_paths(&mut denied_workspace_writes, workspace, &ws_canon, &ws_deny_rels);

            let worktree_git = resolve_worktree_git_protected_paths(workspace, home);
            if worktree_git.protect_dot_git {
                push_unique_rel_paths(&mut denied_workspace_writes, workspace, &ws_canon, &[".git"]);
            }
            for gp in worktree_git.extra_paths {
                for s in canonical_pair(&gp) {
                    if !denied_workspace_writes.contains(&s) {
                        denied_workspace_writes.push(s);
                    }
                }
            }
            for nested_git in collect_nested_dot_git_paths(workspace) {
                for s in canonical_pair(&nested_git) {
                    if !denied_workspace_writes.contains(&s) {
                        denied_workspace_writes.push(s);
                    }
                }
            }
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

    let ws_roots = canonical_pair(workspace);
    sbpl.push_str("(deny file-write* file-link)\n");
    sbpl.push_str("(allow file-write* file-link\n");
    for p in &allowed_write_paths {
        sbpl.push_str(&format!("  (subpath \"{}\")\n", sbpl_escape(p)));
    }
    sbpl.push_str(")\n");
    if matches!(
        profile,
        SandboxProfileKind::Strict | SandboxProfileKind::Offline
    ) {
        sbpl.push_str("(deny file-write* file-link\n");
        for tmp_re in [
            "^/tmp/(.+/)?[.][gG][iI][tT](/|$)",
            "^/private/tmp/(.+/)?[.][gG][iI][tT](/|$)",
            "^/private/var/folders/(.+/)?[.][gG][iI][tT](/|$)",
        ] {
            sbpl.push_str(&format!("  (regex \"{}\")\n", sbpl_escape(tmp_re)));
        }
        sbpl.push_str(")\n");
        sbpl.push_str("(allow file-write* file-link\n");
        for p in &ws_roots {
            sbpl.push_str(&format!("  (subpath \"{}\")\n", sbpl_escape(p)));
        }
        sbpl.push_str(")\n");
    }
    sbpl.push('\n');

    // 1b. Block host user-preference writes (`defaults write`) and AppleEvents (`osascript`) escape channels.
    sbpl.push_str("(deny user-preference-write)\n");
    sbpl.push_str("(deny appleevent-send)\n\n");

    sbpl.push_str("(deny file-write* file-link\n");
    for p in &denied_global_write_paths {
        sbpl.push_str(&sbpl_path_matcher(p));
    }
    sbpl.push_str(")\n\n");

    // Pre-compute denied Unix sockets so their parent directories inside writable roots (e.g. /tmp, /private/var/folders)
    // are also protected against parent-directory rename swaps.
    let mut denied_unix_sockets: Vec<String> = Vec::new();
    let mut denied_unix_socket_subpaths: Vec<String> = Vec::new();
    push_unique_rel_paths(
        &mut denied_unix_sockets,
        home,
        &home_canon,
        &[".config/cage/approval-admin.sock", ".docker/run/docker.sock"],
    );
    push_unique_rel_paths(
        &mut denied_unix_socket_subpaths,
        home,
        &home_canon,
        CONTAINER_SOCKET_RELS,
    );
    for sock in ["/var/run/docker.sock", "/private/var/run/docker.sock"] {
        push_unique_canonical_pair(&mut denied_unix_sockets, Path::new(sock));
    }
    if let Some(ref sock) = docker_host_sock {
        push_unique_canonical_pair(&mut denied_unix_sockets, Path::new(sock));
    }
    if let Some((_, admin_sock)) = host_env.iter().find(|(k, _)| k == "CAGE_APPROVAL_ADMIN_SOCK") {
        let s = admin_sock.trim();
        if s.starts_with('/') {
            push_unique_canonical_pair(&mut denied_unix_sockets, Path::new(s));
        }
    }
    if deny_custom_approval_sock_connect {
        if let Some(ref custom_sock) = custom_approval_sock {
            push_unique_canonical_pair(&mut denied_unix_sockets, Path::new(custom_sock));
        }
    }
    if matches!(
        profile,
        SandboxProfileKind::Offline | SandboxProfileKind::Review
    ) {
        push_unique_rel_paths(
            &mut denied_unix_sockets,
            home,
            &home_canon,
            &[".config/cage/approval.sock"],
        );
    }
    if profile != SandboxProfileKind::Workspace {
        if let Some((_, ssh_sock)) = host_env.iter().find(|(k, _)| k == "SSH_AUTH_SOCK") {
            let s = ssh_sock.trim();
            if s.starts_with('/') {
                push_unique_canonical_pair(&mut denied_unix_sockets, Path::new(s));
            }
        }
    }

    let mut all_parent_protect_targets: Vec<String> = Vec::new();
    all_parent_protect_targets.extend(denied_workspace_writes.iter().cloned());
    all_parent_protect_targets.extend(denied_global_write_paths.iter().cloned());
    all_parent_protect_targets.extend(denied_read_paths.iter().cloned());
    all_parent_protect_targets.extend(denied_unix_sockets.iter().cloned());
    if profile == SandboxProfileKind::Review {
        all_parent_protect_targets.extend(ws_roots.iter().cloned());
    }
    let protected_parents = collect_protected_parent_dirs(
        &all_parent_protect_targets,
        &allowed_write_paths,
        &ws_roots,
    );
    if profile == SandboxProfileKind::Review || !denied_workspace_writes.is_empty() || !protected_parents.is_empty() {
        if profile == SandboxProfileKind::Review || !denied_workspace_writes.is_empty() {
            sbpl.push_str("(deny file-write* file-link\n");
            if profile == SandboxProfileKind::Review {
                for p in &ws_roots {
                    sbpl.push_str(&format!("  (subpath \"{}\")\n", sbpl_escape(p)));
                }
            }
            for p in &denied_workspace_writes {
                sbpl.push_str(&sbpl_path_matcher(p));
            }
            if matches!(
                profile,
                SandboxProfileKind::Strict | SandboxProfileKind::Offline
            ) {
                for p in &ws_roots {
                    let mut re = String::with_capacity(p.len() + 32);
                    for ch in p.chars() {
                        if matches!(ch, '\0' | '\r' | '\n') {
                            continue;
                        }
                        if matches!(
                            ch,
                            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '^' | '$' | '|'
                        ) {
                            re.push('\\');
                        }
                        re.push(ch);
                    }
                    let pattern = format!("^{re}/.+/[.][gG][iI][tT](/|$)");
                    sbpl.push_str(&format!("  (regex \"{}\")\n", sbpl_escape(&pattern)));
                }
            }
            sbpl.push_str(")\n");
        }
        if !protected_parents.is_empty() {
            sbpl.push_str("(deny file-write-unlink file-write-create\n");
            for dir in &protected_parents {
                sbpl.push_str(&format!("  (literal \"{}\")\n", sbpl_escape(dir)));
            }
            sbpl.push_str(")\n");
        }
        sbpl.push('\n');
    }

    sbpl.push_str("(deny file-read* file-clone file-link\n");
    for p in &denied_read_paths {
        sbpl.push_str(&sbpl_path_matcher(p));
    }
    sbpl.push_str(")\n");

    // 4b. Permit narrow IPC access to Cage's own Hook-only approval socket & read-only policy/pin/budget
    // snapshots (including `file-read-metadata` so lstat/metadata works inside Seatbelt) while keeping
    // `config.json`, `approval-admin.sock`, and `approval-admin.token` strictly kernel-denied.
    {
        let mut cage_dir_meta_paths = Vec::new();
        push_unique_rel_paths(
            &mut cage_dir_meta_paths,
            home,
            &home_canon,
            &[".config/cage"],
        );
        sbpl.push_str("\n(allow file-read-metadata\n");
        for p in &cage_dir_meta_paths {
            sbpl.push_str(&format!("  (literal \"{}\")\n", sbpl_escape(p)));
        }
        sbpl.push_str(")\n");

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

    if !denied_unix_sockets.is_empty() || !denied_unix_socket_subpaths.is_empty() {
        sbpl.push_str("(deny network-outbound\n");
        for sock in &denied_unix_sockets {
            sbpl.push_str(&format!(
                "  (remote unix-socket (path-literal \"{}\"))\n",
                sbpl_escape(sock)
            ));
        }
        for dir in &denied_unix_socket_subpaths {
            sbpl.push_str(&format!(
                "  (remote unix-socket (subpath \"{}\"))\n",
                sbpl_escape(dir)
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

