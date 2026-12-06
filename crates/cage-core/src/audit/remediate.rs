use super::dotfiles::is_path_gitignored;
use super::{
    display_home_path, normalize_rel_posix_path, read_regular_file_capped,
    resolve_abs_path_with_base, run_command_bounded_timeout, SENSITIVE_DOTFILES,
};
use crate::{CageError, Result};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Safely apply restrictive owner-only permissions to a whitelisted sensitive credential file.
pub fn fix_file_permissions(target: &str) -> Result<String> {
    let home = dirs::home_dir().ok_or_else(|| CageError::NotFound("Home directory unavailable".into()))?;
    fix_file_permissions_in_home(target, &home)
}


fn has_symlink_ancestor_anywhere(path: &Path) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    let mut cur = PathBuf::new();
    for comp in parent.components() {
        cur.push(comp);
        if matches!(
            comp,
            std::path::Component::RootDir
                | std::path::Component::Prefix(_)
                | std::path::Component::CurDir
        ) {
            continue;
        }
        if cfg!(target_os = "macos") && matches!(cur.to_str(), Some("/tmp" | "/var")) {
            continue;
        }
        if fs::symlink_metadata(&cur).is_ok_and(|m| m.file_type().is_symlink()) {
            return true;
        }
    }
    false
}

/// Testable helper for fixing file permissions relative to a specific home directory.
pub fn fix_file_permissions_in_home(target: &str, home: &Path) -> Result<String> {
    let expanded = if let Some(rest) = target.strip_prefix("~/") {
        home.join(rest)
    } else {
        PathBuf::from(target)
    };

    if !expanded.is_absolute()
        || expanded
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(CageError::SafetyBlocked(format!(
            "Refusing chmod on relative or parent-traversal path: {}",
            expanded.display()
        )));
    }

    if has_symlink_ancestor_anywhere(&expanded) {
        return Err(CageError::SafetyBlocked(format!(
            "Refusing chmod through symlinked ancestor directory: {}",
            expanded.display()
        )));
    }

    let meta = match fs::symlink_metadata(&expanded) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(CageError::NotFound(format!(
                "File does not exist: {}",
                expanded.display()
            )));
        }
        Err(e) => return Err(CageError::Io(e)),
    };
    if meta.file_type().is_symlink() {
        return Err(CageError::SafetyBlocked(format!(
            "Refusing chmod on symlink: {}",
            expanded.display()
        )));
    }
    if !meta.is_file() {
        return Err(CageError::SafetyBlocked(format!(
            "Refusing chmod on non-regular file: {}",
            expanded.display()
        )));
    }

    let mut open_opts = OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = open_opts.open(&expanded).map_err(|e| {
        if e.raw_os_error() == Some(libc::ELOOP) {
            CageError::SafetyBlocked(format!(
                "Refusing chmod on symlink: {}",
                expanded.display()
            ))
        } else {
            CageError::Io(e)
        }
    })?;
    if !file.metadata()?.is_file() {
        return Err(CageError::SafetyBlocked(format!(
            "Refusing chmod on non-regular file: {}",
            expanded.display()
        )));
    }

    let is_allowed_exact = SENSITIVE_DOTFILES
        .iter()
        .any(|(rel, _, _)| home.join(rel) == expanded);
    let is_ssh_privkey = expanded.parent() == Some(&home.join(".ssh"))
        && expanded
            .file_name()
            .and_then(|s| s.to_str())
            .map(|n| n.starts_with("id_") && !n.ends_with(".pub"))
            .unwrap_or(false);
    let is_private_key_ext = expanded
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("pem") || e.eq_ignore_ascii_case("key"))
        && {
        let mut head = Vec::new();
        let _ = (&file).take(64 * 1024).read_to_end(&mut head);
        String::from_utf8_lossy(&head).contains("PRIVATE KEY")
    };

    if !is_allowed_exact && !is_ssh_privkey && !is_private_key_ext {
        return Err(CageError::SafetyBlocked(format!(
            "Refusing chmod on non-whitelisted path: {}",
            expanded.display()
        )));
    }

    let perms = fs::Permissions::from_mode(0o600);
    file.set_permissions(perms)?;
    Ok(format!("已收紧文件权限：{}", display_home_path(&expanded, home)))
}

fn open_gitignore_safely_for_append(gitignore: &Path) -> Result<(String, fs::File)> {
    const MAX_GITIGNORE_BYTES: u64 = 256 * 1024;
    if let Ok(meta) = fs::symlink_metadata(gitignore) {
        if meta.file_type().is_symlink() {
            return Err(CageError::SafetyBlocked(format!(
                "Refusing to modify symlinked .gitignore: {}",
                gitignore.display()
            )));
        }
        if !meta.is_file() {
            return Err(CageError::SafetyBlocked(format!(
                "Refusing to modify non-regular .gitignore: {}",
                gitignore.display()
            )));
        }
    }

    let existing = if gitignore.exists() {
        read_regular_file_capped(gitignore, MAX_GITIGNORE_BYTES).ok_or_else(|| {
            CageError::SafetyBlocked(format!(
                "Refusing to read unsafe .gitignore: {}",
                gitignore.display()
            ))
        })?
    } else {
        String::new()
    };

    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(gitignore).map_err(|e| {
        if e.raw_os_error() == Some(libc::ELOOP) {
            CageError::SafetyBlocked(format!(
                "Refusing to modify symlinked .gitignore: {}",
                gitignore.display()
            ))
        } else {
            CageError::Io(e)
        }
    })?;
    if !file.metadata()?.is_file() {
        return Err(CageError::SafetyBlocked(format!(
            "Refusing to modify non-regular .gitignore: {}",
            gitignore.display()
        )));
    }
    Ok((existing, file))
}

pub(super) fn find_git_repo_root(start: &Path) -> Option<PathBuf> {
    if start
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return None;
    }
    let resolved = if start.is_absolute() {
        start.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(start)
    };
    let dir = if resolved.is_file() {
        resolved.parent()?
    } else {
        resolved.as_path()
    };
    dir.ancestors()
        .find(|p| p.join(".git").exists())
        .map(|p| p.to_path_buf())
}

fn validate_gitignore_repo_dir(p: &Path, repo_dir: &Path) -> Result<()> {
    if p.components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
        || has_symlink_ancestor_anywhere(&repo_dir.join(".gitignore"))
    {
        return Err(CageError::SafetyBlocked(format!(
            "Refusing to modify .gitignore through unsafe or symlinked directory: {}",
            repo_dir.display()
        )));
    }
    Ok(())
}

struct GitignoreTargetCtx {
    gitignore: PathBuf,
    existing: String,
    file: fs::File,
    target_rel: Option<String>,
    target_fname: String,
    target_lower: String,
}

fn prepare_gitignore_target(raw_path: &str, default_fname: &str) -> Result<GitignoreTargetCtx> {
    let trimmed = raw_path.trim();
    let p = if let Some(rest) = trimmed.strip_prefix("~/") {
        dirs::home_dir()
            .map(|h| h.join(rest))
            .unwrap_or_else(|| PathBuf::from(trimmed))
    } else if trimmed == "~" {
        dirs::home_dir().unwrap_or_else(|| PathBuf::from(trimmed))
    } else {
        PathBuf::from(trimmed)
    };
    let repo_dir = find_git_repo_root(&p).ok_or_else(|| {
        CageError::SafetyBlocked(format!(
            "Target directory is not a Git repository: {}",
            p.display()
        ))
    })?;
    validate_gitignore_repo_dir(&p, &repo_dir)?;
    let cwd = std::env::current_dir().ok();
    let abs_p = resolve_abs_path_with_base(&p, cwd.as_deref());
    let gitignore = repo_dir.join(".gitignore");
    let (existing, file) = open_gitignore_safely_for_append(&gitignore)?;
    let target_rel = normalize_rel_posix_path(&abs_p, &repo_dir);
    let target_fname = abs_p
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(default_fname)
        .to_string();
    let target_lower = target_fname.to_ascii_lowercase();
    Ok(GitignoreTargetCtx {
        gitignore,
        existing,
        file,
        target_rel,
        target_fname,
        target_lower,
    })
}

/// Safely append `.env` and `.env.*` to `.gitignore` inside a Git repository.
pub fn fix_gitignore_env(env_or_repo_path: &str) -> Result<String> {
    let mut ctx = prepare_gitignore_target(env_or_repo_path, ".env")?;
    let target_ignored = ctx
        .target_rel
        .as_deref()
        .filter(|r| !r.is_empty() && (ctx.target_lower == ".env" || ctx.target_lower.starts_with(".env.")))
        .map(|r| is_path_gitignored(&ctx.existing, r, &ctx.target_fname))
        .unwrap_or(true);
    let has_exact_env = is_path_gitignored(&ctx.existing, ".env", ".env")
        && is_path_gitignored(&ctx.existing, "sub/.env", ".env")
        && (ctx.target_lower != ".env" || target_ignored);
    let has_env_wildcard = is_path_gitignored(&ctx.existing, ".env.local", ".env.local")
        && is_path_gitignored(&ctx.existing, "sub/.env.local", ".env.local")
        && (ctx.target_lower == ".env" || target_ignored);
    let has_example_negation = ctx
        .existing
        .lines()
        .any(|l| matches!(l.trim(), "!.env.example" | "!/.env.example"));
    if has_exact_env && has_env_wildcard {
        return Ok(format!(".env is already ignored in {}", ctx.gitignore.display()));
    }

    if !ctx.existing.is_empty() && !ctx.existing.ends_with('\n') {
        writeln!(ctx.file)?;
    }
    writeln!(ctx.file, "\n# Added by cage security audit")?;
    if !has_exact_env {
        writeln!(ctx.file, ".env")?;
    }
    if !has_env_wildcard {
        writeln!(ctx.file, ".env.*")?;
    }
    if !has_example_negation {
        writeln!(ctx.file, "!.env.example")?;
    }
    Ok(format!("Added .env rules to {}", ctx.gitignore.display()))
}

/// Safely append `*.pem` and `*.key` to `.gitignore` inside a Git repository.
pub fn fix_gitignore_keys(target: &str) -> Result<String> {
    let mut ctx = prepare_gitignore_target(target, "")?;
    let target_ignored = ctx
        .target_rel
        .as_deref()
        .filter(|r| !r.is_empty() && !ctx.target_fname.is_empty())
        .map(|r| is_path_gitignored(&ctx.existing, r, &ctx.target_fname))
        .unwrap_or(true);
    let has_pem = is_path_gitignored(&ctx.existing, "a.pem", "a.pem")
        && is_path_gitignored(&ctx.existing, "sub/a.pem", "a.pem")
        && (!ctx.target_lower.ends_with(".pem") || target_ignored);
    let has_key = is_path_gitignored(&ctx.existing, "a.key", "a.key")
        && is_path_gitignored(&ctx.existing, "sub/a.key", "a.key")
        && (!ctx.target_lower.ends_with(".key") || target_ignored);
    if has_pem && has_key {
        return Ok(format!(
            "Key patterns already ignored in {}",
            ctx.gitignore.display()
        ));
    }

    if !ctx.existing.is_empty() && !ctx.existing.ends_with('\n') {
        writeln!(ctx.file)?;
    }
    writeln!(ctx.file, "\n# Added by cage key audit")?;
    if !has_pem {
        writeln!(ctx.file, "*.pem")?;
    }
    if !has_key {
        writeln!(ctx.file, "*.key")?;
    }
    Ok(format!(
        "Added private key rules to {}",
        ctx.gitignore.display()
    ))
}

/// Dispatch deterministic auto-fix for a supported audit finding ID.
pub fn fix_audit_finding(id: &str, target: &str) -> Result<String> {
    match id {
        "AUD-PERM-01" | "AUD-SSH-01" => fix_file_permissions(target),
        "AUD-ENV-01" => fix_gitignore_env(target),
        "AUD-KEY-01" => fix_gitignore_keys(target),
        "AUD-DOCKER-01" => docker_prune_stopped(),
        other => Err(CageError::NotFound(format!(
            "No automatic fix available for finding '{other}'"
        ))),
    }
}

/// Start, stop, or restart a local Docker container safely.
pub fn docker_container_action(id: &str, action: &str) -> Result<String> {
    let clean_id = id.trim();
    if clean_id.is_empty()
        || clean_id.len() > 64
        || clean_id.starts_with('-')
        || !clean_id.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        || !clean_id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
    {
        return Err(CageError::SafetyBlocked("Invalid container ID".into()));
    }
    if !matches!(action, "start" | "stop" | "restart") {
        return Err(CageError::SafetyBlocked(format!("Unsupported Docker action: {action}")));
    }

    let (ok, _stdout, stderr_bytes) =
        run_command_bounded_timeout("docker", &[action, clean_id], Duration::from_secs(10), 64 * 1024)
            .map_err(|e| CageError::Command(format!("Failed to invoke docker: {e}")))?;

    if !ok {
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        return Err(CageError::Command(format!("docker {action} failed: {}", stderr.trim())));
    }
    Ok(format!("Docker container {clean_id}: {action} succeeded."))
}

/// Prune stopped Docker containers safely (`docker container prune -f`).
pub fn docker_prune_stopped() -> Result<String> {
    let (ok, stdout_bytes, stderr_bytes) = run_command_bounded_timeout(
        "docker",
        &["container", "prune", "-f"],
        Duration::from_secs(10),
        256 * 1024,
    )
    .map_err(|e| CageError::Command(format!("Failed to invoke docker: {e}")))?;
    if !ok {
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        return Err(CageError::Command(format!("docker prune failed: {}", stderr.trim())));
    }
    let stdout = String::from_utf8_lossy(&stdout_bytes);
    let summary = stdout
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("Stopped containers pruned.");
    Ok(summary.to_string())
}

