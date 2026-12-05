use super::{
    display_home_path, has_symlink_ancestor_under, read_regular_file_capped,
    run_command_bounded_timeout,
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


/// Testable helper for fixing file permissions relative to a specific home directory.
pub fn fix_file_permissions_in_home(target: &str, home: &Path) -> Result<String> {
    let expanded = if let Some(rest) = target.strip_prefix("~/") {
        home.join(rest)
    } else {
        PathBuf::from(target)
    };

    if expanded
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(CageError::SafetyBlocked(format!(
            "Refusing chmod on path with parent traversal: {}",
            expanded.display()
        )));
    }

    if has_symlink_ancestor_under(&expanded, home)
        || expanded
            .parent()
            .filter(|p| *p != Path::new("/tmp") && *p != Path::new("/var"))
            .is_some_and(|p| fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink()))
    {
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
        open_opts.custom_flags(libc::O_NOFOLLOW);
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

    let allowed_exact = [
        home.join(".claude.json"),
        home.join(".claude").join(".credentials.json"),
        home.join(".config").join("cage").join("config.json"),
        home.join(".local").join("share").join("opencode").join("auth.json"),
        home.join(".aws").join("credentials"),
        home.join(".npmrc"),
        home.join(".pypirc"),
        home.join(".netrc"),
        home.join(".codex").join("auth.json"),
        home.join(".gemini").join("oauth_creds.json"),
        home.join(".config").join("gh").join("hosts.yml"),
        home.join(".kube").join("config"),
        home.join(".docker").join("config.json"),
        home.join(".git-credentials"),
    ];
    let is_ssh_privkey = expanded.parent() == Some(&home.join(".ssh"))
        && expanded
            .file_name()
            .and_then(|s| s.to_str())
            .map(|n| n.starts_with("id_") && !n.ends_with(".pub"))
            .unwrap_or(false);
    let is_private_key_ext = matches!(
        expanded.extension().and_then(|s| s.to_str()),
        Some("pem" | "key")
    ) && {
        let mut head = Vec::new();
        let _ = (&file).take(64 * 1024).read_to_end(&mut head);
        String::from_utf8_lossy(&head).contains("PRIVATE KEY")
    };

    if !allowed_exact.contains(&expanded) && !is_ssh_privkey && !is_private_key_ext {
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
        opts.custom_flags(libc::O_NOFOLLOW);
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
    let dir = if start.is_file() {
        start.parent()?
    } else {
        start
    };
    dir.ancestors()
        .find(|p| p.join(".git").exists())
        .map(|p| p.to_path_buf())
}

/// Safely append `.env` and `.env.*` to `.gitignore` inside a Git repository.
pub fn fix_gitignore_env(env_or_repo_path: &str) -> Result<String> {
    let p = PathBuf::from(env_or_repo_path);
    let repo_dir = find_git_repo_root(&p).ok_or_else(|| {
        CageError::SafetyBlocked(format!(
            "Target directory is not a Git repository: {}",
            p.display()
        ))
    })?;

    let gitignore = repo_dir.join(".gitignore");
    let (existing, mut file) = open_gitignore_safely_for_append(&gitignore)?;
    let has_exact_env = existing.lines().any(|l| {
        matches!(
            l.trim(),
            ".env" | "/.env" | ".env*" | "/.env*" | "*.env" | "/*.env"
        )
    });
    let has_env_wildcard = existing
        .lines()
        .any(|l| matches!(l.trim(), ".env*" | "/.env*" | ".env.*" | "/.env.*"));
    let has_example_negation = existing
        .lines()
        .any(|l| matches!(l.trim(), "!.env.example" | "!/.env.example"));
    if has_exact_env && has_env_wildcard {
        return Ok(format!(".env is already ignored in {}", gitignore.display()));
    }

    if !existing.is_empty() && !existing.ends_with('\n') {
        writeln!(file)?;
    }
    writeln!(file, "\n# Added by cage security audit")?;
    if !has_exact_env {
        writeln!(file, ".env")?;
    }
    if !has_env_wildcard {
        writeln!(file, ".env.*")?;
    }
    if !has_example_negation {
        writeln!(file, "!.env.example")?;
    }
    Ok(format!("Added .env rules to {}", gitignore.display()))
}

/// Safely append `*.pem` and `*.key` to `.gitignore` inside a Git repository.
pub fn fix_gitignore_keys(target: &str) -> Result<String> {
    let p = PathBuf::from(target);
    let repo_dir = find_git_repo_root(&p).ok_or_else(|| {
        CageError::SafetyBlocked(format!(
            "Target directory is not a Git repository: {}",
            p.display()
        ))
    })?;

    let gitignore = repo_dir.join(".gitignore");
    let (existing, mut file) = open_gitignore_safely_for_append(&gitignore)?;
    let has_pem = existing.lines().any(|l| matches!(l.trim(), "*.pem" | "/*.pem"));
    let has_key = existing.lines().any(|l| matches!(l.trim(), "*.key" | "/*.key"));
    if has_pem && has_key {
        return Ok(format!("Key patterns already ignored in {}", gitignore.display()));
    }

    if !existing.is_empty() && !existing.ends_with('\n') {
        writeln!(file)?;
    }
    writeln!(file, "\n# Added by cage key audit")?;
    if !has_pem {
        writeln!(file, "*.pem")?;
    }
    if !has_key {
        writeln!(file, "*.key")?;
    }
    Ok(format!("Added private key rules to {}", gitignore.display()))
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

