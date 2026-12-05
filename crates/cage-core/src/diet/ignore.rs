use super::ClaudeIgnoreApplyResult;
use crate::{CageError, Result};
use chrono::Utc;
use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const MAX_IGNORE_BYTES: u64 = 256 * 1024;

pub(super) fn open_and_read_confined_file(
    path: &Path,
    allowed_root_canon: &Path,
    max_bytes: u64,
) -> Option<(PathBuf, u64, String)> {
    let canon = fs::canonicalize(path).ok()?;
    if !canon.starts_with(allowed_root_canon) {
        return None;
    }
    let pre_meta = fs::symlink_metadata(&canon).ok()?;
    if !pre_meta.is_file() || pre_meta.len() > max_bytes {
        return None;
    }
    let f = crate::system::open_regular_nofollow(&canon)?;
    let meta = f.metadata().ok()?;
    if !meta.is_file() || meta.len() > max_bytes {
        return None;
    }
    let mut buf = Vec::new();
    if f.take(max_bytes + 1).read_to_end(&mut buf).is_err() || buf.len() as u64 > max_bytes {
        return None;
    }
    let text = String::from_utf8(buf).ok()?;
    Some((canon, meta.len(), text))
}

pub(super) fn read_existing_ignore_patterns(root: &Path) -> Vec<String> {
    let mut patterns = Vec::new();
    let root_canon = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    for file in [".claudeignore", ".cursorignore"] {
        let p = root.join(file);
        let Some((_, _, raw)) = open_and_read_confined_file(&p, &root_canon, MAX_IGNORE_BYTES)
        else {
            continue;
        };
        let raw = raw.strip_prefix('\u{FEFF}').unwrap_or(&raw);
        for line in raw.lines() {
            let t = line.trim();
            if !t.is_empty() && !t.starts_with('#') {
                patterns.push(t.to_string());
            }
        }
    }
    patterns
}

fn wildcard_glob_match(pat: &str, text: &str) -> bool {
    let parts: Vec<&str> = pat.split('*').collect();
    if parts.len() == 1 {
        return text == pat;
    }
    let last_idx = parts.len() - 1;
    let mut rest = text;
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if idx == 0 {
            let Some(r) = rest.strip_prefix(part) else {
                return false;
            };
            rest = r;
        } else if idx == last_idx {
            if !rest.ends_with(part) {
                return false;
            }
            rest = "";
        } else if let Some(pos) = rest.find(part) {
            rest = &rest[pos + part.len()..];
        } else {
            return false;
        }
    }
    true
}

pub(super) fn pattern_matches_rel_single(raw_pattern: &str, rel: &str) -> bool {
    let mut p = raw_pattern.trim();
    if let Some(unescaped) = p.strip_prefix("\\#") {
        p = unescaped;
        let full = format!("#{p}");
        return pattern_matches_rel_core(&full, rel);
    }
    if let Some(unescaped) = p.strip_prefix("\\!") {
        p = unescaped;
        let full = format!("!{p}");
        return pattern_matches_rel_core(&full, rel);
    }
    pattern_matches_rel_core(p, rel)
}

fn pattern_matches_rel_plain(p: &str, rel: &str) -> bool {
    if p.contains('*') {
        if p.contains('/') {
            return wildcard_glob_match(p, rel);
        }
        let fname = rel.rsplit('/').next().unwrap_or(rel);
        return wildcard_glob_match(p, rel) || wildcard_glob_match(p, fname);
    }
    rel == p || rel.starts_with(&format!("{p}/"))
}

fn pattern_matches_rel_core(raw_pattern: &str, rel: &str) -> bool {
    let rel = rel.trim_start_matches("./");
    let mut p = raw_pattern
        .trim()
        .trim_start_matches("./")
        .trim_end_matches('/');
    let mut has_leading_globstar = false;
    while let Some(rest) = p.strip_prefix("**/") {
        has_leading_globstar = true;
        p = rest.trim_start_matches("./");
    }
    if p.is_empty() {
        return false;
    }
    if has_leading_globstar {
        if pattern_matches_rel_plain(p, rel) {
            return true;
        }
        for (idx, _) in rel.match_indices('/') {
            let suffix = &rel[idx + 1..];
            if pattern_matches_rel_plain(p, suffix) {
                return true;
            }
        }
        return false;
    }
    pattern_matches_rel_plain(p, rel)
}

pub(super) fn is_rel_ignored_by_patterns(patterns: &[String], rel: &str) -> bool {
    let mut ignored = false;
    for pat in patterns {
        let trimmed = pat.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(neg) = trimmed.strip_prefix('!') {
            if pattern_matches_rel_single(neg, rel) {
                ignored = false;
            }
        } else if pattern_matches_rel_single(trimmed, rel) {
            ignored = true;
        }
    }
    ignored
}

pub(super) fn suggest_ignore_pattern_for_rel(rel: &str) -> String {
    let parts: Vec<&str> = rel.split('/').collect();
    if let Some(&top) = parts.first() {
        if matches!(
            top,
            "dist"
                | "build"
                | "out"
                | "coverage"
                | "storybook-static"
                | "vendor"
                | "third_party"
                | "logs"
                | "tmp"
                | "data"
                | "datasets"
                | "snapshots"
                | "artifacts"
        ) && parts.len() > 1
        {
            return format!("{top}/");
        }
    }
    if rel.ends_with(".min.js") {
        return "*.min.js".into();
    }
    if rel.ends_with(".map") {
        return "*.map".into();
    }
    if rel.ends_with(".jsonl") {
        return "*.jsonl".into();
    }
    if rel.ends_with(".log") {
        return "*.log".into();
    }
    if rel.starts_with('#') || rel.starts_with('!') {
        return format!("\\{rel}");
    }
    rel.to_string()
}

pub(super) fn git_ignored_set(root: &Path, rel_paths: &[String]) -> HashSet<String> {
    if rel_paths.is_empty() || !root.join(".git").exists() {
        return HashSet::new();
    }
    let Ok(mut child) = Command::new("git")
        .current_dir(root)
        .args([
            "--no-optional-locks",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "check-ignore",
            "-z",
            "--stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return HashSet::new();
    };
    let stdin_opt = child.stdin.take();
    let stdout_opt = child.stdout.take();
    // Write stdin and drain stdout concurrently to eliminate POSIX pipe buffer deadlocks
    // when inspecting repositories with hundreds or thousands of large files.
    let stdout_bytes = std::thread::scope(|s| {
        let writer = s.spawn(move || {
            if let Some(mut stdin) = stdin_opt {
                for p in rel_paths {
                    if stdin.write_all(p.as_bytes()).is_err() || stdin.write_all(&[0]).is_err() {
                        break;
                    }
                }
            }
        });
        let mut buf = Vec::new();
        if let Some(mut stdout) = stdout_opt {
            let _ = stdout.read_to_end(&mut buf);
        }
        let _ = writer.join();
        buf
    });
    let _ = child.wait();
    stdout_bytes
        .split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).replace('\\', "/"))
        .collect()
}

/// Safely append sanitized ignore patterns into `<project_path>/.claudeignore` using
/// `O_NOFOLLOW` bounded read and atomic temp-file rename.
pub fn apply_claudeignore_diet(
    project_path: &str,
    patterns: &[String],
    dry_run: bool,
) -> Result<ClaudeIgnoreApplyResult> {
    let root = fs::canonicalize(project_path).unwrap_or_else(|_| PathBuf::from(project_path));
    if !root.is_dir() {
        return Err(CageError::NotFound(format!(
            "项目目录不存在：{}",
            root.display()
        )));
    }
    let ignore_path = root.join(".claudeignore");
    let mut existing_raw = String::new();
    #[cfg(unix)]
    let mut existing_mode: Option<u32> = None;

    match fs::symlink_metadata(&ignore_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CageError::SafetyBlocked(
                    "拒绝写入符号链接形态的 .claudeignore".into(),
                ));
            }
            if !meta.is_file() {
                return Err(CageError::SafetyBlocked(
                    "拒绝写入非普通文件形态的 .claudeignore".into(),
                ));
            }
            let mut opts = fs::OpenOptions::new();
            opts.read(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(libc::O_NOFOLLOW);
            }
            let f = opts.open(&ignore_path)?;
            let fmeta = f.metadata()?;
            if !fmeta.is_file() {
                return Err(CageError::SafetyBlocked(
                    "拒绝写入非普通文件形态的 .claudeignore".into(),
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                existing_mode = Some(fmeta.permissions().mode() & 0o777);
            }
            let mut bytes = Vec::new();
            f.take(MAX_IGNORE_BYTES + 1).read_to_end(&mut bytes)?;
            if bytes.len() as u64 > MAX_IGNORE_BYTES {
                return Err(CageError::SafetyBlocked(
                    ".claudeignore 体积超过 256 KB 安全上限，已中止写入".into(),
                ));
            }
            existing_raw = String::from_utf8(bytes).map_err(|_| {
                CageError::Command(
                    ".claudeignore 包含非 UTF-8 字节，已中止写入以防覆盖原有规则".into(),
                )
            })?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(CageError::Io(e)),
    }

    let existing_set: HashSet<String> = existing_raw
        .strip_prefix('\u{FEFF}')
        .unwrap_or(&existing_raw)
        .lines()
        .map(|l| {
            l.trim()
                .trim_start_matches("./")
                .trim_end_matches('/')
                .to_string()
        })
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();

    let mut added_patterns = Vec::new();
    let mut skipped_patterns = Vec::new();
    let mut seen_new = HashSet::new();

    for raw in patterns {
        let trimmed = raw.trim().trim_start_matches("./");
        let stripped_wildcards = trimmed.trim_matches(|c| matches!(c, '*' | '/' | '.'));
        if trimmed.is_empty()
            || stripped_wildcards.is_empty()
            || trimmed.contains('\n')
            || trimmed.contains('\r')
            || trimmed.contains('\0')
            || trimmed.starts_with('/')
            || trimmed.contains("..")
        {
            skipped_patterns.push(raw.clone());
            continue;
        }
        let pat = if trimmed.starts_with('#') || trimmed.starts_with('!') {
            format!("\\{trimmed}")
        } else {
            trimmed.to_string()
        };
        let norm_key = pat.trim_start_matches("./").trim_end_matches('/').to_string();
        if existing_set.contains(&norm_key) || !seen_new.insert(norm_key) {
            skipped_patterns.push(pat);
            continue;
        }
        added_patterns.push(pat);
    }

    if !dry_run && !added_patterns.is_empty() {
        let mut next = existing_raw;
        if !next.is_empty() && !next.ends_with('\n') {
            next.push('\n');
        }
        if !next.contains("# Added by cage diet") {
            if !next.is_empty() {
                next.push('\n');
            }
            next.push_str("# Added by cage diet\n");
        }
        for pat in &added_patterns {
            next.push_str(pat);
            next.push('\n');
        }

        let tmp_name = format!(
            ".claudeignore.cage.{}.{}.tmp",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );
        let tmp_path = root.join(tmp_name);
        let mut w_opts = fs::OpenOptions::new();
        w_opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            w_opts
                .mode(existing_mode.unwrap_or(0o644))
                .custom_flags(libc::O_NOFOLLOW);
        }
        let mut tmp_file = w_opts.open(&tmp_path)?;
        if let Err(e) = tmp_file
            .write_all(next.as_bytes())
            .and_then(|_| tmp_file.sync_all())
        {
            let _ = fs::remove_file(&tmp_path);
            return Err(CageError::Io(e));
        }
        drop(tmp_file);
        if let Ok(meta) = fs::symlink_metadata(&ignore_path) {
            if meta.file_type().is_symlink() || !meta.is_file() {
                let _ = fs::remove_file(&tmp_path);
                return Err(CageError::SafetyBlocked(
                    "拒绝覆盖符号链接形态的 .claudeignore".into(),
                ));
            }
        }
        if let Err(e) = fs::rename(&tmp_path, &ignore_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(CageError::Io(e));
        }
    }

    Ok(ClaudeIgnoreApplyResult {
        file_path: ignore_path.display().to_string(),
        dry_run,
        added_patterns,
        skipped_patterns,
    })
}
