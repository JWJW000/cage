use super::MAX_CAGEIGNORE_BYTES;
use std::fs::OpenOptions;
use std::io::Read;
use std::path::{Component, Path};
use std::process::Stdio;

pub(super) fn is_lockfile(path: &str) -> bool {
    let fname = Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(path);
    matches!(
        fname,
        "Cargo.lock"
            | "package-lock.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "poetry.lock"
            | "Pipfile.lock"
            | "Gemfile.lock"
            | "composer.lock"
            | "go.sum"
            | "bun.lockb"
            | "bun.lock"
    )
}

fn is_test_or_fixture_segment(path: &str) -> bool {
    const EXEMPT: &[&str] = &[
        "test", "tests", "fixture", "fixtures", "example", "examples", "sample", "samples", "mock",
        "mocks",
    ];
    for comp in Path::new(path).components() {
        let Component::Normal(seg) = comp else {
            continue;
        };
        let s = seg.to_string_lossy().to_ascii_lowercase();
        if EXEMPT.iter().any(|e| s == *e) {
            return true;
        }
        if s.split(['-', '_', '.']).any(|tok| EXEMPT.contains(&tok)) {
            return true;
        }
    }
    false
}

pub(crate) fn is_forbidden_credential_file(path: &str) -> Option<&'static str> {
    let lower = path.to_ascii_lowercase();
    let fname = Path::new(&lower)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&lower);
    if (fname == ".env" || fname.starts_with(".env."))
        && !fname.contains("example")
        && !fname.contains("sample")
        && !fname.contains("template")
        && !fname.contains("schema")
    {
        return Some("真实 .env 环境变量文件");
    }
    if lower.ends_with(".claude/settings.local.json") || fname == "settings.local.json" {
        return Some(".claude/settings.local.json 本地权限配置");
    }
    if matches!(fname, "id_rsa" | "id_ed25519" | "id_ecdsa" | "id_dsa" | ".netrc") {
        return Some("私钥或明文认证文件");
    }
    if (fname.ends_with(".pem")
        || fname.ends_with(".key")
        || fname.ends_with(".p12")
        || fname.ends_with(".pfx"))
        && !is_test_or_fixture_segment(&lower)
    {
        return Some("私钥或证书文件");
    }
    None
}

fn parse_cageignore_raw(raw: &str) -> Vec<String> {
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.trim_start_matches("./").to_string())
        // Never allow catch-all wildcard patterns (`*`, `**`, `**/*`, `/*`) to disable secret scanning
        .filter(|l| {
            let stripped = l.trim_matches(|c| matches!(c, '*' | '/' | '.'));
            !stripped.is_empty()
        })
        .collect()
}

pub(super) fn read_git_blob_capped(root: &Path, spec: &str, max_bytes: usize) -> Option<(Vec<u8>, bool)> {
    let mut child = super::safe_git_cmd(root)
        .args(["cat-file", "-p", spec])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut buf = Vec::new();
    if let Some(pipe) = child.stdout.take() {
        let _ = pipe.take((max_bytes as u64).saturating_add(1)).read_to_end(&mut buf);
    }
    if buf.len() > max_bytes {
        let _ = child.kill();
        let _ = child.wait();
        buf.truncate(max_bytes);
        return Some((buf, true));
    }
    let status = child.wait().ok()?;
    if !status.success() {
        return None;
    }
    Some((buf, false))
}

pub(super) fn is_known_media_asset(path: &str) -> bool {
    let ext = Path::new(path)
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    matches!(
        ext.as_str(),
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "ico" | "icns" | "bmp" | "tif" | "tiff"
            | "woff" | "woff2" | "ttf" | "otf" | "eot"
            | "mp3" | "wav" | "ogg" | "flac" | "mp4" | "mov" | "webm" | "avi" | "mkv"
            | "pdf"
    )
}

pub(super) fn run_git_diff_capped<S: AsRef<std::ffi::OsStr>>(
    root: &Path,
    args: &[S],
    max_bytes: usize,
    disable_worktree_filters: bool,
) -> crate::Result<(Vec<u8>, bool)> {
    let mut cmd = if disable_worktree_filters {
        crate::system::safe_git_worktree_cmd(root)?
    } else {
        super::safe_git_cmd(root)
    };
    cmd.args(args);
    crate::system::run_cmd_stdout_capped(&mut cmd, max_bytes, "读取 Git Diff 失败：")
}

pub(super) fn read_confined_repo_file_bytes_capped(
    root: &Path,
    rel: &str,
    max_bytes: usize,
) -> Option<(Vec<u8>, bool)> {
    let rel_path = Path::new(rel);
    if rel_path.is_absolute()
        || !rel_path
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
    {
        return None;
    }
    let full = root.join(rel_path);
    let confined = crate::system::confined_non_symlink_under(root, &full, false)?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let f = opts.open(&confined).ok()?;
    if !f.metadata().ok()?.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    f.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    let truncated = buf.len() > max_bytes;
    if truncated {
        buf.truncate(max_bytes);
    }
    Some((buf, truncated))
}

pub(super) fn read_confined_repo_file_bytes(root: &Path, rel: &str, max_bytes: usize) -> Option<Vec<u8>> {
    read_confined_repo_file_bytes_capped(root, rel, max_bytes).map(|(b, _)| b)
}

pub(super) fn load_cageignore_patterns(root: &Path) -> Vec<String> {
    let Some(bytes) = read_confined_repo_file_bytes(root, ".cageignore", MAX_CAGEIGNORE_BYTES as usize + 1)
    else {
        return Vec::new();
    };
    if bytes.len() as u64 > MAX_CAGEIGNORE_BYTES {
        return Vec::new();
    }
    let Ok(raw) = String::from_utf8(bytes) else {
        return Vec::new();
    };
    parse_cageignore_raw(&raw)
}

pub(super) fn load_cageignore_patterns_for_mode(
    root: &Path,
    staged_only: bool,
    clean_base: Option<&str>,
) -> Vec<String> {
    if let Some(base) = clean_base {
        // Read `.cageignore` from the trusted base ref (NEVER untrusted PR `HEAD:.cageignore`).
        let spec = format!("{base}:.cageignore");
        let Some((bytes, truncated)) =
            read_git_blob_capped(root, &spec, MAX_CAGEIGNORE_BYTES as usize)
        else {
            return Vec::new();
        };
        if truncated {
            return Vec::new();
        }
        return parse_cageignore_raw(&String::from_utf8_lossy(&bytes));
    }
    if staged_only {
        // Read `.cageignore` from trusted `HEAD` (never the newly staged index) so a commit
        // cannot self-suppress its own leaked secrets by staging `.cageignore` alongside them.
        let Some((bytes, truncated)) =
            read_git_blob_capped(root, "HEAD:.cageignore", MAX_CAGEIGNORE_BYTES as usize)
        else {
            return Vec::new();
        };
        if truncated {
            return Vec::new();
        }
        return parse_cageignore_raw(&String::from_utf8_lossy(&bytes));
    }
    load_cageignore_patterns(root)
}

fn glob_match_path_bytes(pat: &[u8], text: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;
    let mut star_crosses_slash = false;

    while ti < text.len() {
        if pi + 1 < pat.len() && pat[pi] == b'*' && pat[pi + 1] == b'*' {
            while pi < pat.len() && pat[pi] == b'*' {
                pi += 1;
            }
            if pi < pat.len() && pat[pi] == b'/' {
                // `**/` can match zero directory segments (e.g. `a/**/b` matches `a/b`)
                if glob_match_path_bytes(&pat[pi + 1..], &text[ti..]) {
                    return true;
                }
            }
            star_pi = Some(pi);
            star_ti = ti;
            star_crosses_slash = true;
            continue;
        }
        if pi < pat.len() && pat[pi] == b'*' {
            star_pi = Some(pi + 1);
            star_ti = ti;
            star_crosses_slash = false;
            pi += 1;
            continue;
        }
        if pi < pat.len() && pat[pi] == text[ti] {
            pi += 1;
            ti += 1;
            continue;
        }
        if let Some(sp) = star_pi {
            if !star_crosses_slash && text[star_ti] == b'/' {
                return false;
            }
            star_ti += 1;
            ti = star_ti;
            pi = sp;
            continue;
        }
        return false;
    }

    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }
    pi == pat.len()
}

pub(super) fn matches_cageignore(path: &str, patterns: &[String]) -> bool {
    let clean = path.trim_start_matches("./");
    for pat in patterns {
        if let Some(dir) = pat.strip_suffix('/') {
            if clean == dir || clean.starts_with(&format!("{dir}/")) {
                return true;
            }
        } else if pat.contains('*') {
            if glob_match_path_bytes(pat.as_bytes(), clean.as_bytes()) {
                return true;
            }
        } else if clean == pat || clean.starts_with(&format!("{pat}/")) {
            return true;
        }
    }
    false
}

