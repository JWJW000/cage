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

pub(super) fn run_git_diff_capped(
    root: &Path,
    args: &[String],
    max_bytes: usize,
) -> crate::Result<(Vec<u8>, bool)> {
    let mut child = super::safe_git_cmd(root)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stderr_handle = child.stderr.take().map(|err| {
        std::thread::spawn(move || {
            let mut s = Vec::new();
            let _ = err.take(8192).read_to_end(&mut s);
            s
        })
    });
    let mut buf = Vec::new();
    if let Some(pipe) = child.stdout.take() {
        let _ = pipe.take((max_bytes as u64).saturating_add(1)).read_to_end(&mut buf);
    }
    if buf.len() > max_bytes {
        let _ = child.kill();
        let _ = child.wait();
        if let Some(h) = stderr_handle.take() {
            let _ = h.join();
        }
        buf.truncate(max_bytes);
        return Ok((buf, true));
    }
    let status = child.wait()?;
    let err_bytes = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    if !status.success() {
        return Err(crate::CageError::Command(format!(
            "读取 Git Diff 失败：{}",
            String::from_utf8_lossy(&err_bytes).trim()
        )));
    }
    Ok((buf, false))
}

pub(super) fn read_confined_repo_file_bytes(root: &Path, rel: &str, max_bytes: usize) -> Option<Vec<u8>> {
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
    f.take(max_bytes as u64).read_to_end(&mut buf).ok()?;
    Some(buf)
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
        let Some((bytes, truncated)) =
            read_git_blob_capped(root, ":.cageignore", MAX_CAGEIGNORE_BYTES as usize)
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

pub(super) fn matches_cageignore(path: &str, patterns: &[String]) -> bool {
    let clean = path.trim_start_matches("./");
    for pat in patterns {
        if let Some(dir) = pat.strip_suffix('/') {
            if clean == dir || clean.starts_with(&format!("{dir}/")) {
                return true;
            }
        } else if pat.contains('*') {
            let parts: Vec<&str> = pat.split('*').collect();
            let last_idx = parts.len() - 1;
            let mut rest = clean;
            let mut ok = true;
            for (idx, part) in parts.iter().enumerate() {
                if part.is_empty() {
                    continue;
                }
                if idx == 0 {
                    if let Some(r) = rest.strip_prefix(part) {
                        rest = r;
                    } else {
                        ok = false;
                        break;
                    }
                } else if idx == last_idx {
                    if !rest.ends_with(part) {
                        ok = false;
                        break;
                    }
                    rest = "";
                } else if let Some(pos) = rest.find(part) {
                    rest = &rest[pos + part.len()..];
                } else {
                    ok = false;
                    break;
                }
            }
            if ok {
                return true;
            }
        } else if clean == pat || clean.starts_with(&format!("{pat}/")) {
            return true;
        }
    }
    false
}

