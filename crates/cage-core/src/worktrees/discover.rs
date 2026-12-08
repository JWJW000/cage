use crate::config::load_config;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

fn expand_tilde(raw: &str, home: &Path) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/") {
        home.join(rest)
    } else if raw == "~" {
        home.to_path_buf()
    } else {
        PathBuf::from(raw)
    }
}

pub(crate) fn find_git_root_or_self(dir: &Path) -> PathBuf {
    let mut cur = dir.to_path_buf();
    for _ in 0..6 {
        if cur.join(".git").exists() {
            return cur;
        }
        if !cur.pop() {
            break;
        }
    }
    dir.to_path_buf()
}

pub(crate) fn discover_repo_roots(extra_dirs: &[PathBuf]) -> Vec<PathBuf> {
    let home = match dirs::home_dir() {
        Some(h) => h,
        None => return vec![],
    };
    let cfg = load_config();
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut roots: Vec<PathBuf> = Vec::new();

    let mut push_dir = |p: PathBuf| {
        if !p.exists() || !p.is_dir() || p == Path::new("/") || p == home {
            return;
        }
        let canon = fs::canonicalize(&p).unwrap_or(p);
        if seen.insert(canon.clone()) {
            roots.push(canon);
        }
    };

    for d in extra_dirs {
        push_dir(find_git_root_or_self(d));
    }

    for pinned in &cfg.pinned_repos {
        let pb = expand_tilde(pinned.trim(), &home);
        if pb.is_dir() {
            push_dir(find_git_root_or_self(&pb));
        }
    }

    for parent_name in [
        "workPlace",
        "workSpace",
        "Projects",
        "Developer",
        "workspace",
        "code",
        "src",
    ] {
        let parent = home.join(parent_name);
        if let Ok(rd) = fs::read_dir(&parent) {
            for e in rd.flatten().take(40) {
                let p = e.path();
                if !p.is_dir() {
                    continue;
                }
                let fname = e.file_name().to_string_lossy().into_owned();
                if fname.starts_with('.') {
                    continue;
                }
                if p.join(".git").exists() {
                    push_dir(p);
                }
            }
        }
    }

    roots.truncate(32);
    roots
}
