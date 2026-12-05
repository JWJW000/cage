use super::assemble::{assemble_project_detail, empty_project_detail, AssembleProjectInput};
use super::sources::{
    collect_antigravity_memories, collect_claude_project_memory,
    collect_codex_memories_and_threads, collect_git_memory_timeline, collect_repo_memory_docs,
    read_markdown_doc,
};
use super::{
    ProjectMemoryDetail, ProjectMemorySummary, ProjectTruthAnchor, RawSourceDoc, RepoTruth,
    GLOBAL_PROJECT_PATH,
};
use crate::config::load_config;
use crate::memory_fix::sample_git_renames;
use crate::{CageError, Result};
use chrono::{DateTime, Utc};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use walkdir::WalkDir;

pub(crate) fn discover_project_roots(extra_dirs: &[PathBuf]) -> Vec<PathBuf> {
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

    for r in &cfg.memory_watch_roots {
        let pb = expand_tilde(r, &home);
        if pb.join(".git").exists() || has_memory_marker(&pb) {
            push_dir(pb);
        } else if let Ok(rd) = fs::read_dir(&pb) {
            for e in rd.flatten().take(30) {
                if e.path().is_dir() {
                    push_dir(e.path());
                }
            }
        }
    }

    for parent_name in ["workPlace", "workSpace", "Projects", "Developer", "workspace", "code"] {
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
                if p.join(".git").exists() || has_memory_marker(&p) {
                    push_dir(p);
                }
            }
        }
    }

    let agy_proj_dir = home.join(".gemini").join("config").join("projects");
    if let Ok(rd) = fs::read_dir(&agy_proj_dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            if let Some(txt) = crate::system::read_file_capped_nofollow(&p, 2 * 1024 * 1024) {
                if let Ok(v) = serde_json::from_str::<Value>(&txt) {
                    if let Some(res) = v.get("projectResources").and_then(|r| r.as_object()) {
                        for k in res.keys() {
                            if let Some(raw) = k.strip_prefix("file://") {
                                push_dir(PathBuf::from(raw));
                            } else if k.starts_with('/') {
                                push_dir(PathBuf::from(k));
                            }
                        }
                    }
                }
            }
        }
    }

    roots.truncate(28);
    roots
}

fn has_memory_marker(dir: &Path) -> bool {
    const MARKERS: &[&str] = &[
        "CLAUDE.md",
        "AGENTS.md",
        "GEMINI.md",
        "LESSONS.md",
        "MEMORY.md",
        "PROJECT_MEMORY.md",
        "KNOWLEDGE.md",
        "RUNBOOK.md",
        "DELIVERY.md",
        "SOUL.md",
        ".cursorrules",
        "docs",
        "README.md",
        "ARCHITECTURE.md",
    ];
    MARKERS.iter().any(|m| dir.join(m).exists())
}

pub(crate) fn find_git_root_or_self(dir: &Path) -> PathBuf {
    let mut cur = dir.to_path_buf();
    for _ in 0..5 {
        if cur.join(".git").exists() {
            return cur;
        }
        if !cur.pop() {
            break;
        }
    }
    dir.to_path_buf()
}

pub(super) fn expand_tilde(raw: &str, home: &Path) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/") {
        home.join(rest)
    } else {
        PathBuf::from(raw)
    }
}

pub(crate) fn collect_all_raw_docs_for_project(project_path: &str) -> Result<Vec<RawSourceDoc>> {
    if project_path == GLOBAL_PROJECT_PATH {
        return Ok(collect_global_raw_docs());
    }
    let pb = PathBuf::from(project_path);
    if !pb.is_dir() {
        return Err(CageError::NotFound(format!("项目目录不存在: {project_path}")));
    }
    let root = fs::canonicalize(&pb).unwrap_or(pb);
    let name = root
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| root.display().to_string());
    let path_str = root.display().to_string();
    let mut raw_docs = collect_repo_memory_docs(&root);
    let mut dummy_timeline = Vec::new();
    if let Some(home) = dirs::home_dir() {
        collect_claude_project_memory(&home, &root, &mut raw_docs, &mut dummy_timeline, true);
        collect_codex_memories_and_threads(&home, &name, &path_str, &mut raw_docs, &mut dummy_timeline);
        collect_antigravity_memories(&home, &path_str, &mut raw_docs, &mut dummy_timeline);
    }
    Ok(raw_docs)
}

fn collect_global_raw_docs() -> Vec<RawSourceDoc> {
    let home = match dirs::home_dir() {
        Some(h) => h,
        None => return vec![],
    };
    let Ok(canon_home) = fs::canonicalize(&home) else {
        return vec![];
    };
    let mut raw_docs = Vec::new();
    let global_files: Vec<(&str, &str, PathBuf, bool)> = vec![
        ("Claude Code", "CLAUDE.md", home.join(".claude").join("CLAUDE.md"), false),
        ("Codex CLI", "AGENTS.md", home.join(".codex").join("AGENTS.md"), false),
        ("ZCode", "AGENTS.md", home.join(".zcode").join("AGENTS.md"), false),
        ("Gemini CLI", "GEMINI.md", home.join(".gemini").join("GEMINI.md"), false),
        ("DeepSeek Harness", "prompt-inject.md", home.join(".dsh").join("prompt-inject.md"), true),
    ];
    for (agent, title, path, is_archive) in global_files {
        if let Some(doc) = read_markdown_doc(
            &path,
            if is_archive { "agent_memory" } else { "instruction" },
            agent,
            title,
            is_archive,
            is_archive,
            &canon_home,
        ) {
            raw_docs.push(doc);
        }
    }
    let agy_rules = home.join(".gemini").join("config").join("rules");
    if fs::symlink_metadata(&agy_rules).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir()) {
        if let Ok(canon_agy) = fs::canonicalize(&agy_rules) {
            if canon_agy.starts_with(&canon_home) {
                if let Ok(rd) = fs::read_dir(&agy_rules) {
                    for e in rd.flatten() {
                        let p = e.path();
                        if !fs::symlink_metadata(&p)
                            .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
                        {
                            continue;
                        }
                        if p.extension().and_then(|s| s.to_str()) == Some("md") {
                            let title = p
                                .file_name()
                                .map(|s| s.to_string_lossy().into_owned())
                                .unwrap_or_default();
                            if let Some(doc) = read_markdown_doc(
                                &p,
                                "instruction",
                                "Antigravity 规则",
                                &title,
                                false,
                                false,
                                &canon_agy,
                            ) {
                                raw_docs.push(doc);
                            }
                        }
                    }
                }
            }
        }
    }
    let orca_bots = home.join(".orca").join("bots");
    if fs::symlink_metadata(&orca_bots).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir()) {
        if let Ok(canon_orca) = fs::canonicalize(&orca_bots) {
            if canon_orca.starts_with(&canon_home) {
                for entry in WalkDir::new(&orca_bots).max_depth(3).into_iter().flatten() {
                    if entry.file_type().is_file() {
                        let fname = entry.file_name().to_string_lossy();
                        if matches!(fname.as_ref(), "MEMORY.md" | "SOUL.md" | "AGENTS.md") {
                            let rel = entry
                                .path()
                                .strip_prefix(&orca_bots)
                                .map(|r| format!("orca/{}", r.display()))
                                .unwrap_or_else(|_| fname.to_string());
                            if let Some(doc) = read_markdown_doc(
                                entry.path(),
                                "agent_memory",
                                "Orca Bot",
                                &rel,
                                false,
                                false,
                                &canon_orca,
                            ) {
                                raw_docs.push(doc);
                            }
                        }
                    }
                }
            }
        }
    }
    let pi_daily = home.join(".pi").join("agent").join("memory").join("daily");
    if fs::symlink_metadata(&pi_daily).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir()) {
        if let Ok(canon_pi) = fs::canonicalize(&pi_daily) {
            if canon_pi.starts_with(&canon_home) {
                if let Ok(rd) = fs::read_dir(&pi_daily) {
                    for e in rd.flatten().take(8) {
                        let p = e.path();
                        if !fs::symlink_metadata(&p)
                            .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
                        {
                            continue;
                        }
                        let title = p
                            .file_name()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        if let Some(doc) = read_markdown_doc(
                            &p,
                            "agent_memory",
                            "Pi 每日记忆",
                            &title,
                            false,
                            false,
                            &canon_pi,
                        ) {
                            raw_docs.push(doc);
                        }
                    }
                }
            }
        }
    }
    raw_docs
}

fn assemble_global_memory_detail(
    raw_docs: Vec<RawSourceDoc>,
    summary_only: bool,
) -> ProjectMemoryDetail {
    let truth = RepoTruth {
        root: None,
        anchor: ProjectTruthAnchor {
            package_manager: None,
            tech_stack: vec!["跨 Agent 全局规则与常驻记忆".into()],
            declared_deps_count: 0,
            real_files_count: 0,
            top_dirs: vec![],
            recent_hot_dirs: vec![],
            git_branch: None,
            last_commit_at: None,
        },
        rel_paths: HashSet::new(),
        basenames: HashSet::new(),
        top_dirs_all: HashSet::new(),
        package_managers: HashSet::new(),
        deps: HashSet::new(),
        scripts: HashSet::new(),
        last_commit_dt: None,
        hot_dirs: HashSet::new(),
        renamed_paths: HashMap::new(),
    };

    assemble_project_detail(AssembleProjectInput {
        project_path: GLOBAL_PROJECT_PATH,
        project_name: "全局跨项目记忆",
        is_global: true,
        is_git: false,
        include_architecture: false,
        summary_only,
        raw_docs,
        truth,
        timeline: vec![],
    })
}

pub(super) fn inspect_global_memory() -> ProjectMemoryDetail {
    if dirs::home_dir().is_none() {
        return empty_project_detail(GLOBAL_PROJECT_PATH, "全局跨项目记忆", true);
    }
    assemble_global_memory_detail(collect_global_raw_docs(), false)
}

pub(super) fn inspect_global_memory_summary() -> Option<ProjectMemorySummary> {
    dirs::home_dir()?;
    let raw_docs = collect_global_raw_docs();
    if raw_docs.is_empty() {
        return None;
    }
    let detail = assemble_global_memory_detail(raw_docs, true);
    (detail.summary.total_sources > 0).then_some(detail.summary)
}

fn inspect_project_memory_with_mode(
    root: &Path,
    include_deep_sources: bool,
    summary_only: bool,
) -> ProjectMemoryDetail {
    let name = root
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| root.display().to_string());
    let path_str = root.display().to_string();
    let is_git = root.join(".git").exists();
    let include_detail_git = !summary_only;

    let home = dirs::home_dir();
    let home_ref = home.as_deref();
    let name_ref = name.as_str();
    let path_ref = path_str.as_str();

    if summary_only && !include_deep_sources {
        let mut raw_docs = collect_repo_memory_docs(root);
        let mut timeline = Vec::new();
        if let Some(h) = home_ref {
            collect_claude_project_memory(h, root, &mut raw_docs, &mut timeline, false);
        }
        if raw_docs.is_empty() {
            return empty_project_detail(&path_str, &name, false);
        }
        let truth = build_repo_truth_with_options(root, is_git, false);
        return assemble_project_detail(AssembleProjectInput {
            project_path: &path_str,
            project_name: &name,
            is_global: false,
            is_git,
            include_architecture: false,
            summary_only: true,
            raw_docs,
            truth,
            timeline,
        });
    }

    let (truth, raw_docs, mut timeline, git_timeline) = std::thread::scope(|s| {
        let h_truth = s.spawn(|| build_repo_truth_with_options(root, is_git, include_detail_git));
        let h_docs = s.spawn(move || {
            let mut docs = collect_repo_memory_docs(root);
            let mut tl = Vec::new();
            if let Some(h) = home_ref {
                collect_claude_project_memory(h, root, &mut docs, &mut tl, include_deep_sources);
                if include_deep_sources {
                    collect_codex_memories_and_threads(h, name_ref, path_ref, &mut docs, &mut tl);
                    collect_antigravity_memories(h, path_ref, &mut docs, &mut tl);
                }
            }
            (docs, tl)
        });
        let h_git_tl = s.spawn(move || {
            let mut tl = Vec::new();
            if home_ref.is_some() && include_deep_sources && is_git {
                collect_git_memory_timeline(root, &mut tl);
            }
            tl
        });
        let truth = h_truth
            .join()
            .unwrap_or_else(|_| build_repo_truth_with_options(root, is_git, include_detail_git));
        let (docs, tl) = h_docs.join().unwrap_or_default();
        let git_tl = h_git_tl.join().unwrap_or_default();
        (truth, docs, tl, git_tl)
    });
    timeline.extend(git_timeline);

    assemble_project_detail(AssembleProjectInput {
        project_path: &path_str,
        project_name: &name,
        is_global: false,
        is_git,
        include_architecture: include_deep_sources && !summary_only,
        summary_only,
        raw_docs,
        truth,
        timeline,
    })
}

pub(super) fn inspect_project_summary(root: &Path) -> ProjectMemorySummary {
    inspect_project_memory_with_mode(root, false, true).summary
}

pub(super) fn inspect_project_memory_internal(
    root: &Path,
    include_deep_sources: bool,
) -> ProjectMemoryDetail {
    inspect_project_memory_with_mode(root, include_deep_sources, false)
}

pub(crate) fn collect_repo_rel_paths(root: &Path) -> HashSet<String> {
    build_repo_truth_with_options(root, root.join(".git").exists(), false).rel_paths
}

fn build_repo_truth_with_options(
    root: &Path,
    is_git: bool,
    include_detail_git: bool,
) -> RepoTruth {
    let mut rel_paths = HashSet::new();
    let mut basenames = HashSet::new();
    let mut top_dirs = Vec::new();
    let mut top_dirs_all = HashSet::new();
    let mut deps = HashSet::new();
    let mut scripts = HashSet::new();
    let mut tech_stack = Vec::new();

    if let Ok(rd) = fs::read_dir(root) {
        for e in rd.flatten() {
            let fname = e.file_name().to_string_lossy().into_owned();
            if e.path().is_dir() && fname != ".git" {
                top_dirs_all.insert(fname.to_ascii_lowercase());
                if !fname.starts_with('.')
                    && !matches!(fname.as_str(), "node_modules" | "target" | "dist" | "__pycache__")
                {
                    top_dirs.push(fname);
                }
            }
        }
    }
    top_dirs.sort();
    top_dirs.truncate(12);

    let mut file_count = 0usize;
    let mut pkg_json_paths: Vec<PathBuf> = Vec::new();
    let mut used_git_index = false;

    let (ls_files_out, git_activity, renamed_paths) = if is_git {
        std::thread::scope(|s| {
            let h_ls = s.spawn(|| {
                Command::new("git")
                    .current_dir(root)
                    .args([
                        "--no-optional-locks",
                        "-c",
                        "core.fsmonitor=false",
                        "ls-files",
                        "--cached",
                        "--others",
                        "--exclude-standard",
                    ])
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
            });
            let h_act = s.spawn(|| sample_git_activity(root, include_detail_git));
            let h_ren = s.spawn(|| {
                if include_detail_git {
                    sample_git_renames(root)
                } else {
                    HashMap::new()
                }
            });
            (
                h_ls.join().ok().flatten(),
                h_act.join().unwrap_or_else(|_| (None, None, HashSet::new())),
                h_ren.join().unwrap_or_default(),
            )
        })
    } else {
        (None, (None, None, HashSet::new()), HashMap::new())
    };
    let (git_branch, last_commit_dt, hot_dirs) = git_activity;

    if let Some(out) = ls_files_out {
        used_git_index = true;
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let rel_s = line.trim().replace('\\', "/");
            if rel_s.is_empty() {
                continue;
            }
            file_count += 1;
            if let Some(bn) = rel_s.rsplit('/').next() {
                basenames.insert(bn.to_string());
                if bn == "package.json" && pkg_json_paths.len() < 16 {
                    pkg_json_paths.push(root.join(&rel_s));
                }
            }
            // Also register every parent directory prefix so directory checks match!
            let mut cur = rel_s.as_str();
            while let Some((parent, _)) = cur.rsplit_once('/') {
                if !rel_paths.insert(parent.to_string()) {
                    break;
                }
                cur = parent;
            }
            rel_paths.insert(rel_s);
        }
    }

    if !used_git_index {
        let walker = WalkDir::new(root)
            .max_depth(8)
            .into_iter()
            .filter_entry(|e| {
                let n = e.file_name().to_string_lossy();
                !matches!(
                    n.as_ref(),
                    ".git"
                        | "node_modules"
                        | "target"
                        | "dist"
                        | "build"
                        | ".venv"
                        | "venv"
                        | "__pycache__"
                        | ".next"
                        | ".nuxt"
                        | "vendor"
                        | ".pytest_cache"
                        | ".mypy_cache"
                )
            });

        for entry in walker.flatten() {
            if file_count >= 15_000 {
                break;
            }
            if let Ok(rel) = entry.path().strip_prefix(root) {
                let rel_s = rel.to_string_lossy().replace('\\', "/");
                if !rel_s.is_empty() {
                    rel_paths.insert(rel_s.clone());
                    if let Some(bn) = entry.file_name().to_str() {
                        basenames.insert(bn.to_string());
                        if bn == "package.json" && entry.file_type().is_file() && pkg_json_paths.len() < 16 {
                            pkg_json_paths.push(entry.path().to_path_buf());
                        }
                    }
                    if entry.file_type().is_file() {
                        file_count += 1;
                    }
                }
            }
        }
    }

    let mut package_managers = HashSet::new();
    if basenames.contains("pnpm-lock.yaml") || root.join("pnpm-lock.yaml").exists() {
        package_managers.insert("pnpm".to_string());
    }
    if basenames.contains("package-lock.json") || root.join("package-lock.json").exists() {
        package_managers.insert("npm".to_string());
    }
    if basenames.contains("yarn.lock") || root.join("yarn.lock").exists() {
        package_managers.insert("yarn".to_string());
    }
    if basenames.contains("bun.lock")
        || basenames.contains("bun.lockb")
        || root.join("bun.lock").exists()
        || root.join("bun.lockb").exists()
    {
        package_managers.insert("bun".to_string());
    }
    let package_manager = if package_managers.len() == 1 {
        package_managers.iter().next().cloned()
    } else if package_managers.len() > 1 {
        let mut list: Vec<String> = package_managers.iter().cloned().collect();
        list.sort();
        Some(list.join(" + "))
    } else {
        None
    };

    for pj_rel in ["package.json", "frontend/package.json", "apps/desktop/package.json", "apps/web/package.json", "apps/admin/package.json"] {
        let cand = root.join(pj_rel);
        if cand.exists() && !pkg_json_paths.contains(&cand) {
            pkg_json_paths.push(cand);
        }
    }
    let canon_root_truth = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    for pj in pkg_json_paths {
        let pj_in_canon = pj
            .strip_prefix(root)
            .map(|rel| canon_root_truth.join(rel))
            .unwrap_or(pj);
        let Some(safe_pj) =
            crate::system::confined_non_symlink_under(&canon_root_truth, &pj_in_canon, false)
        else {
            continue;
        };
        if let Some(txt) = crate::system::read_file_capped_nofollow(&safe_pj, 1024 * 1024) {
            if let Ok(v) = serde_json::from_str::<Value>(&txt) {
                if !tech_stack.contains(&"Node.js / TypeScript".to_string()) {
                    tech_stack.push("Node.js / TypeScript".into());
                }
                for sec in ["dependencies", "devDependencies"] {
                    if let Some(obj) = v.get(sec).and_then(|x| x.as_object()) {
                        for k in obj.keys() {
                            deps.insert(k.to_ascii_lowercase());
                        }
                    }
                }
                if let Some(obj) = v.get("scripts").and_then(|x| x.as_object()) {
                    for k in obj.keys() {
                        scripts.insert(k.clone());
                    }
                }
            }
        }
    }

    for cargo_rel in ["Cargo.toml", "src-tauri/Cargo.toml", "apps/desktop/src-tauri/Cargo.toml"] {
        let cand = canon_root_truth.join(cargo_rel);
        let Some(safe_cargo) =
            crate::system::confined_non_symlink_under(&canon_root_truth, &cand, false)
        else {
            continue;
        };
        if let Some(txt) = crate::system::read_file_capped_nofollow(&safe_cargo, 1024 * 1024) {
            if !tech_stack.contains(&"Rust".to_string()) {
                tech_stack.push("Rust".into());
            }
            if let Ok(v) = txt.parse::<toml::Value>() {
                for path_keys in [vec!["dependencies"], vec!["workspace", "dependencies"]] {
                    let mut cur = Some(&v);
                    for k in path_keys {
                        cur = cur.and_then(|c| c.get(k));
                    }
                    if let Some(tbl) = cur.and_then(|x| x.as_table()) {
                        for k in tbl.keys() {
                            deps.insert(k.to_ascii_lowercase());
                        }
                    }
                }
            }
        }
    }

    if root.join("pyproject.toml").exists() || root.join("requirements.txt").exists() {
        tech_stack.push("Python".into());
    }
    if root.join("go.mod").exists() || root.join("core/go.mod").exists() {
        tech_stack.push("Go".into());
    }
    if deps.contains("react") {
        tech_stack.push("React".into());
    }
    if deps.contains("vue") {
        tech_stack.push("Vue".into());
    }
    if deps.contains("next") {
        tech_stack.push("Next.js".into());
    }
    if deps.contains("@tauri-apps/api")
        || root.join("src-tauri/Cargo.toml").exists()
        || root.join("apps/desktop/src-tauri/Cargo.toml").exists()
    {
        tech_stack.push("Tauri 2".into());
    }

    let mut recent_hot_dirs: Vec<String> = hot_dirs.iter().cloned().collect();
    recent_hot_dirs.sort();
    recent_hot_dirs.truncate(6);

    RepoTruth {
        root: Some(root.to_path_buf()),
        anchor: ProjectTruthAnchor {
            package_manager,
            tech_stack,
            declared_deps_count: deps.len(),
            real_files_count: file_count,
            top_dirs,
            recent_hot_dirs,
            git_branch,
            last_commit_at: last_commit_dt.map(|d| d.to_rfc3339()),
        },
        rel_paths,
        basenames,
        top_dirs_all,
        package_managers,
        deps,
        scripts,
        last_commit_dt,
        hot_dirs,
        renamed_paths,
    }
}

fn sample_git_activity(
    root: &Path,
    include_branch: bool,
) -> (Option<String>, Option<DateTime<Utc>>, HashSet<String>) {
    let (branch, log_out) = std::thread::scope(|s| {
        let h_br = s.spawn(|| {
            if !include_branch {
                return None;
            }
            if let Some(git_dir) = crate::memory_sync::resolve_git_dir_pub(root) {
                if let Some(head_txt) =
                    crate::system::read_file_capped_nofollow(&git_dir.join("HEAD"), 4096)
                {
                    if let Some(b) = head_txt.trim().strip_prefix("ref: refs/heads/") {
                        if !b.is_empty() {
                            return Some(b.to_string());
                        }
                    }
                }
            }
            Command::new("git")
                .current_dir(root)
                .args([
                    "--no-optional-locks",
                    "-c",
                    "core.fsmonitor=false",
                    "rev-parse",
                    "--abbrev-ref",
                    "HEAD",
                ])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .filter(|s| !s.is_empty())
        });
        let h_log = s.spawn(|| {
            Command::new("git")
                .current_dir(root)
                .args([
                    "--no-optional-locks",
                    "-c",
                    "core.fsmonitor=false",
                    "log",
                    "-n",
                    "12",
                    "--name-only",
                    "--format=___CAGE_TS___%cI",
                ])
                .output()
                .ok()
                .filter(|o| o.status.success())
        });
        (h_br.join().ok().flatten(), h_log.join().ok().flatten())
    });

    let mut last_dt = None;
    let mut hot_dirs = HashSet::new();
    if let Some(out) = log_out {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let t = line.trim();
            if let Some(ts) = t.strip_prefix("___CAGE_TS___") {
                if last_dt.is_none() {
                    last_dt = DateTime::parse_from_rfc3339(ts.trim())
                        .ok()
                        .map(|d| d.with_timezone(&Utc));
                }
            } else if let Some((top, _)) = t.split_once('/') {
                if !top.is_empty() && !top.starts_with('.') {
                    hot_dirs.insert(top.to_string());
                }
            }
        }
    }
    (branch, last_dt, hot_dirs)
}
