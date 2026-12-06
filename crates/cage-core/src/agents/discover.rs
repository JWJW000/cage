use super::registry::{AgentSpec, AGENT_SPECS};
use super::DetectedAgent;
use crate::guard;
use crate::mcp;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

/// Discover all installed AI agents, desktop clients, CLIs, and orchestrators on this Mac.
pub fn discover_local_agents() -> Vec<DetectedAgent> {
    let mcp_servers = mcp::list_mcp_servers();
    let hooks = guard::list_agent_hooks();
    discover_local_agents_with(&mcp_servers, &hooks)
}

/// Fast variant reusing already-collected MCP servers & hook states to avoid duplicate disk/network probes.
pub fn discover_local_agents_with(
    mcp_servers: &[mcp::ManagedMcpServer],
    hooks: &[guard::AgentHookInfo],
) -> Vec<DetectedAgent> {
    let home = match dirs::home_dir() {
        Some(h) => h,
        None => return vec![],
    };

    let running_procs = collect_running_processes();

    let mut agents = Vec::new();

    for spec in AGENT_SPECS {
        let app_path = find_app_bundle(&home, spec.app_names);
        let bin_path = find_cli_binary(&home, spec.cli_bins);
        let config_dir = spec
            .config_rel_dirs
            .iter()
            .map(|r| home.join(r))
            .find(|p| p.exists());
        let mcp_path = spec
            .mcp_rel_paths
            .iter()
            .map(|r| home.join(r))
            .find(|p| p.exists());

        // Special guard for gemini-cli: ~/.gemini is also used by Antigravity,
        // so only count Gemini CLI as installed if `gemini` binary or `~/.gemini/settings.json` exists.
        let installed = if spec.id == "gemini" {
            bin_path.is_some() || home.join(".gemini").join("settings.json").exists()
        } else {
            app_path.is_some() || bin_path.is_some() || config_dir.is_some() || mcp_path.is_some()
        };

        if !installed {
            continue;
        }

        let running = is_agent_running(spec, &running_procs);

        let mcp_count = mcp_servers
            .iter()
            .filter(|s| s.source_id == spec.id)
            .count();

        let skills_count = count_entries_in_dirs(&home, spec.skill_rel_dirs);
        let rules_count = count_rules_in_paths(&home, spec.rule_rel_paths);
        let memory_sources_count = spec
            .memory_rel_paths
            .iter()
            .map(|r| home.join(r))
            .filter(|p| p.exists())
            .count();

        let (hook_supported, hook_installed) = match spec.hook_agent_id {
            Some(hid) => {
                let hi = hooks
                    .iter()
                    .find(|h| h.agent_id == hid)
                    .map(|h| h.installed)
                    .unwrap_or(false);
                (true, hi)
            }
            None => (false, false),
        };

        agents.push(DetectedAgent {
            id: spec.id.into(),
            name: spec.name.into(),
            category: spec.category.into(),
            installed: true,
            running,
            app_or_bin_path: app_path.or(bin_path).map(|p| p.display().to_string()),
            config_dir: config_dir.map(|p| display_tilde(&p, &home)),
            mcp_config_path: mcp_path.map(|p| display_tilde(&p, &home)),
            mcp_count,
            skills_count,
            rules_count,
            memory_sources_count,
            hook_supported,
            hook_installed,
            summary: spec.summary.into(),
        });
    }

    agents.sort_by(|a, b| {
        b.running
            .cmp(&a.running)
            .then((b.mcp_count + b.skills_count + b.memory_sources_count).cmp(&(a.mcp_count + a.skills_count + a.memory_sources_count)))
            .then(a.name.cmp(&b.name))
    });

    agents
}

fn find_app_bundle(home: &Path, names: &[&str]) -> Option<PathBuf> {
    let home_apps = home.join("Applications");
    for name in names {
        let sys = PathBuf::from("/Applications").join(name);
        if sys.exists() {
            return Some(sys);
        }
        let user = home_apps.join(name);
        if user.exists() {
            return Some(user);
        }
    }
    None
}

pub(super) fn normalize_path_lexical(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in p.components() {
        if !matches!(comp, std::path::Component::CurDir) {
            out.push(comp);
        }
    }
    out
}

pub(super) fn is_protected_system_path(path: &Path) -> bool {
    let normalized = normalize_path_lexical(path);
    let lower = normalized.to_string_lossy().to_ascii_lowercase();
    let trimmed = lower.trim_end_matches('/');
    matches!(
        trimmed,
        "" | "/system"
            | "/usr"
            | "/usr/bin"
            | "/usr/sbin"
            | "/usr/libexec"
            | "/bin"
            | "/sbin"
            | "/library/apple"
    ) || lower.starts_with("/system/")
        || lower.starts_with("/usr/bin/")
        || lower.starts_with("/usr/sbin/")
        || lower.starts_with("/usr/libexec/")
        || lower.starts_with("/bin/")
        || lower.starts_with("/sbin/")
        || lower.starts_with("/library/apple/")
}

pub(super) fn default_cli_search_dirs(home: &Path) -> Vec<PathBuf> {
    let mut search_dirs: Vec<PathBuf> = vec![
        home.join(".local/bin"),
        home.join(".t3/bin"),
        home.join(".bun/bin"),
        home.join(".volta/bin"),
        home.join(".cargo/bin"),
        home.join("Library/pnpm"),
        PathBuf::from("/opt/homebrew/bin"),
        PathBuf::from("/usr/local/bin"),
    ];

    // Also include NVM Node versions (newest first) so GUI Tauri launches find nvm-installed CLIs
    let nvm_root = home.join(".nvm/versions/node");
    if let Ok(rd) = fs::read_dir(&nvm_root) {
        let mut versions: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path().join("bin"))
            .filter(|p| p.is_dir())
            .collect();
        versions.sort();
        versions.reverse();
        search_dirs.extend(versions);
    }

    if let Ok(path_var) = std::env::var("PATH") {
        for p in std::env::split_paths(&path_var) {
            if !p.is_absolute()
                || p.components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
                || is_protected_system_path(&p)
            {
                continue;
            }
            if !search_dirs.contains(&p) {
                search_dirs.push(p);
            }
        }
    }
    search_dirs
}

fn find_cli_binary(home: &Path, bins: &[&str]) -> Option<PathBuf> {
    let search_dirs = default_cli_search_dirs(home);
    for bin in bins {
        for d in &search_dirs {
            let cand = d.join(bin);
            if let Ok(meta) = fs::symlink_metadata(&cand) {
                if is_cli_binary_entry(&cand, &meta) {
                    return Some(cand);
                }
            }
        }
    }
    None
}

pub(super) fn find_all_app_bundles_in(app_dirs: &[PathBuf], names: &[&str]) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for name in names {
        for dir in app_dirs {
            let cand = dir.join(name);
            if cand.exists() && !found.contains(&cand) {
                found.push(cand);
            }
        }
    }
    found
}

fn is_cli_binary_entry(path: &Path, meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return match fs::metadata(path) {
            Ok(target) => target.is_file(),
            Err(_) => true,
        };
    }
    if !meta.file_type().is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

pub(super) fn find_all_cli_binaries_in(search_dirs: &[PathBuf], bins: &[&str]) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    for bin in bins {
        for d in search_dirs {
            let cand = d.join(bin);
            if let Ok(meta) = fs::symlink_metadata(&cand) {
                if is_cli_binary_entry(&cand, &meta) && seen.insert(cand.clone()) {
                    found.push(cand);
                }
            }
        }
    }
    found
}


#[derive(Debug, Clone)]
pub(super) struct RunningProc {
    pub(super) name: String,
    pub(super) argv: Vec<String>,
}

pub(super) fn is_agent_running(spec: &AgentSpec, procs: &[RunningProc]) -> bool {
    procs.iter().any(|p| proc_matches_agent(p, spec))
}

fn needle_matches_token_or_path(proc: &RunningProc, argv0: &str, argv0_base: &str, needle: &str) -> bool {
    let nl = needle.to_ascii_lowercase();
    if nl.contains('/') || nl.ends_with(".app") || nl.starts_with('@') {
        return argv0.contains(&nl)
            || proc.argv.iter().take(3).any(|a| a.contains(&nl));
    }
    let is_runner = matches!(
        argv0_base,
        "node" | "nodejs" | "bun" | "deno" | "python" | "python3" | "ruby" | "npx" | "env"
    );
    if argv0_base == nl
        || proc.name == nl
        || argv0.contains(&format!("/{nl}.app/"))
        || argv0.contains(&format!("/{nl}/"))
    {
        return true;
    }
    if is_runner {
        return proc.argv.iter().skip(1).take(3).any(|tok| {
            let base = tok.rsplit('/').next().unwrap_or(tok);
            base == nl || tok.contains(&format!("/{nl}/")) || tok.contains(&format!("/{nl}@"))
        });
    }
    false
}

pub(super) fn proc_matches_agent(proc: &RunningProc, spec: &AgentSpec) -> bool {
    let argv0 = proc.argv.first().map(|s| s.as_str()).unwrap_or("");
    let argv0_base = argv0.rsplit('/').next().unwrap_or("");
    let in_app_bundle = argv0.contains(".app/contents/macos/");
    let matches_own_app = spec
        .app_names
        .iter()
        .any(|a| argv0.contains(&a.to_ascii_lowercase()));

    if !spec.cli_bins.is_empty() && (!in_app_bundle || matches_own_app) {
        for bin in spec.cli_bins {
            let bl = bin.to_ascii_lowercase();
            if argv0_base == bl || (argv0.is_empty() && proc.name == bl) {
                return true;
            }
            if matches!(argv0_base, "node" | "bun" | "deno" | "python" | "python3" | "ruby") {
                if let Some(arg1) = proc.argv.get(1) {
                    let arg1_base = arg1.rsplit('/').next().unwrap_or("");
                    if arg1_base == bl {
                        return true;
                    }
                }
            }
        }
    }

    spec.proc_needles
        .iter()
        .any(|needle| needle_matches_token_or_path(proc, argv0, argv0_base, needle))
}

pub(super) fn collect_running_processes() -> Vec<RunningProc> {
    let mut sys = System::new();
    let refresh = ProcessRefreshKind::nothing().with_cmd(UpdateKind::Always);
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh);

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for proc_info in sys.processes().values() {
        let name = proc_info.name().to_string_lossy().to_ascii_lowercase();
        if name == "cage" || name == "cage-desktop" || name == "cursoruiviewservice" {
            continue;
        }
        let argv: Vec<String> = proc_info
            .cmd()
            .iter()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .collect();
        let dedup_key = format!("{name}\0{}", argv.join("\0"));
        if seen.insert(dedup_key) {
            out.push(RunningProc { name, argv });
        }
    }
    out
}

fn count_entries_in_dirs(home: &Path, rel_dirs: &[&str]) -> usize {
    let mut total = 0usize;
    for r in rel_dirs {
        let dir = home.join(r);
        if let Ok(rd) = fs::read_dir(&dir) {
            total += rd
                .flatten()
                .filter(|e| {
                    let name = e.file_name().to_string_lossy().into_owned();
                    !name.starts_with('.')
                })
                .count();
        }
    }
    total
}

fn count_rules_in_paths(home: &Path, rel_paths: &[&str]) -> usize {
    let mut total = 0usize;
    for r in rel_paths {
        let p = home.join(r);
        if p.is_file() {
            total += 1;
        } else if p.is_dir() {
            if let Ok(rd) = fs::read_dir(&p) {
                total += rd
                    .flatten()
                    .filter(|e| !e.file_name().to_string_lossy().starts_with('.'))
                    .count();
            }
        }
    }
    total
}

pub(super) fn display_tilde(path: &Path, home: &Path) -> String {
    if let Ok(rel) = path.strip_prefix(home) {
        format!("~/{}", rel.display())
    } else {
        path.display().to_string()
    }
}

