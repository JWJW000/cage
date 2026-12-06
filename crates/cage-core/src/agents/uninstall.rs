use super::discover::{
    collect_running_processes, default_cli_search_dirs, find_all_app_bundles_in,
    find_all_cli_binaries_in, is_agent_running, is_protected_system_path,
};
use super::registry::{uninstall_spec_for, AgentSpec, AGENT_SPECS};
use super::{AgentUninstallPlan, AgentUninstallResult, UninstallActionItem};
use crate::guard;
use crate::mcp;
use crate::{CageError, Result};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn is_valid_npm_package_name(pkg: &str) -> bool {
    if pkg.is_empty() || pkg.len() > 214 || pkg.contains("..") {
        return false;
    }
    let valid_part = |s: &str| {
        !s.is_empty()
            && !s.starts_with('-')
            && !s.starts_with('.')
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    if let Some(rest) = pkg.strip_prefix('@') {
        let Some((scope, name)) = rest.split_once('/') else {
            return false;
        };
        !name.contains('/') && valid_part(scope) && valid_part(name)
    } else {
        !pkg.contains('/') && valid_part(pkg)
    }
}

fn is_valid_brew_formula(formula: &str) -> bool {
    !formula.is_empty()
        && formula.len() <= 128
        && !formula.starts_with('-')
        && !formula.starts_with('.')
        && !formula.contains("..")
        && formula
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@' | b'+'))
}

fn strip_prefix_platform(path: &Path, base: &Path) -> Option<PathBuf> {
    if let Ok(rel) = path.strip_prefix(base) {
        return Some(rel.to_path_buf());
    }
    if cfg!(target_os = "macos") {
        let p_comps: Vec<String> = path
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect();
        let b_comps: Vec<String> = base
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect();
        if p_comps.len() >= b_comps.len()
            && p_comps
                .iter()
                .zip(b_comps.iter())
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
        {
            let mut rel = PathBuf::new();
            for c in &p_comps[b_comps.len()..] {
                rel.push(c);
            }
            return Some(rel);
        }
    }
    None
}

fn has_no_symlink_components_under(base: &Path, rel: &Path) -> bool {
    let mut cur = base.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                return false;
            }
        }
    }
    true
}

pub(super) fn is_trusted_npm_prefix(prefix: &Path, home: &Path) -> bool {
    let s = prefix.to_string_lossy();
    if matches!(s.as_ref(), "/opt/homebrew" | "/usr/local") {
        return true;
    }
    let canon_home = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    let (base_root, rel) = if let Some(r) = strip_prefix_platform(prefix, &canon_home) {
        (canon_home.as_path(), r)
    } else if let Some(r) = strip_prefix_platform(prefix, home) {
        (home, r)
    } else {
        return false;
    };

    let rel_comps: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    let valid_ver = |v: &str| !v.is_empty() && v != "." && v != "..";

    let layout_ok = match rel_comps.iter().map(|s| s.as_str()).collect::<Vec<_>>().as_slice() {
        [".npm-global"] | [".pnpm-global"] => true,
        [".nvm", "versions", "node", ver] => valid_ver(ver),
        [".asdf", "installs", "nodejs", ver] => valid_ver(ver),
        [".nodenv", "versions", ver] => valid_ver(ver),
        [".volta", "tools", rest @ ..] => !rest.is_empty() && rest.iter().all(|s| valid_ver(s)),
        [".fnm", "node-versions", ver, "installation"] => valid_ver(ver),
        [".local", "share", "fnm", "node-versions", ver, "installation"] => valid_ver(ver),
        ["Library", "Application Support", "fnm", "node-versions", ver, "installation"] => {
            valid_ver(ver)
        }
        _ => false,
    };

    layout_ok && has_no_symlink_components_under(base_root, &rel)
}

fn extract_npm_package_with_prefix(
    real_path: &Path,
    home: &Path,
) -> Option<(PathBuf, PathBuf, String)> {
    let comps: Vec<String> = real_path
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    // Match the outermost `node_modules` so nested transitive dependencies cannot spoof the prefix/package.
    let nm_idx = comps.iter().position(|c| c == "node_modules")?;
    let pkg = if comps.get(nm_idx + 1)?.starts_with('@') {
        format!("{}/{}", comps.get(nm_idx + 1)?, comps.get(nm_idx + 2)?)
    } else {
        comps.get(nm_idx + 1)?.clone()
    };
    if !is_valid_npm_package_name(&pkg) {
        return None;
    }
    let mut raw_prefix = PathBuf::new();
    for c in &comps[..nm_idx] {
        raw_prefix.push(c);
    }
    let prefix = if raw_prefix.file_name().is_some_and(|n| n == "lib") {
        raw_prefix.parent()?.to_path_buf()
    } else {
        raw_prefix
    };
    if !is_trusted_npm_prefix(&prefix, home) {
        return None;
    }
    let bin_npm = prefix.join("bin").join("npm");
    Some((prefix, bin_npm, pkg))
}

pub(super) fn extract_npm_package_from_path(real_path: &Path, home: &Path) -> Option<(PathBuf, String)> {
    let (_, bin_npm, pkg) = extract_npm_package_with_prefix(real_path, home)?;
    Some((bin_npm, pkg))
}

fn is_protected_runtime_brew_formula(formula: &str) -> bool {
    let base = formula
        .split('@')
        .next()
        .unwrap_or(formula)
        .to_ascii_lowercase();
    matches!(
        base.as_str(),
        "node"
            | "python"
            | "ruby"
            | "perl"
            | "go"
            | "rust"
            | "bun"
            | "deno"
            | "uv"
            | "pipx"
            | "npm"
            | "pnpm"
            | "yarn"
            | "openjdk"
            | "php"
            | "lua"
            | "git"
    )
}

pub(super) fn extract_brew_formula_from_path(real_path: &Path) -> Option<String> {
    let s = real_path.to_string_lossy();
    let rest = s
        .strip_prefix("/opt/homebrew/Cellar/")
        .or_else(|| s.strip_prefix("/usr/local/Cellar/"))
        .or_else(|| s.strip_prefix("/home/linuxbrew/.linuxbrew/Cellar/"))?;
    let parts: Vec<&str> = rest.split('/').collect();
    // Require direct Cellar/<formula>/<ver>/bin/<bin> layout (never Cellar/node/.../node_modules/... or Frameworks/libexec)
    if parts.len() != 4 || parts[2] != "bin" || parts[1].is_empty() || parts[3].is_empty() {
        return None;
    }
    let formula = parts[0];
    if !is_valid_brew_formula(formula) || is_protected_runtime_brew_formula(formula) {
        return None;
    }
    Some(formula.to_string())
}

fn run_pkg_uninstall_cmd(cmd: &mut Command, timeout: std::time::Duration) -> bool {
    use std::process::Stdio;
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    crate::system::clear_proxy_env(cmd);
    crate::system::set_new_process_group(cmd);
    let Ok(mut child) = cmd.spawn() else {
        return false;
    };
    let deadline = std::time::Instant::now() + timeout;
    let mut poll_ms = 5u64;
    loop {
        match child.try_wait() {
            Ok(Some(st)) => return st.success(),
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(poll_ms));
                poll_ms = (poll_ms * 2).min(50);
            }
            _ => {
                crate::system::terminate_child_process_group(&mut child);
                return false;
            }
        }
    }
}

fn paths_equal_platform(a: &Path, b: &Path) -> bool {
    let na = super::discover::normalize_path_lexical(a);
    let nb = super::discover::normalize_path_lexical(b);
    if cfg!(target_os = "macos") {
        na.to_string_lossy()
            .eq_ignore_ascii_case(&nb.to_string_lossy())
    } else {
        na == nb
    }
}

pub(super) fn assert_safe_agent_target(path: &Path, home: &Path) -> Result<()> {
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(CageError::SafetyBlocked(
            "安全拦截：路径必须为绝对路径且不得包含上级目录引用 (..)".into(),
        ));
    }
    if is_protected_system_path(path) {
        return Err(CageError::SafetyBlocked(format!(
            "安全拦截：禁止触碰系统目录 {}",
            path.display()
        )));
    }
    let canon_home = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    let mut forbidden: Vec<PathBuf> = vec![
        PathBuf::from("/"),
        PathBuf::from("/Applications"),
        PathBuf::from("/System"),
        PathBuf::from("/usr"),
        PathBuf::from("/usr/local"),
        PathBuf::from("/usr/local/bin"),
        PathBuf::from("/opt"),
        PathBuf::from("/opt/homebrew"),
        PathBuf::from("/opt/homebrew/bin"),
    ];
    for base in [home, canon_home.as_path()] {
        forbidden.extend([
            base.to_path_buf(),
            base.join("Applications"),
            base.join("Library"),
            base.join("Library/Application Support"),
            base.join("Library/Caches"),
            base.join(".config"),
            base.join(".local"),
            base.join(".local/bin"),
            base.join(".local/share"),
            base.join(".gemini"),
            base.join(".agents"),
            base.join(".agents/skills"),
        ]);
    }
    if forbidden.iter().any(|f| paths_equal_platform(f, path)) {
        return Err(CageError::SafetyBlocked(format!(
            "安全拦截：禁止卸载系统或共享根目录 {}",
            path.display()
        )));
    }

    // Reject symlinked ancestor directories for both $HOME (case-insensitive on macOS)
    // and non-$HOME targets (allowing only macOS top-level OS symlinks /tmp, /var, /etc).
    let (walk_base, walk_rel, allow_os_root_links) =
        if let Some(rel) = strip_prefix_platform(path, home) {
            (home.to_path_buf(), rel, false)
        } else if let Some(rel) = strip_prefix_platform(path, &canon_home) {
            (canon_home.clone(), rel, false)
        } else {
            (
                PathBuf::from("/"),
                path.strip_prefix("/").unwrap_or(path).to_path_buf(),
                cfg!(target_os = "macos"),
            )
        };
    let comps: Vec<_> = walk_rel.components().collect();
    if comps.len() > 1 {
        let mut cur = walk_base;
        for (idx, comp) in comps[..comps.len() - 1].iter().enumerate() {
            cur.push(comp);
            if allow_os_root_links && idx == 0 {
                let s = cur.to_string_lossy();
                if s.eq_ignore_ascii_case("/tmp") || s.eq_ignore_ascii_case("/var") {
                    continue;
                }
            }
            if let Ok(meta) = fs::symlink_metadata(&cur) {
                if meta.file_type().is_symlink() {
                    return Err(CageError::SafetyBlocked(format!(
                        "安全拦截：目标路径父目录为符号链接 {}",
                        cur.display()
                    )));
                }
            }
        }
    }

    // Also check canonicalized target (when it is not itself a symlink) against system & forbidden roots.
    let is_leaf_symlink = fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false);
    if !is_leaf_symlink {
        if let Ok(canon) = fs::canonicalize(path) {
            if is_protected_system_path(&canon)
                || forbidden.iter().any(|f| paths_equal_platform(f, &canon))
            {
                return Err(CageError::SafetyBlocked(format!(
                    "安全拦截：规范路径命中系统或共享受保护根目录 {}",
                    canon.display()
                )));
            }
        }
    }
    Ok(())
}

/// Build a transparent, read-only uninstall plan for a local Agent showing exact `.app` bundles,
/// CLI binaries / npm / brew packages, guard hooks, and optional exclusive config/memory directories.
pub fn build_agent_uninstall_plan(agent_id: &str) -> Result<AgentUninstallPlan> {
    let home = dirs::home_dir()
        .ok_or_else(|| CageError::NotFound("无法获取用户主目录".into()))?;
    let spec = AGENT_SPECS
        .iter()
        .find(|s| s.id == agent_id)
        .ok_or_else(|| CageError::NotFound(format!("未知的 Agent ID：{agent_id}")))?;
    let running_procs = collect_running_processes();
    let running = is_agent_running(spec, &running_procs);
    let app_dirs = vec![PathBuf::from("/Applications"), home.join("Applications")];
    let cli_dirs = default_cli_search_dirs(&home);
    let hooks = guard::list_agent_hooks();
    let hook_installed = spec
        .hook_agent_id
        .and_then(|hid| hooks.iter().find(|h| h.agent_id == hid).map(|h| h.installed))
        .unwrap_or(false);

    build_agent_uninstall_plan_in(spec, &home, &app_dirs, &cli_dirs, running, hook_installed)
}

pub(super) fn build_agent_uninstall_plan_in(
    spec: &AgentSpec,
    home: &Path,
    app_dirs: &[PathBuf],
    cli_dirs: &[PathBuf],
    running: bool,
    hook_installed: bool,
) -> Result<AgentUninstallPlan> {
    let u_spec = uninstall_spec_for(spec.id);
    let protected = u_spec.protected_reason.is_some();
    let mut program_items = Vec::new();
    let mut config_items = Vec::new();
    let mut warnings = Vec::new();

    if let Some(reason) = u_spec.protected_reason {
        warnings.push(reason.to_string());
    }
    if running {
        warnings.push(format!(
            "检测到 {} 正在运行，请先彻底退出应用/进程后再执行卸载。",
            spec.name
        ));
    }

    if !protected {
        if hook_installed {
            if let Some(hid) = spec.hook_agent_id {
                let hook_path = match hid {
                    "claude" => "~/.claude/settings.json".to_string(),
                    "cursor" => "~/.cursor/hooks.json".to_string(),
                    "codex" => "~/.codex/hooks.json".to_string(),
                    "gemini" => "~/.gemini/settings.json".to_string(),
                    "opencode" => "~/.config/opencode/plugins/cage-guard.ts".to_string(),
                    _ => spec
                        .mcp_rel_paths
                        .first()
                        .map(|r| format!("~/{r}"))
                        .unwrap_or_else(|| hid.to_string()),
                };
                program_items.push(UninstallActionItem {
                    kind: "guard_hook".into(),
                    label: format!("移除 Cage 主动护栏钩子 ({hid})"),
                    path: hook_path,
                    size_bytes: 0,
                    is_program: true,
                    is_symlink: false,
                    command_preview: None,
                });
            }
        }

        for app in find_all_app_bundles_in(app_dirs, spec.app_names) {
            let is_sym = fs::symlink_metadata(&app)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false);
            let sz = if is_sym {
                0
            } else {
                mcp::path_size_bytes(&app)
            };
            program_items.push(UninstallActionItem {
                kind: "app_bundle".into(),
                label: app
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| spec.name.into()),
                path: app.display().to_string(),
                size_bytes: sz,
                is_program: true,
                is_symlink: is_sym,
                command_preview: None,
            });
        }

        let mut seen_pkgs = HashSet::new();
        for bin in find_all_cli_binaries_in(cli_dirs, spec.cli_bins) {
            let sym_meta = match fs::symlink_metadata(&bin) {
                Ok(m) => m,
                Err(_) => continue,
            };
            let is_symlink = sym_meta.file_type().is_symlink();
            let resolved = fs::canonicalize(&bin).unwrap_or_else(|_| bin.clone());

            if let Some((_, pkg)) = extract_npm_package_from_path(&resolved, home) {
                if seen_pkgs.insert(format!("npm:{pkg}")) {
                    program_items.push(UninstallActionItem {
                        kind: "npm_package".into(),
                        label: format!("npm 全局包 {pkg}"),
                        path: bin.display().to_string(),
                        size_bytes: 0,
                        is_program: true,
                        is_symlink,
                        command_preview: Some(format!("npm uninstall -g {pkg}")),
                    });
                }
            } else if let Some(formula) = extract_brew_formula_from_path(&resolved) {
                if seen_pkgs.insert(format!("brew:{formula}")) {
                    program_items.push(UninstallActionItem {
                        kind: "brew_package".into(),
                        label: format!("Homebrew 公式 {formula}"),
                        path: bin.display().to_string(),
                        size_bytes: 0,
                        is_program: true,
                        is_symlink,
                        command_preview: Some(format!("brew uninstall {formula}")),
                    });
                }
            } else {
                let sz = if is_symlink {
                    sym_meta.len()
                } else {
                    mcp::path_size_bytes(&bin)
                };
                program_items.push(UninstallActionItem {
                    kind: "cli_binary".into(),
                    label: if is_symlink {
                        format!(
                            "CLI 软链接 ({})",
                            bin.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()
                        )
                    } else {
                        format!(
                            "CLI 可执行程序 ({})",
                            bin.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()
                        )
                    },
                    path: bin.display().to_string(),
                    size_bytes: sz,
                    is_program: true,
                    is_symlink,
                    command_preview: None,
                });
            }
        }

        for rel in u_spec.extra_program_rel_paths {
            let p = home.join(rel);
            if let Ok(meta) = fs::symlink_metadata(&p) {
                let is_sym = meta.file_type().is_symlink();
                let sz = if is_sym { 0 } else { mcp::path_size_bytes(&p) };
                // Drop child CLI entries already covered by this parent directory (e.g. ~/.t3/bin/t3 under ~/.t3/bin).
                if !is_sym && p.is_dir() {
                    program_items.retain(|it| {
                        it.kind != "cli_binary"
                            || strip_prefix_platform(Path::new(&it.path), &p).is_none()
                    });
                }
                program_items.push(UninstallActionItem {
                    kind: "cli_binary".into(),
                    label: format!("运行时版本目录 (~/{rel})"),
                    path: p.display().to_string(),
                    size_bytes: sz,
                    is_program: true,
                    is_symlink: is_sym,
                    command_preview: None,
                });
            }
        }

        for rel in u_spec.exclusive_config_rel_paths {
            let p = home.join(rel);
            if let Ok(sym_meta) = fs::symlink_metadata(&p) {
                let is_sym = sym_meta.file_type().is_symlink();
                let is_dir = p.is_dir() && !is_sym;
                let sz = if is_sym { sym_meta.len() } else { mcp::path_size_bytes(&p) };
                config_items.push(UninstallActionItem {
                    kind: if is_dir { "config_dir" } else { "config_file" }.into(),
                    label: format!("~/{rel}"),
                    path: p.display().to_string(),
                    size_bytes: sz,
                    is_program: false,
                    is_symlink: is_sym,
                    command_preview: None,
                });
            }
        }
    }

    let total_program_bytes: u64 = program_items.iter().map(|i| i.size_bytes).sum();
    let total_config_bytes: u64 = config_items.iter().map(|i| i.size_bytes).sum();

    if !protected && program_items.is_empty() && !config_items.is_empty() {
        warnings.push(
            "未检测到独立 .app 或 CLI 程序（可能已移除或为编辑器扩展），如需清除残留请勾选「同时清理配置与记忆目录」。"
                .into(),
        );
    }

    Ok(AgentUninstallPlan {
        agent_id: spec.id.into(),
        agent_name: spec.name.into(),
        running,
        protected,
        protected_reason: u_spec.protected_reason.map(|s| s.to_string()),
        program_items,
        config_items,
        total_program_bytes,
        total_config_bytes,
        warnings,
    })
}

/// Safely uninstall a local AI Agent (app bundle + CLI binary/package, and optionally its exclusive config dirs).
/// Rejects protected or running agents; moves files/apps to `~/.config/cage/trash/agents/` for full recoverability.
pub fn uninstall_agent(
    agent_id: &str,
    remove_config: bool,
    dry_run: bool,
) -> Result<AgentUninstallResult> {
    let home = dirs::home_dir()
        .ok_or_else(|| CageError::NotFound("无法获取用户主目录".into()))?;
    let plan = build_agent_uninstall_plan(agent_id)?;
    execute_agent_uninstall_in(&plan, &home, remove_config, dry_run)
}

pub(super) fn execute_agent_uninstall_in(
    plan: &AgentUninstallPlan,
    home: &Path,
    remove_config: bool,
    dry_run: bool,
) -> Result<AgentUninstallResult> {
    if plan.protected {
        return Err(CageError::SafetyBlocked(
            plan.protected_reason
                .clone()
                .unwrap_or_else(|| format!("{} 受保护，不可卸载", plan.agent_name)),
        ));
    }

    let mut targets: Vec<&UninstallActionItem> = plan.program_items.iter().collect();
    if remove_config {
        targets.extend(plan.config_items.iter());
    }

    // Deduplicate filesystem targets whose strict ancestor directory is also scheduled for removal
    // (e.g. ~/.t3/bin when ~/.t3 is also being removed), avoiding double accounting and fragmented trash moves.
    let dir_ancestors: Vec<PathBuf> = targets
        .iter()
        .filter(|it| {
            !matches!(it.kind.as_str(), "guard_hook" | "npm_package" | "brew_package")
                && !it.is_symlink
        })
        .map(|it| PathBuf::from(&it.path))
        .collect();
    targets.retain(|it| {
        if matches!(it.kind.as_str(), "guard_hook" | "npm_package" | "brew_package") {
            return true;
        }
        let p = Path::new(&it.path);
        !dir_ancestors.iter().any(|anc| {
            !paths_equal_platform(anc, p)
                && strip_prefix_platform(p, anc)
                    .is_some_and(|rel| rel.components().next().is_some())
        })
    });

    if targets.is_empty() {
        return Err(CageError::NotFound(format!(
            "{} 当前没有可卸载的目标项（如需清理残留配置目录，请开启「同时清理配置与记忆目录」）。",
            plan.agent_name
        )));
    }

    if plan.running && !dry_run {
        return Err(CageError::SafetyBlocked(format!(
            "检测到 {} 正在运行，请先退出后再执行卸载，避免文件损坏或卸载不完整。",
            plan.agent_name
        )));
    }

    if dry_run {
        let total_bytes: u64 = targets.iter().map(|t| t.size_bytes).sum();
        let summary_items: Vec<String> = targets
            .iter()
            .map(|t| t.command_preview.clone().unwrap_or_else(|| t.label.clone()))
            .collect();
        return Ok(AgentUninstallResult {
            agent_id: plan.agent_id.clone(),
            agent_name: plan.agent_name.clone(),
            dry_run: true,
            remove_config,
            removed: summary_items.clone(),
            failed: vec![],
            trash_paths: vec![],
            freed_bytes: total_bytes,
            message: format!(
                "演练预览：将为「{}」处理 {} 项（{}）。文件与程序均移入 ~/.config/cage/trash/agents/ 可恢复。",
                plan.agent_name,
                targets.len(),
                summary_items.join("、")
            ),
        });
    }

    let mut removed = Vec::new();
    let mut failed = Vec::new();
    let mut trash_paths = Vec::new();
    let mut freed_bytes = 0u64;

    for item in targets {
        match item.kind.as_str() {
            "guard_hook" => {
                if let Some(spec) = AGENT_SPECS.iter().find(|s| s.id == plan.agent_id) {
                    if let Some(hid) = spec.hook_agent_id {
                        match guard::uninstall_agent_hook_in(home, hid, false) {
                            Ok(_) => removed.push(item.label.clone()),
                            Err(e) => failed.push(format!("{}: {e}", item.label)),
                        }
                    }
                }
            }
            "npm_package" => {
                let bin_path = PathBuf::from(&item.path);
                let resolved = fs::canonicalize(&bin_path).unwrap_or_else(|_| bin_path.clone());
                if let Some((prefix, npm_bin, pkg)) = extract_npm_package_with_prefix(&resolved, home)
                {
                    let is_pnpm_prefix = prefix
                        .file_name()
                        .and_then(|s| s.to_str())
                        .is_some_and(|n| n.eq_ignore_ascii_case(".pnpm-global"));
                    let cmd_bin = if npm_bin.is_file() {
                        npm_bin
                    } else if is_pnpm_prefix && Path::new("/opt/homebrew/bin/pnpm").is_file() {
                        PathBuf::from("/opt/homebrew/bin/pnpm")
                    } else if is_pnpm_prefix && Path::new("/usr/local/bin/pnpm").is_file() {
                        PathBuf::from("/usr/local/bin/pnpm")
                    } else if Path::new("/opt/homebrew/bin/npm").is_file() {
                        PathBuf::from("/opt/homebrew/bin/npm")
                    } else if Path::new("/usr/local/bin/npm").is_file() {
                        PathBuf::from("/usr/local/bin/npm")
                    } else {
                        PathBuf::from("npm")
                    };
                    let mut cmd = Command::new(&cmd_bin);
                    let is_pnpm_bin = cmd_bin
                        .file_name()
                        .and_then(|s| s.to_str())
                        .is_some_and(|n| n.eq_ignore_ascii_case("pnpm"));
                    if is_pnpm_bin {
                        cmd.env("PNPM_HOME", &prefix)
                            .args(["remove", "-g", "--ignore-scripts", "--", &pkg]);
                    } else {
                        cmd.args(["uninstall", "-g", "--ignore-scripts", "--prefix"])
                            .arg(&prefix)
                            .args(["--", &pkg]);
                    }
                    if let Some(bin_dir) = cmd_bin.parent().filter(|d| !d.as_os_str().is_empty()) {
                        let existing_path = std::env::var_os("PATH").unwrap_or_default();
                        let mut paths = vec![bin_dir.to_path_buf()];
                        paths.extend(std::env::split_paths(&existing_path));
                        if let Ok(joined) = std::env::join_paths(paths) {
                            cmd.env("PATH", joined);
                        }
                    }
                    let ok = run_pkg_uninstall_cmd(&mut cmd, std::time::Duration::from_secs(60));
                    if ok {
                        removed.push(format!("npm uninstall -g {pkg}"));
                    } else {
                        failed.push(format!("执行 npm uninstall -g {pkg} 失败"));
                    }
                } else {
                    failed.push(format!("安全拦截：无法解析受信任的 npm 包 {}", item.path));
                }
            }
            "brew_package" => {
                let bin_path = PathBuf::from(&item.path);
                let resolved = fs::canonicalize(&bin_path).unwrap_or_else(|_| bin_path.clone());
                if let Some(formula) = extract_brew_formula_from_path(&resolved) {
                    let brew_bin = if Path::new("/opt/homebrew/bin/brew").is_file() {
                        "/opt/homebrew/bin/brew"
                    } else if Path::new("/usr/local/bin/brew").is_file() {
                        "/usr/local/bin/brew"
                    } else {
                        "brew"
                    };
                    let mut cmd = Command::new(brew_bin);
                    cmd.args(["uninstall", "--", &formula]);
                    let ok = run_pkg_uninstall_cmd(&mut cmd, std::time::Duration::from_secs(90));
                    if ok {
                        removed.push(format!("brew uninstall {formula}"));
                    } else {
                        failed.push(format!("执行 brew uninstall {formula} 失败"));
                    }
                } else {
                    failed.push(format!("无法解析 Homebrew 公式 {}", item.path));
                }
            }
            _ => {
                let p = PathBuf::from(&item.path);
                if let Err(e) = assert_safe_agent_target(&p, home) {
                    failed.push(e.to_string());
                    continue;
                }
                let sym_meta = match fs::symlink_metadata(&p) {
                    Ok(m) => m,
                    Err(_) => continue, // already removed (e.g. parent removed first)
                };
                if sym_meta.file_type().is_symlink() {
                    match fs::remove_file(&p) {
                        Ok(_) => removed.push(item.label.clone()),
                        Err(e) => failed.push(format!("{}: {e}", item.label)),
                    }
                } else {
                    match mcp::move_to_cage_trash(&p, home, "agents") {
                        Ok(dest) => {
                            freed_bytes = freed_bytes.saturating_add(item.size_bytes);
                            removed.push(item.label.clone());
                            trash_paths.push(dest.display().to_string());
                        }
                        Err(e) => failed.push(format!("{}: {e}", item.label)),
                    }
                }
            }
        }
    }

    let message = if failed.is_empty() && !removed.is_empty() {
        format!(
            "已完成「{}」卸载（处理 {} 项，已移入 Cage 回收站可随时恢复）。",
            plan.agent_name,
            removed.len()
        )
    } else if !removed.is_empty() {
        format!(
            "「{}」部分卸载完成（成功 {} 项，失败 {} 项：{}）。",
            plan.agent_name,
            removed.len(),
            failed.len(),
            failed.join("；")
        )
    } else {
        let reason = if failed.is_empty() {
            "未找到可执行的卸载项（目标可能已不存在）".to_string()
        } else {
            failed.join("；")
        };
        return Err(CageError::Command(format!(
            "卸载「{}」失败：{}",
            plan.agent_name, reason
        )));
    };

    if !removed.is_empty() {
        crate::system::invalidate_apps_cache();
    }

    Ok(AgentUninstallResult {
        agent_id: plan.agent_id.clone(),
        agent_name: plan.agent_name.clone(),
        dry_run: false,
        remove_config,
        removed,
        failed,
        trash_paths,
        freed_bytes,
        message,
    })
}

