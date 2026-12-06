use super::{AgentHookInfo, HookInstallResult, HookStatus};
use crate::{CageError, Result};
use chrono::Utc;
use serde_json::{json, Value};
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};

pub(super) fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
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

pub(super) fn exact_executable_child(dir: &Path, expected_name: &str) -> Option<PathBuf> {
    let entries = fs::read_dir(dir).ok()?;
    let expected = OsStr::new(expected_name);
    for entry in entries.flatten() {
        if entry.file_name() == expected {
            let path = entry.path();
            if is_executable_file(&path) {
                return Some(path);
            }
        }
    }
    None
}

pub(super) fn current_target_triple() -> &'static str {
    if cfg!(all(target_arch = "aarch64", target_os = "macos")) {
        "aarch64-apple-darwin"
    } else if cfg!(all(target_arch = "x86_64", target_os = "macos")) {
        "x86_64-apple-darwin"
    } else if cfg!(all(target_arch = "x86_64", target_os = "linux")) {
        "x86_64-unknown-linux-gnu"
    } else if cfg!(all(target_arch = "aarch64", target_os = "linux")) {
        "aarch64-unknown-linux-gnu"
    } else if cfg!(all(target_arch = "x86_64", target_os = "windows")) {
        "x86_64-pc-windows-msvc"
    } else {
        "unknown"
    }
}

pub(super) fn is_dir_writable(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let probe = dir.join(format!(".cage-write-probe-{}-{nanos}", std::process::id()));
    match OpenOptions::new().write(true).create_new(true).open(&probe) {
        Ok(_) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

pub(super) fn dir_in_path(dir: &Path, path_env: Option<&OsStr>) -> bool {
    let Some(raw) = path_env else {
        return false;
    };
    let dir_canon = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
    std::env::split_paths(raw).any(|entry| {
        let entry_canon = entry.canonicalize().unwrap_or(entry);
        entry_canon == dir_canon
    })
}

pub(super) fn standard_cage_bin_candidates() -> [&'static Path; 2] {
    if cfg!(target_arch = "aarch64") {
        [
            Path::new("/opt/homebrew/bin/cage"),
            Path::new("/usr/local/bin/cage"),
        ]
    } else {
        [
            Path::new("/usr/local/bin/cage"),
            Path::new("/opt/homebrew/bin/cage"),
        ]
    }
}

pub(super) fn resolve_cage_cli_bin_with_standard(
    current_exe: Option<&Path>,
    home_dir: Option<&Path>,
    path_env: Option<&OsStr>,
    cargo_bin_exe: Option<&Path>,
    workspace_target_dir: Option<&Path>,
    standard_candidates: &[&Path],
) -> Option<PathBuf> {
    if let Some(exe) = current_exe {
        let fname = exe.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if fname == "cage" && is_executable_file(exe) {
            return Some(exe.to_path_buf());
        }
        if let Some(dir) = exe.parent() {
            if let Some(sibling) = exact_executable_child(dir, "cage") {
                return Some(sibling);
            }
            let sidecar_name = format!("cage-{}", current_target_triple());
            if let Some(sidecar) = exact_executable_child(dir, &sidecar_name) {
                return Some(sidecar);
            }
            let resources_candidate = dir.join("../Resources/cage");
            if let Some(resources_dir) = resources_candidate.parent() {
                if let Some(found) = exact_executable_child(resources_dir, "cage") {
                    return Some(found.canonicalize().unwrap_or(found));
                }
            }
            if dir.file_name() == Some(OsStr::new("deps")) {
                if let Some(profile_dir) = dir.parent() {
                    if let Some(profile_cage) = exact_executable_child(profile_dir, "cage") {
                        return Some(profile_cage);
                    }
                }
            }
        }
    }

    if let Some(bin) = cargo_bin_exe {
        if is_executable_file(bin) {
            return Some(bin.to_path_buf());
        }
    }

    for cand in standard_candidates {
        if let (Some(parent), Some(name)) =
            (cand.parent(), cand.file_name().and_then(|s| s.to_str()))
        {
            if let Some(found) = exact_executable_child(parent, name) {
                return Some(found);
            }
        } else if is_executable_file(cand) {
            return Some(cand.to_path_buf());
        }
    }

    if let Some(home) = home_dir {
        for rel in [".local/bin/cage", ".cargo/bin/cage"] {
            let cand = home.join(rel);
            if let Some(parent) = cand.parent() {
                if let Some(found) = exact_executable_child(parent, "cage") {
                    return Some(found);
                }
            }
        }
    }

    if let Some(target_dir) = workspace_target_dir {
        for sub in ["release/cage", "debug/cage"] {
            let cand = target_dir.join(sub);
            if let Some(parent) = cand.parent() {
                if let Some(found) = exact_executable_child(parent, "cage") {
                    return Some(found);
                }
            }
        }
    }

    if let Some(raw_path) = path_env {
        for dir in std::env::split_paths(raw_path) {
            if let Some(found) = exact_executable_child(&dir, "cage") {
                return Some(found);
            }
        }
    }

    None
}

/// Testable path-injectable helper to resolve the `cage` CLI executable path.
pub fn resolve_cage_cli_bin_in(
    current_exe: Option<&Path>,
    home_dir: Option<&Path>,
    path_env: Option<&OsStr>,
    cargo_bin_exe: Option<&Path>,
    workspace_target_dir: Option<&Path>,
) -> Option<PathBuf> {
    let std_cands = standard_cage_bin_candidates();
    resolve_cage_cli_bin_with_standard(
        current_exe,
        home_dir,
        path_env,
        cargo_bin_exe,
        workspace_target_dir,
        &std_cands,
    )
}

/// Resolve an absolute executable path for `cage` CLI binary if available locally.
pub fn resolve_cage_cli_bin() -> Option<PathBuf> {
    let current_exe = std::env::current_exe().ok();
    let home_dir = dirs::home_dir();
    let path_env = std::env::var_os("PATH");
    let cargo_bin_exe = std::env::var_os("CARGO_BIN_EXE_cage")
        .map(PathBuf::from)
        .or_else(|| option_env!("CARGO_BIN_EXE_cage").map(PathBuf::from));
    let workspace_target = std::env::current_dir()
        .ok()
        .map(|d| d.join("target"))
        .filter(|d| d.is_dir())
        .or_else(|| {
            let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target");
            p.is_dir().then_some(p)
        });
    resolve_cage_cli_bin_in(
        current_exe.as_deref(),
        home_dir.as_deref(),
        path_env.as_deref(),
        cargo_bin_exe.as_deref(),
        workspace_target.as_deref(),
    )
}

pub(super) fn format_hook_bin_for_shell(raw_bin: &str) -> Result<String> {
    let bin = raw_bin.trim();
    if bin.is_empty() || bin.chars().any(|c| c.is_control()) {
        return Err(CageError::SafetyBlocked(
            "拒绝包含空值或控制字符的护栏命令路径".into(),
        ));
    }
    if bin
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b':'))
    {
        Ok(bin.to_string())
    } else {
        Ok(format!("'{}'", bin.replace('\'', "'\\''")))
    }
}

/// Resolve an absolute executable command for `cage guard hook` so agent subshells never hit PATH errors.
pub fn resolve_cage_cli_command() -> String {
    match resolve_cage_cli_bin() {
        Some(p) => {
            let s = p.display().to_string();
            match format_hook_bin_for_shell(&s) {
                Ok(quoted) => format!("{quoted} guard hook"),
                Err(_) => "cage guard hook".to_string(),
            }
        }
        None => "cage guard hook".to_string(),
    }
}

pub(super) fn looks_like_cage_binary(path: &Path) -> bool {
    use std::io::Read;
    const MAX_BIN_SCAN_BYTES: u64 = 32 * 1024 * 1024;
    let Ok(f) = fs::File::open(path) else {
        return false;
    };
    let mut bytes = Vec::new();
    if f.take(MAX_BIN_SCAN_BYTES).read_to_end(&mut bytes).is_err() || bytes.is_empty() {
        return false;
    }
    let has_needle = |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
    has_needle(b"Runtime guardian & dev control plane") || has_needle(b"cage guard hook")
}

/// Testable path-injectable helper to link the `cage` CLI binary into PATH.
pub fn install_cage_cli_to_path_in(
    source: Option<&Path>,
    preferred_dirs: &[&Path],
    fallback_dir: &Path,
    path_env: Option<&OsStr>,
) -> Result<String> {
    let source = source.ok_or_else(|| {
        CageError::NotFound(
            "未在本机找到 cage 可执行文件 · 请重新安装应用或构建 CLI".into(),
        )
    })?;
    if !is_executable_file(source) {
        return Err(CageError::NotFound(format!(
            "CLI 源文件不可执行 · {}",
            source.display()
        )));
    }

    let chosen_dir = if let Some(dir) = preferred_dirs.iter().copied().find(|d| is_dir_writable(d)) {
        dir.to_path_buf()
    } else {
        fs::create_dir_all(fallback_dir)?;
        fallback_dir.to_path_buf()
    };

    let target = chosen_dir.join("cage");
    let in_path = dir_in_path(&chosen_dir, path_env);

    if let (Ok(t_canon), Ok(s_canon)) = (target.canonicalize(), source.canonicalize()) {
        if t_canon == s_canon && is_executable_file(&target) {
            if in_path {
                return Ok(format!("cage 已就绪 · {}", target.display()));
            }
            return Ok(format!(
                "cage 已就绪 · {} · 当前 PATH 未包含 {}",
                target.display(),
                chosen_dir.display()
            ));
        }
    }

    if let Ok(meta) = target.symlink_metadata() {
        let is_replaceable_symlink = meta.file_type().is_symlink()
            && (fs::canonicalize(&target).is_err() || looks_like_cage_binary(&target));
        if !(is_replaceable_symlink || (meta.is_file() && looks_like_cage_binary(&target))) {
            return Err(CageError::SafetyBlocked(format!(
                "目标路径已存在非 Cage 文件或外部链接 · 请先备份或移除 {}",
                target.display()
            )));
        }
    }

    #[cfg(unix)]
    {
        static SYMLINK_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let stamp = Utc::now().timestamp_nanos_opt().unwrap_or(0);
        let seq = SYMLINK_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp_link = chosen_dir.join(format!(
            ".cage.link.tmp.{}.{}.{}",
            std::process::id(),
            stamp,
            seq
        ));
        let _ = fs::remove_file(&tmp_link);
        std::os::unix::fs::symlink(source, &tmp_link)?;
        if let Err(e) = fs::rename(&tmp_link, &target) {
            let _ = fs::remove_file(&tmp_link);
            return Err(CageError::Io(e));
        }
    }
    #[cfg(not(unix))]
    {
        fs::copy(source, &target)?;
    }

    if !is_executable_file(&target) {
        return Err(CageError::Command(format!(
            "链接完成但目标不可执行 · {}",
            target.display()
        )));
    }

    if in_path {
        Ok(format!(
            "已将 cage 链接至 {} · {}",
            target.display(),
            source.display()
        ))
    } else {
        Ok(format!(
            "已将 cage 链接至 {} · 当前 PATH 未包含 {}",
            target.display(),
            chosen_dir.display()
        ))
    }
}

/// Install or refresh a symlink to the `cage` CLI binary in a writable PATH directory.
pub fn install_cage_cli_to_path() -> Result<String> {
    let source = resolve_cage_cli_bin();
    let home = dirs::home_dir().ok_or_else(|| CageError::NotFound("无法定位主目录".into()))?;
    let fallback_dir = home.join(".local").join("bin");
    let preferred_dirs: [&Path; 2] = if cfg!(target_arch = "aarch64") {
        [Path::new("/opt/homebrew/bin"), Path::new("/usr/local/bin")]
    } else {
        [Path::new("/usr/local/bin"), Path::new("/opt/homebrew/bin")]
    };
    let path_env = std::env::var_os("PATH");
    install_cage_cli_to_path_in(
        source.as_deref(),
        &preferred_dirs,
        &fallback_dir,
        path_env.as_deref(),
    )
}

pub(super) fn claude_settings_path() -> Result<PathBuf> {
    let home = dirs::home_dir().ok_or_else(|| CageError::NotFound("Home directory unavailable".into()))?;
    Ok(home.join(".claude").join("settings.json"))
}

pub fn claude_hook_status() -> HookStatus {
    let path = match claude_settings_path() {
        Ok(p) => p,
        Err(_) => {
            return HookStatus {
                settings_path: "~/.claude/settings.json".into(),
                installed: false,
                hook_command: None,
            }
        }
    };
    let display_path = path.display().to_string();
    let found_cmd = fs::read_to_string(&path)
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .and_then(|v| find_existing_cage_hook(&v, "PreToolUse"));
    HookStatus {
        settings_path: display_path,
        installed: found_cmd.is_some(),
        hook_command: found_cmd,
    }
}

/// Inspect hook status across all 4 major AI coding agents (Claude Code, Cursor, Gemini CLI, Codex CLI).
pub fn list_agent_hooks() -> Vec<AgentHookInfo> {
    let home = match dirs::home_dir() {
        Some(h) => h,
        None => return vec![],
    };
    list_agent_hooks_in(&home)
}

pub(crate) fn list_agent_hooks_in(home: &Path) -> Vec<AgentHookInfo> {
    let specs = [
        ("claude", "Claude Code", home.join(".claude").join("settings.json"), "PreToolUse"),
        ("cursor", "Cursor", home.join(".cursor").join("hooks.json"), "beforeShellExecution"),
        ("gemini", "Gemini CLI", home.join(".gemini").join("settings.json"), "BeforeTool"),
        ("codex", "Codex CLI", home.join(".codex").join("hooks.json"), "PreToolUse"),
    ];

    specs
        .into_iter()
        .map(|(id, name, path, primary_event)| {
            let exists = path.exists();
            let parsed = fs::read_to_string(&path)
                .ok()
                .and_then(|t| serde_json::from_str::<Value>(&t).ok());
            let cmd = parsed
                .as_ref()
                .and_then(|v| find_existing_cage_hook(v, primary_event));
            let mut missing_events = Vec::new();
            if let (Some(ref val), Ok(spec)) = (&parsed, build_agent_hook_spec(id, home, "cage guard hook")) {
                for (ev_key, _) in &spec.events {
                    match find_existing_cage_hook(val, ev_key) {
                        None => missing_events.push((*ev_key).to_string()),
                        Some(found) if hook_event_needs_upgrade(id, ev_key, &found) => {
                            missing_events.push(format!("{ev_key}:legacy"));
                        }
                        Some(_) => {}
                    }
                }
            }
            let installed = cmd.is_some();
            let hook_complete = installed && missing_events.is_empty();
            AgentHookInfo {
                agent_id: id.into(),
                agent_name: name.into(),
                config_path: path.display().to_string(),
                config_exists: exists,
                installed,
                hook_command: cmd,
                hook_complete,
                missing_events,
            }
        })
        .collect()
}

pub(super) fn hook_event_needs_upgrade(agent_id: &str, event_key: &str, existing_cmd: &str) -> bool {
    if agent_id == "claude" && event_key == "PermissionRequest" {
        return !existing_cmd.contains("PermissionRequest");
    }
    false
}

fn parse_leading_shell_word(trimmed: &str) -> Option<(String, &str)> {
    let mut chars = trimmed.char_indices().peekable();
    let mut word = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut end_idx = trimmed.len();
    while let Some((idx, ch)) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                word.push(ch);
            }
            continue;
        }
        if in_double {
            if ch == '"' {
                in_double = false;
            } else if ch == '\\' {
                if let Some((_, next_ch)) = chars.next() {
                    word.push(next_ch);
                } else {
                    return None;
                }
            } else {
                word.push(ch);
            }
            continue;
        }
        if ch.is_whitespace() {
            end_idx = idx;
            break;
        }
        match ch {
            '\'' => in_single = true,
            '"' => in_double = true,
            '\\' => {
                if let Some((_, next_ch)) = chars.next() {
                    word.push(next_ch);
                } else {
                    return None;
                }
            }
            other => word.push(other),
        }
    }
    if in_single || in_double || word.is_empty() {
        return None;
    }
    Some((word, trimmed[end_idx..].trim_start()))
}

pub(super) fn is_cage_hook_command(cmd: &str) -> bool {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return false;
    }
    let Some((exe_raw, rest)) = parse_leading_shell_word(trimmed) else {
        return false;
    };
    let exe_base = std::path::Path::new(&exe_raw)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let is_cage_bin =
        exe_base == "cage" || exe_base == "cage.exe" || exe_base.starts_with("cage-");
    if !is_cage_bin {
        return false;
    }
    let mut parts = rest.split_whitespace();
    matches!(
        (parts.next(), parts.next()),
        (Some("guard"), Some("hook")) | (Some("hook"), _)
    )
}

pub(super) fn remove_cage_entries_from_event(root: &mut Value, event_key: &str) {
    if let Some(arr) = root
        .get_mut("hooks")
        .and_then(|v| v.as_object_mut())
        .and_then(|h| h.get_mut(event_key))
        .and_then(|v| v.as_array_mut())
    {
        arr.retain_mut(|item| {
            let direct = item
                .get("command")
                .and_then(|c| c.as_str())
                .map(is_cage_hook_command)
                .unwrap_or(false);
            if direct {
                return false;
            }
            if let Some(sub) = item.get_mut("hooks").and_then(|v| v.as_array_mut()) {
                let had_entries = !sub.is_empty();
                sub.retain(|h| {
                    !h.get("command")
                        .and_then(|c| c.as_str())
                        .map(is_cage_hook_command)
                        .unwrap_or(false)
                });
                if had_entries && sub.is_empty() {
                    return false;
                }
            }
            true
        });
    }
}

fn entry_hook_command(entry: &Value) -> Option<&str> {
    if let Some(c) = entry.get("command").and_then(|v| v.as_str()) {
        return Some(c);
    }
    entry
        .get("hooks")
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.first())
        .and_then(|h| h.get("command"))
        .and_then(|v| v.as_str())
}

pub(super) fn find_existing_cage_hook(val: &Value, event_key: &str) -> Option<String> {
    let arr = val.get("hooks")?.get(event_key)?.as_array()?;
    for item in arr {
        // Cursor format: `{ "command": "..." }` directly inside array
        if let Some(cmd) = item.get("command").and_then(|v| v.as_str()) {
            if is_cage_hook_command(cmd) {
                return Some(cmd.to_string());
            }
        }
        // Claude / Gemini / Codex format: `{ "matcher": "...", "hooks": [{ "command": "..." }] }`
        if let Some(hooks) = item.get("hooks").and_then(|v| v.as_array()) {
            for h in hooks {
                if let Some(cmd) = h.get("command").and_then(|v| v.as_str()) {
                    if is_cage_hook_command(cmd) {
                        return Some(cmd.to_string());
                    }
                }
            }
        }
    }
    None
}

pub fn install_claude_hook(dry_run: bool, cage_bin_path: Option<&str>) -> Result<HookInstallResult> {
    install_agent_hook("claude", dry_run, cage_bin_path)
}

pub fn uninstall_claude_hook(dry_run: bool) -> Result<HookInstallResult> {
    uninstall_agent_hook("claude", dry_run)
}

pub(super) struct AgentHookSpec {
    path: PathBuf,
    events: Vec<(&'static str, Value)>,
    is_gemini: bool,
    is_cursor: bool,
}

pub(super) fn build_agent_hook_spec(
    agent_id: &str,
    home: &std::path::Path,
    hook_command: &str,
) -> Result<AgentHookSpec> {
    let bin = hook_command
        .strip_suffix(" guard hook")
        .unwrap_or("cage");
    match agent_id {
        "claude" => {
            let perm_cmd = format!("{bin} hook PermissionRequest");
            let post_cmd = format!("{bin} hook PostToolUse");
            let post_fail_cmd = format!("{bin} hook PostToolUseFailure");
            Ok(AgentHookSpec {
                path: home.join(".claude").join("settings.json"),
                events: vec![
                    (
                        "PreToolUse",
                        json!({
                            "matcher": "Bash|Read|Write|Edit|MultiEdit|NotebookEdit|Grep|Glob|mcp__.*",
                            "hooks": [{ "type": "command", "command": hook_command, "timeout": 30 }]
                        }),
                    ),
                    (
                        "PermissionRequest",
                        json!({
                            "hooks": [{ "type": "command", "command": perm_cmd, "timeout": 125 }]
                        }),
                    ),
                    (
                        "PostToolUse",
                        json!({
                            "matcher": ".*",
                            "hooks": [{ "type": "command", "command": post_cmd, "timeout": 10 }]
                        }),
                    ),
                    (
                        "PostToolUseFailure",
                        json!({
                            "matcher": ".*",
                            "hooks": [{ "type": "command", "command": post_fail_cmd, "timeout": 10 }]
                        }),
                    ),
                    (
                        "Notification",
                        json!({
                            "hooks": [{ "type": "command", "command": hook_command, "timeout": 10 }]
                        }),
                    ),
                    (
                        "Stop",
                        json!({
                            "hooks": [{ "type": "command", "command": hook_command, "timeout": 10 }]
                        }),
                    ),
                    (
                        "SessionEnd",
                        json!({
                            "hooks": [{ "type": "command", "command": hook_command, "timeout": 10 }]
                        }),
                    ),
                ],
                is_gemini: false,
                is_cursor: false,
            })
        }
        "codex" => {
            let post_cmd = format!("{bin} hook PostToolUse");
            Ok(AgentHookSpec {
                path: home.join(".codex").join("hooks.json"),
                events: vec![
                    (
                        "PreToolUse",
                        json!({
                            "matcher": "Bash|apply_patch|mcp__.*",
                            "hooks": [{ "type": "command", "command": hook_command, "timeout": 30 }]
                        }),
                    ),
                    (
                        "PostToolUse",
                        json!({
                            "matcher": ".*",
                            "hooks": [{ "type": "command", "command": post_cmd, "timeout": 10 }]
                        }),
                    ),
                    (
                        "Stop",
                        json!({
                            "hooks": [{ "type": "command", "command": hook_command, "timeout": 10 }]
                        }),
                    ),
                ],
                is_gemini: false,
                is_cursor: false,
            })
        }
        "cursor" => {
            let cursor_stop_command = format!("{bin} hook stop");
            let cursor_after_shell = format!("{bin} hook afterShellExecution");
            let cursor_after_mcp = format!("{bin} hook afterMCPExecution");
            Ok(AgentHookSpec {
                path: home.join(".cursor").join("hooks.json"),
                events: vec![
                    (
                        "beforeShellExecution",
                        json!({
                            "command": hook_command,
                            "failClosed": true
                        }),
                    ),
                    (
                        "beforeMCPExecution",
                        json!({
                            "command": hook_command,
                            "failClosed": true
                        }),
                    ),
                    (
                        "afterShellExecution",
                        json!({
                            "command": cursor_after_shell
                        }),
                    ),
                    (
                        "afterMCPExecution",
                        json!({
                            "command": cursor_after_mcp
                        }),
                    ),
                    (
                        "stop",
                        json!({
                            "command": cursor_stop_command
                        }),
                    ),
                ],
                is_gemini: false,
                is_cursor: true,
            })
        }
        "gemini" => {
            let after_tool_cmd = format!("{bin} hook AfterTool");
            Ok(AgentHookSpec {
                path: home.join(".gemini").join("settings.json"),
                events: vec![
                    (
                        "BeforeTool",
                        json!({
                            "matcher": "run_shell_command|read_file|read_many_files|write_file|replace|grep_search|search_file_content|mcp_.*",
                            "sequential": true,
                            "hooks": [{ "name": "cage-guard", "type": "command", "command": hook_command, "timeout": 30000 }]
                        }),
                    ),
                    (
                        "AfterTool",
                        json!({
                            "sequential": false,
                            "hooks": [{ "name": "cage-trace", "type": "command", "command": after_tool_cmd, "timeout": 10000 }]
                        }),
                    ),
                    (
                        "Notification",
                        json!({
                            "sequential": false,
                            "hooks": [{ "name": "cage-attention", "type": "command", "command": hook_command, "timeout": 10000 }]
                        }),
                    ),
                    (
                        "AfterAgent",
                        json!({
                            "sequential": false,
                            "hooks": [{ "name": "cage-attention", "type": "command", "command": hook_command, "timeout": 10000 }]
                        }),
                    ),
                ],
                is_gemini: true,
                is_cursor: false,
            })
        }
        _ => Err(CageError::NotFound(format!("不支持的 Agent: {agent_id}"))),
    }
}

/// Install Cage guardrail hook for any supported agent: `claude` | `cursor` | `gemini` | `codex`.
pub fn install_agent_hook(
    agent_id: &str,
    dry_run: bool,
    cage_bin_path: Option<&str>,
) -> Result<HookInstallResult> {
    let home = dirs::home_dir().ok_or_else(|| CageError::NotFound("无法定位主目录".into()))?;
    install_agent_hook_in(&home, agent_id, dry_run, cage_bin_path)
}

fn acquire_agent_hooks_lock(
    home: &std::path::Path,
    agent_id: &str,
    dry_run: bool,
) -> Result<Option<crate::system::AdvisoryFileLock>> {
    if dry_run {
        return Ok(None);
    }
    let lock_path = home
        .join(".config")
        .join("cage")
        .join(format!(".hooks-{agent_id}.lock"));
    Ok(Some(crate::system::AdvisoryFileLock::acquire_exclusive(
        &lock_path,
    )?))
}

fn advance_toml_multiline_state(line: &str, in_ml_basic: &mut bool, in_ml_literal: &mut bool) {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut in_basic = false;
    let mut in_literal = false;
    while i < bytes.len() {
        if *in_ml_basic {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i..].starts_with(b"\"\"\"") {
                *in_ml_basic = false;
                i += 3;
                continue;
            }
            i += 1;
            continue;
        }
        if *in_ml_literal {
            if bytes[i..].starts_with(b"'''") {
                *in_ml_literal = false;
                i += 3;
                continue;
            }
            i += 1;
            continue;
        }
        if in_basic {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_basic = false;
            }
            i += 1;
            continue;
        }
        if in_literal {
            if bytes[i] == b'\'' {
                in_literal = false;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'#' {
            break;
        }
        if bytes[i..].starts_with(b"\"\"\"") {
            *in_ml_basic = true;
            i += 3;
            continue;
        }
        if bytes[i..].starts_with(b"'''") {
            *in_ml_literal = true;
            i += 3;
            continue;
        }
        if bytes[i] == b'"' {
            in_basic = true;
        } else if bytes[i] == b'\'' {
            in_literal = true;
        }
        i += 1;
    }
}

fn check_existing_parent_dirs_non_symlink(path: &std::path::Path) -> Result<()> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    let mut cur = std::path::PathBuf::new();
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
        let is_os_root_symlink = cur == std::path::Path::new("/tmp")
            || cur == std::path::Path::new("/var")
            || cur == std::path::Path::new("/etc");
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() && !is_os_root_symlink {
                    return Err(CageError::SafetyBlocked(format!(
                        "拒绝经符号链接父目录操作 Agent 配置：{}",
                        cur.display()
                    )));
                }
                if !meta.is_dir() && !is_os_root_symlink {
                    return Err(CageError::SafetyBlocked(format!(
                        "父路径不是目录：{}",
                        cur.display()
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(CageError::Io(e)),
        }
    }
    Ok(())
}

pub(crate) fn install_agent_hook_in(
    home: &std::path::Path,
    agent_id: &str,
    dry_run: bool,
    cage_bin_path: Option<&str>,
) -> Result<HookInstallResult> {
    let hook_command = match cage_bin_path {
        Some(bin) => format!("{} guard hook", format_hook_bin_for_shell(bin)?),
        None => resolve_cage_cli_command(),
    };

    let spec = build_agent_hook_spec(agent_id, home, &hook_command)?;
    let _hook_lock = acquire_agent_hooks_lock(home, agent_id, dry_run)?;
    let display_path = spec.path.display().to_string();
    check_existing_parent_dirs_non_symlink(&spec.path)?;
    if let Ok(meta) = fs::symlink_metadata(&spec.path) {
        if meta.file_type().is_symlink() {
            return Err(CageError::SafetyBlocked(format!(
                "拒绝修改符号链接形态的 Agent 配置文件：{}",
                spec.path.display()
            )));
        }
    }
    let mut existing_raw: Option<String> = None;
    let mut root: Value = if spec.path.exists() {
        let text = crate::system::read_file_capped_nofollow(&spec.path, 4 * 1024 * 1024)
            .ok_or_else(|| {
                CageError::SafetyBlocked(format!(
                    "无法安全读取 Agent 配置文件（疑似符号链接、非常规文件或超过 4 MB）：{}",
                    spec.path.display()
                ))
            })?;
        let parsed = if text.trim().is_empty() {
            json!({})
        } else {
            serde_json::from_str(&text)?
        };
        existing_raw = Some(text);
        parsed
    } else {
        json!({})
    };

    let mut pending_events: Vec<(&'static str, Value, bool)> = Vec::new();
    let mut existing_cmd: Option<String> = None;
    for (event_key, entry) in spec.events {
        if let Some(found) = find_existing_cage_hook(&root, event_key) {
            if existing_cmd.is_none() {
                existing_cmd = Some(found.clone());
            }
            let explicit_bin_differs = cage_bin_path.is_some()
                && entry_hook_command(&entry).is_some_and(|expected| expected != found);
            if hook_event_needs_upgrade(agent_id, event_key, &found) || explicit_bin_differs {
                pending_events.push((event_key, entry, true));
            }
        } else {
            pending_events.push((event_key, entry, false));
        }
    }

    if pending_events.is_empty() {
        if agent_id == "codex" && !dry_run {
            ensure_codex_hooks_feature_enabled(&home.join(".codex").join("config.toml"))?;
        }
        return Ok(HookInstallResult {
            settings_path: display_path,
            dry_run,
            already_installed: true,
            backup_path: None,
            hook_command: existing_cmd.unwrap_or(hook_command),
            message: format!("{agent_id} 护栏钩子已处于生效状态。"),
        });
    }

    if dry_run {
        let keys: Vec<&str> = pending_events.iter().map(|(k, _, _)| *k).collect();
        return Ok(HookInstallResult {
            settings_path: display_path.clone(),
            dry_run: true,
            already_installed: false,
            backup_path: None,
            hook_command: hook_command.clone(),
            message: format!(
                "安全演练：将自动备份 {display_path} 并注册 `{hook_command}` 到 {}",
                keys.join(" / ")
            ),
        });
    }

    crate::system::ensure_non_symlink_parent_dirs(&spec.path)?;

    if let Ok(meta) = fs::symlink_metadata(&spec.path) {
        if meta.file_type().is_symlink() {
            return Err(CageError::SafetyBlocked(format!(
                "拒绝向符号链接形态的 Hook 配置文件写入：{}",
                spec.path.display()
            )));
        }
    }

    let backup_path = if let Some(raw) = existing_raw.as_deref() {
        let stamp = Utc::now().format("%Y%m%d%H%M%S");
        let bak_dir = home.join(".config").join("cage").join("backups");
        let bak = bak_dir.join(format!("{agent_id}-hooks.{stamp}.bak"));
        crate::config::write_private_atomic_file(&bak, raw.as_bytes())?;
        Some(bak.display().to_string())
    } else {
        None
    };

    for (event_key, _, replace_existing) in &pending_events {
        if *replace_existing {
            remove_cage_entries_from_event(&mut root, event_key);
        }
    }

    let root_obj = root
        .as_object_mut()
        .ok_or_else(|| CageError::Command("目标配置文件不是有效的 JSON 对象".into()))?;
    if spec.is_cursor {
        root_obj.entry("version").or_insert_with(|| json!(1));
    }
    if spec.is_gemini {
        let hc = root_obj
            .entry("hooksConfig")
            .or_insert_with(|| json!({ "enabled": true }));
        if let Some(hc_obj) = hc.as_object_mut() {
            hc_obj.insert("enabled".into(), json!(true));
        } else {
            *hc = json!({ "enabled": true });
        }
    }

    let hooks_obj = root_obj
        .entry("hooks")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| CageError::Command("`hooks` 字段格式异常".into()))?;

    for (event_key, entry, _) in pending_events {
        let arr = hooks_obj
            .entry(event_key)
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .ok_or_else(|| CageError::Command(format!("`hooks.{event_key}` 不是数组")))?;
        arr.push(entry);
    }

    let serialized = format!("{}\n", serde_json::to_string_pretty(&root)?);
    crate::config::write_private_atomic_file(&spec.path, serialized.as_bytes())?;

    if agent_id == "codex" {
        ensure_codex_hooks_feature_enabled(&home.join(".codex").join("config.toml"))?;
    }

    Ok(HookInstallResult {
        settings_path: display_path,
        dry_run: false,
        already_installed: false,
        backup_path,
        hook_command,
        message: format!("已为 {agent_id} 安装护栏钩子 · 已备份原配置"),
    })
}

pub fn uninstall_agent_hook(agent_id: &str, dry_run: bool) -> Result<HookInstallResult> {
    let home = dirs::home_dir().ok_or_else(|| CageError::NotFound("无法定位主目录".into()))?;
    uninstall_agent_hook_in(&home, agent_id, dry_run)
}

pub(crate) fn uninstall_agent_hook_in(
    home: &std::path::Path,
    agent_id: &str,
    dry_run: bool,
) -> Result<HookInstallResult> {
    let spec = build_agent_hook_spec(agent_id, home, "cage guard hook")?;
    let _hook_lock = acquire_agent_hooks_lock(home, agent_id, dry_run)?;
    let display_path = spec.path.display().to_string();
    check_existing_parent_dirs_non_symlink(&spec.path)?;
    match fs::symlink_metadata(&spec.path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CageError::SafetyBlocked(format!(
                    "拒绝卸载符号链接形态的 Agent 配置文件：{}",
                    spec.path.display()
                )));
            }
            if !meta.is_file() {
                return Err(CageError::SafetyBlocked(format!(
                    "拒绝卸载非常规文件形态的 Agent 配置文件：{}",
                    spec.path.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(HookInstallResult {
                settings_path: display_path,
                dry_run,
                already_installed: false,
                backup_path: None,
                hook_command: String::new(),
                message: format!("{agent_id} 配置文件不存在，无需卸载。"),
            });
        }
        Err(e) => return Err(CageError::Io(e)),
    }
    let text = crate::system::read_file_capped_nofollow(&spec.path, 4 * 1024 * 1024).ok_or_else(
        || {
            CageError::SafetyBlocked(format!(
                "无法安全读取 Agent 配置文件（疑似符号链接或超过 4 MB）：{}",
                spec.path.display()
            ))
        },
    )?;
    let mut root: Value = serde_json::from_str(&text)?;
    let existing = spec
        .events
        .iter()
        .find_map(|(k, _)| find_existing_cage_hook(&root, k));
    let existing = match existing {
        Some(c) => c,
        None => {
            return Ok(HookInstallResult {
                settings_path: display_path,
                dry_run,
                already_installed: false,
                backup_path: None,
                hook_command: String::new(),
                message: format!("{agent_id} 当前未安装 Cage 护栏钩子。"),
            });
        }
    };

    if dry_run {
        return Ok(HookInstallResult {
            settings_path: display_path,
            dry_run: true,
            already_installed: true,
            backup_path: None,
            hook_command: existing,
            message: format!("安全演练：将备份配置并移除 {agent_id} 的 Cage 护栏钩子。"),
        });
    }

    crate::system::ensure_non_symlink_parent_dirs(&spec.path)?;

    let stamp = Utc::now().format("%Y%m%d%H%M%S");
    let bak_dir = home.join(".config").join("cage").join("backups");
    let bak = bak_dir.join(format!("{agent_id}-hooks-uninstall.{stamp}.bak"));
    crate::config::write_private_atomic_file(&bak, text.as_bytes())?;

    for (event_key, _) in &spec.events {
        remove_cage_entries_from_event(&mut root, event_key);
    }

    let serialized = format!("{}\n", serde_json::to_string_pretty(&root)?);
    crate::config::write_private_atomic_file(&spec.path, serialized.as_bytes())?;

    Ok(HookInstallResult {
        settings_path: display_path,
        dry_run: false,
        already_installed: false,
        backup_path: Some(bak.display().to_string()),
        hook_command: existing,
        message: format!("已卸载 {agent_id} 的 Cage 护栏钩子。"),
    })
}

pub(super) fn strip_toml_inline_comment(line: &str) -> &str {
    match line.find('#') {
        Some(idx) => line[..idx].trim(),
        None => line.trim(),
    }
}

fn is_toml_section_header(line: &str) -> bool {
    let t = strip_toml_inline_comment(line);
    if !t.starts_with('[') || !t.ends_with(']') {
        return false;
    }
    let inner = t.trim_start_matches('[').trim_end_matches(']').trim();
    !inner.is_empty() && !inner.contains(',')
}

pub(super) fn ensure_codex_hooks_feature_enabled(config_path: &PathBuf) -> Result<()> {
    crate::system::ensure_non_symlink_parent_dirs(config_path)?;
    match fs::symlink_metadata(config_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(CageError::SafetyBlocked(format!(
                    "拒绝向符号链接或非常规 Codex 配置文件写入：{}",
                    config_path.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(CageError::Io(e)),
    }
    let existing = if config_path.exists() {
        crate::system::read_file_capped_nofollow(config_path, 1024 * 1024).ok_or_else(|| {
            CageError::SafetyBlocked(format!(
                "无法安全读取 Codex 配置文件：{}",
                config_path.display()
            ))
        })?
    } else {
        String::new()
    };

    if let Ok(parsed) = toml::from_str::<toml::Value>(&existing) {
        if parsed
            .get("features")
            .and_then(|f| f.get("codex_hooks"))
            .and_then(|v| v.as_bool())
            == Some(true)
        {
            return Ok(());
        }
    }

    let mut lines: Vec<String> = existing.lines().map(|l| l.to_string()).collect();
    let mut in_ml_basic = false;
    let mut in_ml_literal = false;
    let mut feat_idx: Option<usize> = None;
    for (idx, line) in lines.iter().enumerate() {
        if !in_ml_basic && !in_ml_literal && strip_toml_inline_comment(line) == "[features]" {
            feat_idx = Some(idx);
            break;
        }
        advance_toml_multiline_state(line, &mut in_ml_basic, &mut in_ml_literal);
    }

    let candidate_body = if let Some(f_idx) = feat_idx {
        let mut replaced = false;
        let mut insert_at = f_idx + 1;
        let mut ml_basic = false;
        let mut ml_literal = false;
        for (i, line) in lines.iter_mut().enumerate().skip(f_idx + 1) {
            if !ml_basic && !ml_literal {
                let t = strip_toml_inline_comment(line);
                if is_toml_section_header(line) {
                    insert_at = i;
                    break;
                }
                if let Some(rest) = t.strip_prefix("codex_hooks") {
                    let rest_trimmed = rest.trim_start();
                    if rest_trimmed.starts_with('=') {
                        *line = "codex_hooks = true".to_string();
                        replaced = true;
                        break;
                    }
                }
            }
            advance_toml_multiline_state(line, &mut ml_basic, &mut ml_literal);
            insert_at = i + 1;
        }
        if !replaced {
            lines.insert(insert_at, "codex_hooks = true".to_string());
        }
        format!("{}\n", lines.join("\n"))
    } else {
        if !lines.is_empty() && !lines.last().map(|l| l.is_empty()).unwrap_or(true) {
            lines.push(String::new());
        }
        lines.push("[features]".to_string());
        lines.push("codex_hooks = true".to_string());
        format!("{}\n", lines.join("\n"))
    };

    let candidate_enables_codex_hooks = toml::from_str::<toml::Value>(&candidate_body)
        .ok()
        .and_then(|v| {
            v.get("features")
                .and_then(|f| f.get("codex_hooks"))
                .and_then(|b| b.as_bool())
        })
        == Some(true);

    let final_body = if candidate_enables_codex_hooks {
        candidate_body
    } else if let Ok(mut doc) = toml::from_str::<toml::Value>(&existing) {
        let root_tbl = doc
            .as_table_mut()
            .ok_or_else(|| CageError::Command("Codex config.toml 顶层不是合法 TOML 表".into()))?;
        let feat_tbl = root_tbl
            .entry("features")
            .or_insert_with(|| toml::Value::Table(toml::map::Map::new()))
            .as_table_mut()
            .ok_or_else(|| CageError::Command("Codex config.toml 的 features 字段不是表".into()))?;
        feat_tbl.insert("codex_hooks".into(), toml::Value::Boolean(true));
        toml::to_string_pretty(&doc)
            .map_err(|e| CageError::Command(format!("序列化 Codex config.toml 失败：{e}")))?
    } else {
        return Err(CageError::Command(format!(
            "Codex 配置文件 {} 包含无效 TOML，已拒绝修改以避免损坏配置",
            config_path.display()
        )));
    };

    crate::config::write_private_atomic_file(config_path, final_body.as_bytes())?;
    Ok(())
}
