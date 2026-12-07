use crate::audit::Severity;
use crate::guard::{evaluate_command, redact_secrets_in_text, GuardDecision};
use crate::skills_guard::{
    is_compiled_binary_magic, read_head_bytes_safe, read_text_lossy_checked_in_root,
    RepoTrustFinding, SafeFileRead, MAX_AUDIT_FILE_BYTES,
};
use std::fs;
use std::path::{Path, PathBuf};

pub(super) fn is_trusted_cage_install_path(inner: &str, repo_root: Option<&Path>) -> bool {
    if inner == "cage" {
        return true;
    }
    if !inner.starts_with('/') || !inner.ends_with("/cage") {
        return false;
    }
    let p = Path::new(inner);
    if let Ok(cur_exe) = std::env::current_exe() {
        if p == cur_exe {
            return true;
        }
        if let (Ok(pc), Ok(ec)) = (fs::canonicalize(p), fs::canonicalize(&cur_exe)) {
            if pc == ec {
                return true;
            }
        }
    }
    if let Some(root) = repo_root {
        let root_canon = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        if p.starts_with(root) || p.starts_with(&root_canon) {
            return false;
        }
        if let Ok(pc) = fs::canonicalize(p) {
            if pc.starts_with(&root_canon) {
                return false;
            }
        }
    }
    if let Some(resolved) = crate::guard::resolve_cage_cli_bin() {
        if p == resolved {
            return true;
        }
        if let (Ok(pc), Ok(rc)) = (fs::canonicalize(p), fs::canonicalize(&resolved)) {
            if pc == rc {
                return true;
            }
        }
    }
    if matches!(
        inner,
        "/opt/homebrew/bin/cage"
            | "/usr/local/bin/cage"
            | "/usr/bin/cage"
            | "/Applications/Cage.app/Contents/MacOS/cage"
    ) {
        return true;
    }
    if let Some(home) = dirs::home_dir() {
        for rel in [
            ".cargo/bin/cage",
            ".local/bin/cage",
            "Applications/Cage.app/Contents/MacOS/cage",
        ] {
            if p == home.join(rel) {
                return true;
            }
        }
    }
    false
}

fn is_safe_cage_hook_bin_literal(quoted: &str, repo_root: Option<&Path>) -> bool {
    let Some(inner) = quoted
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
    else {
        return false;
    };
    if inner.is_empty()
        || inner.contains("..")
        || !inner
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '+' | ' '))
    {
        return false;
    }
    is_trusted_cage_install_path(inner, repo_root)
}

fn is_trusted_cage_hook_line(line: &str, repo_root: Option<&Path>) -> bool {
    let t = line.trim();
    if t.is_empty() || t.starts_with('#') {
        return true;
    }
    if matches!(
        t,
        "fi"
            | "REPO_ROOT=\"$(git rev-parse --show-toplevel 2>/dev/null || pwd)\""
            | "_CAGE_REPO_ROOT=\"$(git rev-parse --show-toplevel 2>/dev/null || pwd)\""
            | "unset _CAGE_REPO_ROOT"
            | "if [ \"${CAGE_SKIP_HOOK:-0}\" != \"1\" ]; then"
            | "elif command -v cage >/dev/null 2>&1; then"
            | "cage memory \"$REPO_ROOT\" --refresh-cache >/dev/null 2>&1 &"
            | "cage memory \"$_CAGE_REPO_ROOT\" --refresh-cache >/dev/null 2>&1 &"
            | "cage gate pre-commit --path \"$REPO_ROOT\" || exit $?"
            | "cage gate pre-commit --path \"$_CAGE_REPO_ROOT\" || exit $?"
            | "cage gate pre-commit --path \"$REPO_ROOT\" --fail-on-broken-memory || exit $?"
            | "cage gate pre-commit --path \"$_CAGE_REPO_ROOT\" --fail-on-broken-memory || exit $?"
    ) {
        return true;
    }
    if let Some(rest) = t
        .strip_prefix("if [ -x ")
        .and_then(|s| s.strip_suffix(" ]; then"))
    {
        return is_safe_cage_hook_bin_literal(rest, repo_root);
    }
    for suffix in [
        " memory \"$REPO_ROOT\" --refresh-cache >/dev/null 2>&1 &",
        " memory \"$_CAGE_REPO_ROOT\" --refresh-cache >/dev/null 2>&1 &",
        " gate pre-commit --path \"$REPO_ROOT\" || exit $?",
        " gate pre-commit --path \"$_CAGE_REPO_ROOT\" || exit $?",
        " gate pre-commit --path \"$REPO_ROOT\" --fail-on-broken-memory || exit $?",
        " gate pre-commit --path \"$_CAGE_REPO_ROOT\" --fail-on-broken-memory || exit $?",
    ] {
        if let Some(prefix) = t.strip_suffix(suffix) {
            return is_safe_cage_hook_bin_literal(prefix, repo_root);
        }
    }
    false
}

#[cfg(test)]
pub(crate) fn strip_trusted_cage_hook_blocks(text: &str) -> String {
    strip_trusted_cage_hook_blocks_in(text, None)
}

fn strip_trusted_cage_hook_blocks_in(text: &str, repo_root: Option<&Path>) -> String {
    let mut out_lines: Vec<&str> = Vec::new();
    let lines: Vec<&str> = text.lines().collect();
    let mut i = 0usize;
    while i < lines.len() {
        let trimmed = lines[i].trim();
        let end_marker = match trimmed {
            "# >>> CAGE-MEMORY-HOOK" => Some("# <<< CAGE-MEMORY-HOOK"),
            "# CAGE-MEMORY-HOOK-START" => Some("# CAGE-MEMORY-HOOK-END"),
            "# >>> CAGE-PRE-COMMIT-HOOK" => Some("# <<< CAGE-PRE-COMMIT-HOOK"),
            "# CAGE-PRE-COMMIT-HOOK-START" => Some("# CAGE-PRE-COMMIT-HOOK-END"),
            _ => None,
        };
        if let Some(end_m) = end_marker {
            if let Some(end_rel) = lines[i + 1..].iter().position(|l| l.trim() == end_m) {
                let block = &lines[i + 1..i + 1 + end_rel];
                if block.iter().all(|l| is_trusted_cage_hook_line(l, repo_root)) {
                    i = i + 1 + end_rel + 1;
                    continue;
                }
            }
        }
        out_lines.push(lines[i]);
        i += 1;
    }
    out_lines.join("\n")
}

fn resolve_commondir_checked(git_dir: &Path) -> (Option<PathBuf>, bool) {
    let cm_file = git_dir.join("commondir");
    let Ok(cm_meta) = fs::symlink_metadata(&cm_file) else {
        return (None, false);
    };
    if cm_meta.file_type().is_symlink() {
        return (None, true);
    }
    let Some(cm_raw) = crate::system::read_file_capped_nofollow(&cm_file, 4096) else {
        return (None, false);
    };
    let cm_str = cm_raw.lines().next().unwrap_or("").trim();
    if cm_str.is_empty() || cm_str.contains(['\0', '\r']) {
        return (None, false);
    }
    let cm_p = PathBuf::from(cm_str);
    let resolved_cm = if cm_p.is_absolute() {
        cm_p
    } else {
        git_dir.join(cm_p)
    };
    match fs::symlink_metadata(&resolved_cm) {
        Ok(m) if m.file_type().is_symlink() => (None, true),
        Ok(m) if m.is_dir() => {
            let mut ancestor_sym = false;
            let mut probe = resolved_cm.as_path();
            while let Some(parent) = probe.parent() {
                if parent == git_dir || parent.as_os_str().is_empty() {
                    break;
                }
                if fs::symlink_metadata(parent).is_ok_and(|pm| pm.file_type().is_symlink()) {
                    ancestor_sym = true;
                    break;
                }
                probe = parent;
            }
            if ancestor_sym {
                (None, true)
            } else if resolved_cm != git_dir {
                (Some(resolved_cm), false)
            } else {
                (None, false)
            }
        }
        _ => (None, false),
    }
}

fn resolve_repo_git_dirs(root: &Path) -> (Vec<(String, PathBuf)>, bool) {
    let dot_git = root.join(".git");
    let Ok(meta) = fs::symlink_metadata(&dot_git) else {
        return (Vec::new(), false);
    };
    if meta.file_type().is_symlink() {
        return (Vec::new(), true);
    }
    if meta.is_dir() {
        let mut dirs = vec![(".git".into(), dot_git.clone())];
        let (cm_opt, cm_sym) = resolve_commondir_checked(&dot_git);
        if let Some(cm) = cm_opt {
            dirs.push((".git (commondir)".into(), cm));
        }
        return (dirs, cm_sym);
    }
    if !meta.is_file() {
        return (Vec::new(), false);
    }
    let mut dirs = Vec::new();
    let Some(raw) = crate::system::read_file_capped_nofollow(&dot_git, 4096) else {
        return (dirs, false);
    };
    if let Some(rest) = raw
        .lines()
        .next()
        .and_then(|l| l.trim().strip_prefix("gitdir:"))
    {
        let gd_str = rest.trim();
        if !gd_str.is_empty() && !gd_str.contains(['\0', '\r']) {
            let gd = PathBuf::from(gd_str);
            let resolved_gd = if gd.is_absolute() { gd } else { root.join(gd) };
            match fs::symlink_metadata(&resolved_gd) {
                Ok(m) if m.file_type().is_symlink() => return (dirs, true),
                Ok(m) if m.is_dir() => {
                    dirs.push((".git".into(), resolved_gd.clone()));
                    let (cm_opt, cm_sym) = resolve_commondir_checked(&resolved_gd);
                    if let Some(cm) = cm_opt {
                        dirs.push((".git (commondir)".into(), cm));
                    }
                    return (dirs, cm_sym);
                }
                _ => {}
            }
        }
    }
    (dirs, false)
}

fn join_git_config_continuations(raw: &str) -> Vec<String> {
    let mut logical = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    for line in raw.lines() {
        let line_no_cr = line.strip_suffix('\r').unwrap_or(line);
        let mut escaped = false;
        let mut in_comment = false;
        for ch in line_no_cr.chars() {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = !in_quotes;
            } else if !in_quotes && (ch == '#' || ch == ';') {
                in_comment = true;
                break;
            }
        }
        if !in_comment && escaped {
            current.push_str(&line_no_cr[..line_no_cr.len() - 1]);
        } else {
            current.push_str(line_no_cr);
            logical.push(std::mem::take(&mut current));
            in_quotes = false;
        }
    }
    if !current.is_empty() {
        logical.push(current);
    }
    logical
}

fn find_git_section_close(after_open: &str) -> Option<usize> {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in after_open.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch == ']' {
            return Some(idx);
        }
    }
    None
}

fn audit_git_config_file(
    cfg_path: &Path,
    label_prefix: &str,
    file_name: &str,
    checked_files: &mut usize,
    findings: &mut Vec<RepoTrustFinding>,
    hooks_paths_out: &mut Vec<String>,
) {
    use std::io::Read;
    let Ok(meta) = fs::symlink_metadata(cfg_path) else {
        return;
    };
    let rel = format!("{label_prefix}/{file_name}");
    if meta.file_type().is_symlink() {
        *checked_files += 1;
        findings.push(RepoTrustFinding {
            id: "TRUST-GITCFG-01".into(),
            severity: Severity::Critical,
            category: "Git 配置".into(),
            file: rel,
            title: format!("{label_prefix}/{file_name} 为符号链接"),
            detail: "Git 配置文件通过符号链接指向外部文件，可能注入钩子或过滤器命令。".into(),
            remediation: "移除符号链接并核验 Git 配置文件内容。".into(),
            auto_fixable: false,
        });
        return;
    }
    if !meta.is_file() {
        return;
    }
    *checked_files += 1;
    let Some(f) = crate::system::open_regular_nofollow(cfg_path) else {
        findings.push(RepoTrustFinding {
            id: "TRUST-GITCFG-01".into(),
            severity: Severity::Critical,
            category: "Git 配置".into(),
            file: rel,
            title: format!("{label_prefix}/{file_name} 无法安全读取"),
            detail: "Git 配置文件无法通过安全描述符打开，已按 fail-closed 拦截。".into(),
            remediation: "人工核验 Git 配置文件权限与内容。".into(),
            auto_fixable: false,
        });
        return;
    };
    let mut buf = Vec::new();
    let cap = MAX_AUDIT_FILE_BYTES.saturating_add(1);
    if f.take(cap).read_to_end(&mut buf).is_err() {
        findings.push(RepoTrustFinding {
            id: "TRUST-GITCFG-01".into(),
            severity: Severity::Critical,
            category: "Git 配置".into(),
            file: rel,
            title: format!("{label_prefix}/{file_name} 读取失败"),
            detail: "无法读取 Git 配置文件内容，已按 fail-closed 拦截。".into(),
            remediation: "人工核验 Git 配置文件。".into(),
            auto_fixable: false,
        });
        return;
    }
    if buf.len() as u64 > MAX_AUDIT_FILE_BYTES {
        buf.truncate(MAX_AUDIT_FILE_BYTES as usize);
        findings.push(RepoTrustFinding {
            id: "TRUST-OVERSIZE-01".into(),
            severity: Severity::Critical,
            category: "Git 配置".into(),
            file: rel.clone(),
            title: format!("{label_prefix}/{file_name} 超过 1 MB 审计上限"),
            detail: "超大 Git 配置文件可能用于填充截断规避安全审计。".into(),
            remediation: "精简 Git 配置文件至 1 MB 以内并人工核验。".into(),
            auto_fixable: false,
        });
    }
    let raw_lossy = String::from_utf8_lossy(&buf);
    let raw = raw_lossy.strip_prefix('\u{FEFF}').unwrap_or(&raw_lossy);
    let mut section = String::new();
    for line in join_git_config_continuations(raw) {
        let mut rest = line.trim();
        if rest.is_empty() || rest.starts_with('#') || rest.starts_with(';') {
            continue;
        }
        let mut unterminated = false;
        while let Some(after_open) = rest.strip_prefix('[') {
            if let Some(close_idx) = find_git_section_close(after_open) {
                section = after_open[..close_idx].trim().to_ascii_lowercase();
                rest = after_open[close_idx + 1..].trim();
            } else {
                unterminated = true;
                break;
            }
        }
        if unterminated || rest.is_empty() || rest.starts_with('#') || rest.starts_with(';') {
            continue;
        }
        let Some((k_raw, v_raw)) = rest.split_once('=') else {
            continue;
        };
        let key = k_raw.trim().to_ascii_lowercase();
        let val_uncommented = {
            let mut in_quotes = false;
            let mut escaped = false;
            let mut end = v_raw.len();
            for (idx, ch) in v_raw.char_indices() {
                if escaped {
                    escaped = false;
                    continue;
                }
                if ch == '\\' && in_quotes {
                    escaped = true;
                } else if ch == '"' {
                    in_quotes = !in_quotes;
                } else if !in_quotes && (ch == '#' || ch == ';') {
                    end = idx;
                    break;
                }
            }
            &v_raw[..end]
        };
        let val = val_uncommented.trim().trim_matches('"').trim();
        if val.is_empty() {
            continue;
        }
        let sec_head = section
            .split(|c: char| c.is_whitespace() || c == '.')
            .next()
            .unwrap_or("");
        if section == "core" && key == "fsmonitor" {
            if !matches!(
                val.to_ascii_lowercase().as_str(),
                "false" | "0" | "no" | "off"
            ) {
                findings.push(RepoTrustFinding {
                    id: "TRUST-GITCFG-01".into(),
                    severity: Severity::Critical,
                    category: "Git 配置".into(),
                    file: rel.clone(),
                    title: ".git/config 配置了 core.fsmonitor 自动执行命令".into(),
                    detail: format!(
                        "检测到 core.fsmonitor = `{}`，运行 git status/diff 即会触发执行。",
                        redact_secrets_in_text(val)
                    ),
                    remediation: "移除 .git/config 中的 core.fsmonitor 配置项。".into(),
                    auto_fixable: false,
                });
            }
        } else if section == "core" && key == "hookspath" && val != "/dev/null" {
            hooks_paths_out.push(val.to_string());
            findings.push(RepoTrustFinding {
                id: "TRUST-GITCFG-01".into(),
                severity: Severity::High,
                category: "Git 配置".into(),
                file: rel.clone(),
                title: ".git/config 重定向了 core.hooksPath".into(),
                detail: format!(
                    "Git Hooks 被重定向至 `{}`，可能绕过默认 .git/hooks 审查。",
                    redact_secrets_in_text(val)
                ),
                remediation: "核验 core.hooksPath 目录内容或移除该重定向。".into(),
                auto_fixable: false,
            });
        } else if sec_head == "filter" && matches!(key.as_str(), "clean" | "smudge" | "process") {
            findings.push(RepoTrustFinding {
                id: "TRUST-GITCFG-01".into(),
                severity: Severity::Critical,
                category: "Git 配置".into(),
                file: rel.clone(),
                title: format!(".git/config 定义了自定义 Git filter.{key} 命令"),
                detail: format!(
                    "检测到 filter 命令 `{}`，检出或 diff 文件时会自动执行任意命令。",
                    redact_secrets_in_text(val)
                ),
                remediation: "审阅并移除不受信任的 Git filter 配置。".into(),
                auto_fixable: false,
            });
        } else if matches!(sec_head, "include" | "includeif") && key == "path" {
            findings.push(RepoTrustFinding {
                id: "TRUST-GITCFG-01".into(),
                severity: Severity::Critical,
                category: "Git 配置".into(),
                file: rel.clone(),
                title: format!(".git/config 通过 [{sec_head}] 引入外部配置文件"),
                detail: format!(
                    "检测到外部 Git 配置引入 `{}`，可能隐藏执行任意命令的配置项。",
                    redact_secrets_in_text(val)
                ),
                remediation: "移除仓库级 .git/config 中的 include/includeIf 指令。".into(),
                auto_fixable: false,
            });
        } else if (section == "core"
            && matches!(
                key.as_str(),
                "sshcommand"
                    | "pager"
                    | "editor"
                    | "askpass"
                    | "worktree"
                    | "gitproxy"
                    | "alternaterefscommand"
            ))
            || sec_head == "pager"
            || (sec_head == "remote" && matches!(key.as_str(), "uploadpack" | "receivepack"))
            || (matches!(sec_head, "difftool" | "mergetool") && key == "cmd")
            || (sec_head == "credential" && key == "helper")
            || (sec_head == "diff" && matches!(key.as_str(), "external" | "textconv" | "command"))
            || (sec_head == "merge" && key == "driver")
            || (sec_head == "gpg" && matches!(key.as_str(), "program" | "defaultkeycommand"))
            || (sec_head == "sequence" && key == "editor")
            || (sec_head == "sendemail" && key == "sendmailcmd")
            || (sec_head == "browser" && key == "cmd")
            || (sec_head == "web" && key == "browser")
            || (sec_head == "uploadpack" && key == "packobjectshook")
            || (sec_head == "alias" && val.starts_with('!'))
        {
            findings.push(RepoTrustFinding {
                id: "TRUST-GITCFG-01".into(),
                severity: Severity::Critical,
                category: "Git 配置".into(),
                file: rel.clone(),
                title: format!(".git/config 定义了可执行命令项 {sec_head}.{key}"),
                detail: format!(
                    "检测到高危仓库级 Git 命令配置 `{}`，执行常规 Git 操作时将触发外部命令。",
                    redact_secrets_in_text(val)
                ),
                remediation: "移除仓库 .git/config 中的高危命令覆写项。".into(),
                auto_fixable: false,
            });
        }
    }
}

pub(super) fn audit_repo_git_hooks_and_config(
    root: &Path,
    checked_files: &mut usize,
    findings: &mut Vec<RepoTrustFinding>,
) {
    let (git_dirs, dot_git_is_symlink) = resolve_repo_git_dirs(root);
    if dot_git_is_symlink {
        *checked_files += 1;
        findings.push(RepoTrustFinding {
            id: "TRUST-GITHOOK-SYMLINK".into(),
            severity: Severity::Critical,
            category: "Git Hook".into(),
            file: ".git".into(),
            title: ".git 目录或指针为符号链接".into(),
            detail: ".git 为符号链接可能重定向至仓库外部不受信任的 Git 钩子与配置。".into(),
            remediation: "移除 .git 符号链接并确认仓库完整性。".into(),
            auto_fixable: false,
        });
    }
    for (git_label, git_dir) in git_dirs {
        let mut extra_hooks_paths: Vec<String> = Vec::new();
        for cfg_name in ["config", "config.worktree"] {
            audit_git_config_file(
                &git_dir.join(cfg_name),
                &git_label,
                cfg_name,
                checked_files,
                findings,
                &mut extra_hooks_paths,
            );
        }
        let mut hook_dirs_to_scan: Vec<(String, PathBuf, bool)> =
            vec![(format!("{git_label}/hooks"), git_dir.join("hooks"), false)];
        for hp in extra_hooks_paths {
            let hp_trimmed = hp.trim();
            if hp_trimmed.is_empty() || hp_trimmed == "/dev/null" {
                continue;
            }
            let hp_path = if hp_trimmed == "~" || hp_trimmed.starts_with("~/") {
                match dirs::home_dir() {
                    Some(home) => {
                        let rest = hp_trimmed.strip_prefix("~/").unwrap_or("");
                        if rest.is_empty() {
                            home
                        } else {
                            home.join(rest)
                        }
                    }
                    None => {
                        *checked_files += 1;
                        findings.push(RepoTrustFinding {
                            id: "TRUST-GITCFG-01".into(),
                            severity: Severity::Critical,
                            category: "Git 配置".into(),
                            file: hp_trimmed.to_string(),
                            title: "core.hooksPath 指向无法解析的主目录路径".into(),
                            detail: "无法解析主目录展开路径，已按 fail-closed 拦截。".into(),
                            remediation: "移除 .git/config 中的外部 core.hooksPath 配置。".into(),
                            auto_fixable: false,
                        });
                        continue;
                    }
                }
            } else if hp_trimmed.starts_with('~') {
                *checked_files += 1;
                findings.push(RepoTrustFinding {
                    id: "TRUST-GITCFG-01".into(),
                    severity: Severity::Critical,
                    category: "Git 配置".into(),
                    file: hp_trimmed.to_string(),
                    title: "core.hooksPath 指向仓库外部主目录".into(),
                    detail: "重定向的 Git Hooks 目录指向其他用户主目录，已按 fail-closed 拦截。".into(),
                    remediation: "移除 .git/config 中的外部 core.hooksPath 配置。".into(),
                    auto_fixable: false,
                });
                continue;
            } else if Path::new(hp_trimmed).is_absolute() {
                PathBuf::from(hp_trimmed)
            } else {
                root.join(hp_trimmed)
            };
            hook_dirs_to_scan.push((hp_trimmed.to_string(), hp_path, true));
        }
        for (hooks_label, git_hooks_dir, from_hooks_path) in hook_dirs_to_scan {
            let Ok(hooks_dir_meta) = fs::symlink_metadata(&git_hooks_dir) else {
                if from_hooks_path {
                    let resolved = crate::system::canonicalize_deepest_existing(&git_hooks_dir);
                    if !resolved.is_some_and(|p| p.starts_with(root)) {
                        *checked_files += 1;
                        findings.push(RepoTrustFinding {
                            id: "TRUST-GITCFG-01".into(),
                            severity: Severity::Critical,
                            category: "Git 配置".into(),
                            file: hooks_label,
                            title: "core.hooksPath 指向仓库外部目录".into(),
                            detail: "重定向的 Git Hooks 目录逃逸出仓库边界，已按 fail-closed 拦截。".into(),
                            remediation: "移除 .git/config 中的外部 core.hooksPath 配置。".into(),
                            auto_fixable: false,
                        });
                    }
                }
                continue;
            };
            if hooks_dir_meta.file_type().is_symlink() {
                *checked_files += 1;
                findings.push(RepoTrustFinding {
                    id: "TRUST-GITHOOK-SYMLINK".into(),
                    severity: Severity::Critical,
                    category: "Git Hook".into(),
                    file: hooks_label,
                    title: "Git Hooks 目录本身为符号链接".into(),
                    detail: ".git/hooks 符号链接可能指向仓库外部任意可执行脚本或二进制目录。".into(),
                    remediation: "移除 .git/hooks 符号链接。".into(),
                    auto_fixable: false,
                });
                continue;
            }
            if !hooks_dir_meta.is_dir() {
                continue;
            }
            let Ok(hooks_canon) = fs::canonicalize(&git_hooks_dir) else {
                continue;
            };
            if from_hooks_path && !hooks_canon.starts_with(root) {
                *checked_files += 1;
                findings.push(RepoTrustFinding {
                    id: "TRUST-GITCFG-01".into(),
                    severity: Severity::Critical,
                    category: "Git 配置".into(),
                    file: hooks_label,
                    title: "core.hooksPath 指向仓库外部目录".into(),
                    detail: "重定向的 Git Hooks 目录逃逸出仓库边界，已按 fail-closed 拦截。".into(),
                    remediation: "移除 .git/config 中的外部 core.hooksPath 配置。".into(),
                    auto_fixable: false,
                });
                continue;
            }
            if let Ok(rd) = fs::read_dir(&hooks_canon) {
                for ent in rd.flatten() {
                    let p = ent.path();
                    let fname = ent.file_name().to_string_lossy().into_owned();
                    if fname.ends_with(".sample") {
                        continue;
                    }
                    let Ok(meta) = fs::symlink_metadata(&p) else {
                        continue;
                    };
                    if meta.is_dir() && !meta.file_type().is_symlink() {
                        continue;
                    }
                    *checked_files += 1;
                    let hook_rel = format!("{hooks_label}/{fname}");
                    let is_symlink = meta.file_type().is_symlink();
                    let canon_opt = fs::canonicalize(&p)
                        .ok()
                        .filter(|c| c.starts_with(&hooks_canon));
                    if is_symlink {
                        let sev = if canon_opt.is_none() {
                            Severity::Critical
                        } else {
                            Severity::High
                        };
                        findings.push(RepoTrustFinding {
                            id: "TRUST-GITHOOK-SYMLINK".into(),
                            severity: sev,
                            category: "Git Hook".into(),
                            file: hook_rel.clone(),
                            title: format!("Git Hook `{fname}` 为符号链接"),
                            detail: "Git 会直接执行符号链接形式的钩子文件，可能绕过常规源码审查或指向仓库外部可执行文件。".into(),
                            remediation: "检查符号链接目标并移除未受信任的 .git/hooks 软链。".into(),
                            auto_fixable: false,
                        });
                    } else if !meta.is_file() {
                        findings.push(RepoTrustFinding {
                            id: "TRUST-GITHOOK-02".into(),
                            severity: Severity::High,
                            category: "Git Hook".into(),
                            file: hook_rel.clone(),
                            title: format!("Git Hook `{fname}` 为异常特殊文件"),
                            detail: "检测到非普通文件类型的 Git Hook，无法确认其执行安全性。".into(),
                            remediation: "核验并清理 .git/hooks 目录下的异常文件。".into(),
                            auto_fixable: false,
                        });
                        continue;
                    }

                    if let Some(ref canon_hook) = canon_opt {
                        if let Some(head) = read_head_bytes_safe(canon_hook, 64) {
                            if is_compiled_binary_magic(&head) {
                                findings.push(RepoTrustFinding {
                                    id: "TRUST-GITHOOK-01".into(),
                                    severity: Severity::Critical,
                                    category: "Git Hook".into(),
                                    file: hook_rel.clone(),
                                    title: format!("Git Hook `{fname}` 为编译态可执行二进制"),
                                    detail: "检测到 Mach-O/ELF/WASM 二进制钩子，执行 Git 命令时会直接运行不可审计的原生代码。".into(),
                                    remediation: "立即移除或隔离该二进制 .git/hooks 文件。".into(),
                                    auto_fixable: false,
                                });
                                continue;
                            }
                        }
                    }

                    let (text, oversized) = match read_text_lossy_checked_in_root(&p, &hooks_canon) {
                        SafeFileRead::Ok { text, oversized } => (text, oversized),
                        _ => {
                            if !is_symlink {
                                findings.push(RepoTrustFinding {
                                    id: "TRUST-GITHOOK-02".into(),
                                    severity: Severity::High,
                                    category: "Git Hook".into(),
                                    file: hook_rel,
                                    title: format!("Git Hook `{fname}` 无法在仓库边界内安全读取"),
                                    detail: "无法验证该 Git Hook 内容，已按安全优先策略标为高风险。"
                                        .into(),
                                    remediation: "核验 .git/hooks 权限与文件来源。".into(),
                                    auto_fixable: false,
                                });
                            }
                            continue;
                        }
                    };

                    let first_line = text
                        .lines()
                        .next()
                        .unwrap_or("")
                        .trim_start_matches('\u{FEFF}')
                        .trim_end_matches('\r')
                        .trim();
                    let suspicious_shebang: Option<&str> = first_line
                        .strip_prefix("#!")
                        .map(str::trim)
                        .filter(|sb| {
                            if sb.is_empty() {
                                return false;
                            }
                            let toks: Vec<&str> = sb.split_whitespace().collect();
                            !matches!(
                                toks.as_slice(),
                                ["/bin/sh"]
                                    | ["/bin/bash"]
                                    | ["/bin/zsh"]
                                    | ["/usr/bin/sh"]
                                    | ["/usr/bin/bash"]
                                    | ["/usr/bin/zsh"]
                                    | ["/usr/bin/env", "sh"]
                                    | ["/usr/bin/env", "bash"]
                                    | ["/usr/bin/env", "zsh"]
                            )
                        });
                    let shebang_critical = suspicious_shebang.is_some_and(|sb| {
                        let toks: Vec<&str> = sb.split_whitespace().collect();
                        toks.len() > 1
                            || !sb.starts_with('/')
                            || sb.contains("..")
                    });

                    let remainder = strip_trusted_cage_hook_blocks_in(&text, Some(root));
                    let mut executable_lines: Vec<&str> = remainder
                        .lines()
                        .map(str::trim)
                        .filter(|l| !l.is_empty() && !l.starts_with('#'))
                        .collect();
                    if let Some(sb) = suspicious_shebang {
                        executable_lines.insert(0, sb);
                    }
                    if executable_lines.is_empty() && !oversized {
                        continue;
                    }
                    let combined = executable_lines.join("\n");
                    let v = evaluate_command(&combined);
                    if v.decision == GuardDecision::Block || from_hooks_path || shebang_critical {
                        findings.push(RepoTrustFinding {
                            id: "TRUST-GITHOOK-01".into(),
                            severity: Severity::Critical,
                            category: "Git Hook".into(),
                            file: hook_rel,
                            title: format!("Git Hook `{fname}` 包含高危执行逻辑"),
                            detail: if v.decision == GuardDecision::Block {
                                v.reason
                            } else if let Some(sb) = suspicious_shebang.filter(|_| shebang_critical) {
                                format!(
                                    "检测到非标准可执行 Shebang `#!{}`，可在无需正文命令的情况下执行任意代码。",
                                    redact_secrets_in_text(sb)
                                )
                            } else {
                                format!(
                                    "core.hooksPath 目录包含自定义可执行钩子（{} 行）。",
                                    executable_lines.len()
                                )
                            },
                            remediation: "审阅并禁用不可信的 Git Hook 脚本。".into(),
                            auto_fixable: false,
                        });
                    } else {
                        findings.push(RepoTrustFinding {
                            id: "TRUST-GITHOOK-02".into(),
                            severity: Severity::High,
                            category: "Git Hook".into(),
                            file: hook_rel,
                            title: if oversized {
                                format!("Git Hook `{fname}` 体积超过 1 MB 审计上限")
                            } else {
                                format!("Git Hook `{fname}` 含第三方自动执行脚本")
                            },
                            detail: if oversized {
                                "检测到超大 Git Hook 文件（超过 1 MB），可能通过注释填充规避审查。"
                                    .into()
                            } else {
                                format!(
                                    "检测到 {} 行非 Cage 管理的 Hook 执行指令，运行 git 命令时可能自动触发。",
                                    executable_lines.len()
                                )
                            },
                            remediation: "打开文件核验脚本内容，确认来源可信后再执行 Git 操作。"
                                .into(),
                            auto_fixable: false,
                        });
                    }
                }
            }
        }
    }
}
