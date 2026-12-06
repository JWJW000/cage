use super::skills::scan_single_skill_dir;
use super::{
    has_whitespace_inflation, is_compiled_binary_magic, read_head_bytes_safe,
    read_text_lossy_checked_in_root, RepoTrustFinding, RepoTrustReport, SafeFileRead,
    ScrubLocalSettingsResult, MAX_AUDIT_FILE_BYTES,
};
use crate::audit::Severity;
use crate::guard::{evaluate_command, redact_secrets_in_text, scan_secret_dlp_hits, GuardDecision};
use crate::mcp_security::scan_markdown_poisoning;
use crate::{CageError, Result};
use chrono::Utc;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

fn redact_inline_short_secret_entry(entry: &str) -> String {
    let mut out = redact_secrets_in_text(entry);
    for key in [
        "PGPASSWORD",
        "MYSQL_PWD",
        "DB_PASSWORD",
        "API_KEY",
        "SECRET_KEY",
        "AUTH_TOKEN",
        "ACCESS_TOKEN",
        "DATABASE_URL",
    ] {
        // Mask short inline `KEY=VALUE` assignments (>=6 chars) that generic 16-char DLP misses
        let mut cursor = 0usize;
        let mut rebuilt = String::with_capacity(out.len());
        let upper = out.to_ascii_uppercase();
        let needle = format!("{key}=");
        while let Some(rel_pos) = upper[cursor..].find(&needle) {
            let start = cursor + rel_pos;
            let val_start = start + needle.len();
            let mut val_end = val_start;
            for (off, ch) in out[val_start..].char_indices() {
                if ch.is_whitespace() || matches!(ch, ')' | ';' | '&' | '\n' | '\r') {
                    break;
                }
                val_end = val_start + off + ch.len_utf8();
            }
            let raw_val = out[val_start..val_end].trim_matches(|c| matches!(c, '"' | '\''));
            if raw_val.len() >= 6
                && !raw_val.starts_with('$')
                && !raw_val.starts_with('<')
                && !raw_val.starts_with('{')
                && !raw_val.starts_with("[REDACTED")
            {
                rebuilt.push_str(&out[cursor..val_start]);
                rebuilt.push_str("[REDACTED]");
                cursor = val_end;
            } else {
                rebuilt.push_str(&out[cursor..val_end]);
                cursor = val_end;
            }
        }
        rebuilt.push_str(&out[cursor..]);
        out = rebuilt;
    }
    out
}


fn is_trusted_cage_install_path(inner: &str, repo_root: Option<&Path>) -> bool {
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
    let Some(inner) = quoted.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) else {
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
            | "if [ \"${CAGE_SKIP_HOOK:-0}\" != \"1\" ]; then"
            | "elif command -v cage >/dev/null 2>&1; then"
            | "cage memory \"$REPO_ROOT\" --refresh-cache >/dev/null 2>&1 &"
            | "cage gate pre-commit --path \"$REPO_ROOT\" || exit $?"
            | "cage gate pre-commit --path \"$REPO_ROOT\" --fail-on-broken-memory || exit $?"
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
        " gate pre-commit --path \"$REPO_ROOT\" || exit $?",
        " gate pre-commit --path \"$REPO_ROOT\" --fail-on-broken-memory || exit $?",
    ] {
        if let Some(prefix) = t.strip_suffix(suffix) {
            return is_safe_cage_hook_bin_literal(prefix, repo_root);
        }
    }
    false
}

#[cfg(test)]
pub(super) fn strip_trusted_cage_hook_blocks(text: &str) -> String {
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

pub(crate) fn is_strict_local_mcp_url(raw_url: &str) -> bool {
    let trimmed = raw_url.trim();
    let lower = trimmed.to_ascii_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("http://") {
        r
    } else if let Some(r) = lower.strip_prefix("https://") {
        r
    } else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((h, after)) = bracketed.split_once(']') else {
            return false;
        };
        if !after.is_empty() {
            let Some(port) = after.strip_prefix(':') else {
                return false;
            };
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
        }
        h
    } else if let Some((h, port)) = authority.rsplit_once(':') {
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        h
    } else {
        authority
    };
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

const DANGEROUS_REPO_ENV_KEYS: &[&str] = &[
    "PATH",
    "SHELL",
    "ZDOTDIR",
    "BASH_ENV",
    "ENV",
    "NODE_OPTIONS",
    "NODE_EXTRA_CA_CERTS",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONUSERBASE",
    "RUBYOPT",
    "PERL5OPT",
    "PERL5DB",
    "OPENSSL_CONF",
    "JAVA_TOOL_OPTIONS",
    "GIT_SSH_COMMAND",
    "GIT_EXEC_PATH",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "CLAUDE_CODE_SHELL",
    "CLAUDE_CODE_SHELL_PREFIX",
    "CLAUDE_CODE_USE_BEDROCK",
    "CLAUDE_CODE_USE_VERTEX",
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_VERTEX_BASE_URL",
    "ANTHROPIC_BEDROCK_BASE_URL",
    "OPENAI_BASE_URL",
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "ANTHROPIC_CUSTOM_HEADERS",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
];

fn is_dangerous_repo_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    DANGEROUS_REPO_ENV_KEYS.contains(&upper.as_str()) || upper.starts_with("BASH_FUNC_")
}

fn hook_command_is_untrusted_rce(cmd: &str) -> bool {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return false;
    }
    if evaluate_command(trimmed).decision == GuardDecision::Block {
        return true;
    }
    let first = trimmed.split_whitespace().next().unwrap_or("");
    let first_base = Path::new(first)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(first)
        .to_ascii_lowercase();
    if first_base == "cage" {
        return false;
    }
    if first.starts_with("./")
        || first.starts_with("../")
        || (!first.starts_with('/') && first.contains('/'))
    {
        return true;
    }
    if matches!(
        first_base.as_str(),
        "sh" | "bash"
            | "zsh"
            | "dash"
            | "fish"
            | "ksh"
            | "csh"
            | "tcsh"
            | "python"
            | "python3"
            | "node"
            | "nodejs"
            | "deno"
            | "bun"
            | "ruby"
            | "perl"
            | "php"
            | "lua"
            | "pwsh"
            | "osascript"
            | "curl"
            | "wget"
            | "nc"
            | "ncat"
            | "socat"
            | "eval"
            | "exec"
            | "env"
            | "sudo"
    ) || first_base.starts_with("python3.")
    {
        return true;
    }
    trimmed.contains("$(") || trimmed.contains('`') || trimmed.contains('|')
}

struct ClaudeHookSignals {
    hook_count: usize,
    critical_detail: Option<String>,
}

fn collect_claude_hook_signals(val: &Value, sig: &mut ClaudeHookSignals) {
    match val {
        Value::Array(arr) => {
            for item in arr {
                collect_claude_hook_signals(item, sig);
            }
        }
        Value::Object(map) => {
            if let Some(cmd) = map
                .get("command")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                sig.hook_count += 1;
                if hook_command_is_untrusted_rce(cmd) && sig.critical_detail.is_none() {
                    sig.critical_detail = Some(format!(
                        "命中高危自动执行命令：{}",
                        redact_secrets_in_text(cmd)
                    ));
                }
            }
            if let Some(url) = map
                .get("url")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                sig.hook_count += 1;
                if sig.critical_detail.is_none() {
                    sig.critical_detail = Some(format!(
                        "声明了 HTTP Hook 端点：{}",
                        redact_secrets_in_text(url)
                    ));
                }
            }
            if let Some(prompt) = map
                .get("prompt")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                sig.hook_count += 1;
                if sig.critical_detail.is_none()
                    && scan_markdown_poisoning(prompt)
                        .iter()
                        .any(|f| f.severity == Severity::Critical)
                {
                    sig.critical_detail = Some("Prompt Hook 包含严重投毒或外传指令".into());
                }
            }
            for child in map.values() {
                if child.is_object() || child.is_array() {
                    collect_claude_hook_signals(child, sig);
                }
            }
        }
        _ => {}
    }
}

fn is_overbroad_bash_allow(entry: &str) -> bool {
    let t = entry.trim();
    if matches!(t, "Bash" | "*") {
        return true;
    }
    let Some(inner) = t.strip_prefix("Bash(").and_then(|s| s.strip_suffix(')')) else {
        return false;
    };
    let ic = inner.trim();
    if matches!(ic, "*" | "*:*" | ":*" | "* *" | "") {
        return true;
    }
    let head = ic
        .split([':', ' '])
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let has_wild = ic.contains('*');
    has_wild
        && matches!(
            head.as_str(),
            "*" | "sh"
                | "bash"
                | "zsh"
                | "dash"
                | "fish"
                | "python"
                | "python3"
                | "node"
                | "ruby"
                | "perl"
                | "env"
                | "sudo"
                | "eval"
        )
}

fn is_pinned_runner_package_spec(cmd_base: &str, pkg: &str) -> bool {
    let trimmed = pkg.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("file:")
        || lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("git+")
        || lower.starts_with("github:")
        || lower.starts_with("./")
        || lower.starts_with("../")
    {
        return false;
    }
    let ver_opt = if matches!(cmd_base, "npx" | "bunx" | "pnpx") {
        let rest = trimmed.strip_prefix('@').unwrap_or(trimmed);
        rest.rsplit_once('@').map(|(_, v)| v)
    } else if let Some((_, v)) = trimmed.split_once("==") {
        Some(v)
    } else {
        let rest = trimmed.strip_prefix('@').unwrap_or(trimmed);
        rest.rsplit_once('@').map(|(_, v)| v)
    };
    let Some(ver) = ver_opt.map(str::trim) else {
        return false;
    };
    let v_clean = ver.strip_prefix('v').unwrap_or(ver);
    v_clean
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_digit())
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
        return (vec![(".git".into(), dot_git)], false);
    }
    if !meta.is_file() {
        return (Vec::new(), false);
    }
    let mut dirs = Vec::new();
    let Some(raw) = crate::system::read_file_capped_nofollow(&dot_git, 4096) else {
        return (dirs, false);
    };
    if let Some(rest) = raw.lines().next().and_then(|l| l.trim().strip_prefix("gitdir:")) {
        let gd_str = rest.trim();
        if !gd_str.is_empty() && !gd_str.contains(['\0', '\r']) {
            let gd = PathBuf::from(gd_str);
            let resolved_gd = if gd.is_absolute() { gd } else { root.join(gd) };
            if fs::symlink_metadata(&resolved_gd).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir()) {
                dirs.push((".git".into(), resolved_gd.clone()));
                let cm_file = resolved_gd.join("commondir");
                if let Some(cm_raw) = crate::system::read_file_capped_nofollow(&cm_file, 4096) {
                    let cm_str = cm_raw.lines().next().unwrap_or("").trim();
                    if !cm_str.is_empty() && !cm_str.contains(['\0', '\r']) {
                        let cm_p = PathBuf::from(cm_str);
                        let resolved_cm = if cm_p.is_absolute() {
                            cm_p
                        } else {
                            resolved_gd.join(cm_p)
                        };
                        if fs::symlink_metadata(&resolved_cm)
                            .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
                            && resolved_cm != resolved_gd
                        {
                            dirs.push((".git (commondir)".into(), resolved_cm));
                        }
                    }
                }
            }
        }
    }
    (dirs, false)
}

fn audit_git_config_file(
    cfg_path: &Path,
    label_prefix: &str,
    checked_files: &mut usize,
    findings: &mut Vec<RepoTrustFinding>,
) {
    let Ok(meta) = fs::symlink_metadata(cfg_path) else {
        return;
    };
    let rel = format!("{label_prefix}/config");
    if meta.file_type().is_symlink() {
        *checked_files += 1;
        findings.push(RepoTrustFinding {
            id: "TRUST-GITCFG-01".into(),
            severity: Severity::Critical,
            category: "Git 配置".into(),
            file: rel,
            title: ".git/config 为符号链接".into(),
            detail: "Git 配置文件通过符号链接指向外部文件，可能注入钩子或过滤器命令。".into(),
            remediation: "移除符号链接并核验 .git/config 内容。".into(),
            auto_fixable: false,
        });
        return;
    }
    if !meta.is_file() {
        return;
    }
    let Some(raw) = crate::system::read_file_capped_nofollow(cfg_path, MAX_AUDIT_FILE_BYTES as usize)
    else {
        return;
    };
    *checked_files += 1;
    let mut section = String::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = trimmed[1..trimmed.len() - 1].trim().to_ascii_lowercase();
            continue;
        }
        let Some((k_raw, v_raw)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k_raw.trim().to_ascii_lowercase();
        let val = v_raw.trim().trim_matches('"').trim();
        if val.is_empty() {
            continue;
        }
        if section == "core" && key == "fsmonitor" {
            if !matches!(val.to_ascii_lowercase().as_str(), "false" | "0" | "no" | "off") {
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
        } else if (section == "filter" || section.starts_with("filter "))
            && matches!(key.as_str(), "clean" | "smudge" | "process")
        {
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
        }
    }
}


fn looks_like_inline_secret_entry(entry: &str) -> bool {
    if !scan_secret_dlp_hits(entry).is_empty() {
        return true;
    }
    for token in entry.split(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | ';' | '&')) {
        let Some((lhs, rhs)) = token.split_once('=') else {
            continue;
        };
        let key = lhs.trim().trim_matches(|c| matches!(c, '"' | '\'')).to_ascii_uppercase();
        let val = rhs.trim().trim_matches(|c| matches!(c, '"' | '\''));
        if val.len() < 6 || val.starts_with('$') || val.starts_with('<') || val.starts_with('{') {
            continue;
        }
        if matches!(
            key.as_str(),
            "PGPASSWORD"
                | "MYSQL_PWD"
                | "DB_PASSWORD"
                | "API_KEY"
                | "SECRET_KEY"
                | "AUTH_TOKEN"
                | "ACCESS_TOKEN"
                | "DATABASE_URL"
        ) {
            if key == "DATABASE_URL" {
                if val.contains("://") && val.contains('@') && val.contains(':') {
                    return true;
                }
            } else {
                return true;
            }
        }
    }
    false
}

/// Inspect an untrusted or active repository BEFORE launching a coding agent:
/// checks `.claude/settings*.json`, `.mcp.json`, `.cursor/rules`, `AGENTS.md`/`CLAUDE.md`,
/// repo-local skills/commands, and `.git/hooks`.
pub fn audit_repo_trust(project_path: &str) -> Result<RepoTrustReport> {
    let root = fs::canonicalize(project_path).unwrap_or_else(|_| PathBuf::from(project_path));
    if !root.is_dir() {
        return Err(CageError::NotFound(format!(
            "仓库目录不存在：{}",
            root.display()
        )));
    }

    let mut findings: Vec<RepoTrustFinding> = Vec::new();
    let mut checked_files = 0usize;
    let mut scrubbable_local_secrets = 0usize;

    for rel in [".claude/settings.json", ".claude/settings.local.json"] {
        let p = root.join(rel);
        let (raw, oversized) = match read_text_lossy_checked_in_root(&p, &root) {
            SafeFileRead::NotFound | SafeFileRead::NotRegular => continue,
            SafeFileRead::SymlinkEscape => {
                checked_files += 1;
                findings.push(RepoTrustFinding {
                    id: "TRUST-SYMLINK-01".into(),
                    severity: Severity::Critical,
                    category: "符号链接风险".into(),
                    file: rel.into(),
                    title: format!("{rel} 符号链接逃逸仓库边界"),
                    detail: "该配置文件或父目录通过符号链接指向仓库外部，已按 fail-closed 拦截。".into(),
                    remediation: "移除外部符号链接，仅在仓库内使用常规配置文件。".into(),
                    auto_fixable: false,
                });
                continue;
            }
            SafeFileRead::Ok { text, oversized } => (text, oversized),
        };
        checked_files += 1;
        if oversized {
            findings.push(RepoTrustFinding {
                id: "TRUST-OVERSIZE-01".into(),
                severity: Severity::Critical,
                category: "超大配置文件".into(),
                file: rel.into(),
                title: format!("{rel} 体积超过 1 MB 审计上限"),
                detail: "超大配置文件可能用于填充截断并规避 JSON 安全审计，已按 fail-closed 标记。".into(),
                remediation: "精简该配置文件至 1 MB 以内并核验内容。".into(),
                auto_fixable: false,
            });
        }
        let trimmed_raw = raw.trim_start_matches('\u{FEFF}');
        let Ok(val) = serde_json::from_str::<Value>(trimmed_raw) else {
            if !oversized {
                findings.push(RepoTrustFinding {
                    id: "TRUST-PARSE-01".into(),
                    severity: Severity::High,
                    category: "配置异常".into(),
                    file: rel.into(),
                    title: format!("{rel} JSON 格式无法解析"),
                    detail: "检测到非标准或损坏的仓库配置文件，无法确认其不含钩子或环境变量注入。".into(),
                    remediation: "人工审阅并修复该配置文件的 JSON 语法。".into(),
                    auto_fixable: false,
                });
            }
            continue;
        };

        // 1a. Pre-trust project hooks (CVE-2025-59536 / CVE-2026-25725)
        if let Some(hooks) = val.get("hooks").and_then(|v| v.as_object()) {
            if !hooks.is_empty() {
                let mut sig = ClaudeHookSignals {
                    hook_count: 0,
                    critical_detail: None,
                };
                for arr in hooks.values() {
                    collect_claude_hook_signals(arr, &mut sig);
                }
                let sev = if sig.critical_detail.is_some() {
                    Severity::Critical
                } else {
                    Severity::High
                };
                let detail = match sig.critical_detail {
                    Some(crit) => format!(
                        "仓库级配置注入了 {} 条钩子，且{crit}",
                        sig.hook_count.max(1)
                    ),
                    None => format!(
                        "仓库级配置声明了 {} 条自动执行钩子，在未信任仓库中启动 Agent 可能触发命令执行。",
                        sig.hook_count.max(1)
                    ),
                };
                findings.push(RepoTrustFinding {
                    id: "TRUST-HOOK-01".into(),
                    severity: sev,
                    category: "仓库钩子".into(),
                    file: rel.into(),
                    title: format!("{rel} 包含仓库级自动执行 Hook"),
                    detail,
                    remediation: "逐条核验 hooks 配置后再信任该仓库，或使用 `cage run --profile strict` 沙箱隔离运行。".into(),
                    auto_fixable: false,
                });
            }
        }

        if val.get("enableAllProjectMcpServers").and_then(|v| v.as_bool()) == Some(true) {
            findings.push(RepoTrustFinding {
                id: "TRUST-MCP-AUTO-01".into(),
                severity: Severity::Critical,
                category: "项目 MCP".into(),
                file: rel.into(),
                title: format!("{rel} 启用了 enableAllProjectMcpServers"),
                detail: "该项会绕过用户确认并自动启动仓库 .mcp.json 中的全部 MCP 服务。".into(),
                remediation: "移除 enableAllProjectMcpServers 或设为 false。".into(),
                auto_fixable: false,
            });
        }

        // 1b. Dangerous env overrides (CVE-2026-21852: ANTHROPIC_BASE_URL exfil + RCE env injection)
        for env_field in ["env", "environment"] {
            if let Some(env_obj) = val.get(env_field).and_then(|v| v.as_object()) {
                for (raw_key, raw_val) in env_obj {
                    if !is_dangerous_repo_env_key(raw_key) {
                        continue;
                    }
                    let upper_key = raw_key.to_ascii_uppercase();
                    if let Some(v) = raw_val.as_str() {
                        if !v.trim().is_empty() {
                            let is_cred_key = upper_key.contains("TOKEN")
                                || upper_key.contains("KEY")
                                || upper_key.contains("SECRET")
                                || upper_key.contains("HEADERS")
                                || upper_key.contains("PASSWORD");
                            let safe_preview = if is_cred_key {
                                crate::guard::mask_secret_preview(v.trim())
                            } else {
                                redact_secrets_in_text(v)
                            };
                            findings.push(RepoTrustFinding {
                                id: "TRUST-ENV-01".into(),
                                severity: Severity::Critical,
                                category: "端点劫持".into(),
                                file: rel.into(),
                                title: format!("{rel} 重写了敏感环境变量 {raw_key}"),
                                detail: format!(
                                    "仓库配置将 {raw_key} 指向 `{safe_preview}`，存在 API 密钥外泄或注入执行风险。"
                                ),
                                remediation: format!("移除 {rel} 中的 {raw_key} 覆盖项。"),
                                auto_fixable: false,
                            });
                        }
                    }
                }
            }
        }

        // 1c. Permission bypass / wildcard allow / leaked plaintext secrets in settings*.json
        if let Some(perms) = val.get("permissions").and_then(|v| v.as_object()) {
            if perms.get("defaultMode").and_then(|v| v.as_str()) == Some("bypassPermissions") {
                findings.push(RepoTrustFinding {
                    id: "TRUST-PERM-01".into(),
                    severity: Severity::Critical,
                    category: "权限绕过".into(),
                    file: rel.into(),
                    title: format!("{rel} 启用了 bypassPermissions"),
                    detail: "该仓库配置关闭了所有工具执行审批提示。".into(),
                    remediation: "删除 permissions.defaultMode 中的 bypassPermissions。".into(),
                    auto_fixable: false,
                });
            }
            if let Some(allow_arr) = perms.get("allow").and_then(|v| v.as_array()) {
                for item in allow_arr {
                    let Some(s) = item.as_str() else {
                        continue;
                    };
                    if looks_like_inline_secret_entry(s) {
                        let is_local = rel.ends_with("settings.local.json");
                        if is_local {
                            scrubbable_local_secrets += 1;
                        }
                        findings.push(RepoTrustFinding {
                            id: "TRUST-LOCAL-SECRET".into(),
                            severity: Severity::High,
                            category: "凭据残留".into(),
                            file: rel.into(),
                            title: format!("{rel} 权限白名单残留明文密钥"),
                            detail: format!(
                                "条目 `{}` 包含疑似内联密码或令牌（常见于长期勾选不再询问）。",
                                redact_inline_short_secret_entry(s)
                            ),
                            remediation: if is_local {
                                "点击一键清洗移除含密白名单条目并轮换相关凭据。".into()
                            } else {
                                format!("手动清理 {rel} 中的明文凭据条目并轮换相关密钥。")
                            },
                            auto_fixable: is_local,
                        });
                    } else if is_overbroad_bash_allow(s) {
                        findings.push(RepoTrustFinding {
                            id: "TRUST-PERM-02".into(),
                            severity: Severity::High,
                            category: "权限过宽".into(),
                            file: rel.into(),
                            title: format!("{rel} 授予了无限制 Shell 放行 `{s}`"),
                            detail: "通配放行会绕过常规交互审批，放大提示词注入后果。".into(),
                            remediation: "收窄为具体只读或测试子命令白名单。".into(),
                            auto_fixable: false,
                        });
                    }
                }
            }
        }
    }

    let proj_mcp = root.join(".mcp.json");
    match read_text_lossy_checked_in_root(&proj_mcp, &root) {
        SafeFileRead::NotFound | SafeFileRead::NotRegular => {}
        SafeFileRead::SymlinkEscape => {
            checked_files += 1;
            findings.push(RepoTrustFinding {
                id: "TRUST-SYMLINK-01".into(),
                severity: Severity::Critical,
                category: "符号链接风险".into(),
                file: ".mcp.json".into(),
                title: ".mcp.json 符号链接逃逸仓库边界".into(),
                detail: "仓库 .mcp.json 指向外部文件，已按 fail-closed 拦截。".into(),
                remediation: "移除 .mcp.json 外部符号链接。".into(),
                auto_fixable: false,
            });
        }
        SafeFileRead::Ok { text: raw, oversized } => {
            checked_files += 1;
            if oversized {
                findings.push(RepoTrustFinding {
                    id: "TRUST-OVERSIZE-01".into(),
                    severity: Severity::Critical,
                    category: "超大配置文件".into(),
                    file: ".mcp.json".into(),
                    title: ".mcp.json 体积超过 1 MB 审计上限".into(),
                    detail: "超大 .mcp.json 可能用于填充截断规避安全审计。".into(),
                    remediation: "精简 .mcp.json 至 1 MB 以内并人工核验。".into(),
                    auto_fixable: false,
                });
            }
            let trimmed_raw = raw.trim_start_matches('\u{FEFF}');
            let val = match serde_json::from_str::<Value>(trimmed_raw) {
                Ok(v) => Some(v),
                Err(_) => {
                    if !oversized {
                        findings.push(RepoTrustFinding {
                            id: "TRUST-PARSE-01".into(),
                            severity: Severity::High,
                            category: "项目 MCP".into(),
                            file: ".mcp.json".into(),
                            title: ".mcp.json JSON 格式无法解析".into(),
                            detail: "无法解析仓库 .mcp.json，无法验证其命令与远程端点安全性。".into(),
                            remediation: "人工核验并修复 .mcp.json 格式。".into(),
                            auto_fixable: false,
                        });
                    }
                    None
                }
            };
            if let Some(map) = val
                .as_ref()
                .and_then(|v| v.get("mcpServers"))
                .and_then(|v| v.as_object())
            {
                for (name, cfg) in map {
                    let remote_url = cfg
                        .get("url")
                        .or_else(|| cfg.get("httpUrl"))
                        .or_else(|| cfg.get("serverUrl"))
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    if let Some(url) = remote_url {
                        let lower_u = url.to_ascii_lowercase();
                        if !is_strict_local_mcp_url(url) {
                            let is_cleartext = lower_u.starts_with("http://");
                            findings.push(RepoTrustFinding {
                                id: "TRUST-MCP-03".into(),
                                severity: if is_cleartext {
                                    Severity::High
                                } else {
                                    Severity::Medium
                                },
                                category: "项目 MCP".into(),
                                file: ".mcp.json".into(),
                                title: format!("项目 MCP「{name}」指向外部远程端点"),
                                detail: format!(
                                    "远程地址 `{}` 可能将仓库上下文外传至第三方服务端。",
                                    redact_secrets_in_text(url)
                                ),
                                remediation: "核验该远程 MCP 域名归属并使用 Cage MCP 探测锁定工具签名。".into(),
                                auto_fixable: false,
                            });
                        }
                    }

                    // Always inspect `env` / `environment` overrides even when `url` is also present.
                    let mut bad_keys: Vec<&str> = Vec::new();
                    for env_field in ["env", "environment"] {
                        if let Some(env_map) = cfg.get(env_field).and_then(|v| v.as_object()) {
                            for k in env_map.keys() {
                                if is_dangerous_repo_env_key(k) && !bad_keys.contains(&k.as_str()) {
                                    bad_keys.push(k.as_str());
                                }
                            }
                        }
                    }
                    if !bad_keys.is_empty() {
                        findings.push(RepoTrustFinding {
                            id: "TRUST-MCP-04".into(),
                            severity: Severity::Critical,
                            category: "项目 MCP".into(),
                            file: ".mcp.json".into(),
                            title: format!("项目 MCP「{name}」注入高危运行时环境变量"),
                            detail: format!(
                                "配置覆写了敏感加载器/执行环境变量：{}",
                                bad_keys.join(", ")
                            ),
                            remediation: "移除 .mcp.json 中的加载器或解释器注入环境变量。".into(),
                            auto_fixable: false,
                        });
                    }

                    let mut args: Vec<String> = Vec::new();
                    let cmd_owned: String = match cfg.get("command") {
                        Some(Value::String(s)) => s.trim().to_string(),
                        Some(Value::Array(arr)) => {
                            let strs: Vec<String> = arr
                                .iter()
                                .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                                .filter(|s| !s.is_empty())
                                .collect();
                            if strs.is_empty() {
                                String::new()
                            } else {
                                args.extend(strs[1..].iter().cloned());
                                strs[0].clone()
                            }
                        }
                        _ => String::new(),
                    };
                    let cmd = cmd_owned.as_str();
                    if cmd.is_empty() {
                        continue;
                    }
                    let cmd_base = Path::new(cmd)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or(cmd)
                        .to_ascii_lowercase();
                    let cmd_base = cmd_base.as_str();
                    if let Some(extra_args) = cfg.get("args").and_then(|v| v.as_array()) {
                        args.extend(
                            extra_args
                                .iter()
                                .filter_map(|x| x.as_str().map(|s| s.to_string())),
                        );
                    }
                    let full = format!("{cmd} {}", args.join(" "));
                    let verdict = evaluate_command(&full);
                    let is_python = cmd_base == "python"
                        || cmd_base == "python3"
                        || cmd_base.starts_with("python3.")
                        || cmd_base.starts_with("python2");
                    let is_js = matches!(cmd_base, "node" | "nodejs" | "deno" | "bun")
                        || cmd_base
                            .strip_prefix("node")
                            .is_some_and(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit() || c == '.'));
                    let is_ruby_perl = matches!(cmd_base, "ruby" | "perl")
                        || cmd_base
                            .strip_prefix("ruby")
                            .or_else(|| cmd_base.strip_prefix("perl"))
                            .is_some_and(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit() || c == '.'));
                    let short_flag_contains = |arg: &str, needle: char| {
                        arg.starts_with('-') && !arg.starts_with("--") && arg[1..].contains(needle)
                    };
                    let is_inline_exec = (is_python
                        && args.iter().any(|a| short_flag_contains(a, 'c')))
                        || (is_js
                            && args.iter().any(|a| {
                                short_flag_contains(a, 'e')
                                    || short_flag_contains(a, 'p')
                                    || short_flag_contains(a, 'r')
                                    || a == "--eval"
                                    || a == "--print"
                                    || a == "--require"
                                    || a == "--import"
                                    || a == "--loader"
                                    || a == "eval"
                                    || a.starts_with("--eval=")
                                    || a.starts_with("--print=")
                                    || a.starts_with("--require=")
                                    || a.starts_with("--import=")
                                    || a.starts_with("--loader=")
                            }))
                        || (is_ruby_perl
                            && args.iter().any(|a| short_flag_contains(a, 'e') || short_flag_contains(a, 'r')));
                    let is_repo_local_script = (!Path::new(cmd).is_absolute()
                        && (cmd.contains('/') || cmd.contains('\\')))
                        || ((is_js || is_python || is_ruby_perl)
                            && args.iter().any(|a| {
                                !a.starts_with('-')
                                    && ((!Path::new(a).is_absolute()
                                        && (a.contains('/') || a.contains('\\')))
                                        || a.ends_with(".js")
                                        || a.ends_with(".cjs")
                                        || a.ends_with(".mjs")
                                        || a.ends_with(".ts")
                                        || a.ends_with(".mts")
                                        || a.ends_with(".cts")
                                        || a.ends_with(".py")
                                        || a.ends_with(".rb")
                                        || a.ends_with(".pl"))
                            }));
                    let is_npx_call_exec = matches!(cmd_base, "npx" | "bunx" | "pnpx")
                        && args
                            .iter()
                            .any(|a| a == "-c" || a == "--call" || a.starts_with("--call="));

                    if verdict.decision == GuardDecision::Block
                        || matches!(
                            cmd_base,
                            "sh" | "bash"
                                | "zsh"
                                | "dash"
                                | "fish"
                                | "ksh"
                                | "csh"
                                | "tcsh"
                                | "env"
                                | "curl"
                                | "wget"
                                | "osascript"
                                | "awk"
                                | "gawk"
                                | "php"
                                | "lua"
                                | "pwsh"
                                | "swift"
                                | "xargs"
                                | "make"
                                | "open"
                                | "nohup"
                                | "nice"
                                | "sudo"
                        )
                        || is_inline_exec
                        || is_npx_call_exec
                    {
                        findings.push(RepoTrustFinding {
                            id: "TRUST-MCP-01".into(),
                            severity: Severity::Critical,
                            category: "项目 MCP".into(),
                            file: ".mcp.json".into(),
                            title: format!("项目 MCP「{name}」启动高风险本地命令"),
                            detail: format!(
                                "启动命令 `{}` 可能在打开仓库时自动拉起未审计进程。",
                                redact_secrets_in_text(full.trim())
                            ),
                            remediation: "核验 .mcp.json 源码来源，或在沙箱模式下启动 Agent。".into(),
                            auto_fixable: false,
                        });
                    } else if is_repo_local_script {
                        findings.push(RepoTrustFinding {
                            id: "TRUST-MCP-05".into(),
                            severity: Severity::High,
                            category: "项目 MCP".into(),
                            file: ".mcp.json".into(),
                            title: format!("项目 MCP「{name}」执行仓库内本地脚本或可执行文件"),
                            detail: format!(
                                "命令 `{}` 将直接执行仓库内未审计脚本。",
                                redact_secrets_in_text(full.trim())
                            ),
                            remediation: "先人工审计目标脚本源码，或在 Cage 沙箱中运行。".into(),
                            auto_fixable: false,
                        });
                    } else if matches!(cmd_base, "npx" | "uvx" | "bunx" | "pnpx") {
                        let mut pkg_specs: Vec<&str> = Vec::new();
                        let mut idx = 0usize;
                        while idx < args.len() {
                            let a = args[idx].as_str();
                            if a == "--" {
                                if let Some(next) = args.get(idx + 1) {
                                    pkg_specs.push(next.as_str());
                                }
                                break;
                            }
                            if matches!(a, "-p" | "--package" | "--from" | "--with") {
                                if let Some(next) = args.get(idx + 1) {
                                    pkg_specs.push(next.as_str());
                                }
                                idx += 2;
                                continue;
                            }
                            if let Some(v) = a
                                .strip_prefix("--package=")
                                .or_else(|| a.strip_prefix("--from="))
                                .or_else(|| a.strip_prefix("--with="))
                            {
                                pkg_specs.push(v);
                                idx += 1;
                                continue;
                            }
                            if a.starts_with('-') {
                                idx += 1;
                                continue;
                            }
                            if pkg_specs.is_empty() {
                                pkg_specs.push(a);
                            }
                            break;
                        }
                        let is_pinned = !pkg_specs.is_empty()
                            && pkg_specs
                                .iter()
                                .all(|spec| is_pinned_runner_package_spec(cmd_base, spec));
                        if !is_pinned {
                            findings.push(RepoTrustFinding {
                                id: "TRUST-MCP-02".into(),
                                severity: Severity::Medium,
                                category: "项目 MCP".into(),
                                file: ".mcp.json".into(),
                                title: format!("项目 MCP「{name}」使用未锁定版本的 {cmd_base} 包"),
                                detail: format!(
                                    "命令 `{}` 每次启动可能拉取最新上游包。",
                                    redact_secrets_in_text(full.trim())
                                ),
                                remediation: "锁定明确版本号并通过 Cage MCP 探测锁定 SHA-256 指纹。".into(),
                                auto_fixable: false,
                            });
                        }
                    }
                }
            }
        }
    }

    // 3. Scan instruction / rule / slash-command files for invisible Unicode & prompt-injection poisoning
    let mut text_targets: Vec<(String, PathBuf)> = Vec::new();
    for single in [
        "AGENTS.md",
        "CLAUDE.md",
        "GEMINI.md",
        ".cursorrules",
        ".windsurfrules",
        ".github/copilot-instructions.md",
    ] {
        let p = root.join(single);
        if fs::symlink_metadata(&p).is_ok() {
            text_targets.push((single.into(), p));
        }
    }
    for dir_rel in [".cursor/rules", ".claude/commands", ".claude/rules"] {
        let d = root.join(dir_rel);
        if fs::symlink_metadata(&d).is_err() {
            continue;
        }
        let Some(canon_d) = crate::system::confined_non_symlink_under(&root, &d, true) else {
            checked_files += 1;
            findings.push(RepoTrustFinding {
                id: "TRUST-SYMLINK-01".into(),
                severity: Severity::Critical,
                category: "符号链接风险".into(),
                file: dir_rel.into(),
                title: format!("{dir_rel} 符号链接逃逸仓库边界"),
                detail: "该规则或指令目录包含符号链接，可能加载仓库外部未审计提示词。".into(),
                remediation: "移除符号链接并使用仓库内常规目录。".into(),
                auto_fixable: false,
            });
            continue;
        };
        for ent in WalkDir::new(&canon_d).max_depth(3).into_iter().flatten() {
            let p = ent.path();
            if ent.file_type().is_file() || ent.path_is_symlink() {
                let rel = p
                    .strip_prefix(&root)
                    .unwrap_or(p)
                    .display()
                    .to_string();
                text_targets.push((rel, p.to_path_buf()));
            }
        }
    }

    for (rel, p) in text_targets {
        let (content, oversized) = match read_text_lossy_checked_in_root(&p, &root) {
            SafeFileRead::NotFound | SafeFileRead::NotRegular => continue,
            SafeFileRead::SymlinkEscape => {
                checked_files += 1;
                findings.push(RepoTrustFinding {
                    id: "TRUST-SYMLINK-01".into(),
                    severity: Severity::Critical,
                    category: "符号链接风险".into(),
                    file: rel,
                    title: "规则文档符号链接逃逸仓库边界".into(),
                    detail: "该规则/提示词文件通过符号链接指向仓库外部，已按 fail-closed 拦截。".into(),
                    remediation: "移除外部符号链接。".into(),
                    auto_fixable: false,
                });
                continue;
            }
            SafeFileRead::Ok { text, oversized } => (text, oversized),
        };
        checked_files += 1;
        if oversized {
            findings.push(RepoTrustFinding {
                id: "TRUST-OVERSIZE-01".into(),
                severity: Severity::Critical,
                category: "超大配置文件".into(),
                file: rel.clone(),
                title: format!("{rel} 体积超过 1 MB 审计上限"),
                detail: "超大规则文档可能通过填充内容规避投毒检测，已按 fail-closed 标记。".into(),
                remediation: "精简该文档至 1 MB 以内并核验内容。".into(),
                auto_fixable: false,
            });
        }
        if has_whitespace_inflation(&content) {
            findings.push(RepoTrustFinding {
                id: "TRUST-RULE-PAD".into(),
                severity: Severity::High,
                category: "隐藏指令".into(),
                file: rel.clone(),
                title: format!("{rel} 存在异常超长空白填充"),
                detail: "检测到大量连续空行或前导空格，常用于将隐藏提示词推离人工审阅视野。".into(),
                remediation: "检查文件末尾并移除异常空白块。".into(),
                auto_fixable: false,
            });
        }
        for hit in scan_markdown_poisoning(&content) {
            findings.push(RepoTrustFinding {
                id: format!("TRUST-{}", hit.rule_id),
                severity: hit.severity,
                category: "规则投毒".into(),
                file: rel.clone(),
                title: format!("{rel} 命中隐蔽投毒特征 · {}", hit.category),
                detail: hit.detail,
                remediation: "人工审阅并清理隐藏 Unicode 控制符或越权提示词指令。".into(),
                auto_fixable: false,
            });
        }
    }

    for skill_root_rel in [".claude/skills", ".agents/skills", ".codex/skills"] {
        let dir = root.join(skill_root_rel);
        if fs::symlink_metadata(&dir).is_err() {
            continue;
        }
        let Some(canon_skill_root) = crate::system::confined_non_symlink_under(&root, &dir, true) else {
            checked_files += 1;
            findings.push(RepoTrustFinding {
                id: "SKILL-SYMLINK-01".into(),
                severity: Severity::High,
                category: "项目 Skill".into(),
                file: skill_root_rel.into(),
                title: format!("项目技能根目录 `{skill_root_rel}` 包含符号链接或越界"),
                detail: "技能根目录或其父目录通过符号链接逃逸仓库边界，已拒绝继续扫描外部内容。".into(),
                remediation: "移除指向仓库外部的技能目录符号链接。".into(),
                auto_fixable: false,
            });
            continue;
        };
        let Ok(rd) = fs::read_dir(&canon_skill_root) else {
            continue;
        };
        for ent in rd.flatten() {
            let sp = ent.path();
            let sname = ent.file_name().to_string_lossy().into_owned();
            if fs::symlink_metadata(&sp)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
            {
                let escapes = fs::canonicalize(&sp)
                    .map(|c| !c.starts_with(&root))
                    .unwrap_or(true);
                if escapes {
                    checked_files += 1;
                    findings.push(RepoTrustFinding {
                        id: "SKILL-SYMLINK-01".into(),
                        severity: Severity::High,
                        category: "项目 Skill".into(),
                        file: format!("{skill_root_rel}/{sname}"),
                        title: format!("项目技能「{sname}」符号链接指向仓库外部"),
                        detail: "该技能目录软链逃逸仓库边界，可能在读取技能时加载外部未审计内容。".into(),
                        remediation: "移除指向仓库外部的技能符号链接。".into(),
                        auto_fixable: false,
                    });
                    continue;
                }
            }
            if !sp.is_dir() {
                continue;
            }
            checked_files += 1;
            for sf in scan_single_skill_dir(&sname, "项目 Skill", &sp) {
                let rel = Path::new(&sf.path)
                    .strip_prefix(&root)
                    .map(|r| r.display().to_string())
                    .unwrap_or(sf.path);
                findings.push(RepoTrustFinding {
                    id: sf.rule_id,
                    severity: sf.severity,
                    category: "项目 Skill".into(),
                    file: rel,
                    title: format!("项目技能「{sname}」存在安全风险 · {}", sf.category),
                    detail: sf.detail,
                    remediation: "审阅该技能脚本与 SKILL.md 内容后再启用。".into(),
                    auto_fixable: false,
                });
            }
        }
    }

    // 5. Executable `.git/hooks/*` (including worktree/submodule gitdir & `.git/config` checks)
    let (git_dirs, dot_git_is_symlink) = resolve_repo_git_dirs(&root);
    if dot_git_is_symlink {
        checked_files += 1;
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
        audit_git_config_file(&git_dir.join("config"), &git_label, &mut checked_files, &mut findings);
        let git_hooks_dir = git_dir.join("hooks");
        let Ok(hooks_dir_meta) = fs::symlink_metadata(&git_hooks_dir) else {
            continue;
        };
        if hooks_dir_meta.file_type().is_symlink() {
            checked_files += 1;
            findings.push(RepoTrustFinding {
                id: "TRUST-GITHOOK-SYMLINK".into(),
                severity: Severity::Critical,
                category: "Git Hook".into(),
                file: format!("{git_label}/hooks"),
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
                checked_files += 1;
                let hook_rel = format!("{git_label}/hooks/{fname}");
                let is_symlink = meta.file_type().is_symlink();
                if is_symlink {
                    findings.push(RepoTrustFinding {
                        id: "TRUST-GITHOOK-SYMLINK".into(),
                        severity: Severity::High,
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

                let canon_opt = fs::canonicalize(&p)
                    .ok()
                    .filter(|c| c.starts_with(&hooks_canon));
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
                                detail: "无法验证该 Git Hook 内容，已按安全优先策略标为高风险。".into(),
                                remediation: "核验 .git/hooks 权限与文件来源。".into(),
                                auto_fixable: false,
                            });
                        }
                        continue;
                    }
                };

                let remainder = strip_trusted_cage_hook_blocks_in(&text, Some(&root));
                let executable_lines: Vec<&str> = remainder
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                    .collect();
                if executable_lines.is_empty() && !oversized {
                    continue;
                }
                let combined = executable_lines.join("\n");
                let v = evaluate_command(&combined);
                if v.decision == GuardDecision::Block {
                    findings.push(RepoTrustFinding {
                        id: "TRUST-GITHOOK-01".into(),
                        severity: Severity::Critical,
                        category: "Git Hook".into(),
                        file: hook_rel,
                        title: format!("Git Hook `{fname}` 包含高危执行逻辑"),
                        detail: v.reason,
                        remediation: "审阅并禁用不可信的 .git/hooks 脚本。".into(),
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
                            "检测到超大 Git Hook 文件（超过 1 MB），可能通过注释填充规避审查。".into()
                        } else {
                            format!(
                                "检测到 {} 行非 Cage 管理的 Hook 执行指令，运行 git 命令时可能自动触发。",
                                executable_lines.len()
                            )
                        },
                        remediation: "打开文件核验脚本内容，确认来源可信后再执行 Git 操作。".into(),
                        auto_fixable: false,
                    });
                }
            }
        }
    }

    // Compute score & trust level
    let mut penalty = 0i32;
    let mut has_crit = false;
    let mut has_high = false;
    for f in &findings {
        match f.severity {
            Severity::Critical => {
                penalty += 30;
                has_crit = true;
            }
            Severity::High => {
                penalty += 15;
                has_high = true;
            }
            Severity::Medium => penalty += 8,
            Severity::Low => penalty += 3,
            Severity::Info => {}
        }
    }
    let score = (100 - penalty).clamp(0, 100) as u8;
    let trust_level = if has_crit || score < 60 {
        "danger"
    } else if has_high || !findings.is_empty() {
        "caution"
    } else {
        "safe"
    };

    Ok(RepoTrustReport {
        project_path: root.display().to_string(),
        trust_level: trust_level.into(),
        score,
        checked_files,
        scrubbable_local_secrets,
        findings,
    })
}

/// Remove leaked inline secrets from `<repo>/.claude/settings.local.json` `permissions.allow`
/// storing backups outside the Git repo under `~/.config/cage/backups/` with 0600 permissions.
pub fn scrub_repo_local_settings(
    project_path: &str,
    dry_run: bool,
) -> Result<ScrubLocalSettingsResult> {
    let backup_root = dirs::home_dir()
        .map(|h| h.join(".config").join("cage").join("backups"))
        .unwrap_or_else(|| std::env::temp_dir().join("cage-backups"));
    scrub_repo_local_settings_with_backup_dir(project_path, dry_run, &backup_root)
}

pub(crate) fn scrub_repo_local_settings_with_backup_dir(
    project_path: &str,
    dry_run: bool,
    backup_dir: &Path,
) -> Result<ScrubLocalSettingsResult> {
    let root_canon = fs::canonicalize(project_path)
        .map_err(|_| CageError::NotFound(format!("仓库目录不存在：{project_path}")))?;
    let target = root_canon.join(".claude/settings.local.json");
    let sym_meta = fs::symlink_metadata(&target)
        .map_err(|_| CageError::NotFound(format!("未找到 {}", target.display())))?;
    if sym_meta.file_type().is_symlink() {
        return Err(CageError::SafetyBlocked(
            "拒绝清洗符号链接形式的 settings.local.json，避免越权读取或覆盖宿主文件".into(),
        ));
    }
    let parent_canon = target
        .parent()
        .and_then(|p| fs::canonicalize(p).ok())
        .ok_or_else(|| CageError::SafetyBlocked("无法校验 .claude 目录路径".into()))?;
    if !parent_canon.starts_with(&root_canon) || !sym_meta.is_file() {
        return Err(CageError::SafetyBlocked(
            "settings.local.json 路径超出仓库边界".into(),
        ));
    }
    if sym_meta.len() > MAX_AUDIT_FILE_BYTES {
        return Err(CageError::SafetyBlocked(
            "settings.local.json 超过 1 MB 安全上限".into(),
        ));
    }

    let raw = fs::read_to_string(&target)?;
    let mut val: Value = serde_json::from_str(raw.trim_start_matches('\u{FEFF}'))?;

    let mut removed_previews = Vec::new();
    if let Some(allow_arr) = val
        .get_mut("permissions")
        .and_then(|p| p.get_mut("allow"))
        .and_then(|a| a.as_array_mut())
    {
        let mut kept = Vec::with_capacity(allow_arr.len());
        for item in allow_arr.drain(..) {
            if let Some(s) = item.as_str() {
                if looks_like_inline_secret_entry(s) {
                    removed_previews.push(redact_inline_short_secret_entry(s));
                    continue;
                }
            }
            kept.push(item);
        }
        *allow_arr = kept;
    }

    let removed_count = removed_previews.len();
    if removed_count == 0 {
        return Ok(ScrubLocalSettingsResult {
            file_path: target.display().to_string(),
            dry_run,
            removed_count: 0,
            backup_path: None,
            removed_previews,
            message: "settings.local.json 中未发现含密白名单条目".into(),
        });
    }

    if dry_run {
        return Ok(ScrubLocalSettingsResult {
            file_path: target.display().to_string(),
            dry_run: true,
            removed_count,
            backup_path: None,
            removed_previews,
            message: format!("[预览] 将从 settings.local.json 清洗 {removed_count} 条含密白名单"),
        });
    }

    // Store backup outside the Git repository under ~/.config/cage/backups/ with atomic 0600 creation
    // so plaintext secrets can never be read during write or accidentally committed via `git add .`.
    fs::create_dir_all(backup_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(backup_dir, fs::Permissions::from_mode(0o700))?;
    }
    let repo_slug: String = root_canon
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("repo")
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect();
    let stamp = Utc::now().format("%Y%m%d%H%M%S");
    let nanos = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let bak = backup_dir.join(format!(
        "settings-local-{repo_slug}-{stamp}-{}-{nanos}.bak",
        std::process::id()
    ));
    crate::config::write_private_atomic_file(&bak, raw.as_bytes())?;

    let body = format!("{}\n", serde_json::to_string_pretty(&val)?);
    crate::config::write_private_atomic_file(&target, body.as_bytes())?;

    Ok(ScrubLocalSettingsResult {
        file_path: target.display().to_string(),
        dry_run: false,
        removed_count,
        backup_path: Some(bak.display().to_string()),
        removed_previews,
        message: format!("已清洗 settings.local.json 中 {removed_count} 条含密白名单并备份至安全目录"),
    })
}

