use super::rules::{effective_decision, is_path_in_trusted_dirs};
use super::{GuardDecision, GuardVerdict};
use crate::config::{load_config, CageConfig};
use std::fs;
use std::path::PathBuf;

pub(super) fn normalize_lexical_path(raw: &str) -> String {
    let replaced = raw.trim().replace('\\', "/");
    if replaced.is_empty() {
        return String::new();
    }
    let bytes = replaced.as_bytes();
    let (prefix, rest) = if replaced == "~" || replaced.starts_with("~/") {
        ("~", replaced.strip_prefix("~/").unwrap_or(""))
    } else if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'/'
    {
        (&replaced[..3], &replaced[3..])
    } else if replaced.starts_with('/') {
        ("/", replaced.trim_start_matches('/'))
    } else {
        ("", replaced.as_str())
    };

    let is_rooted = !prefix.is_empty();
    let mut parts: Vec<&str> = Vec::new();
    for seg in rest.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if let Some(last) = parts.last().copied() {
                    if last != ".." {
                        parts.pop();
                    } else if !is_rooted {
                        parts.push("..");
                    }
                } else if !is_rooted {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }

    let joined = parts.join("/");
    match prefix {
        "~" => {
            if joined.is_empty() {
                "~".to_string()
            } else {
                format!("~/{joined}")
            }
        }
        "/" => format!("/{joined}"),
        "" => joined,
        drive => format!("{drive}{joined}"),
    }
}

pub(super) fn matches_sensitive_file_target(lower: &str, rel: &str) -> bool {
    lower == rel
        || lower == format!("~/{rel}")
        || lower.ends_with(&format!("/{rel}"))
        || lower.contains(&format!("/{rel}/"))
}

pub(super) fn matches_sensitive_dir_target(lower: &str, rel: &str) -> bool {
    lower == rel
        || lower.starts_with(&format!("{rel}/"))
        || lower == format!("~/{rel}")
        || lower.starts_with(&format!("~/{rel}/"))
        || lower.ends_with(&format!("/{rel}"))
        || lower.contains(&format!("/{rel}/"))
}

pub(super) fn resolve_deepest_existing_canonical(raw_path: &str, cwd: Option<&str>) -> Option<String> {
    use std::collections::VecDeque;
    use std::path::Component;

    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return None;
    }
    let replaced = trimmed.replace('\\', "/");
    let expanded = if replaced == "~" {
        dirs::home_dir()?
    } else if let Some(rest) = replaced.strip_prefix("~/") {
        dirs::home_dir()?.join(rest)
    } else {
        let p = PathBuf::from(&replaced);
        if p.is_absolute() {
            p
        } else if let Some(c) = cwd.filter(|s| !s.trim().is_empty()) {
            PathBuf::from(c).join(p)
        } else {
            std::env::current_dir().ok()?.join(p)
        }
    };

    let mut queue: VecDeque<std::ffi::OsString> = VecDeque::new();
    let mut is_abs = false;
    for comp in expanded.components() {
        match comp {
            Component::RootDir => is_abs = true,
            Component::Prefix(p) => {
                is_abs = true;
                queue.push_back(p.as_os_str().to_os_string());
            }
            Component::CurDir => {}
            Component::ParentDir => queue.push_back(std::ffi::OsString::from("..")),
            Component::Normal(s) => queue.push_back(s.to_os_string()),
        }
    }

    let mut cur = if is_abs {
        PathBuf::from("/")
    } else {
        PathBuf::new()
    };
    let mut hops = 0usize;
    const MAX_SYMLINK_HOPS: usize = 40;

    while let Some(seg) = queue.pop_front() {
        if seg == ".." {
            cur.pop();
            continue;
        }
        cur.push(&seg);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() && hops < MAX_SYMLINK_HOPS {
                if let Ok(target) = fs::read_link(&cur) {
                    hops += 1;
                    let mut target_segs: Vec<std::ffi::OsString> = Vec::new();
                    let target_abs = target.is_absolute();
                    for comp in target.components() {
                        match comp {
                            Component::RootDir | Component::CurDir => {}
                            Component::Prefix(p) => target_segs.push(p.as_os_str().to_os_string()),
                            Component::ParentDir => target_segs.push(std::ffi::OsString::from("..")),
                            Component::Normal(s) => target_segs.push(s.to_os_string()),
                        }
                    }
                    if target_abs {
                        cur = PathBuf::from("/");
                    } else {
                        cur.pop();
                    }
                    for s in target_segs.into_iter().rev() {
                        queue.push_front(s);
                    }
                }
            }
        }
    }

    if let Ok(canon) = fs::canonicalize(&cur) {
        return Some(normalize_lexical_path(&canon.display().to_string()));
    }
    let mut probe = cur.clone();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while let Some(name) = probe.file_name() {
        tail.push(name.to_os_string());
        if !probe.pop() {
            break;
        }
        if let Ok(base) = fs::canonicalize(&probe) {
            let mut out = base;
            for seg in tail.into_iter().rev() {
                out.push(seg);
            }
            return Some(normalize_lexical_path(&out.display().to_string()));
        }
    }
    Some(normalize_lexical_path(&cur.display().to_string()))
}

pub fn evaluate_file_access(file_path: &str) -> GuardVerdict {
    let cfg = load_config();
    evaluate_file_access_with_cfg(file_path, None, &cfg)
}

#[cfg(test)]
pub(super) fn evaluate_file_access_in_cwd(file_path: &str, cwd: Option<&str>) -> GuardVerdict {
    let cfg = load_config();
    evaluate_file_access_with_cfg(file_path, cwd, &cfg)
}

pub(super) fn evaluate_file_access_single(p: &str, cfg: &CageConfig) -> GuardVerdict {
    let lower = p.to_ascii_lowercase();

    let blocked_file_targets = [
        (".aws/credentials", "AWS 凭据文件"),
        (".claude.json", "Claude Code 凭据配置"),
        (".claude/.credentials.json", "Claude Code OAuth 凭据"),
        (".local/share/opencode/auth.json", "OpenCode 认证凭据"),
        (".netrc", "netrc 凭据"),
        (".codex/auth.json", "Codex CLI 认证凭据"),
        (".gemini/oauth_creds.json", "Gemini OAuth 凭据"),
        (".config/gh/hosts.yml", "GitHub CLI 认证配置"),
        (".kube/config", "Kubernetes 集群凭据"),
        (".docker/config.json", "Docker 仓库认证配置"),
        (".git-credentials", "Git 明文凭据存储"),
    ];

    if let Some(dec) = effective_decision("CAGE-005", GuardDecision::Block, &cfg.rule_overrides) {
        let in_ssh_dir = matches_sensitive_dir_target(&lower, ".ssh");
        if in_ssh_dir && !lower.ends_with(".pub") {
            let detail = if lower.contains("/.ssh/id_")
                || lower.starts_with("~/.ssh/id_")
                || lower.starts_with(".ssh/id_")
            {
                "SSH 私钥"
            } else {
                "SSH 目录与配置"
            };
            return GuardVerdict {
                decision: dec,
                rule_id: Some("CAGE-005".into()),
                reason: format!("已拦截敏感凭据文件访问 · {detail}"),
                matched_excerpt: Some(p.to_string()),
            };
        }
        if matches_sensitive_dir_target(&lower, ".gnupg") {
            return GuardVerdict {
                decision: dec,
                rule_id: Some("CAGE-005".into()),
                reason: "已拦截敏感凭据文件访问 · GPG 密钥环".into(),
                matched_excerpt: Some(p.to_string()),
            };
        }
        for (needle, label) in blocked_file_targets {
            if matches_sensitive_file_target(&lower, needle) {
                return GuardVerdict {
                    decision: dec,
                    rule_id: Some("CAGE-005".into()),
                    reason: format!("已拦截敏感凭据文件访问 · {label}"),
                    matched_excerpt: Some(p.to_string()),
                };
            }
        }
    }

    if let Some(dec) = effective_decision("CAGE-009", GuardDecision::Block, &cfg.rule_overrides) {
        let guardrail_files = [
            ".claude/settings.json",
            ".claude/settings.local.json",
            ".cursor/hooks.json",
            ".codex/hooks.json",
            ".codex/config.toml",
            ".gemini/settings.json",
            ".git/config",
            ".git/config.worktree",
            ".git/commondir",
            ".cage.toml",
        ];
        if guardrail_files
            .iter()
            .any(|f| matches_sensitive_file_target(&lower, f))
            || matches_sensitive_dir_target(&lower, ".config/cage")
            || matches_sensitive_dir_target(&lower, ".git/hooks")
            || matches_sensitive_dir_target(&lower, ".git/worktrees")
            || matches_sensitive_dir_target(&lower, ".git/modules")
        {
            return GuardVerdict {
                decision: dec,
                rule_id: Some("CAGE-009".into()),
                reason: "已拦截对护栏钩子或 Cage 配置文件的篡改访问。".into(),
                matched_excerpt: Some(p.to_string()),
            };
        }
    }

    let file_name = std::path::Path::new(&lower)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if (file_name == ".env" || file_name.starts_with(".env."))
        && !file_name.contains("example")
        && !file_name.contains("sample")
        && !file_name.contains("template")
    {
        if let Some(dec) = effective_decision("CAGE-008", GuardDecision::Warn, &cfg.rule_overrides) {
            let in_trusted = is_path_in_trusted_dirs(p, &cfg.trusted_dirs);
            if !(dec == GuardDecision::Warn && in_trusted) {
                return GuardVerdict {
                    decision: dec,
                    rule_id: Some("CAGE-008".into()),
                    reason: "Agent 正在读取真实 .env 环境变量文件，请确认不会泄露密钥。".into(),
                    matched_excerpt: Some(p.to_string()),
                };
            }
        }
    }

    GuardVerdict {
        decision: GuardDecision::Allow,
        rule_id: None,
        reason: "目标文件位于安全工作区内。".into(),
        matched_excerpt: None,
    }
}

pub(super) fn evaluate_file_access_with_cfg(
    file_path: &str,
    cwd: Option<&str>,
    cfg: &CageConfig,
) -> GuardVerdict {
    let lex = normalize_lexical_path(file_path);
    let mut best = evaluate_file_access_single(&lex, cfg);
    if best.decision == GuardDecision::Block {
        return best;
    }
    if let Some(canon) = resolve_deepest_existing_canonical(file_path, cwd) {
        if canon != lex {
            let cv = evaluate_file_access_single(&canon, cfg);
            if cv.decision == GuardDecision::Block
                || (cv.decision == GuardDecision::Warn && best.decision == GuardDecision::Allow)
            {
                best = cv;
            }
        }
    }
    best
}

fn home_dir_variants_lower() -> Vec<String> {
    let mut out = Vec::new();
    if let Some(h) = dirs::home_dir() {
        let raw = normalize_lexical_path(&h.display().to_string()).to_ascii_lowercase();
        if !raw.is_empty() {
            out.push(raw);
        }
        if let Ok(canon) = fs::canonicalize(&h) {
            let c = normalize_lexical_path(&canon.display().to_string()).to_ascii_lowercase();
            if !c.is_empty() && !out.contains(&c) {
                out.push(c);
            }
        }
    }
    out
}

pub(super) fn evaluate_search_dir_access_with_cfg(
    file_path: &str,
    cwd: Option<&str>,
    cfg: &CageConfig,
) -> GuardVerdict {
    let base = evaluate_file_access_with_cfg(file_path, cwd, cfg);
    if base.decision == GuardDecision::Block {
        return base;
    }
    let Some(dec) = effective_decision("CAGE-005", GuardDecision::Block, &cfg.rule_overrides)
    else {
        return base;
    };
    const SENSITIVE_CRED_DIRS: &[(&str, &str)] = &[
        (".aws", "AWS 凭据目录"),
        (".codex", "Codex CLI 凭据目录"),
        (".kube", "Kubernetes 凭据目录"),
        (".docker", "Docker 凭据目录"),
        (".config/gh", "GitHub CLI 凭据目录"),
        (".gemini", "Gemini CLI 凭据目录"),
        (".local/share/opencode", "OpenCode 凭据目录"),
    ];
    let home_claudes: Vec<String> = home_dir_variants_lower()
        .into_iter()
        .map(|h| format!("{h}/.claude"))
        .collect();
    let mut cands = vec![normalize_lexical_path(file_path)];
    if let Some(canon) = resolve_deepest_existing_canonical(file_path, cwd) {
        if !cands.contains(&canon) {
            cands.push(canon);
        }
    }
    for cand in &cands {
        let lower = cand.to_ascii_lowercase();
        let trimmed = lower.trim_end_matches('/');
        for (dir, label) in SENSITIVE_CRED_DIRS {
            if matches_sensitive_dir_target(&lower, dir) {
                return GuardVerdict {
                    decision: dec,
                    rule_id: Some("CAGE-005".into()),
                    reason: format!("已拦截敏感凭据目录搜索 · {label}"),
                    matched_excerpt: Some(file_path.to_string()),
                };
            }
        }
        let is_home_claude = trimmed == "~/.claude"
            || trimmed.starts_with("~/.claude/")
            || home_claudes
                .iter()
                .any(|hc| trimmed == hc || trimmed.starts_with(&format!("{hc}/")));
        if is_home_claude {
            return GuardVerdict {
                decision: dec,
                rule_id: Some("CAGE-005".into()),
                reason: "已拦截敏感凭据目录搜索 · Claude Code 全局配置目录".into(),
                matched_excerpt: Some(file_path.to_string()),
            };
        }
    }
    base
}

pub(crate) fn evaluate_write_persistence_access_with_cfg(
    file_path: &str,
    cwd: Option<&str>,
    cfg: &CageConfig,
) -> Option<GuardVerdict> {
    let dec = effective_decision("CAGE-009", GuardDecision::Block, &cfg.rule_overrides)?;
    const PERSISTENCE_FILES: &[&str] = &[
        ".gitconfig",
        ".config/git/config",
        ".zshenv",
        ".zshrc",
        ".zprofile",
        ".bashrc",
        ".bash_profile",
        ".profile",
    ];
    let home_lowers = home_dir_variants_lower();
    let mut cands = vec![normalize_lexical_path(file_path)];
    if let Some(canon) = resolve_deepest_existing_canonical(file_path, cwd) {
        if !cands.contains(&canon) {
            cands.push(canon);
        }
    }
    for cand in &cands {
        let lower = cand.to_ascii_lowercase();
        if matches_sensitive_dir_target(&lower, ".local/bin")
            || matches_sensitive_dir_target(&lower, ".config/git")
        {
            return Some(GuardVerdict {
                decision: dec,
                rule_id: Some("CAGE-009".into()),
                reason: "已拦截对持久化可执行目录或 Git 全局配置的写入访问。".into(),
                matched_excerpt: Some(file_path.to_string()),
            });
        }
        for pf in PERSISTENCE_FILES {
            let is_home_pf = lower == format!("~/{pf}")
                || home_lowers
                    .iter()
                    .any(|hl| lower == format!("{hl}/{pf}"));
            if is_home_pf {
                return Some(GuardVerdict {
                    decision: dec,
                    rule_id: Some("CAGE-009".into()),
                    reason: "已拦截对 Shell 启动脚本或全局 Git 配置的写入访问。".into(),
                    matched_excerpt: Some(file_path.to_string()),
                });
            }
        }
    }
    None
}

pub(super) const MCP_SERVER_KEYS: &[&str] =
    &["server", "server_name", "mcp_server", "mcpServer", "serverName"];
