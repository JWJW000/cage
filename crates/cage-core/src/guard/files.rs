use super::rules::{effective_decision, is_path_in_trusted_dirs};
use super::{truncate_excerpt, GuardDecision, GuardVerdict};
use crate::config::{load_config, CageConfig};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};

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

    // Walk component-by-component expanding symlinks (including dangling symlinks and
    // `symlink/..` prefixes) in POSIX order so non-existent targets still resolve to
    // their true destination before guardrail checks.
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

pub(crate) fn evaluate_file_access_in_cwd(file_path: &str, cwd: Option<&str>) -> GuardVerdict {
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

pub(crate) fn check_repo_protected_write_for_policy(
    raw_path: &str,
    cwd: Option<&str>,
    policy_root: &Path,
    protected: &[String],
) -> Option<GuardVerdict> {
    check_repo_protected_write(raw_path, cwd, policy_root, protected)
}

pub(super) fn check_repo_protected_write(
    raw_path: &str,
    cwd: Option<&str>,
    policy_root: &Path,
    protected: &[String],
) -> Option<GuardVerdict> {
    if raw_path.trim().is_empty() || protected.is_empty() {
        return None;
    }
    let norm_raw = normalize_lexical_path(raw_path);
    if norm_raw.is_empty() {
        return None;
    }

    let root_canon = fs::canonicalize(policy_root).unwrap_or_else(|_| policy_root.to_path_buf());
    let abs_path = if Path::new(&norm_raw).is_absolute() {
        PathBuf::from(&norm_raw)
    } else if let Some(c) = cwd.filter(|s| !s.trim().is_empty()) {
        PathBuf::from(c).join(&norm_raw)
    } else {
        root_canon.join(&norm_raw)
    };
    let abs_norm = normalize_lexical_path(&abs_path.display().to_string());
    let abs_canon = resolve_deepest_existing_canonical(raw_path, cwd);

    let mut roots = vec![normalize_lexical_path(&policy_root.display().to_string())];
    let rc_str = normalize_lexical_path(&root_canon.display().to_string());
    if !roots.contains(&rc_str) {
        roots.push(rc_str);
    }

    let mut rel_candidates: Vec<String> = Vec::new();
    for cand in [Some(abs_norm), abs_canon].into_iter().flatten() {
        let cand_lower = cand.to_ascii_lowercase();
        for r in &roots {
            let r_trim = r.trim_end_matches('/');
            let r_lower = r_trim.to_ascii_lowercase();
            if cand_lower == r_lower {
                continue;
            }
            if let Some(rest) = cand_lower.strip_prefix(&format!("{r_lower}/")) {
                if !rel_candidates.iter().any(|x| x == rest) {
                    rel_candidates.push(rest.to_string());
                }
            }
        }
    }
    if rel_candidates.is_empty() && !Path::new(&norm_raw).is_absolute() {
        rel_candidates.push(norm_raw.trim_start_matches("./").to_ascii_lowercase());
    }

    for prot in protected {
        let prot_norm = prot
            .trim()
            .replace('\\', "/")
            .trim_start_matches("./")
            .trim_end_matches('/')
            .to_ascii_lowercase();
        if prot_norm.is_empty() {
            continue;
        }
        for rel in &rel_candidates {
            if rel == &prot_norm || rel.starts_with(&format!("{prot_norm}/")) {
                return Some(GuardVerdict {
                    decision: GuardDecision::Block,
                    rule_id: Some("REPO-POLICY-WRITE".into()),
                    reason: format!("命中仓级策略 .cage.toml 保护写入路径 · {prot}"),
                    matched_excerpt: Some(truncate_excerpt(rel, 120)),
                });
            }
        }
    }
    None
}

pub(crate) fn check_target_repo_protected_write(
    raw_path: &str,
    cwd: Option<&str>,
    cfg: &CageConfig,
    cwd_policy: Option<&(PathBuf, crate::policy::RepoPolicySpec, String)>,
) -> Option<GuardVerdict> {
    if let Some((root, spec, _)) = cwd_policy {
        if let Some(pv) = check_repo_protected_write(raw_path, cwd, root, &spec.protected_write_paths) {
            return Some(pv);
        }
    }
    let target_canon = resolve_deepest_existing_canonical(raw_path, cwd)?;
    let target_path = Path::new(&target_canon);
    let probe_dir = if target_path.is_dir() {
        target_path
    } else {
        target_path.parent()?
    };
    if let Some(c) = cwd.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(cwd_canon) = fs::canonicalize(c) {
            if probe_dir == cwd_canon {
                return None;
            }
        }
    }
    let (target_root, target_spec, _) =
        crate::policy::load_effective_policy_for_cwd_with_cfg(probe_dir, cfg)?;
    check_repo_protected_write(raw_path, cwd, &target_root, &target_spec.protected_write_paths)
}

pub(super) const MCP_SERVER_KEYS: &[&str] =
    &["server", "server_name", "mcp_server", "mcpServer", "serverName"];

fn is_gateway_mcp_tool(tool_name: &str, payload: &Value) -> bool {
    let tool_lower = tool_name.to_ascii_lowercase();
    tool_lower.starts_with("mcp__cage-gateway__")
        || tool_lower.starts_with("mcp__cage_gateway__")
        || tool_lower.starts_with("mcp_cage-gateway_")
        || tool_lower.starts_with("mcp_cage_gateway_")
        || payload
            .get("server")
            .or_else(|| payload.get("server_name"))
            .and_then(|v| v.as_str())
            .is_some_and(|s| {
                matches!(
                    s.trim().to_ascii_lowercase().as_str(),
                    "cage-gateway" | "cage_gateway"
                )
            })
}

pub(super) fn extract_mcp_server_and_tool(
    tool_name: &str,
    payload: &Value,
    input: &Value,
) -> (Option<String>, Option<String>) {
    let is_gateway_tool = is_gateway_mcp_tool(tool_name, payload);
    if is_gateway_tool {
        let nested_args = input.get("arguments").unwrap_or(input);
        let upstream_srv = input
            .get("server")
            .or_else(|| nested_args.get("server"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let upstream_tool = input
            .get("tool")
            .or_else(|| nested_args.get("tool"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if upstream_srv.is_some() {
            return (upstream_srv, upstream_tool);
        }
    }

    if let Some(rest) = tool_name.strip_prefix("mcp__") {
        if let Some((server, tool)) = rest.split_once("__") {
            let s = server.trim();
            let t = tool.trim();
            if !s.is_empty() {
                return (
                    Some(s.to_string()),
                    if t.is_empty() { None } else { Some(t.to_string()) },
                );
            }
        }
    }
    let is_wrapper = tool_name.eq_ignore_ascii_case("use_mcp_tool")
        || tool_name.eq_ignore_ascii_case("call_mcp_tool");

    let mut srv: Option<String> = None;
    for key in MCP_SERVER_KEYS {
        let val = if is_wrapper {
            payload.get(key).or_else(|| input.get(key))
        } else {
            payload.get(key)
        };
        if let Some(s) = val
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            srv = Some(s.to_string());
            break;
        }
    }

    let tool_out: Option<String> = if is_wrapper {
        ["tool", "tool_name", "name"].iter().find_map(|key| {
            input
                .get(*key)
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
    } else {
        payload
            .get("tool_name")
            .or_else(|| payload.get("tool"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("Cursor:beforeMCPExecution"))
            .map(str::to_string)
            .or_else(|| {
                let t = tool_name.trim();
                (!t.is_empty() && !t.eq_ignore_ascii_case("Cursor:beforeMCPExecution"))
                    .then(|| t.to_string())
            })
    };

    if srv.is_some() {
        return (srv, tool_out);
    }
    if let Some(rest) = tool_name.strip_prefix("mcp_") {
        if let Some((server, tool)) = rest.split_once('_') {
            let s = server.trim();
            let t = tool.trim();
            if !s.is_empty() {
                return (
                    Some(s.to_string()),
                    if t.is_empty() { None } else { Some(t.to_string()) },
                );
            }
        }
    }
    (None, tool_out)
}

pub(super) fn mcp_server_tool_candidates(
    tool_name: &str,
    payload: &serde_json::Value,
    input: &serde_json::Value,
) -> Vec<(String, Option<String>)> {
    let (primary_srv, primary_tool) = extract_mcp_server_and_tool(tool_name, payload, input);
    if is_gateway_mcp_tool(tool_name, payload) {
        if let Some(s) = primary_srv {
            return vec![(s, primary_tool)];
        }
    }
    if !tool_name.starts_with("mcp__") {
        if let Some(rest) = tool_name.strip_prefix("mcp_") {
            let has_explicit_srv = MCP_SERVER_KEYS.iter().any(|k| {
                payload
                    .get(*k)
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .is_some_and(|s| !s.is_empty())
            });
            if !has_explicit_srv {
                let mut splits = Vec::new();
                for (idx, _) in rest.match_indices('_') {
                    let s = rest[..idx].trim();
                    let t = rest[idx + 1..].trim();
                    if !s.is_empty() {
                        splits.push((
                            s.to_string(),
                            if t.is_empty() { None } else { Some(t.to_string()) },
                        ));
                    }
                }
                if !splits.is_empty() {
                    return splits;
                }
            }
        }
    }
    match primary_srv {
        Some(s) => vec![(s, primary_tool)],
        None => Vec::new(),
    }
}

pub(super) fn check_repo_allowed_mcp(
    server: &str,
    tool_name: &str,
    spec: &crate::policy::RepoPolicySpec,
) -> Option<GuardVerdict> {
    if !spec.has_mcp_server_allowlist() || server.trim().is_empty() {
        return None;
    }
    if spec.is_mcp_server_allowed(server) {
        None
    } else {
        Some(GuardVerdict {
            decision: GuardDecision::Block,
            rule_id: Some("REPO-POLICY-MCP".into()),
            reason: format!("仓级策略 .cage.toml 未授权该 MCP 服务 · {server}"),
            matched_excerpt: Some(truncate_excerpt(tool_name, 120)),
        })
    }
}
