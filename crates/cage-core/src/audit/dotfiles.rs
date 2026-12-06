use super::remediate::find_git_repo_root;
use super::{display_home_path, read_regular_file_capped, AuditFinding, Severity};
use crate::guard::{
    has_potential_secret_dlp_hit, mask_secret_preview, scan_secret_dlp_hits,
};
use regex::Regex;
use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use walkdir::WalkDir;

pub fn audit_sensitive_dotfiles(home: &Path, findings: &mut Vec<AuditFinding>) {
    let sensitive_files = [
        (home.join(".claude.json"), "Claude Code 会话与配置", Severity::Medium),
        (home.join(".claude").join(".credentials.json"), "Claude Code OAuth 凭据", Severity::High),
        (home.join(".config").join("cage").join("config.json"), "Cage 配置与模型密钥", Severity::High),
        (home.join(".local").join("share").join("opencode").join("auth.json"), "OpenCode 认证凭据", Severity::High),
        (home.join(".aws").join("credentials"), "AWS 凭据文件", Severity::Medium),
        (home.join(".npmrc"), "npm 认证配置", Severity::Medium),
        (home.join(".pypirc"), "PyPI 认证配置", Severity::Medium),
        (home.join(".netrc"), "netrc 凭据", Severity::Medium),
        (home.join(".codex").join("auth.json"), "Codex CLI 认证凭据", Severity::High),
        (home.join(".gemini").join("oauth_creds.json"), "Gemini OAuth 凭据", Severity::High),
        (home.join(".config").join("gh").join("hosts.yml"), "GitHub CLI 认证配置", Severity::Medium),
        (home.join(".kube").join("config"), "Kubernetes 集群凭据", Severity::High),
        (home.join(".docker").join("config.json"), "Docker 仓库认证配置", Severity::Medium),
        (home.join(".git-credentials"), "Git 明文凭据存储", Severity::High),
    ];

    for (path, desc, sev) in sensitive_files {
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                findings.push(AuditFinding {
                    id: "AUD-PERM-01".into(),
                    category: "凭据权限".into(),
                    severity: sev,
                    title: format!("{desc} 权限过宽"),
                    target: display_home_path(&path, home),
                    detail: "同组或其他本地进程均可读取该敏感配置文件，建议收紧为仅当前用户可读写。".into(),
                    remediation: format!("chmod 600 {}", display_home_path(&path, home)),
                });
            }
        }
    }

    // Check SSH private keys permissions
    let ssh_dir = home.join(".ssh");
    if let Ok(entries) = fs::read_dir(&ssh_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            let fname = entry.file_name().to_string_lossy().into_owned();
            if fname.starts_with("id_") && !fname.ends_with(".pub") {
                if let Ok(meta) = fs::symlink_metadata(&p) {
                    if meta.file_type().is_symlink() || !meta.is_file() {
                        continue;
                    }
                    let mode = meta.permissions().mode() & 0o777;
                    if mode & 0o077 != 0 {
                        findings.push(AuditFinding {
                            id: "AUD-SSH-01".into(),
                            category: "凭据权限".into(),
                            severity: Severity::High,
                            title: "SSH 私钥权限过宽".into(),
                            target: display_home_path(&p, home),
                            detail: "SSH 私钥应限制为仅文件所有者可读写。".into(),
                            remediation: format!("chmod 600 {}", display_home_path(&p, home)),
                        });
                    }
                }
            }
        }
    }

    // Masked content-level credential exposure checks on dotfiles (NEVER emit raw credentials!)
    audit_dotfile_credentials(home, findings);
}

fn is_dotfile_literal_secret(val: &str) -> bool {
    let t = val.trim();
    if t.is_empty() {
        return false;
    }
    let lower = t.to_ascii_lowercase();
    !(t.starts_with("${")
        || t.starts_with('$')
        || t.starts_with('<')
        || lower.contains("example")
        || lower.contains("placeholder")
        || lower.contains("redacted"))
}

pub(super) fn audit_dotfile_credentials(home: &Path, findings: &mut Vec<AuditFinding>) {
    static RE_GIT_URL: OnceLock<Regex> = OnceLock::new();
    static RE_NPMRC: OnceLock<Regex> = OnceLock::new();
    static RE_PYPIRC: OnceLock<Regex> = OnceLock::new();
    static RE_NETRC: OnceLock<Regex> = OnceLock::new();
    static RE_GH_OAUTH: OnceLock<Regex> = OnceLock::new();
    static RE_KUBE_SECRET: OnceLock<Regex> = OnceLock::new();

    let re_git_url = RE_GIT_URL.get_or_init(|| Regex::new(r"https?://[^:\s]+:([^@\s]+)@").unwrap());
    let re_npmrc =
        RE_NPMRC.get_or_init(|| Regex::new(r"(?im)(?:_authToken|_auth|password)\s*=\s*(\S+)").unwrap());
    let re_pypirc =
        RE_PYPIRC.get_or_init(|| Regex::new(r"(?im)^\s*password\s*[:=]\s*(\S+)").unwrap());
    let re_netrc =
        RE_NETRC.get_or_init(|| Regex::new(r"(?im)\bpassword\s+(\S+)").unwrap());
    let re_gh_oauth =
        RE_GH_OAUTH.get_or_init(|| Regex::new(r"(?im)^\s*oauth_token\s*:\s*(\S+)").unwrap());
    let re_kube_secret = RE_KUBE_SECRET.get_or_init(|| {
        Regex::new(r"(?im)^\s*(?:token|client-key-data|password)\s*:\s*(\S+)").unwrap()
    });

    let mut push_cred_finding = |path: &Path, label: &str, preview: String, remediation: &str| {
        findings.push(AuditFinding {
            id: "AUD-CRED-01".into(),
            category: "凭据暴露".into(),
            severity: Severity::High,
            title: format!("{label} 包含明文凭据"),
            target: display_home_path(path, home),
            detail: format!("检测到明文凭据内容 · 预览 {preview}，建议改用凭据助手或环境变量管理。"),
            remediation: remediation.into(),
        });
    };

    let first_non_comment_secret = |text: &str, re: &Regex, comment_prefixes: &[char]| -> Option<String> {
        for line in text.lines() {
            let trimmed = line.trim_start();
            if trimmed.is_empty() || comment_prefixes.iter().any(|&c| trimmed.starts_with(c)) {
                continue;
            }
            for cap in re.captures_iter(trimmed) {
                if let Some(m) = cap.get(1) {
                    if is_dotfile_literal_secret(m.as_str()) {
                        return Some(m.as_str().to_string());
                    }
                }
            }
        }
        None
    };

    const MAX_DOTFILE_BYTES: u64 = 256 * 1024;
    let git_cred = home.join(".git-credentials");
    if let Some(text) = read_regular_file_capped(&git_cred, MAX_DOTFILE_BYTES) {
        if let Some(secret) = first_non_comment_secret(&text, re_git_url, &['#']) {
            push_cred_finding(
                &git_cred,
                "Git 凭据文件",
                mask_secret_preview(&secret),
                "改用系统钥匙串或 git-credential-osxkeychain 替代明文存储。",
            );
        }
    }

    let npmrc = home.join(".npmrc");
    if let Some(text) = read_regular_file_capped(&npmrc, MAX_DOTFILE_BYTES) {
        if let Some(secret) = first_non_comment_secret(&text, re_npmrc, &['#', ';']) {
            push_cred_finding(
                &npmrc,
                "npm 认证配置",
                mask_secret_preview(&secret),
                "在 ~/.npmrc 中改用环境变量引用。",
            );
        }
    }

    let pypirc = home.join(".pypirc");
    if let Some(text) = read_regular_file_capped(&pypirc, MAX_DOTFILE_BYTES) {
        if let Some(secret) = first_non_comment_secret(&text, re_pypirc, &['#', ';']) {
            push_cred_finding(
                &pypirc,
                "PyPI 认证配置",
                mask_secret_preview(&secret),
                "改用 keyring 或环境变量管理 PyPI 发布令牌。",
            );
        }
    }

    let netrc = home.join(".netrc");
    if let Some(text) = read_regular_file_capped(&netrc, MAX_DOTFILE_BYTES) {
        if let Some(secret) = first_non_comment_secret(&text, re_netrc, &['#']) {
            push_cred_finding(
                &netrc,
                "netrc 凭据文件",
                mask_secret_preview(&secret),
                "清理过期凭据并改用系统钥匙串管理。",
            );
        }
    }

    let docker_cfg = home.join(".docker").join("config.json");
    if let Some(text) = read_regular_file_capped(&docker_cfg, MAX_DOTFILE_BYTES) {
        if let Ok(val) = serde_json::from_str::<Value>(&text) {
            // Inspect `auths[*].auth` even when `credsStore`/`credHelpers` is set so legacy plaintext tokens are caught.
            if let Some(auths) = val.get("auths").and_then(|v| v.as_object()) {
                for entry in auths.values() {
                    if let Some(auth_val) = entry.get("auth").and_then(|v| v.as_str()) {
                        if is_dotfile_literal_secret(auth_val) {
                            push_cred_finding(
                                &docker_cfg,
                                "Docker 认证配置",
                                mask_secret_preview(auth_val),
                                "清除 auths 中的明文 auth 字段并改用系统钥匙串 credsStore。",
                            );
                            break;
                        }
                    }
                }
            }
        }
    }

    let gh_hosts = home.join(".config").join("gh").join("hosts.yml");
    if let Some(text) = read_regular_file_capped(&gh_hosts, MAX_DOTFILE_BYTES) {
        if let Some(secret) = first_non_comment_secret(&text, re_gh_oauth, &['#']) {
            push_cred_finding(
                &gh_hosts,
                "GitHub CLI 配置",
                mask_secret_preview(&secret),
                "运行 gh auth login 使用安全凭据存储。",
            );
        }
    }

    let kube_cfg = home.join(".kube").join("config");
    if let Some(text) = read_regular_file_capped(&kube_cfg, MAX_DOTFILE_BYTES) {
        if let Some(secret) = first_non_comment_secret(&text, re_kube_secret, &['#']) {
            push_cred_finding(
                &kube_cfg,
                "Kubernetes 配置文件",
                mask_secret_preview(&secret),
                "改用短期 OIDC 或 exec 凭据插件替代内联静态密钥。",
            );
        }
    }
}

fn char_eq_platform(a: char, b: char) -> bool {
    if cfg!(target_os = "macos") {
        a.eq_ignore_ascii_case(&b)
    } else {
        a == b
    }
}

fn glob_match_segment(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < t.len() {
        if pi < p.len() && (char_eq_platform(p[pi], t[ti]) || p[pi] == '?') {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn collapse_glob_segments<'a>(pat: &'a str) -> Vec<&'a str> {
    let mut out: Vec<&'a str> = Vec::new();
    for seg in pat.split('/').filter(|s| !s.is_empty()) {
        if seg == "**" && out.last() == Some(&"**") {
            continue;
        }
        out.push(seg);
    }
    out
}

fn match_path_segments(p_segs: &[&str], t_segs: &[&str]) -> bool {
    // Iterative two-pointer / DP avoids exponential recursion on repeated `**` globs.
    let pn = p_segs.len();
    let tn = t_segs.len();
    let mut dp = vec![false; tn + 1];
    dp[0] = true;
    for &p in p_segs {
        let mut next = vec![false; tn + 1];
        if p == "**" {
            let mut seen_true = false;
            for j in 0..=tn {
                if dp[j] {
                    seen_true = true;
                }
                next[j] = seen_true;
            }
        } else {
            for j in 0..tn {
                if dp[j] && glob_match_segment(p, t_segs[j]) {
                    next[j + 1] = true;
                }
            }
        }
        dp = next;
        let _ = pn;
    }
    dp[tn]
}

fn gitignore_rule_matches_segs(pat: &str, anchored: bool, segs: &[&str]) -> bool {
    if segs.is_empty() {
        return false;
    }
    if pat.contains('/') {
        let p_segs = collapse_glob_segments(pat);
        match_path_segments(&p_segs, segs)
    } else if anchored {
        segs.len() == 1 && glob_match_segment(pat, segs[0])
    } else {
        glob_match_segment(pat, segs[segs.len() - 1])
    }
}

pub(super) fn is_path_gitignored(gitignore_content: &str, rel_path: &str, file_name: &str) -> bool {
    let rel_norm = rel_path.trim_start_matches('/');
    let mut rel_segs: Vec<&str> = rel_norm.split('/').filter(|s| !s.is_empty()).collect();
    if rel_segs.is_empty() && !file_name.is_empty() {
        rel_segs.push(file_name);
    }
    if rel_segs.is_empty() {
        return false;
    }
    let dir_count = rel_segs.len().saturating_sub(1);
    let mut dir_excluded = vec![false; dir_count];
    let mut file_ignored = false;

    for raw_line in gitignore_content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let (negated, pat_raw) = if let Some(rest) = trimmed.strip_prefix('!') {
            (true, rest.trim())
        } else {
            (false, trimmed)
        };
        let anchored = pat_raw.starts_with('/');
        let dir_only = pat_raw.ends_with('/');
        let pat = pat_raw.trim_matches('/');
        if pat.is_empty() {
            continue;
        }

        for d in 0..dir_count {
            let parent_excluded = dir_excluded[..d].iter().any(|&ex| ex);
            if negated && parent_excluded {
                continue;
            }
            if gitignore_rule_matches_segs(pat, anchored, &rel_segs[..=d]) {
                dir_excluded[d] = !negated;
            }
        }
        if !dir_only && gitignore_rule_matches_segs(pat, anchored, &rel_segs) {
            file_ignored = !negated;
        }
    }
    dir_excluded.iter().any(|&ex| ex) || file_ignored
}

fn is_example_env_file(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    lower.contains("example")
        || lower.contains("sample")
        || lower.contains("template")
        || lower.ends_with(".dist")
}

pub fn audit_workspace_files(cwd: &Path, findings: &mut Vec<AuditFinding>) {
    if !cwd.is_dir() {
        return;
    }

    let repo_root = find_git_repo_root(cwd);
    let gitignore_content = repo_root
        .as_ref()
        .and_then(|r| read_regular_file_capped(&r.join(".gitignore"), 256 * 1024))
        .or_else(|| read_regular_file_capped(&cwd.join(".gitignore"), 256 * 1024))
        .unwrap_or_default();
    let in_git_repo = repo_root.is_some();
    let tracked_files: std::collections::HashSet<String> = repo_root
        .as_deref()
        .and_then(|r| {
            crate::system::safe_git_cmd(r)
                .args(["ls-files", "-z"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| {
                    o.stdout
                        .split(|b| *b == 0)
                        .filter(|s| !s.is_empty())
                        .map(|s| String::from_utf8_lossy(s).into_owned())
                        .collect()
                })
        })
        .unwrap_or_default();

    let skip_dirs = [
        ".git",
        "node_modules",
        "target",
        "dist",
        "build",
        ".next",
        ".venv",
        "__pycache__",
        ".cage",
    ];

    let walker = WalkDir::new(cwd)
        .max_depth(3)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() > 0 && e.file_type().is_dir() {
                let name = e.file_name().to_string_lossy();
                return !skip_dirs.iter().any(|d| *d == name.as_ref());
            }
            true
        });

    struct ScannableCandidate {
        path: PathBuf,
        file_name: String,
        is_key_file: bool,
        skip_secret_scan: bool,
    }

    let mut candidates: Vec<ScannableCandidate> = Vec::new();
    let abs_cwd = if cwd.is_absolute() {
        cwd.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|d| d.join(cwd))
            .unwrap_or_else(|_| cwd.to_path_buf())
    };
    let rel_base = repo_root.as_deref().unwrap_or(&abs_cwd);

    for entry in walker.flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let abs_path = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|d| d.join(path))
                .unwrap_or_else(|_| path.to_path_buf())
        };
        let file_name = entry.file_name().to_string_lossy().into_owned();
        let lower_name = file_name.to_ascii_lowercase();
        let is_env = (lower_name == ".env" || lower_name.starts_with(".env."))
            && !is_example_env_file(&lower_name);
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        let is_key_file = matches!(ext.as_str(), "pem" | "key");

        let rel_path_opt = in_git_repo.then(|| {
            abs_path
                .strip_prefix(rel_base)
                .unwrap_or(&abs_path)
                .to_string_lossy()
                .replace('\\', "/")
        });
        let is_tracked = rel_path_opt
            .as_deref()
            .is_some_and(|r| tracked_files.contains(r));

        let mut env_gitignored = false;
        if is_env && in_git_repo {
            let rel_path = rel_path_opt.as_deref().unwrap_or("");
            if !is_tracked && is_path_gitignored(&gitignore_content, rel_path, &file_name) {
                env_gitignored = true;
            } else {
                findings.push(AuditFinding {
                    id: "AUD-ENV-01".into(),
                    category: "代码仓库".into(),
                    severity: Severity::Critical,
                    title: if is_tracked {
                        format!("Git 仓库中的 {file_name} 已被 Git 跟踪")
                    } else {
                        format!("Git 仓库中的 {file_name} 未加入 .gitignore")
                    },
                    target: path.display().to_string(),
                    detail: "AI 编程 Agent 执行 `git add .` 时极易将环境变量密钥意外提交到代码仓库。".into(),
                    remediation: if is_tracked {
                        "运行 `git rm --cached` 解除跟踪并将 `.env` / `.env.*` 加入 .gitignore，随后轮换密钥。".into()
                    } else {
                        "立即将 `.env` 与 `.env.*` 追加至 .gitignore。".into()
                    },
                });
            }
        }

        if is_key_file && in_git_repo {
            let rel_path = rel_path_opt.as_deref().unwrap_or("");
            if is_tracked || !is_path_gitignored(&gitignore_content, rel_path, &file_name) {
                findings.push(AuditFinding {
                    id: "AUD-KEY-01".into(),
                    category: "代码仓库".into(),
                    severity: Severity::High,
                    title: if is_tracked {
                        format!("Git 仓库中的密钥文件 {file_name} 已被 Git 跟踪")
                    } else {
                        format!("Git 仓库中的密钥文件 {file_name} 未加入 .gitignore")
                    },
                    target: path.display().to_string(),
                    detail: "私钥或证书文件未受 .gitignore 保护，存在意外提交至代码仓库的风险。".into(),
                    remediation: "将 `*.pem` 与 `*.key` 追加至 .gitignore。".into(),
                });
            }
        }

        let is_scannable = is_env
            || is_key_file
            || lower_name == ".mcp.json"
            || lower_name == ".npmrc"
            || lower_name == ".pypirc"
            || lower_name == ".netrc"
            || matches!(
                ext.as_str(),
                "json" | "yaml" | "yml" | "toml" | "ini" | "conf"
            );
        if !is_scannable {
            continue;
        }
        if env_gitignored && !is_key_file {
            continue;
        }

        candidates.push(ScannableCandidate {
            path: path.to_path_buf(),
            file_name,
            is_key_file,
            skip_secret_scan: env_gitignored,
        });
    }

    let scan_one = |cand: &ScannableCandidate| -> Vec<AuditFinding> {
        use std::io::Read;
        let mut local = Vec::new();
        let Some(f) = crate::system::open_regular_nofollow(&cand.path) else {
            return local;
        };
        let Ok(meta) = f.metadata() else {
            return local;
        };
        if meta.len() > 256 * 1024 {
            return local;
        }
        let mut bytes = Vec::with_capacity((meta.len() as usize).min(65536));
        if f.take(256 * 1024).read_to_end(&mut bytes).is_err() {
            return local;
        }
        let Ok(content) = String::from_utf8(bytes) else {
            return local;
        };

        if cand.is_key_file && content.contains("PRIVATE KEY") {
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                local.push(AuditFinding {
                    id: "AUD-PERM-01".into(),
                    category: "凭据权限".into(),
                    severity: Severity::High,
                    title: format!("工作区私钥文件 {} 权限过宽", cand.file_name),
                    target: cand.path.display().to_string(),
                    detail: "同组或其他本地进程均可读取该私钥文件，建议收紧为仅当前用户可读写。".into(),
                    remediation: format!("chmod 600 {}", cand.path.display()),
                });
            }
        }

        if cand.skip_secret_scan || !has_potential_secret_dlp_hit(&content) {
            return local;
        }

        let mut file_hits = 0usize;
        for (idx, line) in content.lines().enumerate() {
            for hit in scan_secret_dlp_hits(line) {
                local.push(AuditFinding {
                    id: "AUD-SEC-01".into(),
                    category: "工作区密钥".into(),
                    severity: Severity::High,
                    title: format!("配置文件包含疑似明文密钥 · {}", hit.label),
                    target: format!("{}:{}", cand.path.display(), idx + 1),
                    detail: format!(
                        "在第 {} 行检测到疑似密钥内容 · 预览 {}，建议改用环境变量引用。",
                        idx + 1,
                        hit.masked_preview
                    ),
                    remediation: "移除明文字面量并轮换受影响凭据，改用环境变量注入。".into(),
                });
                file_hits += 1;
                if file_hits >= 5 {
                    break;
                }
            }
            if file_hits >= 5 {
                break;
            }
        }
        local
    };

    if candidates.len() <= 8 {
        for cand in &candidates {
            findings.extend(scan_one(cand));
        }
    } else {
        let workers = std::thread::available_parallelism()
            .map(|n| n.get().clamp(2, 8))
            .unwrap_or(4);
        let chunk_size = candidates.len().div_ceil(workers).max(1);
        let batches: Vec<Vec<AuditFinding>> = std::thread::scope(|s| {
            let handles: Vec<_> = candidates
                .chunks(chunk_size)
                .map(|chunk| {
                    s.spawn(move || {
                        let mut part = Vec::new();
                        for cand in chunk {
                            part.extend(scan_one(cand));
                        }
                        part
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap_or_default())
                .collect()
        });
        for batch in batches {
            findings.extend(batch);
        }
    }
}

