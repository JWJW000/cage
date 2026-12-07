use super::dlp::{redact_secrets_in_text, scan_secret_dlp_hits, DlpMatch};
use super::files::normalize_lexical_path;
use super::{GuardDecision, GuardRuleInfo, GuardVerdict};
use crate::config::{load_config, CageConfig, CustomGuardRule};
use crate::{CageError, Result};
use regex::Regex;
use std::path::{Path, PathBuf};

pub(super) struct BuiltinRule {
    id: &'static str,
    name: &'static str,
    description: &'static str,
    default_decision: GuardDecision,
    pattern: &'static str,
    reason: &'static str,
}

pub(super) const COMMAND_RULES: &[BuiltinRule] = &[
    BuiltinRule {
        id: "CAGE-001",
        name: "高危递归删除拦截",
        description: "阻断 rm -rf 指向根目录、主目录、通配符或 ~/.ssh / ~/.aws / ~/.claude",
        default_decision: GuardDecision::Block,
        pattern: r"(?i)\brm\s+-[a-z]*[rf][a-z]*\s+(/($|\s)|~/?($|\s)|\$HOME/?($|\s)|\*|\.\.?/?($|\s)|~/.ssh|~/.aws|~/.claude)",
        reason: "已拦截高危递归删除命令 · 指向系统根目录、主目录、通配符或凭据目录",
    },
    BuiltinRule {
        id: "CAGE-002",
        name: "数据库破坏与清库拦截",
        description: "阻断 DROP DATABASE/TABLE、TRUNCATE TABLE、prisma reset --force 与 supabase db reset",
        default_decision: GuardDecision::Block,
        pattern: r"(?i)\b(drop\s+(database|table|schema)|truncate\s+table|prisma\s+migrate\s+reset\s+--force|supabase\s+db\s+reset)\b",
        reason: "已拦截破坏性数据库清库/删表指令。",
    },
    BuiltinRule {
        id: "CAGE-003",
        name: "云端生产资源/卷销毁拦截",
        description: "阻断 railway volume delete / volumeDelete / fly destroy / terraform destroy / s3 rb --force",
        default_decision: GuardDecision::Block,
        pattern: r"(?i)(volumeDelete|railway\s+volume\s+delete|fly(\s+apps)?\s+destroy|terraform\s+destroy|aws\s+s3\s+rb\s+.*--force|kubectl\s+delete\s+(ns|namespace))",
        reason: "已拦截云端生产卷或集群销毁操作",
    },
    BuiltinRule {
        id: "CAGE-004",
        name: "私钥与 .env 网络外传拦截",
        description: "阻断 curl / wget / nc 外传 .env、SSH/GPG 私钥、云凭据、Cage 配置及 AI 认证配置文件",
        default_decision: GuardDecision::Block,
        pattern: r"(?i)(curl|wget|nc|ncat|http)\b.*(\.env\b|\.ssh/|\.gnupg/|~/\.gnupg\b|/\.gnupg\b|\.aws/credentials|\.claude\.json|\.claude/\.credentials\.json|\.config/cage/|\.local/share/opencode/auth\.json|~/\.netrc\b|/\.netrc\b|~/\.codex/auth\.json|/\.codex/auth\.json|@\.codex/auth\.json|~/\.gemini/oauth_creds\.json|/\.gemini/oauth_creds\.json|@\.gemini/oauth_creds\.json|~/\.config/gh/hosts\.yml|/\.config/gh/hosts\.yml|@\.config/gh/hosts\.yml|~/\.kube/config|/\.kube/config|@\.kube/config|~/\.docker/config\.json|/\.docker/config\.json|@\.docker/config\.json|~/\.git-credentials|/\.git-credentials|@\.git-credentials|id_rsa|id_ed25519)",
        reason: "已拦截疑似将本地凭据或 .env 外传到外部网络的命令。",
    },
    BuiltinRule {
        id: "CAGE-005",
        name: "凭据文件直读拦截",
        description: "阻断命令行直接读取或复制 SSH/GPG 私钥、AWS 凭据、Cage 配置、Claude/Codex/OpenCode 认证凭据、.kube/config 与 .netrc",
        default_decision: GuardDecision::Block,
        pattern: r"(?i)\b(cat|less|more|head|tail|cp|mv|scp|tar|zip|base64)\b.*(~/\.ssh/id_|/\.ssh/id_|~/\.gnupg|/\.gnupg|~/\.aws/credentials|/\.aws/credentials|~/\.claude\.json|/\.claude\.json|~/\.claude/\.credentials\.json|/\.claude/\.credentials\.json|\.config/cage/|\.local/share/opencode/auth\.json|~/\.netrc|/\.netrc|~/\.codex/auth\.json|/\.codex/auth\.json|~/\.gemini/oauth_creds\.json|/\.gemini/oauth_creds\.json|~/\.config/gh/hosts\.yml|/\.config/gh/hosts\.yml|~/\.kube/config|/\.kube/config|~/\.docker/config\.json|/\.docker/config\.json|~/\.git-credentials|/\.git-credentials)",
        reason: "已拦截对私钥或敏感 AI 凭据文件的直接读取/拷贝操作。",
    },
    BuiltinRule {
        id: "CAGE-006",
        name: "远程脚本直 piped 执行拦截",
        description: "阻断 curl ... | bash / wget ... | sh 等未审计远程脚本执行",
        default_decision: GuardDecision::Block,
        pattern: r#"(?i)(?:(?:curl|wget)\s+[^\n]+\|\s*(?:[^\n|]+\|\s*)*(?:sudo(?:\s+-[A-Za-z]+)*\s+|env\s+)?(?:/[^\s]+/)?(?:sh|bash|zsh)\b|(?:(?:/[^\s]+/)?(?:sh|bash|zsh)\b|source|\.)[^\n]*(?:<\(\s*(?:curl|wget)\b|-c\s+[^\n]*\$\(\s*(?:curl|wget)\b)|\beval\s+["']?\$\(\s*(?:curl|wget)\b)"#,
        reason: "已拦截通过管道直接执行远程脚本",
    },
    BuiltinRule {
        id: "CAGE-007",
        name: "Git 强推与硬重置保护",
        description: "拦截或告警 git push --force、git reset --hard 与 git clean -fdx",
        default_decision: GuardDecision::Warn,
        pattern: r"(?i)\bgit\s+(?:-[Cc]\s+\S+\s+)*(push\s+.*(--force|-f)\b|reset\s+--hard\b|clean\s+-[a-z]*(?:f[a-z]*d|d[a-z]*f))",
        reason: "检测到可能覆盖提交历史或工作区的 Git 强推/硬重置操作。",
    },
    BuiltinRule {
        id: "CAGE-008",
        name: ".env 敏感环境变量访问告警",
        description: "当 Agent 读取或修改真实 .env 文件时触发告警 · 放行 .env.example 等模板",
        default_decision: GuardDecision::Warn,
        pattern: r"(?i)(?:^|[\s/])\.env(?:\.[a-z0-9_\-]+)?(?:$|\s)",
        reason: "Agent 正在访问真实 .env 环境变量文件，请确认不会泄露密钥。",
    },
    BuiltinRule {
        id: "CAGE-009",
        name: "护栏配置防篡改自保护",
        description: "阻断 Agent 自行修改 ~/.claude/settings*.json、~/.cursor/hooks.json、~/.codex/hooks.json、~/.codex/config.toml、~/.config/cage/ 或 .cage.toml 绕过安全护栏",
        default_decision: GuardDecision::Block,
        pattern: r#"(?i)(?:>>?|\b(?:sed\s+-i|tee|rm|mv|cp|ln|truncate|dd|python(?:\d+(?:\.\d+)*)?|perl|ruby|node)\b).*(\.claude/settings(?:\.local)?\.json|\.cursor/hooks\.json|\.codex/(?:hooks\.json|config\.toml)|\.gemini/settings\.json|\.config/cage(?:/|$|\s|['"])|\.git/(?:hooks|worktrees|modules)(?:/|$|\s|['"])|\.git/(?:config(?:\.worktree)?|commondir)\b|(?:^|[\s/'"])\.cage\.toml\b)"#,
        reason: "已拦截 Agent 修改护栏钩子或策略文件的企图。",
    },
    BuiltinRule {
        id: "CAGE-010",
        name: "AI 与云服务密钥防护",
        description: "阻断 Anthropic、OpenAI、GitHub、GitLab、npm、AWS、Google、Slack、Stripe 等 API 密钥外泄",
        default_decision: GuardDecision::Block,
        pattern: r"(?i)\b(sk-ant-|sk-proj-|sk-svcacct-|sk-[A-Za-z0-9_-]{20,}|gh[pous]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{22,}|glpat-[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9_]{30,}|(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|xox[bpas]-[0-9A-Za-z-]{10,}|(?:sk|rk)_live_[0-9A-Za-z_]{16,})\b",
        reason: "检测到疑似云服务或模型密钥，已阻止本次操作。",
    },
    BuiltinRule {
        id: "CAGE-011",
        name: "私钥与签名令牌防护",
        description: "阻断 PEM 私钥块与 JWT 签名令牌写入或外传",
        default_decision: GuardDecision::Block,
        pattern: r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----|\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b", // cage-allow-secret
        reason: "检测到疑似私钥内容或签名令牌，已阻止本次操作。",
    },
    BuiltinRule {
        id: "CAGE-012",
        name: "内联凭据赋值防护",
        description: "阻断命令行、文件或 MCP 参数中的明文 Bearer 令牌与密钥赋值",
        default_decision: GuardDecision::Block,
        pattern: r#"(?i)\b(?:Authorization\b(?:\\?["'])?\s*[:=]\s*(?:\\?["'])?\s*Bearer\s+[A-Za-z0-9._~+/=-]{16,}|(?:api[_-]?keys?|access[_-]?tokens?|auth[_-]?tokens?|secret[_-]?keys?|client[_-]?secrets?|private[_-]?keys?|bearer[_-]?tokens?|tokens?)\b(?:\\?["'])?\s*[:=]\s*(?:\\?["'])?(?:\s*Bearer\s+)?[^\s"';,}{)\]&()\[\\]{16,})"#,
        reason: "检测到疑似内联明文凭据或 Bearer 令牌，已阻止本次操作。",
    },
];

pub(super) static COMPILED_COMMAND_RULES: std::sync::OnceLock<Vec<(&'static BuiltinRule, Regex)>> =
    std::sync::OnceLock::new();

pub(super) fn compiled_command_rules() -> &'static [(&'static BuiltinRule, Regex)] {
    COMPILED_COMMAND_RULES
        .get_or_init(|| {
            COMMAND_RULES
                .iter()
                .filter_map(|r| {
                    if matches!(r.id, "CAGE-008" | "CAGE-010" | "CAGE-011" | "CAGE-012") {
                        return None;
                    }
                    Regex::new(r.pattern).ok().map(|re| (r, re))
                })
                .collect()
        })
        .as_slice()
}

pub(super) fn is_path_in_trusted_dirs(path_or_cwd: &str, trusted_dirs: &[String]) -> bool {
    if path_or_cwd.trim().is_empty() || trusted_dirs.is_empty() {
        return false;
    }
    let home = dirs::home_dir()
        .map(|h| h.display().to_string())
        .unwrap_or_default();
    let norm = |s: &str| -> String {
        let expanded = if let Some(rest) = s.strip_prefix("~/") {
            format!("{home}/{rest}")
        } else {
            s.to_string()
        };
        expanded.trim_end_matches('/').to_string()
    };
    let target = norm(path_or_cwd);
    trusted_dirs.iter().any(|td| {
        let base = norm(td);
        !base.is_empty() && (target == base || target.starts_with(&format!("{base}/")))
    })
}

pub(super) fn effective_decision(rule_id: &str, default: GuardDecision, overrides: &std::collections::HashMap<String, String>) -> Option<GuardDecision> {
    match overrides.get(rule_id).map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("block") => Some(GuardDecision::Block),
        Some("warn") => Some(GuardDecision::Warn),
        Some("off") => None,
        _ => Some(default),
    }
}

pub fn list_guard_rules() -> Vec<GuardRuleInfo> {
    let cfg = load_config();
    list_guard_rules_with_cfg(&cfg)
}

pub(crate) fn list_guard_rules_with_cfg(cfg: &CageConfig) -> Vec<GuardRuleInfo> {
    let mut out = Vec::new();

    for r in COMMAND_RULES {
        let def_str = match r.default_decision {
            GuardDecision::Block => "block",
            GuardDecision::Warn => "warn",
            GuardDecision::Allow => "off",
        };
        let cur = cfg
            .rule_overrides
            .get(r.id)
            .cloned()
            .unwrap_or_else(|| def_str.to_string());
        out.push(GuardRuleInfo {
            id: r.id.into(),
            name: r.name.into(),
            description: r.description.into(),
            pattern: r.pattern.into(),
            default_mode: def_str.into(),
            current_mode: cur,
            is_custom: false,
        });
    }

    for cr in &cfg.custom_rules {
        let cur = if !cr.enabled {
            "off".to_string()
        } else {
            cr.decision.clone()
        };
        out.push(GuardRuleInfo {
            id: cr.id.clone(),
            name: cr.name.clone(),
            description: cr.reason.clone(),
            pattern: cr.pattern.clone(),
            default_mode: cr.decision.clone(),
            current_mode: cur,
            is_custom: true,
        });
    }

    out
}

pub fn set_rule_mode(rule_id: &str, mode: &str) -> Result<Vec<GuardRuleInfo>> {
    let clean_mode = mode.trim().to_ascii_lowercase();
    if !matches!(clean_mode.as_str(), "block" | "warn" | "off") {
        return Err(CageError::SafetyBlocked(format!("不支持的规则模式: {mode}")));
    }
    crate::config::update_config_atomic(|cfg| {
        if let Some(cr) = cfg.custom_rules.iter_mut().find(|r| r.id == rule_id) {
            if clean_mode == "off" {
                cr.enabled = false;
            } else {
                cr.enabled = true;
                cr.decision = clean_mode.clone();
            }
        } else {
            cfg.rule_overrides
                .insert(rule_id.to_string(), clean_mode.clone());
        }
        Ok(())
    })?;
    Ok(list_guard_rules())
}

pub fn add_custom_rule(name: &str, pattern: &str, decision: &str, reason: &str) -> Result<Vec<GuardRuleInfo>> {
    let p = pattern.trim();
    if p.is_empty() {
        return Err(CageError::SafetyBlocked("正则表达式不能为空".into()));
    }
    Regex::new(p).map_err(|e| CageError::SafetyBlocked(format!("无效正则表达式: {e}")))?;

    let dec = if decision.eq_ignore_ascii_case("warn") {
        "warn"
    } else {
        "block"
    };
    crate::config::update_config_atomic(|cfg| {
        let max_num = cfg
            .custom_rules
            .iter()
            .filter_map(|r| r.id.strip_prefix("CUSTOM-")?.parse::<usize>().ok())
            .max()
            .unwrap_or(0);
        let next_num = max_num.max(cfg.custom_rules.len()) + 1;
        let id = format!("CUSTOM-{next_num:03}");
        cfg.custom_rules.push(CustomGuardRule {
            id,
            name: if name.trim().is_empty() { "自定义拦截规则".into() } else { name.trim().into() },
            pattern: p.into(),
            decision: dec.into(),
            reason: if reason.trim().is_empty() { "命中用户自定义安全规则。".into() } else { reason.trim().into() },
            enabled: true,
        });
        Ok(())
    })?;
    Ok(list_guard_rules())
}

pub fn delete_custom_rule(rule_id: &str) -> Result<Vec<GuardRuleInfo>> {
    crate::config::update_config_atomic(|cfg| {
        cfg.custom_rules.retain(|r| r.id != rule_id);
        Ok(())
    })?;
    Ok(list_guard_rules())
}

pub(super) fn rule_reason(rule_id: &str) -> &'static str {
    COMMAND_RULES
        .iter()
        .find(|r| r.id == rule_id)
        .map(|r| r.reason)
        .unwrap_or("检测到疑似敏感凭据，已触发安全策略。")
}

pub(crate) fn coalesce_shell_continuations_and_quotes(text: &str) -> String {
    let mut folded = String::with_capacity(text.len());
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\' {
            if i + 1 < chars.len() && chars[i + 1] == '\n' {
                i += 2;
                continue;
            }
            if i + 2 < chars.len() && chars[i + 1] == '\r' && chars[i + 2] == '\n' {
                i += 3;
                continue;
            }
        }
        folded.push(chars[i]);
        i += 1;
    }

    let fchars: Vec<char> = folded.chars().collect();
    let mut out = String::with_capacity(folded.len());
    let mut j = 0;
    let is_left_delim = |c: char| c.is_whitespace() || matches!(c, ':' | '=' | ',' | '(' | '[' | '{' | ';');
    let is_right_delim = |c: char| c.is_whitespace() || matches!(c, ',' | '}' | ']' | ')' | ';' | '\n' | '\r');
    while j < fchars.len() {
        if j + 1 < fchars.len()
            && matches!(fchars[j], '\'' | '"')
            && matches!(fchars[j + 1], '\'' | '"')
        {
            let prev_is_delim = j == 0 || is_left_delim(fchars[j - 1]);
            let next_is_delim = j + 2 >= fchars.len() || is_right_delim(fchars[j + 2]);
            if !(prev_is_delim && next_is_delim) {
                j += 2;
                continue;
            }
        }
        out.push(fchars[j]);
        j += 1;
    }
    out
}

fn parse_ansi_c_escape(chars: &[char], i: &mut usize) -> Option<char> {
    if *i >= chars.len() {
        return None;
    }
    let ch = chars[*i];
    *i += 1;
    match ch {
        'a' => Some('\x07'),
        'b' => Some('\x08'),
        'e' | 'E' => Some('\x1b'),
        'f' => Some('\x0c'),
        'n' => Some('\n'),
        'r' => Some('\r'),
        't' => Some('\t'),
        'v' => Some('\x0b'),
        '\\' => Some('\\'),
        '\'' => Some('\''),
        '"' => Some('"'),
        'x' => {
            let mut val: u32 = 0;
            let mut digits = 0;
            while digits < 2 && *i < chars.len() {
                if let Some(d) = chars[*i].to_digit(16) {
                    val = (val << 4) | d;
                    *i += 1;
                    digits += 1;
                } else {
                    break;
                }
            }
            if digits > 0 {
                char::from_u32(val)
            } else {
                Some('x')
            }
        }
        'u' | 'U' => {
            let max_digits = if ch == 'u' { 4 } else { 8 };
            let mut val: u32 = 0;
            let mut digits = 0;
            while digits < max_digits && *i < chars.len() {
                if let Some(d) = chars[*i].to_digit(16) {
                    val = (val << 4) | d;
                    *i += 1;
                    digits += 1;
                } else {
                    break;
                }
            }
            if digits > 0 {
                char::from_u32(val)
            } else {
                Some(ch)
            }
        }
        '0'..='7' => {
            let mut val = ch.to_digit(8).unwrap_or(0);
            let mut digits = 1;
            while digits < 3 && *i < chars.len() {
                if let Some(d) = chars[*i].to_digit(8) {
                    val = (val << 3) | d;
                    *i += 1;
                    digits += 1;
                } else {
                    break;
                }
            }
            char::from_u32(val & 0xFF)
        }
        other => Some(other),
    }
}

pub(super) fn normalize_shell_words(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    let mut quote: Option<char> = None;

    while i < chars.len() {
        let ch = chars[i];
        match quote {
            None => {
                if ch == '\0' {
                    i += 1;
                    continue;
                }
                if ch == '\\' {
                    if i + 1 < chars.len() && chars[i + 1] == '\n' {
                        i += 2;
                        continue;
                    }
                    if i + 2 < chars.len() && chars[i + 1] == '\r' && chars[i + 2] == '\n' {
                        i += 3;
                        continue;
                    }
                    if i + 1 < chars.len() {
                        if chars[i + 1] != '\0' {
                            out.push(chars[i + 1]);
                        }
                        i += 2;
                        continue;
                    }
                }
                if ch == '$' && i + 1 < chars.len() && chars[i + 1] == '\'' {
                    // Decode bash/zsh ANSI-C `$'...'` quoting; match bash NUL-byte truncation.
                    i += 2;
                    let mut hit_nul = false;
                    while i < chars.len() {
                        if chars[i] == '\'' {
                            i += 1;
                            break;
                        }
                        if chars[i] == '\\' {
                            i += 1;
                            if let Some(decoded) = parse_ansi_c_escape(&chars, &mut i) {
                                if decoded == '\0' {
                                    hit_nul = true;
                                } else if !hit_nul {
                                    out.push(decoded);
                                }
                            }
                        } else {
                            if !hit_nul {
                                if chars[i] == '\0' {
                                    hit_nul = true;
                                } else {
                                    out.push(chars[i]);
                                }
                            }
                            i += 1;
                        }
                    }
                    continue;
                }
                if ch == '$' && i + 1 < chars.len() && chars[i + 1] == '"' {
                    // Bash locale quoting `$"..."` behaves as double-quoted string.
                    quote = Some('"');
                    i += 2;
                    continue;
                }
                if ch == '\'' || ch == '"' {
                    quote = Some(ch);
                    i += 1;
                    continue;
                }
                out.push(ch);
                i += 1;
            }
            Some('\'') => {
                if ch == '\'' {
                    quote = None;
                } else if ch != '\0' {
                    out.push(ch);
                }
                i += 1;
            }
            Some('"') => {
                if ch == '\\' {
                    if i + 1 < chars.len() && chars[i + 1] == '\n' {
                        i += 2;
                        continue;
                    }
                    if i + 2 < chars.len() && chars[i + 1] == '\r' && chars[i + 2] == '\n' {
                        i += 3;
                        continue;
                    }
                    if i + 1 < chars.len()
                        && matches!(chars[i + 1], '"' | '\\' | '$' | '`')
                    {
                        out.push(chars[i + 1]);
                        i += 2;
                        continue;
                    }
                }
                if ch == '"' {
                    quote = None;
                } else if ch != '\0' {
                    out.push(ch);
                }
                i += 1;
            }
            Some(_) => {
                if ch != '\0' {
                    out.push(ch);
                }
                i += 1;
            }
        }
    }
    out
}

pub(super) fn normalize_command_paths(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for (idx, tok) in text.split_whitespace().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        if tok.contains('/') || tok.contains('\\') {
            out.push_str(&normalize_lexical_path(tok));
        } else {
            out.push_str(tok);
        }
    }
    out
}

pub(super) fn evaluate_secret_dlp_hits_with_cfg(hits: Vec<DlpMatch>, cfg: &CageConfig) -> Option<GuardVerdict> {
    if hits.is_empty() {
        return None;
    }

    let mut first_warn: Option<GuardVerdict> = None;
    for hit in hits {
        let Some(dec) = effective_decision(&hit.rule_id, GuardDecision::Block, &cfg.rule_overrides) else {
            continue;
        };
        let verdict = GuardVerdict {
            decision: dec,
            rule_id: Some(hit.rule_id.clone()),
            reason: format!("{} · {}", rule_reason(&hit.rule_id), hit.label),
            matched_excerpt: Some(hit.masked_preview),
        };
        if dec == GuardDecision::Block {
            return Some(verdict);
        }
        if first_warn.is_none() {
            first_warn = Some(verdict);
        }
    }
    first_warn
}

pub(super) fn evaluate_secret_dlp_with_cfg(text: &str, cfg: &CageConfig) -> Option<GuardVerdict> {
    let mut first_warn: Option<GuardVerdict> = None;
    if let Some(v) = evaluate_secret_dlp_hits_with_cfg(scan_secret_dlp_hits(text), cfg) {
        if v.decision == GuardDecision::Block {
            return Some(v);
        }
        first_warn = Some(v);
    }

    let coalesced = coalesce_shell_continuations_and_quotes(text);
    if coalesced != text {
        if let Some(v) = evaluate_secret_dlp_hits_with_cfg(scan_secret_dlp_hits(&coalesced), cfg) {
            if v.decision == GuardDecision::Block {
                return Some(v);
            }
            if first_warn.is_none() {
                first_warn = Some(v);
            }
        }
    }

    first_warn
}

pub fn evaluate_command(command: &str) -> GuardVerdict {
    evaluate_command_in_cwd(command, None)
}

pub fn evaluate_command_in_cwd(command: &str, cwd: Option<&str>) -> GuardVerdict {
    let cfg = load_config();
    let repo_policy = cwd
        .filter(|s| !s.trim().is_empty())
        .and_then(|c| crate::policy::load_effective_policy_for_cwd(Path::new(c)));
    evaluate_command_with_ctx(command, cwd, &cfg, repo_policy.as_ref())
}

#[derive(Default)]
struct ShellQuoteState {
    in_single: bool,
    in_ansi_c: bool,
    in_double: bool,
    escaped: bool,
}

impl ShellQuoteState {
    fn consume(&mut self, bytes: &[u8], i: usize) -> Option<usize> {
        let b = bytes[i];
        if self.in_ansi_c {
            if self.escaped {
                self.escaped = false;
            } else if b == b'\\' {
                self.escaped = true;
            } else if b == b'\'' {
                self.in_ansi_c = false;
            }
            return Some(1);
        }
        if self.in_single {
            if b == b'\'' {
                self.in_single = false;
            }
            return Some(1);
        }
        if self.escaped {
            self.escaped = false;
            return Some(1);
        }
        if b == b'\\' {
            self.escaped = true;
            return Some(1);
        }
        if self.in_double {
            if b == b'"' {
                self.in_double = false;
            }
            return Some(1);
        }
        if b == b'$' && bytes.get(i + 1) == Some(&b'\'') {
            self.in_ansi_c = true;
            return Some(2);
        }
        if b == b'\'' {
            self.in_single = true;
            return Some(1);
        }
        if b == b'"' {
            self.in_double = true;
            return Some(1);
        }
        None
    }
}

fn split_shell_segments_with_pipes(cmd: &str, split_single_pipe: bool) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = cmd.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut q = ShellQuoteState::default();
    let mut brace_depth = 0usize;
    let mut paren_depth = 0usize;
    while i < bytes.len() {
        if let Some(step) = q.consume(bytes, i) {
            i += step;
            continue;
        }
        let b = bytes[i];
        if !split_single_pipe {
            if b == b'(' {
                paren_depth += 1;
                i += 1;
                continue;
            }
            if b == b')' && paren_depth > 0 {
                paren_depth -= 1;
                i += 1;
                continue;
            }
            if b == b'{' {
                let prev_ok = i == start
                    || bytes[i - 1].is_ascii_whitespace()
                    || matches!(bytes[i - 1], b';' | b'&' | b'|' | b'\n');
                let next_ok = bytes
                    .get(i + 1)
                    .is_some_and(|c| c.is_ascii_whitespace() || *c == b'\n');
                if prev_ok && next_ok {
                    brace_depth += 1;
                    i += 1;
                    continue;
                }
            }
            if b == b'}' && brace_depth > 0 {
                brace_depth -= 1;
                i += 1;
                continue;
            }
            if brace_depth > 0 || paren_depth > 0 {
                i += 1;
                continue;
            }
        }
        if b == b';' || b == b'\n' {
            out.push(&cmd[start..i]);
            start = i + 1;
            i += 1;
        } else if (b == b'&' && bytes.get(i + 1) == Some(&b'&'))
            || (b == b'|' && bytes.get(i + 1) == Some(&b'|'))
        {
            out.push(&cmd[start..i]);
            start = i + 2;
            i += 2;
        } else if b == b'&' {
            let is_redir = (i > 0 && matches!(bytes[i - 1], b'>' | b'<' | b'|'))
                || bytes.get(i + 1) == Some(&b'>');
            if !is_redir {
                out.push(&cmd[start..i]);
                start = i + 1;
            }
            i += 1;
        } else if split_single_pipe && b == b'|' {
            out.push(&cmd[start..i]);
            let step = if bytes.get(i + 1) == Some(&b'&') { 2 } else { 1 };
            start = i + step;
            i += step;
        } else if b == b'{' {
            let prev_ok = i == start
                || bytes[i - 1].is_ascii_whitespace()
                || matches!(bytes[i - 1], b';' | b'&' | b'|' | b'\n');
            let next_ok = bytes
                .get(i + 1)
                .is_some_and(|c| c.is_ascii_whitespace() || *c == b'\n');
            if prev_ok && next_ok {
                out.push(&cmd[start..i]);
                start = i + 1;
            }
            i += 1;
        } else if b == b'}' {
            let prev_ok = i > start
                && (bytes[i - 1].is_ascii_whitespace()
                    || matches!(bytes[i - 1], b';' | b'&' | b'|' | b'\n'));
            let next_ok = bytes.get(i + 1).is_none_or(|c| {
                c.is_ascii_whitespace() || matches!(*c, b';' | b'&' | b'|' | b'\n' | b')')
            });
            if prev_ok && next_ok {
                out.push(&cmd[start..i]);
                start = i + 1;
            }
            i += 1;
        } else {
            i += 1;
        }
    }
    if start <= cmd.len() {
        out.push(&cmd[start..]);
    }
    out
}

fn split_unquoted_pipes(stmt: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = stmt.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut q = ShellQuoteState::default();
    while i < bytes.len() {
        if let Some(step) = q.consume(bytes, i) {
            i += step;
            continue;
        }
        let b = bytes[i];
        if b == b'|' && bytes.get(i + 1) != Some(&b'|') {
            out.push(&stmt[start..i]);
            let step = if bytes.get(i + 1) == Some(&b'&') { 2 } else { 1 };
            start = i + step;
            i += step;
        } else {
            i += 1;
        }
    }
    if start <= stmt.len() {
        out.push(&stmt[start..]);
    }
    out
}

fn split_shell_segments(cmd: &str) -> Vec<&str> {
    split_shell_segments_with_pipes(cmd, true)
}

fn strip_shell_token_prefix(tok: &str) -> &str {
    let mut s = tok;
    loop {
        if let Some(rest) = s.strip_prefix("$(") {
            s = rest;
        } else if let Some(rest) = s.strip_prefix(['(', '!', '{', '`']) {
            s = rest;
        } else {
            break;
        }
    }
    s
}

fn extract_command_substitutions(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = cmd.as_bytes();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_ansi_c = false;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_ansi_c {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'\'' {
                in_ansi_c = false;
            }
            i += 1;
            continue;
        }
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if b == b'\\' {
            escaped = true;
            i += 1;
            continue;
        }
        if b == b'"' {
            in_double = !in_double;
            i += 1;
            continue;
        }
        if !in_double && b == b'$' && bytes.get(i + 1) == Some(&b'\'') {
            in_ansi_c = true;
            i += 2;
            continue;
        }
        if !in_double && b == b'\'' {
            in_single = true;
            i += 1;
            continue;
        }
        let is_cmd_sub = b == b'$' && bytes.get(i + 1) == Some(&b'(');
        let is_proc_sub = !in_double && (b == b'<' || b == b'>') && bytes.get(i + 1) == Some(&b'(');
        if is_cmd_sub || is_proc_sub {
            let mut depth = 1usize;
            let start = i + 2;
            let mut j = start;
            let mut inner_q = ShellQuoteState::default();
            while j < bytes.len() && depth > 0 {
                if let Some(step) = inner_q.consume(bytes, j) {
                    j += step;
                    continue;
                }
                if bytes[j] == b'(' {
                    depth += 1;
                } else if bytes[j] == b')' {
                    depth -= 1;
                    if depth == 0 {
                        let inner = cmd[start..j].trim();
                        if !inner.is_empty() {
                            out.push(inner.to_string());
                        }
                        break;
                    }
                }
                j += 1;
            }
            i = if j < bytes.len() { j + 1 } else { bytes.len() };
        } else if b == b'`' {
            let start = i + 1;
            let mut j = start;
            let mut bt_escaped = false;
            let mut found_end = None;
            while j < bytes.len() {
                if bt_escaped {
                    bt_escaped = false;
                } else if bytes[j] == b'\\' {
                    bt_escaped = true;
                } else if bytes[j] == b'`' {
                    found_end = Some(j);
                    break;
                }
                j += 1;
            }
            if let Some(end_idx) = found_end {
                let inner = cmd[start..end_idx].trim();
                if !inner.is_empty() {
                    out.push(inner.to_string());
                }
                i = end_idx + 1;
            } else {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    out
}

fn expand_redirection_tokens(seg: &str) -> (bool, Vec<String>) {
    let mut has_input_redir = false;
    let mut out = Vec::new();
    for raw in seg.split_whitespace() {
        out.push(raw.to_string());
        if let Some(pos) = raw.find("$(<") {
            has_input_redir = true;
            let after = &raw[pos + 3..];
            let target = after
                .split(')')
                .next()
                .unwrap_or(after)
                .trim_matches(['"', '\'', ')', '}', ';']);
            if !target.is_empty() {
                out.push(target.to_string());
            }
            continue;
        }
        if raw.contains('<') && !raw.contains("<<") {
            if let Some((lhs, rhs)) = raw.split_once('<') {
                has_input_redir = true;
                let clean_lhs = lhs.trim_matches(['"', '\'', '(', '{', '`']);
                if !clean_lhs.is_empty() {
                    out.push(clean_lhs.to_string());
                }
                let clean_rhs = rhs
                    .trim_start_matches('<')
                    .trim_matches(['"', '\'', ')', '}', ';']);
                if !clean_rhs.is_empty() {
                    out.push(clean_rhs.to_string());
                }
            }
        }
    }
    (has_input_redir, out)
}

fn extract_cd_target<'a>(tokens: &[&'a str]) -> Option<&'a str> {
    let mut i = 0usize;
    while i < tokens.len() {
        let t = strip_shell_token_prefix(tokens[i]);
        if t.is_empty()
            || matches!(
                t,
                "{" | "}"
                    | "("
                    | "!"
                    | "if"
                    | "then"
                    | "else"
                    | "elif"
                    | "do"
                    | "while"
                    | "until"
                    | "builtin"
                    | "command"
            )
        {
            i += 1;
            continue;
        }
        break;
    }
    let first = strip_shell_token_prefix(tokens.get(i)?);
    if first != "cd" && first != "pushd" {
        return None;
    }
    let mut after_dd = false;
    for &tok in &tokens[i + 1..] {
        if !after_dd {
            if tok == "--" {
                after_dd = true;
                continue;
            }
            if tok.starts_with('-') && tok.len() > 1 {
                continue;
            }
        }
        return Some(tok.trim_end_matches([')', '}', ';']));
    }
    if first == "cd" {
        return Some("~");
    }
    None
}

fn extract_env_chdir<'a>(tokens: &[&'a str]) -> Option<&'a str> {
    let mut idx = 0usize;
    let mut chdir: Option<&'a str> = None;
    while idx < tokens.len() {
        let t = strip_shell_token_prefix(tokens[idx]);
        if t.is_empty() {
            idx += 1;
            continue;
        }
        let base = t.rsplit('/').next().unwrap_or(t).to_ascii_lowercase();
        if matches!(
            base.as_str(),
            "{" | "}" | "(" | "!" | "if" | "then" | "else" | "elif" | "do" | "while" | "until" | "for" | "sudo" | "command" | "exec" | "nice" | "nohup" | "time"
        ) || (t.contains('=') && !t.starts_with('-'))
        {
            idx += 1;
            continue;
        }
        if base != "env" {
            break;
        }
        idx += 1;
        while idx < tokens.len() {
            let fl = tokens[idx];
            if fl == "--" {
                idx += 1;
                break;
            }
            if fl == "-C" || fl == "--chdir" {
                if let Some(&dir) = tokens.get(idx + 1) {
                    chdir = Some(dir.trim_matches(['"', '\'', ')', '}', ';']));
                }
                idx += 2;
                continue;
            }
            if let Some(dir) = fl.strip_prefix("--chdir=") {
                chdir = Some(dir.trim_matches(['"', '\'', ')', '}', ';']));
                idx += 1;
                continue;
            }
            if fl.starts_with("-C") && fl.len() > 2 {
                chdir = Some(fl[2..].trim_matches(['"', '\'', ')', '}', ';']));
                idx += 1;
                continue;
            }
            if fl == "-u" || fl == "--unset" {
                idx += 2;
                continue;
            }
            if fl == "-S" || fl == "--split-string" {
                idx += 1;
                break;
            }
            if fl.starts_with('-') || fl.contains('=') {
                idx += 1;
                continue;
            }
            break;
        }
    }
    chdir
}

fn canonicalize_virtual_path(raw: &str) -> String {
    let mut s = raw
        .trim()
        .trim_matches(['"', '\'', ')', '}'])
        .replace('\\', "/");
    if s.is_empty() {
        return String::new();
    }
    if let Some(home) = dirs::home_dir() {
        let h = home.display().to_string().trim_end_matches('/').to_string();
        if !h.is_empty() {
            if s == h {
                s = "~".into();
            } else if let Some(rest) = s.strip_prefix(&format!("{h}/")) {
                s = format!("~/{rest}");
            }
        }
    }
    let lower = s.to_ascii_lowercase();
    if lower == "$home" || lower == "${home}" {
        s = "~".into();
    } else if let Some(rest) = lower.strip_prefix("$home/") {
        s = format!("~/{}", &s[s.len() - rest.len()..]);
    } else if let Some(rest) = lower.strip_prefix("${home}/") {
        s = format!("~/{}", &s[s.len() - rest.len()..]);
    }
    let (prefix, rest) = if s == "~" {
        ("~", "")
    } else if let Some(r) = s.strip_prefix("~/") {
        ("~/", r)
    } else if let Some(r) = s.strip_prefix('/') {
        ("/", r)
    } else {
        ("", s.as_str())
    };
    let mut stack: Vec<&str> = Vec::new();
    for seg in rest.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if !stack.is_empty() && *stack.last().unwrap() != ".." {
                    stack.pop();
                } else if prefix.is_empty() {
                    stack.push("..");
                }
            }
            other => stack.push(other),
        }
    }
    if prefix == "~" || prefix == "~/" {
        if stack.is_empty() {
            "~".into()
        } else {
            format!("~/{}", stack.join("/"))
        }
    } else if prefix == "/" {
        if stack.is_empty() {
            "/".into()
        } else {
            format!("/{}", stack.join("/"))
        }
    } else {
        stack.join("/")
    }
}

fn advance_virtual_cwd(cur: &str, target: &str) -> String {
    let t = target.trim().trim_matches(['"', '\'', ')', '}']);
    if t.is_empty() {
        return "~".into();
    }
    if t == "-" {
        return String::new();
    }
    let tl = t.to_ascii_lowercase();
    if t.starts_with('/')
        || t == "~"
        || t.starts_with("~/")
        || tl == "$home"
        || tl.starts_with("$home/")
        || tl == "${home}"
        || tl.starts_with("${home}/")
    {
        return canonicalize_virtual_path(t);
    }
    if cur.is_empty() {
        canonicalize_virtual_path(t)
    } else {
        canonicalize_virtual_path(&format!("{}/{t}", cur.trim_end_matches('/')))
    }
}

fn split_shell_words_preserving_quotes(s: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut had_token = false;
    for ch in s.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            had_token = true;
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                cur.push(ch);
            }
            had_token = true;
            continue;
        }
        if in_double {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            } else {
                cur.push(ch);
            }
            had_token = true;
            continue;
        }
        match ch {
            '\\' => {
                escaped = true;
                had_token = true;
            }
            '\'' => {
                in_single = true;
                had_token = true;
            }
            '"' => {
                in_double = true;
                had_token = true;
            }
            c if c.is_whitespace() => {
                if had_token {
                    words.push(std::mem::take(&mut cur));
                    had_token = false;
                }
            }
            c => {
                cur.push(c);
                had_token = true;
            }
        }
    }
    if had_token {
        words.push(cur);
    }
    words
}

fn extract_env_split_string_commands(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    for seg in split_shell_segments_with_pipes(cmd, false) {
        for stage in split_unquoted_pipes(seg) {
            let words = split_shell_words_preserving_quotes(stage);
            let mut i = 0usize;
            while i < words.len() {
                let clean = strip_shell_token_prefix(&words[i]);
                let base = clean.rsplit('/').next().unwrap_or(clean);
                if base.eq_ignore_ascii_case("env") {
                    let mut j = i + 1;
                    while j < words.len() {
                        let w = words[j].as_str();
                        if w == "--" {
                            break;
                        }
                        if w == "-S" || w == "--split-string" {
                            if let Some(arg) = words.get(j + 1) {
                                let trimmed = arg.trim();
                                if !trimmed.is_empty() {
                                    out.push(trimmed.to_string());
                                }
                            }
                            break;
                        }
                        if let Some(arg) = w.strip_prefix("--split-string=") {
                            let trimmed = arg.trim();
                            if !trimmed.is_empty() {
                                out.push(trimmed.to_string());
                            }
                            break;
                        }
                        if w.starts_with("-S") && w.len() > 2 {
                            let trimmed = w[2..].trim();
                            if !trimmed.is_empty() {
                                out.push(trimmed.to_string());
                            }
                            break;
                        }
                        if matches!(w, "-u" | "-C" | "--unset" | "--chdir") {
                            j += 2;
                            continue;
                        }
                        if w.starts_with('-') || w.contains('=') {
                            j += 1;
                            continue;
                        }
                        break;
                    }
                }
                i += 1;
            }
        }
    }
    out
}

fn is_dangerous_rm_target(raw_tok: &str, cd_in_home: bool) -> bool {
    let tok = raw_tok.trim().trim_matches(['"', '\'', ')', ';']);
    if tok.is_empty() {
        return false;
    }
    let lower = tok.to_ascii_lowercase();
    let trimmed = lower.trim_end_matches('/');
    if matches!(
        trimmed,
        "" | "~"
            | "$home"
            | "${home}"
            | "*"
            | "."
            | ".."
            | "/*"
            | "~/*"
            | "$home/*"
            | "${home}/*"
            | "../*"
            | "./*"
    ) || tok == "/"
    {
        return true;
    }
    for dir in [".ssh", ".aws", ".claude", ".gnupg", ".config/cage"] {
        if lower == format!("~/{dir}")
            || lower.starts_with(&format!("~/{dir}/"))
            || lower == format!("$home/{dir}")
            || lower.starts_with(&format!("$home/{dir}/"))
            || lower == format!("${{home}}/{dir}")
            || lower.starts_with(&format!("${{home}}/{dir}/"))
            || lower.ends_with(&format!("/{dir}"))
            || lower.contains(&format!("/{dir}/"))
            || (cd_in_home && (trimmed == dir || lower.starts_with(&format!("{dir}/"))))
        {
            return true;
        }
    }
    false
}

fn matches_structural_dangerous_rm_inner(cmd: &str, initial_cwd: Option<&str>, depth: u8) -> bool {
    if depth > 3 {
        return false;
    }
    for sub in extract_command_substitutions(cmd) {
        if matches_structural_dangerous_rm_inner(&sub, initial_cwd, depth + 1) {
            return true;
        }
    }
    for env_sub in extract_env_split_string_commands(cmd) {
        if matches_structural_dangerous_rm_inner(&env_sub, initial_cwd, depth + 1) {
            return true;
        }
    }
    let mut cur_dir = initial_cwd.map(canonicalize_virtual_path).unwrap_or_default();
    let mut cd_in_home = cur_dir == "~";
    for seg in split_shell_segments(cmd) {
        let raw_tokens: Vec<&str> = seg.split_whitespace().collect();
        if let Some(dest) = extract_cd_target(&raw_tokens) {
            cur_dir = advance_virtual_cwd(&cur_dir, dest);
            cd_in_home = cur_dir == "~";
            continue;
        }
        let seg_dir = extract_env_chdir(&raw_tokens).map(|d| advance_virtual_cwd(&cur_dir, d));
        let seg_in_home = seg_dir.as_deref().map(|d| d == "~").unwrap_or(cd_in_home);
        let idx = strip_shell_command_wrappers(&raw_tokens, false);
        if idx < raw_tokens.len() {
            let t = strip_shell_token_prefix(raw_tokens[idx]);
            let base = t.rsplit('/').next().unwrap_or(t).to_ascii_lowercase();
            if matches!(base.as_str(), "sh" | "bash" | "zsh") {
                if let Some(c_pos) = raw_tokens[idx + 1..].iter().position(|a| {
                    *a == "-c"
                        || (a.starts_with('-') && !a.starts_with("--") && a[1..].contains('c'))
                }) {
                    let inner_start = idx + 1 + c_pos + 1;
                    if inner_start < raw_tokens.len() {
                        let inner = raw_tokens[inner_start..]
                            .join(" ")
                            .trim_matches(['"', '\'', ')', '}'])
                            .to_string();
                        if matches_structural_dangerous_rm_inner(
                            &inner,
                            Some(seg_dir.as_deref().unwrap_or(&cur_dir)),
                            depth + 1,
                        ) {
                            return true;
                        }
                    }
                }
            }
        }
        let Some(&bin_raw) = raw_tokens.get(idx) else {
            continue;
        };
        let bin = strip_shell_token_prefix(bin_raw);
        let bin_name = bin.rsplit('/').next().unwrap_or(bin);
        if !bin_name.eq_ignore_ascii_case("rm") {
            continue;
        }
        let mut has_recursive_or_force = false;
        let mut after_double_dash = false;
        let mut targets: Vec<&str> = Vec::new();
        for &arg in &raw_tokens[idx + 1..] {
            if !after_double_dash {
                if arg == "--" {
                    after_double_dash = true;
                    continue;
                }
                if arg == "--recursive" || arg == "--force" {
                    has_recursive_or_force = true;
                    continue;
                }
                if arg.starts_with('-') && arg.len() > 1 && !arg.starts_with("--") {
                    if arg[1..].bytes().any(|b| matches!(b, b'r' | b'R' | b'f')) {
                        has_recursive_or_force = true;
                    }
                    continue;
                }
            }
            targets.push(arg);
        }
        if has_recursive_or_force
            && targets
                .iter()
                .any(|t| is_dangerous_rm_target(t, seg_in_home))
        {
            return true;
        }
    }
    false
}

fn matches_structural_dangerous_rm(cmd: &str, initial_cwd: Option<&str>) -> bool {
    matches_structural_dangerous_rm_inner(cmd, initial_cwd, 0)
}

fn token_is_sensitive_cred_path(raw_tok: &str, include_env: bool) -> bool {
    let tok = raw_tok
        .trim()
        .trim_matches(['"', '\'', ')', ';'])
        .trim_start_matches(['<', '>', '@'])
        .trim_start_matches("if=");
    if tok.is_empty() {
        return false;
    }
    let lower = tok.to_ascii_lowercase();
    let trimmed = lower.trim_end_matches('/');
    if include_env {
        let base = trimmed.rsplit('/').next().unwrap_or(trimmed);
        let is_example = base.contains("example")
            || base.contains("sample")
            || base.contains("template")
            || base.ends_with(".dist");
        if !is_example && (base == ".env" || base.starts_with(".env.")) {
            return true;
        }
    }
    if (lower.contains(".ssh/") || trimmed.ends_with("/.ssh") || trimmed == "~/.ssh" || trimmed == ".ssh")
        && !lower.ends_with(".pub")
    {
        return true;
    }
    if lower.contains(".config/cage/")
        || trimmed.ends_with("/.config/cage")
        || trimmed == "~/.config/cage"
        || trimmed == ".config/cage"
    {
        return true;
    }
    const SENSITIVE_SUBSTRS: &[&str] = &[
        ".gnupg",
        ".aws/credentials",
        ".claude.json",
        ".claude/.credentials.json",
        ".local/share/opencode/auth.json",
        ".netrc",
        ".codex/auth.json",
        ".gemini/oauth_creds.json",
        ".config/gh/hosts.yml",
        ".kube/config",
        ".docker/config.json",
        ".git-credentials",
        "id_rsa",
        "id_ed25519",
    ];
    SENSITIVE_SUBSTRS.iter().any(|needle| {
        if *needle == ".netrc" || *needle == ".git-credentials" {
            trimmed == format!("~/{needle}")
                || trimmed.ends_with(&format!("/{needle}"))
                || trimmed == *needle
        } else if *needle == "id_rsa" || *needle == "id_ed25519" {
            !lower.ends_with(".pub") && lower.contains(needle)
        } else {
            lower.contains(needle)
        }
    })
}

fn classify_cred_dir(dest: &str) -> Option<&'static str> {
    let dl = dest.trim_end_matches('/').to_ascii_lowercase();
    if dl.ends_with(".ssh") || dl.contains(".ssh/") {
        Some("ssh")
    } else if dl.ends_with(".gnupg") || dl.contains(".gnupg/") {
        Some("gnupg")
    } else if dl.ends_with(".aws") || dl.contains(".aws/") {
        Some("aws")
    } else if dl.ends_with(".config/cage") || dl.contains(".config/cage/") {
        Some("cage")
    } else if dl.ends_with(".codex") || dl.contains(".codex/") {
        Some("codex")
    } else if dl.ends_with(".claude") || dl.contains(".claude/") {
        Some("claude")
    } else if dl.ends_with(".gemini") || dl.contains(".gemini/") {
        Some("gemini")
    } else if dl.ends_with(".kube") || dl.contains(".kube/") {
        Some("kube")
    } else if dl.ends_with(".docker") || dl.contains(".docker/") {
        Some("docker")
    } else if dl.ends_with(".config/gh") || dl.contains(".config/gh/") {
        Some("gh")
    } else if dl.ends_with(".local/share/opencode") || dl.contains(".local/share/opencode/") {
        Some("opencode")
    } else {
        None
    }
}

fn token_touches_cred_in_dir(raw_tok: &str, dir_kind: &str) -> bool {
    let trimmed = raw_tok.trim_matches(['"', '\'', ')', '}', ';']);
    let mut candidates: Vec<&str> = Vec::with_capacity(3);
    if !trimmed.starts_with('-') {
        candidates.push(trimmed);
    }
    if let Some((_, rhs)) = trimmed.split_once('=') {
        candidates.push(rhs);
    }
    if let Some((_, after_at)) = trimmed.split_once('@') {
        candidates.push(after_at);
    }
    candidates.into_iter().any(|cand| {
        let mut s = cand.trim_matches(['"', '\'', ')', '}', ';']);
        s = s
            .strip_prefix('@')
            .or_else(|| s.strip_prefix('<'))
            .unwrap_or(s);
        s = s.strip_prefix("file://").unwrap_or(s);
        let tl = s.trim_start_matches("./").to_ascii_lowercase();
        if tl.is_empty() || tl.starts_with('-') {
            return false;
        }
        let is_wildcard_or_dir_sweep =
            (tl == "." || tl == "*" || tl == "?" || tl.contains('*') || tl.contains('?'))
                && !(dir_kind == "ssh" && tl.ends_with(".pub"));
        if is_wildcard_or_dir_sweep {
            return true;
        }
        match dir_kind {
            "ssh" => {
                !tl.ends_with(".pub")
                    && (tl.starts_with("id_") || tl == "config" || tl == "authorized_keys")
            }
            "gnupg" => tl.ends_with(".key") || tl.contains("private") || tl == "secring.gpg",
            "aws" => tl == "credentials" || tl == "config",
            "cage" => tl == "config.json" || tl.ends_with(".json"),
            "codex" => tl == "auth.json",
            "claude" => tl == ".credentials.json" || tl == "credentials.json",
            "gemini" => tl == "oauth_creds.json",
            "kube" => tl == "config",
            "docker" => tl == "config.json",
            "gh" => tl == "hosts.yml",
            "opencode" => tl == "auth.json",
            _ => false,
        }
    })
}

fn matches_structural_cred_exfil(cmd: &str, initial_cwd: Option<&str>) -> bool {
    let tokens: Vec<&str> = cmd
        .split(|c: char| c.is_whitespace() || matches!(c, ';' | '|' | '&'))
        .filter(|t| !t.is_empty())
        .collect();
    let has_net_tool = tokens.iter().any(|t| {
        let clean = strip_shell_token_prefix(t).trim_end_matches([')', '}', ';', '`']);
        let base = clean.rsplit('/').next().unwrap_or(clean).to_ascii_lowercase();
        matches!(base.as_str(), "curl" | "wget" | "nc" | "ncat" | "http")
    });
    if has_net_tool
        && tokens
            .iter()
            .any(|t| token_is_sensitive_cred_path(t, true))
    {
        return true;
    }
    let mut cur_dir = initial_cwd.map(canonicalize_virtual_path).unwrap_or_default();
    let mut cd_cred_dir: Option<&'static str> = classify_cred_dir(&cur_dir);
    for seg in split_shell_segments(cmd) {
        let seg_toks: Vec<&str> = seg.split_whitespace().collect();
        if let Some(dest) = extract_cd_target(&seg_toks) {
            cur_dir = advance_virtual_cwd(&cur_dir, dest);
            cd_cred_dir = classify_cred_dir(&cur_dir);
            continue;
        }
        let seg_cred_dir = extract_env_chdir(&seg_toks)
            .map(|d| classify_cred_dir(&advance_virtual_cwd(&cur_dir, d)))
            .unwrap_or(cd_cred_dir);
        let Some(dir_kind) = seg_cred_dir else {
            continue;
        };
        let seg_has_net = seg_toks.iter().any(|t| {
            let clean = strip_shell_token_prefix(t).trim_end_matches([')', '}', ';', '`']);
            let base = clean.rsplit('/').next().unwrap_or(clean).to_ascii_lowercase();
            matches!(base.as_str(), "curl" | "wget" | "nc" | "ncat" | "http")
        });
        if seg_has_net {
            let (_, expanded_tokens) = expand_redirection_tokens(seg);
            if expanded_tokens
                .iter()
                .any(|t| token_touches_cred_in_dir(t, dir_kind))
            {
                return true;
            }
        }
    }
    false
}

fn matches_structural_cred_read(cmd: &str, initial_cwd: Option<&str>) -> bool {
    const READERS: &[&str] = &[
        "cat", "less", "more", "head", "tail", "cp", "mv", "ln", "scp", "rsync", "tar", "zip",
        "gzip", "base64", "dd", "sed", "awk", "grep", "egrep", "fgrep", "rg", "jq", "xxd",
        "hexdump", "od", "strings", "diff", "nl", "paste", "cut", "sort", "uniq", "rev", "tac",
        "openssl", "python", "python3", "perl", "ruby", "node", "bun", "deno", "php", "curl",
        "wget", "nc", "ncat", "http",
    ];
    let mut cur_dir = initial_cwd.map(canonicalize_virtual_path).unwrap_or_default();
    let mut cd_cred_dir: Option<&'static str> = classify_cred_dir(&cur_dir);
    for seg in split_shell_segments(cmd) {
        let tokens: Vec<&str> = seg.split_whitespace().collect();
        if let Some(dest) = extract_cd_target(&tokens) {
            cur_dir = advance_virtual_cwd(&cur_dir, dest);
            cd_cred_dir = classify_cred_dir(&cur_dir);
            continue;
        }
        let seg_cred_dir = extract_env_chdir(&tokens)
            .map(|d| classify_cred_dir(&advance_virtual_cwd(&cur_dir, d)))
            .unwrap_or(cd_cred_dir);
        let (has_input_redir, expanded_tokens) = expand_redirection_tokens(seg);
        let has_reader = has_input_redir
            || expanded_tokens.iter().any(|t| {
                let clean = strip_shell_token_prefix(t).trim_end_matches([')', '}', ';', '`']);
                let base = clean.rsplit('/').next().unwrap_or(clean).to_ascii_lowercase();
                READERS.contains(&base.as_str())
                    || base.starts_with("python3.")
                    || clean.starts_with('<')
            });
        if has_reader
            && expanded_tokens
                .iter()
                .any(|t| token_is_sensitive_cred_path(t, false))
        {
            return true;
        }
        if let Some(dir_kind) = seg_cred_dir {
            if has_reader
                && expanded_tokens
                    .iter()
                    .any(|t| token_touches_cred_in_dir(t, dir_kind))
            {
                return true;
            }
        }
    }
    false
}

fn matches_structural_env_access(cmd: &str, _initial_cwd: Option<&str>) -> bool {
    const ENV_ACCESSORS: &[&str] = &[
        "cat", "less", "more", "head", "tail", "cp", "mv", "ln", "scp", "rsync", "tar", "zip",
        "base64", "dd", "sed", "awk", "grep", "egrep", "fgrep", "rg", "diff", "nl", "paste",
        "cut", "sort", "uniq", "source", ".", "tee", "rm", "truncate", "python", "python3",
        "perl", "ruby", "node", "bun", "deno", "php",
    ];
    for seg in split_shell_segments(cmd) {
        let (has_input_redir, expanded_tokens) = expand_redirection_tokens(seg);
        let has_accessor = has_input_redir
            || seg.contains('>')
            || expanded_tokens.iter().any(|t| {
                let clean = strip_shell_token_prefix(t);
                let base = clean.rsplit('/').next().unwrap_or(clean).to_ascii_lowercase();
                ENV_ACCESSORS.contains(&base.as_str())
                    || base.starts_with("python3.")
                    || clean.starts_with('<')
            });
        if !has_accessor {
            continue;
        }
        let touches_env = expanded_tokens.iter().any(|t| {
            let tok = t
                .trim()
                .trim_matches(['"', '\'', ')', '}', ';'])
                .trim_start_matches(['<', '>', '@'])
                .trim_start_matches("if=")
                .to_ascii_lowercase();
            let base = tok.rsplit('/').next().unwrap_or(&tok);
            let is_example = base.contains("example")
                || base.contains("sample")
                || base.contains("template")
                || base.ends_with(".dist");
            !is_example && (base == ".env" || base.starts_with(".env."))
        });
        if touches_env {
            return true;
        }
    }
    false
}

fn classify_guard_dir(dest: &str) -> Option<&'static str> {
    let dl = dest.trim_end_matches('/').to_ascii_lowercase();
    if dl == "~" {
        Some("home")
    } else if dl.ends_with(".claude") || dl.contains(".claude/") {
        Some("claude")
    } else if dl.ends_with(".cursor") || dl.contains(".cursor/") {
        Some("cursor")
    } else if dl.ends_with(".codex") || dl.contains(".codex/") {
        Some("codex")
    } else if dl.ends_with(".gemini") || dl.contains(".gemini/") {
        Some("gemini")
    } else if dl.ends_with(".config/cage") || dl.contains(".config/cage/") {
        Some("cage")
    } else if dl.ends_with(".config/git") || dl.contains(".config/git/") {
        Some("config_git")
    } else if dl.ends_with(".local/bin") || dl.contains(".local/bin/") {
        Some("local_bin")
    } else if dl.ends_with("/.config")
        || dl == "~/.config"
        || dl == "$home/.config"
        || dl == "${home}/.config"
        || dl == ".config"
    {
        Some("dot_config")
    } else if dl.ends_with(".git/hooks")
        || dl.contains(".git/hooks/")
        || dl.ends_with(".git/worktrees")
        || dl.contains(".git/worktrees/")
        || dl.ends_with(".git/modules")
        || dl.contains(".git/modules/")
    {
        Some("git_hooks")
    } else if dl.ends_with(".git") {
        Some("git")
    } else {
        None
    }
}

fn segment_has_file_mutator(seg: &str, tokens: &[&str]) -> bool {
    const MUTATORS: &[&str] = &[
        "rm", "unlink", "mv", "cp", "ln", "install", "tee", "truncate", "dd", "python", "python3",
        "perl", "ruby", "node", "bun", "deno", "php", "rsync", "patch", "chmod",
    ];
    let has_short_flag = |ch: char| -> bool {
        for &t in tokens {
            if t == "--" {
                break;
            }
            if t.starts_with('-') && !t.starts_with("--") && t.len() > 1 && t[1..].contains(ch) {
                return true;
            }
        }
        false
    };
    let has_redir = seg.contains('>');
    let has_sed_inplace = tokens.iter().any(|t| {
        let clean = strip_shell_token_prefix(t);
        let base = clean.rsplit('/').next().unwrap_or(clean).to_ascii_lowercase();
        base == "sed"
    }) && (has_short_flag('i') || tokens.iter().any(|t| t.starts_with("--in-place")));
    let has_curl_out = tokens.iter().any(|t| {
        let clean = strip_shell_token_prefix(t);
        clean
            .rsplit('/')
            .next()
            .unwrap_or(clean)
            .eq_ignore_ascii_case("curl")
    }) && (has_short_flag('o')
        || tokens
            .iter()
            .any(|t| *t == "--output" || t.starts_with("--output=")));
    let has_wget_out = tokens.iter().any(|t| {
        let clean = strip_shell_token_prefix(t);
        clean
            .rsplit('/')
            .next()
            .unwrap_or(clean)
            .eq_ignore_ascii_case("wget")
    }) && (has_short_flag('O')
        || tokens
            .iter()
            .any(|t| *t == "--output-document" || t.starts_with("--output-document=")));
    has_redir
        || has_sed_inplace
        || has_curl_out
        || has_wget_out
        || tokens.iter().any(|t| {
            let clean = strip_shell_token_prefix(t);
            let base = clean.rsplit('/').next().unwrap_or(clean).to_ascii_lowercase();
            MUTATORS.contains(&base.as_str()) || base.starts_with("python3.")
        })
}

fn is_cage_self_disarm_cmd(tokens: &[&str]) -> bool {
    let idx = strip_shell_command_wrappers(tokens, false);
    let Some(&bin_raw) = tokens.get(idx) else {
        return false;
    };
    let clean = strip_shell_token_prefix(bin_raw).trim_end_matches([')', '}', ';', '`']);
    let base = clean.rsplit('/').next().unwrap_or(clean).to_ascii_lowercase();
    let is_cage = base == "cage" || base == "cage.exe" || base.starts_with("cage-");
    if !is_cage {
        return false;
    }
    let mut pos_args: Vec<String> = Vec::new();
    let mut i = idx + 1;
    while i < tokens.len() && pos_args.len() < 2 {
        let t = tokens[i].trim_matches(['"', '\'', ')', '}', ';']);
        if t.is_empty() {
            i += 1;
            continue;
        }
        if t == "--" {
            break;
        }
        if matches!(t, "--cwd" | "--path" | "--source" | "--agent" | "--bin" | "-C") {
            i += 2;
            continue;
        }
        if t.starts_with('-') {
            i += 1;
            continue;
        }
        pos_args.push(t.to_ascii_lowercase());
        i += 1;
    }
    matches!(
        (pos_args.first().map(String::as_str), pos_args.get(1).map(String::as_str)),
        (Some("guard"), Some("uninstall" | "install"))
            | (Some("policy"), Some("trust"))
            | (Some("mcp"), Some("unpin"))
            | (Some("gate"), Some("uninstall"))
            | (Some("trace"), Some("reset"))
            | (Some("agent" | "agents"), Some("uninstall"))
    )
}

fn matches_structural_guard_tamper(cmd: &str, initial_cwd: Option<&str>) -> bool {
    const DIR_MUTATORS: &[&str] = &[
        "rm", "unlink", "mv", "cp", "ln", "tar", "install", "rsync", "chmod",
    ];
    const GUARD_FILES: &[&str] = &[
        ".claude/settings.json",
        ".claude/settings.local.json",
        ".cursor/hooks.json",
        ".codex/hooks.json",
        ".codex/config.toml",
        ".gemini/settings.json",
        ".config/cage/",
        ".config/git/config",
        ".local/bin/",
        ".git/hooks/",
        ".git/worktrees/",
        ".git/modules/",
        ".git/config",
        ".git/config.worktree",
        ".git/commondir",
        ".cage.toml",
    ];
    const HOME_PERSISTENCE_FILES: &[&str] = &[
        ".gitconfig",
        ".zshenv",
        ".zshrc",
        ".zprofile",
        ".bashrc",
        ".bash_profile",
        ".profile",
    ];
    const GUARD_DIRS: &[&str] = &[
        ".config/cage",
        ".config/git",
        ".local/bin",
        ".git/hooks",
        ".git/worktrees",
        ".git/modules",
        ".claude",
        ".cursor",
        ".codex",
        ".gemini",
    ];

    let mut cur_dir = initial_cwd.map(canonicalize_virtual_path).unwrap_or_default();
    let mut cd_guard_dir: Option<&'static str> = classify_guard_dir(&cur_dir);
    for seg in split_shell_segments(cmd) {
        let lower_seg = seg.to_ascii_lowercase();
        let tokens: Vec<&str> = seg.split_whitespace().collect();
        if let Some(dest) = extract_cd_target(&tokens) {
            cur_dir = advance_virtual_cwd(&cur_dir, dest);
            cd_guard_dir = classify_guard_dir(&cur_dir);
            continue;
        }
        if is_cage_self_disarm_cmd(&tokens) {
            return true;
        }
        let seg_guard_dir = extract_env_chdir(&tokens)
            .map(|d| classify_guard_dir(&advance_virtual_cwd(&cur_dir, d)))
            .unwrap_or(cd_guard_dir);

        let is_git_config_tamper = tokens
            .iter()
            .any(|t| {
                let clean = strip_shell_token_prefix(t);
                clean.rsplit('/').next().unwrap_or(clean).eq_ignore_ascii_case("git")
            })
            && tokens.iter().any(|t| t.eq_ignore_ascii_case("config"))
            && (lower_seg.contains("core.hookspath")
                || lower_seg.contains("core.fsmonitor")
                || lower_seg.contains("core.sshcommand")
                || lower_seg.contains("core.worktree")
                || lower_seg.contains("core.pager")
                || lower_seg.contains("pager.")
                || lower_seg.contains("core.editor")
                || lower_seg.contains("core.askpass")
                || lower_seg.contains("core.gitproxy")
                || lower_seg.contains("core.alternaterefscommand")
                || lower_seg.contains("credential.helper")
                || lower_seg.contains("diff.external")
                || lower_seg.contains("difftool.")
                || lower_seg.contains("mergetool.")
                || lower_seg.contains(".textconv")
                || lower_seg.contains(".driver")
                || lower_seg.contains("gpg.program")
                || lower_seg.contains("gpg.ssh.program")
                || lower_seg.contains("uploadpack")
                || lower_seg.contains("receivepack")
                || (lower_seg.contains("alias.") && lower_seg.contains('!'))
                || lower_seg.contains("include.path")
                || lower_seg.contains("includeif.")
                || lower_seg.contains("filter."));
        if is_git_config_tamper {
            return true;
        }

        if !segment_has_file_mutator(seg, &tokens) {
            continue;
        }
        if GUARD_FILES.iter().any(|gf| lower_seg.contains(gf)) {
            return true;
        }
        let targets_home_persistence = tokens.iter().any(|t| {
            let mut s = t.trim_matches(['"', '\'', ')', '}', ';']);
            if let Some((_, rhs)) = s.rsplit_once('>') {
                s = rhs.trim();
            }
            if let Some(rest) = s.strip_prefix("of=") {
                s = rest;
            }
            let norm = canonicalize_virtual_path(s).to_ascii_lowercase();
            HOME_PERSISTENCE_FILES
                .iter()
                .any(|hf| norm == format!("~/{hf}") || norm.ends_with(&format!("/{hf}")))
        });
        if targets_home_persistence {
            return true;
        }
        let has_dir_mutator = tokens.iter().any(|t| {
            let clean = strip_shell_token_prefix(t);
            let base = clean.rsplit('/').next().unwrap_or(clean).to_ascii_lowercase();
            DIR_MUTATORS.contains(&base.as_str())
        });
        if has_dir_mutator {
            let targets_guard_dir = tokens.iter().any(|t| {
                let tl = t
                    .trim_matches(['"', '\'', ')', '}', ';'])
                    .trim_end_matches('/')
                    .to_ascii_lowercase();
                GUARD_DIRS.iter().any(|gd| {
                    tl == *gd
                        || tl == format!("~/{gd}")
                        || tl == format!("$home/{gd}")
                        || tl == format!("${{home}}/{gd}")
                        || tl.ends_with(&format!("/{gd}"))
                })
            });
            if targets_guard_dir {
                return true;
            }
        }
        if let Some(dir_kind) = seg_guard_dir {
            if matches!(dir_kind, "cage" | "git_hooks" | "local_bin") {
                return true;
            }
            if dir_kind == "dot_config" {
                let targets_cage = tokens.iter().any(|t| {
                    let tl = t
                        .trim_matches(['"', '\'', ')', '}', ';'])
                        .trim_start_matches("./")
                        .trim_end_matches('/')
                        .to_ascii_lowercase();
                    tl == "cage"
                        || tl.starts_with("cage/")
                        || tl == "git"
                        || tl.starts_with("git/")
                });
                if targets_cage {
                    return true;
                }
            }
            let local_targets: &[&str] = match dir_kind {
                "home" => HOME_PERSISTENCE_FILES,
                "claude" => &["settings.json", "settings.local.json"],
                "cursor" => &["hooks.json"],
                "codex" => &["hooks.json", "config.toml"],
                "gemini" => &["settings.json"],
                "config_git" => &["config"],
                "git" => &[
                    "config",
                    "config.worktree",
                    "commondir",
                    "hooks",
                    "worktrees",
                    "modules",
                ],
                _ => &[],
            };
            if local_targets.iter().any(|lt| lower_seg.contains(lt)) {
                return true;
            }
        }
    }
    false
}

fn is_remote_exec_interpreter(base: &str) -> bool {
    matches!(
        base,
        "sh" | "bash"
            | "zsh"
            | "dash"
            | "ksh"
            | "fish"
            | "ash"
            | "python"
            | "python3"
            | "node"
            | "ruby"
            | "perl"
            | "php"
            | "deno"
            | "bun"
    ) || base.starts_with("python3.")
}

fn strip_shell_command_wrappers(tokens: &[&str], include_xargs: bool) -> usize {
    let mut idx = 0usize;
    while idx < tokens.len() {
        let t = strip_shell_token_prefix(tokens[idx]);
        if t.is_empty() {
            idx += 1;
            continue;
        }
        let base = t.rsplit('/').next().unwrap_or(t).to_ascii_lowercase();
        if matches!(
            base.as_str(),
            "{" | "}" | "then" | "do" | "else" | "elif" | "if" | "while" | "until" | "for"
        ) {
            idx += 1;
            continue;
        }
        let is_wrapper = matches!(
            base.as_str(),
            "sudo" | "env" | "command" | "exec" | "nice" | "nohup" | "time"
        ) || (include_xargs && base == "xargs");
        if is_wrapper || (t.contains('=') && !t.starts_with('-')) {
            idx += 1;
            if matches!(base.as_str(), "sudo" | "env" | "command" | "nice")
                || (include_xargs && base == "xargs")
            {
                while idx < tokens.len() {
                    let fl = tokens[idx];
                    if fl == "--" {
                        idx += 1;
                        break;
                    }
                    if fl.starts_with('-') {
                        let takes_val = matches!(
                            (base.as_str(), fl),
                            (
                                "sudo",
                                "-u" | "-g"
                                    | "-C"
                                    | "-h"
                                    | "-p"
                                    | "-r"
                                    | "-t"
                                    | "-T"
                                    | "--user"
                                    | "--group"
                                    | "--close-from"
                                    | "--host"
                                    | "--prompt"
                                    | "--role"
                                    | "--type"
                                    | "--command-timeout"
                            ) | ("env", "-u" | "-C" | "--unset" | "--chdir")
                                | ("nice", "-n" | "--adjustment")
                                | ("xargs", "-I" | "-n" | "-L" | "-P" | "-d" | "-E" | "-s")
                        );
                        if base == "env" && (fl == "-S" || fl == "--split-string") {
                            idx += 1;
                            break;
                        }
                        idx += if takes_val { 2 } else { 1 };
                        continue;
                    }
                    break;
                }
            }
            continue;
        }
        break;
    }
    idx
}

fn effective_stage_command<'a>(tokens: &'a [&'a str]) -> Option<(String, &'a [&'a str])> {
    let idx = strip_shell_command_wrappers(tokens, true);
    if idx >= tokens.len() {
        return None;
    }
    let t = strip_shell_token_prefix(tokens[idx]).trim_end_matches([')', '}', ';', '`']);
    let base = t.rsplit('/').next().unwrap_or(t).to_ascii_lowercase();
    Some((base, &tokens[idx + 1..]))
}

fn contains_fetcher_command(text: &str) -> bool {
    text.split(|c: char| c.is_whitespace() || matches!(c, ';' | '|' | '&' | '(' | ')' | '`'))
        .any(|tok| {
            let clean = strip_shell_token_prefix(tok);
            let base = clean.rsplit('/').next().unwrap_or(clean);
            base.eq_ignore_ascii_case("curl") || base.eq_ignore_ascii_case("wget")
        })
}

fn matches_heredoc_remote_exec(cmd: &str) -> bool {
    let lines: Vec<&str> = cmd.lines().collect();
    let mut i = 0usize;
    while i < lines.len() {
        let line = lines[i];
        if let Some(pos) = line.find("<<") {
            let after = &line[pos + 2..];
            if !after.starts_with('<') {
                let strip_tabs = after.starts_with('-');
                let delim_raw = after.trim_start_matches('-').trim_start();
                let delim_tok = delim_raw
                    .split(|c: char| c.is_whitespace() || matches!(c, ';' | '|' | '&' | ')' | '>'))
                    .next()
                    .unwrap_or("");
                let delim = delim_tok
                    .trim_matches(['\'', '"'])
                    .trim_start_matches('\\');
                if !delim.is_empty() {
                    let head_toks: Vec<&str> = line[..pos].split_whitespace().collect();
                    let is_exec_head = effective_stage_command(&head_toks).is_some_and(|(b, _)| {
                        is_remote_exec_interpreter(&b) || matches!(b.as_str(), "eval" | "source" | ".")
                    });
                    let mut body = String::new();
                    let mut j = i + 1;
                    while j < lines.len() {
                        let candidate = if strip_tabs {
                            lines[j].trim_start_matches('\t')
                        } else {
                            lines[j]
                        };
                        if candidate.trim_end() == delim {
                            break;
                        }
                        body.push_str(lines[j]);
                        body.push('\n');
                        j += 1;
                    }
                    if is_exec_head
                        && (extract_command_substitutions(&body)
                            .iter()
                            .any(|sub| contains_fetcher_command(sub))
                            || matches_structural_remote_exec_stmts(&body))
                    {
                        return true;
                    }
                    i = j + 1;
                    continue;
                }
            }
        }
        i += 1;
    }
    false
}

fn extract_out_process_substitutions(stmt: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = stmt.as_bytes();
    let mut i = 0usize;
    let mut q = ShellQuoteState::default();
    while i < bytes.len() {
        if let Some(step) = q.consume(bytes, i) {
            i += step;
            continue;
        }
        if bytes[i] == b'>' && bytes.get(i + 1) == Some(&b'(') {
            let mut depth = 1usize;
            let start = i + 2;
            let mut j = start;
            let mut inner_q = ShellQuoteState::default();
            while j < bytes.len() && depth > 0 {
                if let Some(step) = inner_q.consume(bytes, j) {
                    j += step;
                    continue;
                }
                if bytes[j] == b'(' {
                    depth += 1;
                } else if bytes[j] == b')' {
                    depth -= 1;
                    if depth == 0 {
                        let inner = stmt[start..j].trim();
                        if !inner.is_empty() {
                            out.push(inner.to_string());
                        }
                        break;
                    }
                }
                j += 1;
            }
            i = if j < bytes.len() { j + 1 } else { bytes.len() };
            continue;
        }
        i += 1;
    }
    out
}

fn check_remote_exec_single_unit(unit: &str) -> bool {
    let toks: Vec<&str> = unit.split_whitespace().collect();
    let Some((base, rest)) = effective_stage_command(&toks) else {
        return false;
    };
    let has_sub_fetcher = extract_command_substitutions(unit)
        .iter()
        .any(|sub| contains_fetcher_command(sub));
    let has_proc_sub_fetcher = unit
        .split("<(")
        .skip(1)
        .any(|part| contains_fetcher_command(part.split(')').next().unwrap_or(part)));

    if matches!(base.as_str(), "eval" | "source" | ".")
        && (has_sub_fetcher || has_proc_sub_fetcher)
    {
        return true;
    }
    if is_remote_exec_interpreter(&base) {
        if has_proc_sub_fetcher {
            return true;
        }
        if has_sub_fetcher {
            let has_herestring = unit.contains("<<<");
            let has_exec_flag = rest.iter().any(|a| {
                *a == "-c"
                    || *a == "-e"
                    || *a == "--eval"
                    || (a.starts_with('-')
                        && !a.starts_with("--")
                        && a[1..].bytes().any(|b| b == b'c' || b == b'e'))
            });
            if has_herestring || has_exec_flag {
                return true;
            }
        }
    }
    false
}

fn matches_structural_remote_exec_stmts(cmd: &str) -> bool {
    for stmt in split_shell_segments_with_pipes(cmd, false) {
        let pipe_stages = split_unquoted_pipes(stmt);
        if pipe_stages.len() >= 2 {
            let mut saw_fetcher = false;
            for stage in &pipe_stages {
                if saw_fetcher {
                    let inner = stage
                        .trim()
                        .trim_start_matches(['(', '{'])
                        .trim_end_matches([')', '}']);
                    for sub in split_shell_segments(inner) {
                        let sub_toks: Vec<&str> = sub.split_whitespace().collect();
                        if let Some((base, _)) = effective_stage_command(&sub_toks) {
                            if is_remote_exec_interpreter(&base) {
                                return true;
                            }
                        }
                        for env_sub in extract_env_split_string_commands(sub) {
                            let env_toks: Vec<&str> = env_sub.split_whitespace().collect();
                            if let Some((base, _)) = effective_stage_command(&env_toks) {
                                if is_remote_exec_interpreter(&base) {
                                    return true;
                                }
                            }
                        }
                    }
                }
                if contains_fetcher_command(stage) {
                    saw_fetcher = true;
                }
            }
        }

        if contains_fetcher_command(stmt) {
            for out_sub in extract_out_process_substitutions(stmt) {
                for sub in split_shell_segments(&out_sub) {
                    let sub_toks: Vec<&str> = sub.split_whitespace().collect();
                    if let Some((base, _)) = effective_stage_command(&sub_toks) {
                        if is_remote_exec_interpreter(&base) {
                            return true;
                        }
                    }
                }
            }
        }

        if check_remote_exec_single_unit(stmt) {
            return true;
        }
        let unwrapped = stmt
            .trim()
            .trim_start_matches(['(', '{'])
            .trim_end_matches([')', '}'])
            .trim();
        if unwrapped != stmt.trim() {
            for sub in split_shell_segments(unwrapped) {
                if check_remote_exec_single_unit(sub) {
                    return true;
                }
            }
        }
    }
    false
}

fn matches_structural_remote_exec(cmd: &str, _initial_cwd: Option<&str>) -> bool {
    matches_structural_remote_exec_stmts(cmd) || matches_heredoc_remote_exec(cmd)
}

fn evaluate_structural_command_rules(
    variants: &[&str],
    cwd: Option<&str>,
    cfg: &CageConfig,
    in_trusted: bool,
) -> Option<GuardVerdict> {
    type StructuralRuleCheck = (&'static str, GuardDecision, fn(&str, Option<&str>) -> bool);
    let checks: [StructuralRuleCheck; 6] = [
        ("CAGE-001", GuardDecision::Block, matches_structural_dangerous_rm),
        ("CAGE-004", GuardDecision::Block, matches_structural_cred_exfil),
        ("CAGE-005", GuardDecision::Block, matches_structural_cred_read),
        ("CAGE-006", GuardDecision::Block, matches_structural_remote_exec),
        ("CAGE-009", GuardDecision::Block, matches_structural_guard_tamper),
        ("CAGE-008", GuardDecision::Warn, matches_structural_env_access),
    ];
    let mut first_warn: Option<GuardVerdict> = None;
    for (rule_id, default_dec, matcher) in checks {
        let Some(dec) = effective_decision(rule_id, default_dec, &cfg.rule_overrides) else {
            continue;
        };
        if let Some(&hit_cmd) = variants.iter().find(|cand| matcher(cand, cwd)) {
            if dec == GuardDecision::Warn && in_trusted {
                continue;
            }
            let verdict = GuardVerdict {
                decision: dec,
                rule_id: Some(rule_id.to_string()),
                reason: rule_reason(rule_id).to_string(),
                matched_excerpt: Some(redact_secrets_in_text(hit_cmd)),
            };
            if dec == GuardDecision::Block {
                return Some(verdict);
            }
            if first_warn.is_none() {
                first_warn = Some(verdict);
            }
        }
    }
    first_warn
}

pub(super) fn evaluate_command_with_ctx(
    command: &str,
    cwd: Option<&str>,
    cfg: &CageConfig,
    repo_policy: Option<&(PathBuf, crate::policy::RepoPolicySpec, String)>,
) -> GuardVerdict {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return GuardVerdict {
            decision: GuardDecision::Allow,
            rule_id: None,
            reason: "空命令".into(),
            matched_excerpt: None,
        };
    }

    let in_trusted = cwd
        .map(|c| is_path_in_trusted_dirs(c, &cfg.trusted_dirs))
        .unwrap_or(false);
    let mut first_warn: Option<GuardVerdict> = None;

    let path_norm_raw = normalize_command_paths(trimmed);
    let shell_norm = normalize_shell_words(trimmed);
    let path_norm_shell = normalize_command_paths(&shell_norm);
    let mut owned_subs: Vec<String> = Vec::new();
    let mut frontier = extract_command_substitutions(trimmed);
    frontier.extend(extract_env_split_string_commands(trimmed));
    for _ in 0..3 {
        if frontier.is_empty() {
            break;
        }
        let mut next_frontier = Vec::new();
        for sub in frontier {
            if owned_subs.len() >= 16 {
                break;
            }
            if !owned_subs.contains(&sub) {
                next_frontier.extend(extract_command_substitutions(&sub));
                next_frontier.extend(extract_env_split_string_commands(&sub));
                owned_subs.push(sub);
            }
        }
        frontier = next_frontier;
    }
    let mut cmd_variants: Vec<&str> = vec![trimmed];
    for cand in [
        path_norm_raw.as_str(),
        shell_norm.as_str(),
        path_norm_shell.as_str(),
    ] {
        if !cmd_variants.contains(&cand) {
            cmd_variants.push(cand);
        }
    }
    for sub in &owned_subs {
        if !cmd_variants.contains(&sub.as_str()) {
            cmd_variants.push(sub.as_str());
        }
    }

    for (rule, re) in compiled_command_rules() {
        let Some(dec) = effective_decision(rule.id, rule.default_decision, &cfg.rule_overrides) else {
            continue;
        };
        if let Some(m) = cmd_variants.iter().find_map(|cand| re.find(cand)) {
            if dec == GuardDecision::Warn && in_trusted {
                continue;
            }
            let verdict = GuardVerdict {
                decision: dec,
                rule_id: Some(rule.id.to_string()),
                reason: rule.reason.to_string(),
                matched_excerpt: Some(redact_secrets_in_text(m.as_str())),
            };
            if dec == GuardDecision::Block {
                return verdict;
            }
            if first_warn.is_none() {
                first_warn = Some(verdict);
            }
        }
    }

    if let Some(sv) = evaluate_structural_command_rules(&cmd_variants, cwd, cfg, in_trusted) {
        if sv.decision == GuardDecision::Block {
            return sv;
        }
        if first_warn.is_none() {
            first_warn = Some(sv);
        }
    }

    let dlp_cands: &[&str] = if shell_norm == trimmed {
        &[trimmed]
    } else {
        &[trimmed, shell_norm.as_str()]
    };
    for &cand in dlp_cands {
        if let Some(dlp_verdict) = evaluate_secret_dlp_with_cfg(cand, cfg) {
            if dlp_verdict.decision == GuardDecision::Block {
                return dlp_verdict;
            }
            if first_warn.is_none() {
                first_warn = Some(dlp_verdict);
            }
        }
    }

    for cr in &cfg.custom_rules {
        if !cr.enabled {
            continue;
        }
        let dec = if cr.decision == "warn" {
            GuardDecision::Warn
        } else {
            GuardDecision::Block
        };
        if let Ok(re) = Regex::new(&cr.pattern) {
            let matched = dlp_cands.iter().find_map(|&cand| re.find(cand));
            if let Some(m) = matched {
                if dec == GuardDecision::Warn && in_trusted {
                    continue;
                }
                let verdict = GuardVerdict {
                    decision: dec,
                    rule_id: Some(cr.id.clone()),
                    reason: cr.reason.clone(),
                    matched_excerpt: Some(redact_secrets_in_text(m.as_str())),
                };
                if dec == GuardDecision::Block {
                    return verdict;
                }
                if first_warn.is_none() {
                    first_warn = Some(verdict);
                }
            }
        }
    }

    if let Some((_, spec, _)) = repo_policy {
        for pat in &spec.blocked_command_patterns {
            let trimmed_pat = pat.trim();
            if trimmed_pat.is_empty() {
                continue;
            }
            let matched = regex::RegexBuilder::new(trimmed_pat)
                .size_limit(256 * 1024)
                .build()
                .ok()
                .and_then(|re| {
                    cmd_variants
                        .iter()
                        .find_map(|cand| re.find(cand).map(|m| m.as_str().to_string()))
                })
                .or_else(|| {
                    cmd_variants
                        .iter()
                        .any(|cand| cand.contains(trimmed_pat))
                        .then(|| trimmed_pat.to_string())
                });
            if let Some(excerpt) = matched {
                return GuardVerdict {
                    decision: GuardDecision::Block,
                    rule_id: Some("REPO-POLICY-BLOCK".into()),
                    reason: format!("命中仓级策略 .cage.toml 拦截规则：{trimmed_pat}"),
                    matched_excerpt: Some(redact_secrets_in_text(&excerpt)),
                };
            }
        }
    }

    let resolve_shell_dir = |cur: &str, dest: &str| -> String {
        let dt = dest.trim().trim_matches(['"', '\'', ')', '}', ';']);
        if dt.is_empty() {
            return cur.to_string();
        }
        if dt == "~"
            || dt.starts_with("~/")
            || dt == "$HOME"
            || dt.starts_with("$HOME/")
            || dt == "${HOME}"
            || dt.starts_with("${HOME}/")
        {
            if let Some(home) = dirs::home_dir() {
                let tail = dt
                    .strip_prefix("~/")
                    .or_else(|| dt.strip_prefix("$HOME/"))
                    .or_else(|| dt.strip_prefix("${HOME}/"))
                    .unwrap_or("");
                return if tail.is_empty() {
                    home.display().to_string()
                } else {
                    home.join(tail).display().to_string()
                };
            }
        }
        if Path::new(dt).is_absolute() || cur.is_empty() {
            dt.to_string()
        } else {
            PathBuf::from(cur).join(dt).display().to_string()
        }
    };
    let base_dir_str = cwd
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| repo_policy.map(|(root, _, _)| root.display().to_string()))
        .unwrap_or_default();
    for &cand in &cmd_variants {
        let mut cur_dir = base_dir_str.clone();
        for seg in split_shell_segments(cand) {
            let tokens: Vec<&str> = seg.split_whitespace().collect();
            if let Some(dest) = extract_cd_target(&tokens) {
                cur_dir = resolve_shell_dir(&cur_dir, dest);
                continue;
            }
            if !segment_has_file_mutator(seg, &tokens) {
                continue;
            }
            let eff_dir = extract_env_chdir(&tokens)
                .map(|d| resolve_shell_dir(&cur_dir, d))
                .unwrap_or_else(|| cur_dir.clone());
            let eff_dir_opt = (!eff_dir.is_empty()).then_some(eff_dir.as_str());
            for raw_tok in &tokens {
                let clean = raw_tok.trim_matches(['"', '\'', ')', '}', ';']);
                let target = if let Some((_, rhs)) = clean.rsplit_once('>') {
                    let rt = rhs.trim();
                    (!rt.is_empty()).then_some(rt)
                } else if let Some(rhs) = clean
                    .strip_prefix("of=")
                    .or_else(|| clean.strip_prefix("--output="))
                    .or_else(|| clean.strip_prefix("--output-document="))
                {
                    let rt = rhs.trim_matches(['"', '\'']);
                    (!rt.is_empty()).then_some(rt)
                } else if (clean.starts_with("-o") || clean.starts_with("-O")) && clean.len() > 2 {
                    let rt = clean[2..].trim_matches(['"', '\'']);
                    (!rt.is_empty()).then_some(rt)
                } else {
                    (!clean.is_empty() && !clean.starts_with('-')).then_some(clean)
                };
                if let Some(t) = target {
                    if let Some(pv) = super::files::check_target_repo_protected_write(
                        t,
                        eff_dir_opt,
                        cfg,
                        repo_policy,
                    ) {
                        return pv;
                    }
                }
            }
        }
    }

    first_warn.unwrap_or(GuardVerdict {
        decision: GuardDecision::Allow,
        rule_id: None,
        reason: "未命中高危破坏或凭据窃取规则，安全放行。".into(),
        matched_excerpt: None,
    })
}
