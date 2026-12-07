use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::OnceLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DlpMatch {
    pub rule_id: String,
    pub label: String,
    pub start: usize,
    pub end: usize,
    pub masked_preview: String,
}

pub fn mask_secret_preview(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with("-----BEGIN") {
        return "-----BEGIN … PRIVATE KEY-----".to_string(); // cage-allow-secret
    }
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= 12 {
        return "••••".to_string();
    }
    let prefix_len = if chars.len() >= 22 {
        6
    } else if chars.len() >= 16 {
        4
    } else {
        3
    };
    let prefix: String = chars.iter().take(prefix_len).collect();
    let suffix: String = chars[chars.len() - 4..].iter().collect();
    format!("{prefix}••••{suffix}")
}

pub(super) fn is_dotted_identifier(s: &str) -> bool {
    let normalized = s.replace("?.", ".");
    if !normalized.contains('.') {
        return false;
    }
    let mut count = 0usize;
    for seg in normalized.split('.') {
        if seg.is_empty() {
            return false;
        }
        let mut chars = seg.chars();
        let Some(first) = chars.next() else {
            return false;
        };
        if !(first.is_ascii_alphabetic() || first == '_') {
            return false;
        }
        if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return false;
        }
        count += 1;
    }
    count >= 2
}

pub(super) fn is_pure_alpha_identifier(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_alphabetic() || c == '_')
}

pub(super) fn is_high_entropy_alpha_token(s: &str) -> bool {
    if s.len() < 20 || s.contains('_') || !s.chars().all(|c| c.is_ascii_alphabetic()) {
        return false;
    }
    let upper = s.chars().filter(|c| c.is_ascii_uppercase()).count();
    let lower = s.chars().filter(|c| c.is_ascii_lowercase()).count();
    if upper < 6 || lower < 6 {
        return false;
    }
    let mut transitions = 0usize;
    let bytes = s.as_bytes();
    for w in bytes.windows(2) {
        if w[0].is_ascii_uppercase() != w[1].is_ascii_uppercase() {
            transitions += 1;
        }
    }
    if transitions < 6 {
        return false;
    }
    let mut counts = [0usize; 128];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let distinct = counts.iter().filter(|&&c| c > 0).count();
    if distinct < 14 {
        return false;
    }
    let len_f = bytes.len() as f64;
    let entropy: f64 = counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len_f;
            -p * p.log2()
        })
        .sum();
    entropy >= 3.8
}

pub(super) fn alnum_class_transitions(s: &str) -> usize {
    let class_of = |b: u8| -> u8 {
        if b.is_ascii_uppercase() {
            1
        } else if b.is_ascii_lowercase() {
            2
        } else if b.is_ascii_digit() {
            3
        } else {
            0
        }
    };
    s.as_bytes()
        .windows(2)
        .filter(|w| {
            let (a, b) = (class_of(w[0]), class_of(w[1]));
            a != 0 && b != 0 && a != b
        })
        .count()
}

pub(super) fn letter_digit_transitions(s: &str) -> usize {
    s.as_bytes()
        .windows(2)
        .filter(|w| {
            (w[0].is_ascii_alphabetic() && w[1].is_ascii_digit())
                || (w[0].is_ascii_digit() && w[1].is_ascii_alphabetic())
        })
        .count()
}

pub(super) fn has_hyphenated_sk_secret_signal(rest: &str) -> bool {
    let compact: String = rest.chars().filter(|&c| c != '-' && c != '_').collect();
    if is_high_entropy_alpha_token(rest) || is_high_entropy_alpha_token(&compact) {
        return true;
    }
    if rest.split(['-', '_']).any(|seg| {
        if is_high_entropy_alpha_token(seg) {
            return true;
        }
        let has_upper = seg.chars().any(|c| c.is_ascii_uppercase());
        let has_lower = seg.chars().any(|c| c.is_ascii_lowercase());
        let has_digit = seg.chars().any(|c| c.is_ascii_digit());
        let has_alpha = has_upper || has_lower;
        (seg.len() >= 8
            && has_upper
            && has_lower
            && has_digit
            && alnum_class_transitions(seg) >= 3)
            || (seg.len() >= 12
                && has_alpha
                && has_digit
                && (seg.len() >= 20
                    || seg.chars().all(|c| c.is_ascii_hexdigit())
                    || letter_digit_transitions(seg) >= 2))
    }) {
        return true;
    }
    let compact_has_alpha = compact.chars().any(|c| c.is_ascii_alphabetic());
    let compact_has_digit = compact.chars().any(|c| c.is_ascii_digit());
    (compact.len() >= 20
        && compact_has_alpha
        && compact_has_digit
        && compact.chars().all(|c| c.is_ascii_hexdigit()))
        || rest
            .split(['-', '_'])
            .filter(|seg| letter_digit_transitions(seg) >= 2)
            .count()
            >= 2
}

pub(super) fn strip_known_secret_prefix(trimmed: &str) -> (&str, bool) {
    let lower = trimmed.to_ascii_lowercase();
    for prefix in [
        "sk-ant-api03-",
        "sk-ant-admin01-",
        "sk-ant-sid01-",
        "sk-ant-",
        "sk-proj-",
        "sk-svcacct-",
        "sk-or-v1-",
        "github_pat_",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "glpat-",
        "npm_",
        "aiza",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxs-",
        "sk_live_",
        "rk_live_",
        "akia",
        "asia",
    ] {
        if lower.starts_with(prefix) && trimmed.len() > prefix.len() {
            return (&trimmed[prefix.len()..], true);
        }
    }
    if trimmed.starts_with("eyJ") && trimmed.matches('.').count() == 2 {
        return (trimmed, true);
    }
    (trimmed, false)
}

/// Remove placeholder marker substrings (case-insensitively) and check if high-entropy
/// secret material remains — defeating bypasses like `<real_secret>_dummy` or `example_<real_secret>`.
pub(super) fn has_residual_real_secret_material(trimmed: &str, structured: bool) -> bool {
    let (body, detected_structured) = strip_known_secret_prefix(trimmed);
    let is_structured = structured || detected_structured;

    let lower_chars: Vec<char> = body.to_ascii_lowercase().chars().collect();
    let orig_chars: Vec<char> = body.chars().collect();
    let mut masked = vec![false; orig_chars.len()];
    const PLACEHOLDER_TOKENS: &[&str] = &[
        "placeholder",
        "secret_here",
        "replace_me",
        "token_here",
        "change_me",
        "changeme",
        "redacted",
        "key_here",
        "example",
        "insert_",
        "masked",
        "sample",
        "dummy",
        "your_",
        "your-",
        "fake",
        "...",
        "***",
        "•••",
    ];
    for pat in PLACEHOLDER_TOKENS {
        let pchars: Vec<char> = pat.chars().collect();
        if pchars.is_empty() || pchars.len() > lower_chars.len() {
            continue;
        }
        for i in 0..=(lower_chars.len() - pchars.len()) {
            if lower_chars[i..i + pchars.len()] == pchars[..] {
                for m in &mut masked[i..i + pchars.len()] {
                    *m = true;
                }
            }
        }
    }
    let rem: String = orig_chars
        .iter()
        .enumerate()
        .filter(|(i, c)| !masked[*i] && !matches!(c, '-' | '_' | '.' | '*' | '•'))
        .map(|(_, c)| *c)
        .collect();

    if rem.len() < 12 {
        return false;
    }
    let distinct: HashSet<char> = rem.chars().collect();
    let has_upper = rem.chars().any(|c| c.is_ascii_uppercase());
    let has_lower = rem.chars().any(|c| c.is_ascii_lowercase());
    let has_digit = rem.chars().any(|c| c.is_ascii_digit());

    if is_structured {
        if distinct.len() < 6 {
            return false;
        }
        (has_upper && has_lower)
            || ((has_upper || has_lower) && has_digit)
            || (rem.len() >= 16 && distinct.len() >= 10)
    } else {
        rem.len() >= 14
            && distinct.len() >= 8
            && ((has_upper && has_lower && has_digit) || is_high_entropy_alpha_token(&rem))
    }
}

pub(super) fn is_placeholder_or_benign(token: &str, require_complexity: bool) -> bool {
    is_placeholder_or_benign_min(token, require_complexity, 8)
}

fn segment_looks_like_secret(seg: &str) -> bool {
    if seg.is_empty() {
        return false;
    }
    if has_residual_real_secret_material(seg, false) {
        return true;
    }
    if !seg.contains('.') && seg.len() >= 12 {
        let has_upper = seg.chars().any(|c| c.is_ascii_uppercase());
        let has_lower = seg.chars().any(|c| c.is_ascii_lowercase());
        let has_digit = seg.chars().any(|c| c.is_ascii_digit());
        let distinct: HashSet<char> = seg.chars().collect();
        if has_upper && has_lower && has_digit && distinct.len() >= 8 && alnum_class_transitions(seg) >= 6 {
            return true;
        }
    }
    false
}

fn looks_like_unix_path(s: &str) -> bool {
    if !s.starts_with('/') || s.contains('+') || s.contains('=') {
        return false;
    }
    let Some(first) = s.split('/').nth(1) else {
        return false;
    };
    let known_root = matches!(
        first,
        "tmp"
            | "var"
            | "etc"
            | "usr"
            | "opt"
            | "bin"
            | "dev"
            | "home"
            | "Users"
            | "private"
            | "System"
            | "Library"
            | "Applications"
            | "Volumes"
            | "run"
            | "srv"
            | "mnt"
            | "root"
            | "proc"
            | "sys"
            | "sbin"
            | "lib"
            | "lib64"
            | "nix"
            | "snap"
            | "app"
            | "workspace"
            | "data"
            | "config"
            | "secrets"
            | "keys"
            | "certs"
            | "ssl"
            | "tls"
    );
    if !known_root {
        return false;
    }
    !s.split('/').skip(1).any(segment_looks_like_secret)
}

pub(crate) fn is_pure_env_var_ref(s: &str) -> bool {
    let Some(rest) = s.strip_prefix('$') else {
        return false;
    };
    let mut chars = rest.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_pure_template_placeholder(trimmed: &str, is_structured: bool, min_len: usize) -> bool {
    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    let mut matched_span = false;
    let mut leftover = String::with_capacity(trimmed.len());
    while i < bytes.len() {
        if i + 2 <= bytes.len() && &bytes[i..i + 2] == b"${" {
            if let Some(rel_end) = trimmed[i + 2..].find('}') {
                matched_span = true;
                i = i + 2 + rel_end + 1;
                continue;
            }
        } else if i + 2 <= bytes.len() && &bytes[i..i + 2] == b"{{" {
            if let Some(rel_end) = trimmed[i + 2..].find("}}") {
                matched_span = true;
                i = i + 2 + rel_end + 2;
                continue;
            }
        }
        let ch = trimmed[i..].chars().next().unwrap();
        leftover.push(ch);
        i += ch.len_utf8();
    }
    if !matched_span {
        return false;
    }
    let alnum_count = leftover.chars().filter(|c| c.is_ascii_alphanumeric()).count();
    let min_secret_alnum = min_len.min(6);
    if alnum_count < min_secret_alnum {
        return true;
    }
    let has_upper = leftover.chars().any(|c| c.is_ascii_uppercase());
    let has_lower = leftover.chars().any(|c| c.is_ascii_lowercase());
    let has_alpha = has_upper || has_lower;
    let has_digit = leftover.chars().any(|c| c.is_ascii_digit());
    let looks_like_secret_leftover = (has_alpha && has_digit)
        || (has_upper && has_lower && alnum_count >= 8)
        || is_high_entropy_alpha_token(&leftover);
    !looks_like_secret_leftover && !has_residual_real_secret_material(&leftover, is_structured)
}

fn is_benign_url_without_creds(trimmed: &str, lower: &str) -> bool {
    if !lower.contains("://") || trimmed.contains('@') {
        return false;
    }
    if let Some((scheme, rest)) = lower.split_once("://") {
        let known_scheme = matches!(
            scheme,
            "http"
                | "https"
                | "ws"
                | "wss"
                | "ftp"
                | "ftps"
                | "file"
                | "git"
                | "ssh"
                | "postgres"
                | "postgresql"
                | "mysql"
                | "mariadb"
                | "redis"
                | "rediss"
                | "mongodb"
                | "mongodb+srv"
                | "amqp"
                | "amqps"
                | "ldap"
                | "ldaps"
                | "s3"
                | "gs"
                | "az"
                | "tcp"
                | "udp"
                | "unix"
        );
        known_scheme && !rest.is_empty()
    } else {
        false
    }
}

pub(crate) fn is_safe_angle_placeholder(trimmed: &str) -> bool {
    if !(trimmed.starts_with('<') && trimmed.ends_with('>') && trimmed.len() >= 3) {
        return false;
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    let simple_label = inner
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ' '));
    if !simple_label {
        return false;
    }
    let has_upper = inner.chars().any(|c| c.is_ascii_uppercase());
    let has_lower = inner.chars().any(|c| c.is_ascii_lowercase());
    let has_digit = inner.chars().any(|c| c.is_ascii_digit());
    let (_, is_structured) = strip_known_secret_prefix(inner);
    let looks_like_real_secret = (has_upper && has_lower && has_digit)
        || is_high_entropy_alpha_token(inner)
        || has_residual_real_secret_material(inner, is_structured);
    !looks_like_real_secret
}

fn is_placeholder_or_benign_min_with_opts(
    token: &str,
    require_complexity: bool,
    min_len: usize,
    treat_leading_slash_as_path: bool,
) -> bool {
    let trimmed = token.trim();
    if trimmed.len() < min_len {
        return true;
    }
    if trimmed.starts_with("-----BEGIN") {
        return false;
    }

    let lower = trimmed.to_ascii_lowercase();
    if min_len < 8
        && matches!(
            lower.as_str(),
            "pass"
                | "password"
                | "passwd"
                | "postgres"
                | "mysql"
                | "redis"
                | "admin"
                | "root"
                | "user"
                | "test"
                | "secret"
                | "local"
                | "dev"
                | "1234"
                | "12345"
                | "123456"
        )
    {
        return true;
    }
    let (_, is_structured) = strip_known_secret_prefix(trimmed);
    let is_closed_angle_placeholder = is_safe_angle_placeholder(trimmed);
    let is_clean_rel_path = (trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || trimmed.starts_with("~/"))
        && !trimmed.contains(['!', '='])
        && !has_residual_real_secret_material(trimmed, is_structured);
    let is_env_lookup_expr = lower.starts_with("process.env.")
        || lower.starts_with("process.env[")
        || lower.starts_with("os.environ.")
        || lower.starts_with("os.environ[")
        || lower.starts_with("os.getenv(")
        || lower.starts_with("env::var(")
        || lower.starts_with("std::env::var(");
    let is_aws_arn = lower.starts_with("arn:") && !trimmed.contains(' ') && {
        let parts: Vec<&str> = trimmed.split(':').collect();
        parts.len() >= 6
            && matches!(
                parts[1].to_ascii_lowercase().as_str(),
                "aws" | "aws-cn" | "aws-us-gov"
            )
            && !parts[2].is_empty()
            && parts[2]
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && parts[3]
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && (parts[4].is_empty()
                || parts[4] == "aws"
                || (parts[4].len() == 12 && parts[4].bytes().all(|b| b.is_ascii_digit())))
            && {
                let tail = parts[5..].join(":");
                !tail.is_empty()
                    && !has_residual_real_secret_material(&tail, is_structured)
                    && !parts[5..].iter().any(|seg| {
                        let hu = seg.chars().any(|c| c.is_ascii_uppercase());
                        let hl = seg.chars().any(|c| c.is_ascii_lowercase());
                        let hd = seg.chars().any(|c| c.is_ascii_digit());
                        seg.len() >= 16 && hu && hl && hd
                    })
            }
    };
    if (treat_leading_slash_as_path && looks_like_unix_path(trimmed))
        || is_clean_rel_path
        || is_benign_url_without_creds(trimmed, &lower)
        || is_env_lookup_expr
        || is_pure_env_var_ref(trimmed)
        || is_pure_template_placeholder(trimmed, is_structured, min_len)
        || is_closed_angle_placeholder
        || is_aws_arn
    {
        return true;
    }

    let mut has_residual_secret = false;
    for needle in [
        "your_",
        "your-",
        "example",
        "placeholder",
        "replace_me",
        "changeme",
        "change_me",
        "insert_",
        "dummy",
        "sample",
        "redacted",
        "masked",
        "secret_here",
        "token_here",
        "key_here",
        "...",
        "***",
        "•••",
    ] {
        if lower.contains(needle) {
            if has_residual_real_secret_material(trimmed, is_structured) {
                has_residual_secret = true;
                break;
            }
            return true;
        }
    }

    if has_residual_secret {
        return false;
    }

    let distinct: HashSet<char> = trimmed.chars().collect();
    if distinct.len() < min_len.min(5) {
        return true;
    }

    if require_complexity {
        if trimmed.contains('(') || trimmed.contains(')') {
            return true;
        }
        let digits = trimmed.chars().filter(|c| c.is_ascii_digit()).count();
        if is_dotted_identifier(trimmed) && digits < 3 {
            return true;
        }
        if is_pure_alpha_identifier(trimmed) {
            return true;
        }
        let has_upper = trimmed.chars().any(|c| c.is_ascii_uppercase());
        let has_lower = trimmed.chars().any(|c| c.is_ascii_lowercase());
        if !(has_upper && has_lower) && digits < 3 {
            return true;
        }
    }

    false
}

fn is_placeholder_or_benign_min(token: &str, require_complexity: bool, min_len: usize) -> bool {
    is_placeholder_or_benign_min_with_opts(token, require_complexity, min_len, true)
}

const DLP_PATTERNS: [&str; 17] = [
    r"sk-ant-(?:api\d{2}-|admin\d{2}-|sid\d{2}-)?[A-Za-z0-9_-]{16,}",
    r"sk-(?:(?:proj|svcacct)-[A-Za-z0-9_-]{20,}|or-v\d+-[0-9a-fA-F]{24,})",
    r"sk-[A-Za-z0-9_-]{20,}",
    r"(?:(?:ghp|gho|ghu|ghs)_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{22,})\b",
    r"glpat-[A-Za-z0-9_-]{20,}",
    r"npm_[A-Za-z0-9_]{30,}\b",
    r"(?:AKIA|ASIA)[0-9A-Z]{16}",
    r"AIza[0-9A-Za-z_-]{35}",
    r"xox[bpas]-[0-9A-Za-z-]{10,}",
    r"(?:sk|rk)_live_[0-9A-Za-z_]{16,}\b",
    r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----", // cage-allow-secret
    r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----(?:(?:\\r\\n|\\n|\\r|\r?\n|\s)+(?:Proc-Type:\s*[^\r\n]+|DEK-Info:\s*[^\r\n]+|[A-Za-z0-9+/=]{16,}))*", // cage-allow-secret
    r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
    r#"(?i)\bAuthorization\b(?:\\?["'])?\s*[:=]\s*(?:\\?["'])?\s*(?:Bearer|Basic)\s+([A-Za-z0-9._~+/=:-]{16,})(?:\\?["'])?"#,
    r#"(?i)\b(?:https?|postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps)://[^:\s/@"']*:([^@/\s"'?#]{4,})@"#,
    r#"(?i)\b(?:PGPASSWORD|MYSQL_PWD|DB_PASSWORD)\s*[:=]\s*(?:\\?["'])?([^\s"';,)\]&()\[\\]{6,})(?:\\?["'])?"#,
    r#"(?i)(?:^|[^A-Za-z0-9])(?:api[_-]?keys?|access[_-]?tokens?|auth[_-]?tokens?|secret[_-]?access[_-]?keys?|secret[_-]?keys?|client[_-]?secrets?|private[_-]?keys?|bearer[_-]?tokens?|github[_-]?tokens?|gitlab[_-]?tokens?|npm[_-]?tokens?|refresh[_-]?tokens?|session[_-]?tokens?|\btokens?)\b(?:\\?["'])?\s*[:=]\s*((?:\\?["'])?)(?:\s*(?:Bearer|Basic)\s+)?([^\s"';,)\]&()\[\\]{16,})((?:\\?["'])?)"#,
];

fn dlp_exact_prefilter() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"sk-|ghp_|gho_|ghu_|ghs_|github_pat_|glpat-|npm_|AKIA|ASIA|AIza|xoxb-|xoxp-|xoxa-|xoxs-|sk_live_|rk_live_|PRIVATE KEY|eyJ|://",
        )
        .unwrap()
    })
}

fn dlp_ci_prefilter() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)authorization|pgpassword|mysql_pwd|db_password|(?:key|token|secret)s?\b(?:\\?["'])?\s*[:=]"#)
            .unwrap()
    })
}

fn dlp_assign_anchor() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)(?:key|token|secret)s?\b(?:\\?["'])?\s*[:=]"#).unwrap())
}

fn dlp_regex(idx: usize) -> &'static Regex {
    static REGEXES: [OnceLock<Regex>; 17] = [const { OnceLock::new() }; 17];
    REGEXES[idx].get_or_init(|| Regex::new(DLP_PATTERNS[idx]).unwrap())
}

fn preceded_by_non_alnum(text: &str, start: usize) -> bool {
    start == 0 || !text.as_bytes()[start - 1].is_ascii_alphanumeric()
}

fn followed_by_non_token_byte(text: &str, end: usize, include_dash_underscore: bool) -> bool {
    match text.as_bytes().get(end) {
        None => true,
        Some(&b) => {
            !b.is_ascii_alphanumeric() && (!include_dash_underscore || (b != b'_' && b != b'-'))
        }
    }
}

fn assign_window_end(text: &str, sep_end: usize) -> usize {
    const MAX_ESCAPED_QUOTE_BYTES: usize = 2;
    const CALL_LOOKAHEAD_BYTES: usize = 1;
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = sep_end;
    while i < len && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let mut in_quote = false;
    if i < len && bytes[i] == b'\\' {
        i += 1;
    }
    if i < len && (bytes[i] == b'"' || bytes[i] == b'\'') {
        in_quote = true;
        i += 1;
    }
    while i < len && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if i + 6 <= len && bytes[i..i + 6].eq_ignore_ascii_case(b"bearer") {
        i += 6;
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
    } else if i + 5 <= len && bytes[i..i + 5].eq_ignore_ascii_case(b"basic") {
        i += 5;
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
    }
    let mut brace_depth = 0usize;
    while i < len {
        let b = bytes[i];
        if !in_quote {
            if b == b'{' {
                brace_depth += 1;
                i += 1;
                continue;
            }
            if b == b'}' {
                if brace_depth > 0 {
                    brace_depth -= 1;
                    i += 1;
                    continue;
                }
                break;
            }
        }
        if b.is_ascii_whitespace()
            || matches!(
                b,
                b'"' | b'\'' | b';' | b',' | b')' | b']' | b'&' | b'(' | b'[' | b'\\'
            )
        {
            break;
        }
        i += 1;
    }
    let mut end = (i + MAX_ESCAPED_QUOTE_BYTES + CALL_LOOKAHEAD_BYTES).min(len);
    while end < len && !text.is_char_boundary(end) {
        end += 1;
    }
    end
}

pub(crate) fn has_potential_secret_dlp_hit(text: &str) -> bool {
    !text.trim().is_empty()
        && (dlp_exact_prefilter().is_match(text) || dlp_ci_prefilter().is_match(text))
}

pub fn scan_secret_dlp_hits(text: &str) -> Vec<DlpMatch> {
    if text.trim().is_empty() {
        return Vec::new();
    }

    let has_exact = dlp_exact_prefilter().is_match(text);
    let has_ci = dlp_ci_prefilter().is_match(text);
    if !has_exact && !has_ci {
        return Vec::new();
    }

    let mut raw_hits: Vec<DlpMatch> = Vec::new();
    let mut push_hit = |rule_id: &'static str, label: &'static str, start: usize, end: usize, tok: &str| {
        let masked_preview = if label == "PEM Private Key" {
            "[REDACTED:PEM_PRIVATE_KEY]".to_string()
        } else {
            mask_secret_preview(tok)
        };
        raw_hits.push(DlpMatch {
            rule_id: rule_id.to_string(),
            label: label.to_string(),
            start,
            end,
            masked_preview,
        });
    };

    if has_exact {
        if text.contains("sk-") {
            for m in dlp_regex(0).find_iter(text) {
                if preceded_by_non_alnum(text, m.start())
                    && followed_by_non_token_byte(text, m.end(), true)
                    && !is_placeholder_or_benign(m.as_str(), false)
                {
                    push_hit("CAGE-010", "Anthropic API Key", m.start(), m.end(), m.as_str());
                }
            }
            for m in dlp_regex(1).find_iter(text) {
                if preceded_by_non_alnum(text, m.start())
                    && followed_by_non_token_byte(text, m.end(), true)
                    && !is_placeholder_or_benign(m.as_str(), false)
                {
                    push_hit("CAGE-010", "OpenAI API Key", m.start(), m.end(), m.as_str());
                }
            }
            let re_openai_explicit = dlp_regex(1);
            for m in dlp_regex(2).find_iter(text) {
                if !preceded_by_non_alnum(text, m.start())
                    || !followed_by_non_token_byte(text, m.end(), true)
                {
                    continue;
                }
                let s = m.as_str();
                if s.starts_with("sk-ant-")
                    || s.starts_with("sk-proj-")
                    || s.starts_with("sk-svcacct-")
                    || re_openai_explicit.is_match(s)
                {
                    continue;
                }
                let hyphen_prefixed = m.start() > 0 && text.as_bytes()[m.start() - 1] == b'-';
                let rest = s.strip_prefix("sk-").unwrap_or(s);
                if hyphen_prefixed && rest.contains('-') && !has_hyphenated_sk_secret_signal(rest) {
                    continue;
                }
                let require_cx = rest.contains('-');
                if !is_placeholder_or_benign(s, require_cx) {
                    push_hit("CAGE-010", "OpenAI API Key", m.start(), m.end(), s);
                }
            }
        }
        for m in dlp_regex(3).find_iter(text) {
            if preceded_by_non_alnum(text, m.start()) && !is_placeholder_or_benign(m.as_str(), false) {
                push_hit("CAGE-010", "GitHub Token", m.start(), m.end(), m.as_str());
            }
        }
        if text.contains("glpat-") {
            for m in dlp_regex(4).find_iter(text) {
                if preceded_by_non_alnum(text, m.start())
                    && followed_by_non_token_byte(text, m.end(), true)
                    && !is_placeholder_or_benign(m.as_str(), false)
                {
                    push_hit("CAGE-010", "GitLab Token", m.start(), m.end(), m.as_str());
                }
            }
        }
        if text.contains("npm_") {
            for m in dlp_regex(5).find_iter(text) {
                if preceded_by_non_alnum(text, m.start())
                    && !is_placeholder_or_benign(m.as_str(), false)
                {
                    push_hit("CAGE-010", "npm Access Token", m.start(), m.end(), m.as_str());
                }
            }
        }
        for m in dlp_regex(6).find_iter(text) {
            if !preceded_by_non_alnum(text, m.start())
                || !followed_by_non_token_byte(text, m.end(), false)
            {
                continue;
            }
            let s = m.as_str();
            if s == "AKIAIOSFODNN7EXAMPLE" || s == "AKIAI44QH8DHBEXAMPLE" {
                continue;
            }
            if !is_placeholder_or_benign(s, false) {
                push_hit("CAGE-010", "AWS Access Key", m.start(), m.end(), s);
            }
        }
        if text.contains("AIza") {
            for m in dlp_regex(7).find_iter(text) {
                if preceded_by_non_alnum(text, m.start())
                    && followed_by_non_token_byte(text, m.end(), true)
                    && !is_placeholder_or_benign(m.as_str(), false)
                {
                    push_hit("CAGE-010", "Google API Key", m.start(), m.end(), m.as_str());
                }
            }
        }
        if text.contains("xox") {
            for m in dlp_regex(8).find_iter(text) {
                if preceded_by_non_alnum(text, m.start())
                    && followed_by_non_token_byte(text, m.end(), true)
                    && !is_placeholder_or_benign(m.as_str(), false)
                {
                    push_hit("CAGE-010", "Slack Token", m.start(), m.end(), m.as_str());
                }
            }
        }
        if text.contains("_live_") {
            for m in dlp_regex(9).find_iter(text) {
                if preceded_by_non_alnum(text, m.start())
                    && !is_placeholder_or_benign(m.as_str(), false)
                {
                    push_hit("CAGE-010", "Stripe Live Key", m.start(), m.end(), m.as_str());
                }
            }
        }
        if text.contains("PRIVATE KEY") {
            for m in dlp_regex(10).find_iter(text) {
                push_hit("CAGE-011", "PEM Private Key", m.start(), m.end(), m.as_str());
            }
            for m in dlp_regex(11).find_iter(text) {
                push_hit("CAGE-011", "PEM Private Key", m.start(), m.end(), m.as_str());
            }
        }
        if text.contains("eyJ") {
            for m in dlp_regex(12).find_iter(text) {
                if preceded_by_non_alnum(text, m.start())
                    && followed_by_non_token_byte(text, m.end(), true)
                    && !is_placeholder_or_benign(m.as_str(), false)
                {
                    push_hit("CAGE-011", "JWT Token", m.start(), m.end(), m.as_str());
                }
            }
        }
        if text.contains("://") && text.contains('@') {
            for caps in dlp_regex(14).captures_iter(text) {
                if let Some(m) = caps.get(1) {
                    let pwd = m.as_str();
                    if !is_placeholder_or_benign_min(pwd, false, 4) {
                        push_hit("CAGE-012", "Database URI Credentials", m.start(), m.end(), pwd);
                    }
                }
            }
        }
    }

    if has_ci {
        for caps in dlp_regex(15).captures_iter(text) {
            if let Some(m) = caps.get(1) {
                let pwd = m.as_str();
                if !is_placeholder_or_benign_min(pwd, false, 6) {
                    push_hit("CAGE-012", "Database Password", m.start(), m.end(), pwd);
                }
            }
        }
        for caps in dlp_regex(13).captures_iter(text) {
            if let Some(m) = caps.get(1) {
                let tok = m.as_str();
                let flagged = !is_placeholder_or_benign_min_with_opts(tok, true, 8, false)
                    || (!is_placeholder_or_benign_min_with_opts(tok, false, 8, false)
                        && is_high_entropy_alpha_token(tok));
                if flagged {
                    push_hit("CAGE-012", "Bearer Token", m.start(), m.end(), tok);
                }
            }
        }
        let re_assign = dlp_regex(16);
        let mut last_hit_end = 0usize;
        for anchor in dlp_assign_anchor().find_iter(text) {
            if anchor.start() < last_hit_end {
                continue;
            }
            let mut win_start = anchor.start().saturating_sub(20);
            while win_start > 0 && !text.is_char_boundary(win_start) {
                win_start -= 1;
            }
            let win_end = assign_window_end(text, anchor.end());
            let slice = &text[win_start..win_end];
            if let Some(caps) = re_assign.captures(slice) {
                if let Some(m) = caps.get(2) {
                    let abs_start = win_start + m.start();
                    let abs_end = win_start + m.end();
                    if abs_end <= last_hit_end {
                        continue;
                    }
                    let open_q = caps.get(1).map(|q| q.as_str()).unwrap_or("");
                    let close_q = caps.get(3).map(|q| q.as_str()).unwrap_or("");
                    let mut clean = m.as_str();
                    let mut abs_end = abs_end;
                    let is_quoted = !open_q.is_empty() && open_q == close_q;
                    if !is_quoted {
                        let opens = clean.bytes().filter(|&b| b == b'{').count();
                        let mut closes = clean.bytes().filter(|&b| b == b'}').count();
                        while closes > opens && clean.ends_with('}') {
                            clean = &clean[..clean.len() - 1];
                            abs_end -= 1;
                            closes -= 1;
                        }
                        if clean.len() < 16 {
                            continue;
                        }
                        let after = &text[abs_end..];
                        if after.starts_with('(') || after.starts_with('[') {
                            continue;
                        }
                    }
                    let flagged = !is_placeholder_or_benign(clean, true)
                        || (is_quoted
                            && !is_placeholder_or_benign(clean, false)
                            && is_high_entropy_alpha_token(clean));
                    if flagged {
                        push_hit("CAGE-012", "Inline Secret Assignment", abs_start, abs_end, clean);
                        last_hit_end = abs_end;
                    }
                }
            }
        }
    }

    let prio = |id: &str| match id {
        "CAGE-010" => 0u8,
        "CAGE-011" => 1u8,
        _ => 2u8,
    };
    raw_hits.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then(prio(&a.rule_id).cmp(&prio(&b.rule_id)))
            .then(b.end.cmp(&a.end))
    });

    let mut out: Vec<DlpMatch> = Vec::new();
    for mut hit in raw_hits {
        let mut suppressed = false;
        while let Some(prev) = out.last_mut() {
            if hit.start < prev.end {
                // Never allow a narrower inner match (e.g. accidental base64 substring inside
                // a PEM Private Key or JWT) to shrink an enclosing match. When a generic CAGE-012
                // assignment encloses a specific CAGE-010/011 token (e.g. `api_key="pfx_ghp_..."`),
                // upgrade attribution to the higher-priority rule while keeping the full span.
                if prev.start <= hit.start && prev.end >= hit.end {
                    if prio(&hit.rule_id) < prio(&prev.rule_id)
                        && (prev.rule_id == "CAGE-012"
                            || (prev.start == hit.start && prev.end == hit.end))
                    {
                        prev.rule_id = hit.rule_id.clone();
                        prev.label = hit.label.clone();
                    }
                    suppressed = true;
                    break;
                }
                if prio(&hit.rule_id) < prio(&prev.rule_id) {
                    let prev_start = prev.start;
                    let prev_end = prev.end;
                    out.pop();
                    let new_start = hit.start.min(prev_start);
                    let new_end = hit.end.max(prev_end);
                    if new_start != hit.start || new_end != hit.end {
                        hit.start = new_start;
                        hit.end = new_end;
                        if hit.label != "PEM Private Key" {
                            hit.masked_preview = mask_secret_preview(&text[hit.start..hit.end]);
                        }
                    }
                    continue;
                }
                if hit.end > prev.end {
                    prev.end = hit.end;
                    if prev.label != "PEM Private Key" {
                        prev.masked_preview = mask_secret_preview(&text[prev.start..prev.end]);
                    }
                }
                suppressed = true;
            }
            break;
        }
        if !suppressed {
            out.push(hit);
        }
    }
    out
}

pub fn redact_secrets_in_text(text: &str) -> String {
    let hits = scan_secret_dlp_hits(text);
    if hits.is_empty() {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for h in hits {
        if h.start > cursor && h.start <= text.len() {
            out.push_str(&text[cursor..h.start]);
        }
        if h.start >= cursor && h.end <= text.len() {
            out.push_str(&h.masked_preview);
            cursor = h.end;
        }
    }
    if cursor < text.len() {
        out.push_str(&text[cursor..]);
    }
    out
}

pub fn redact_secrets_preserving_lines(text: &str) -> String {
    let hits = scan_secret_dlp_hits(text);
    if hits.is_empty() {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for h in hits {
        if h.start < cursor || h.end > text.len() || h.start >= h.end {
            continue;
        }
        out.push_str(&text[cursor..h.start]);
        let nl_count = text[h.start..h.end].bytes().filter(|&b| b == b'\n').count();
        out.push_str("[REDACTED]");
        for _ in 0..nl_count {
            out.push('\n');
        }
        cursor = h.end;
    }
    out.push_str(&text[cursor..]);
    out
}
