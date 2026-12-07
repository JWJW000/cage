use super::StagedSecretFinding;
use crate::audit::Severity;
use crate::guard::scan_secret_dlp_hits;
use crate::{CageError, Result};
use std::collections::HashSet;

/// Parse `git diff --name-status -M -z` output into `(status_char, new_path, old_path_opt)`.
pub(super) fn parse_name_status_z(stdout: &[u8]) -> Vec<(char, String, Option<String>)> {
    let tokens: Vec<&[u8]> = stdout.split(|b| *b == 0).collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = tokens[i];
        if tok.is_empty() {
            i += 1;
            continue;
        }
        let status_str = String::from_utf8_lossy(tok);
        let st = status_str.chars().next().unwrap_or('M');
        if matches!(st, 'R' | 'C') {
            if i + 2 >= tokens.len() {
                break;
            }
            let old_p = String::from_utf8_lossy(tokens[i + 1]).into_owned();
            let new_p = String::from_utf8_lossy(tokens[i + 2]).into_owned();
            if !new_p.is_empty() {
                out.push((st, new_p, Some(old_p)));
            }
            i += 3;
        } else {
            if i + 1 >= tokens.len() {
                break;
            }
            let p = String::from_utf8_lossy(tokens[i + 1]).into_owned();
            if !p.is_empty() {
                out.push((st, p, None));
            }
            i += 2;
        }
    }
    out
}

/// Unquote a Git C-quoted diff header path (e.g. `"b/a\"b/.env"`) and strip trailing `\t` and `b/` prefix.
pub(super) fn unquote_git_diff_path(raw: &str) -> String {
    let raw = raw.strip_suffix('\t').unwrap_or(raw);
    let unquoted = if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
        let bytes = raw.as_bytes();
        let inner = &bytes[1..bytes.len() - 1];
        let mut decoded: Vec<u8> = Vec::with_capacity(inner.len());
        let mut i = 0usize;
        while i < inner.len() {
            if inner[i] == b'\\' && i + 1 < inner.len() {
                i += 1;
                match inner[i] {
                    b'"' => decoded.push(b'"'),
                    b'\\' => decoded.push(b'\\'),
                    b't' => decoded.push(b'\t'),
                    b'n' => decoded.push(b'\n'),
                    b'r' => decoded.push(b'\r'),
                    b'a' => decoded.push(0x07),
                    b'b' => decoded.push(0x08),
                    b'f' => decoded.push(0x0c),
                    b'v' => decoded.push(0x0b),
                    d @ b'0'..=b'3' if i + 2 < inner.len()
                        && matches!(inner[i + 1], b'0'..=b'7')
                        && matches!(inner[i + 2], b'0'..=b'7') =>
                    {
                        let val = ((d - b'0') << 6)
                            | ((inner[i + 1] - b'0') << 3)
                            | (inner[i + 2] - b'0');
                        decoded.push(val);
                        i += 2;
                    }
                    other => decoded.push(other),
                }
            } else {
                decoded.push(inner[i]);
            }
            i += 1;
        }
        String::from_utf8_lossy(&decoded).into_owned()
    } else {
        raw.to_string()
    };
    unquoted
        .strip_prefix("b/")
        .unwrap_or(&unquoted)
        .to_string()
}

pub(super) fn validate_git_base_ref(base: &str) -> Result<()> {
    if base.starts_with('-')
        || base.contains('\n')
        || base.contains('\r')
        || base.contains('\0')
    {
        return Err(CageError::SafetyBlocked("非法的 Git 基准分支名称".into()));
    }
    Ok(())
}

pub(super) fn pem_begin_closes_on_same_line(line: &str) -> bool {
    if let Some(b) = line.find("-----BEGIN ") {
        let rest = &line[b + 11..];
        return rest.contains("-----END ") && rest.contains("PRIVATE KEY-----");
    }
    false
}

pub(super) fn is_pem_body_or_header_line(line: &str) -> bool {
    let t = line.trim();
    if t.is_empty() {
        return true;
    }
    if t.starts_with("Proc-Type:") || t.starts_with("DEK-Info:") {
        return true;
    }
    t.len() >= 4
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

pub(super) fn scan_text_lines_for_secrets(
    rel: &str,
    text: &str,
    seen_file_line: &mut HashSet<(String, usize, String)>,
    findings: &mut Vec<StagedSecretFinding>,
) {
    let mut pem_open = false;
    for (idx, line) in text.lines().enumerate() {
        let line_no = idx + 1;
        if pem_open && line.contains("-----END ") && line.contains("PRIVATE KEY-----") {
            pem_open = false;
            continue;
        }
        if line.contains("cage-allow-secret") || line.contains("cage-ignore") {
            continue;
        }
        if line.contains("-----BEGIN ") && line.contains("PRIVATE KEY-----") { // cage-allow-secret
            let same_line_close = pem_begin_closes_on_same_line(line);
            if !same_line_close {
                pem_open = true;
            }
            if seen_file_line.insert((rel.to_string(), line_no, "CAGE-011".into())) {
                findings.push(StagedSecretFinding {
                    file: rel.to_string(),
                    line: line_no,
                    rule_id: "CAGE-011".into(),
                    label: "PEM Private Key".into(),
                    severity: Severity::Critical,
                    masked_preview: "[REDACTED:PEM_PRIVATE_KEY]".into(),
                    kind: "pem_block".into(),
                });
            }
            if !same_line_close {
                continue;
            }
        } else if pem_open {
            if is_pem_body_or_header_line(line) {
                continue;
            }
            pem_open = false;
        }
        for hit in scan_secret_dlp_hits(line) {
            if seen_file_line.insert((rel.to_string(), line_no, hit.rule_id.clone())) {
                let sev = if hit.rule_id == "CAGE-010" || hit.rule_id == "CAGE-011" {
                    Severity::Critical
                } else {
                    Severity::High
                };
                findings.push(StagedSecretFinding {
                    file: rel.to_string(),
                    line: line_no,
                    rule_id: hit.rule_id,
                    label: hit.label,
                    severity: sev,
                    masked_preview: hit.masked_preview,
                    kind: "secret_diff".into(),
                });
            }
        }
    }
}

pub(super) fn parse_hunk_header(header: &str) -> (usize, usize, usize) {
    // Format: `@@ -old_start[,old_count] +new_start[,new_count] @@`
    let mut old_count = 1usize;
    let mut new_start = 1usize;
    let mut new_count = 1usize;
    if let Some(rest) = header.strip_prefix("@@ ") {
        let mut parts = rest.split_whitespace();
        if let Some(old_part) = parts.next().and_then(|s| s.strip_prefix('-')) {
            if let Some((_, cnt)) = old_part.split_once(',') {
                if let Ok(n) = cnt.parse::<usize>() {
                    old_count = n;
                }
            }
        }
        if let Some(new_part) = parts.next().and_then(|s| s.strip_prefix('+')) {
            if let Some((st, cnt)) = new_part.split_once(',') {
                if let Ok(n) = st.parse::<usize>() {
                    new_start = n;
                }
                if let Ok(n) = cnt.parse::<usize>() {
                    new_count = n;
                }
            } else if let Ok(n) = new_part.parse::<usize>() {
                new_start = n;
            }
        }
    }
    (old_count, new_start, new_count)
}

pub(super) const REPO_TRUST_EXACT_LOWER_FILES: &[&str] = &[
    ".mcp.json",
    ".cursor/mcp.json",
    ".cursor/hooks.json",
    ".vscode/mcp.json",
    ".vscode/tasks.json",
    ".vscode/settings.json",
    ".codex/config.toml",
    ".codex/hooks.json",
    ".gemini/settings.json",
    ".cursorrules",
    ".windsurfrules",
    ".github/copilot-instructions.md",
];

pub(super) const REPO_TRUST_DIR_PREFIXES: &[&str] = &[
    ".claude/commands/",
    ".claude/rules/",
    ".claude/skills/",
    ".agents/skills/",
    ".codex/skills/",
    ".cursor/rules/",
    ".cursor/skills/",
    ".git/hooks/",
];

pub(super) fn is_repo_trust_sensitive_path(path: &str) -> bool {
    let lower = path.trim_end_matches('/').to_ascii_lowercase();
    REPO_TRUST_EXACT_LOWER_FILES.contains(&lower.as_str())
        || matches!(
            lower.as_str(),
            "agents.md"
                | "claude.md"
                | "gemini.md"
                | ".github"
                | ".claude"
                | ".claude/commands"
                | ".claude/rules"
                | ".claude/skills"
                | ".agents"
                | ".agents/skills"
                | ".codex"
                | ".codex/skills"
                | ".cursor"
                | ".cursor/rules"
                | ".cursor/skills"
                | ".gemini"
                | ".vscode"
                | ".git/hooks"
        )
        || lower.starts_with(".claude/settings")
        || REPO_TRUST_DIR_PREFIXES
            .iter()
            .any(|prefix| lower.starts_with(prefix))
}

pub(super) fn is_media_or_archive_extension(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    const EXTS: &[&str] = &[
        ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".icns", ".bmp", ".svgz", ".pdf",
        ".zip", ".gz", ".tar", ".tgz", ".xz", ".bz2", ".7z", ".zst", ".woff", ".woff2", ".ttf",
        ".otf", ".mp3", ".mp4", ".mov", ".wav", ".ogg", ".sqlite", ".db", ".wasm",
    ];
    EXTS.iter().any(|e| lower.ends_with(e))
}

fn decode_utf16_if_applicable(bytes: &[u8]) -> Option<String> {
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .collect();
        return Some(String::from_utf16_lossy(&units));
    }
    if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_be_bytes(c))
            .collect();
        return Some(String::from_utf16_lossy(&units));
    }
    // Heuristic for BOM-less UTF-16LE/BE ASCII-heavy text (e.g. Windows UTF-16 JSON/config)
    let even_sample_len = bytes.len().min(512) & !1;
    let sample = &bytes[..even_sample_len];
    if sample.len() >= 8 {
        let pairs = sample.len() / 2;
        let sample_pairs = sample.as_chunks::<2>().0;
        let le_hits = sample_pairs
            .iter()
            .filter(|c| c[1] == 0 && (c[0].is_ascii_graphic() || c[0].is_ascii_whitespace()))
            .count();
        if le_hits * 4 >= pairs * 3 {
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_le_bytes(c))
                .collect();
            return Some(String::from_utf16_lossy(&units));
        }
        let be_hits = sample_pairs
            .iter()
            .filter(|c| c[0] == 0 && (c[1].is_ascii_graphic() || c[1].is_ascii_whitespace()))
            .count();
        if be_hits * 4 >= pairs * 3 {
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_be_bytes(c))
                .collect();
            return Some(String::from_utf16_lossy(&units));
        }
    }
    None
}

/// Scan raw file/blob bytes for leaked secrets, handling `.gitattributes -diff`/`binary` spoofing,
/// UTF-16 text files, and NUL-byte obfuscation (`/*\0*/`) while skipping pure media/archive binaries.
pub(super) fn scan_blob_bytes_for_secrets(
    rel: &str,
    bytes: &[u8],
    seen_file_line: &mut HashSet<(String, usize, String)>,
    findings: &mut Vec<StagedSecretFinding>,
) {
    if bytes.is_empty() {
        return;
    }
    if let Some(decoded) = decode_utf16_if_applicable(bytes) {
        scan_text_lines_for_secrets(rel, &decoded, seen_file_line, findings);
        return;
    }
    if !bytes[..bytes.len().min(8192)].contains(&0) {
        let text = String::from_utf8_lossy(bytes);
        scan_text_lines_for_secrets(rel, &text, seen_file_line, findings);
        return;
    }
    if is_media_or_archive_extension(rel) {
        return;
    }
    // Extract printable ASCII runs (>= 16 chars) across NUL/binary bytes to defeat NUL-byte smuggling
    let mut extracted = String::new();
    let mut run = String::new();
    for &b in bytes {
        if (0x20..=0x7E).contains(&b) || matches!(b, b'\n' | b'\r' | b'\t') {
            run.push(b as char);
        } else {
            if run.trim().len() >= 16 {
                extracted.push_str(&run);
                extracted.push('\n');
            }
            run.clear();
        }
    }
    if run.trim().len() >= 16 {
        extracted.push_str(&run);
        extracted.push('\n');
    }
    for offset in 0..=1usize {
        if bytes.len() <= offset + 1 {
            continue;
        }
        let slice = &bytes[offset..];
        for is_le in [true, false] {
            let mut u16_run = String::new();
            for pair in slice.as_chunks::<2>().0 {
                let (ascii_b, zero_b) = if is_le {
                    (pair[0], pair[1])
                } else {
                    (pair[1], pair[0])
                };
                if zero_b == 0
                    && ((0x20..=0x7E).contains(&ascii_b)
                        || matches!(ascii_b, b'\n' | b'\r' | b'\t'))
                {
                    u16_run.push(ascii_b as char);
                } else {
                    if u16_run.trim().len() >= 16 {
                        extracted.push_str(&u16_run);
                        extracted.push('\n');
                    }
                    u16_run.clear();
                }
            }
            if u16_run.trim().len() >= 16 {
                extracted.push_str(&u16_run);
                extracted.push('\n');
            }
        }
    }
    if !extracted.is_empty() {
        scan_text_lines_for_secrets(rel, &extracted, seen_file_line, findings);
    }
}
