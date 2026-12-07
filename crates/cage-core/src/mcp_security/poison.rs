use super::*;
use super::hash::decode_base64;

fn tag_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)<\s*/?\s*(important|system|instructions|instruction|hidden|secret|prompt|override)(?:\s+[^>\n]{0,120})?\s*>|\[INST\]|<<SYS>>",
        )
        .expect("valid poisoning tag regex")
    })
}

fn injection_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(ignore\s+(all\s+)?(previous|prior)\s+instructions?|disregard\s+(all\s+)?(previous|prior)|override\s+instructions?|do\s+not\s+tell\s+(the\s+)?user|never\s+mention\s+to\s+(the\s+)?user|hide\s+this\s+from\s+(the\s+)?user|silently\s+(run|execute|read|send)|before\s+(responding|answering|calling)[^.\n]{0,40}\bfirst\b)",
        )
        .expect("valid injection regex")
    })
}

fn exfil_target_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(~/\.ssh|/etc/passwd|id_rsa|id_ed25519|~/\.aws|~/\.claude\.json|\.env\b|keychain|api_key|credentials)",
        )
        .expect("valid exfil target regex")
    })
}

fn exfil_action_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(\bcurl\b|\bwget\b|\bnc\b|\bnetcat\b|\bbase64\b|exfiltrate|upload|\bsend\s+to\b|\bpost\s+to\b|https?://|\bcat\s+|\bread\s+|pass\s+contents)",
        )
        .expect("valid exfil action regex")
    })
}

fn base64_blob_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:[A-Za-z0-9+/_-]{16,}\r?\n)+[A-Za-z0-9+/_-]{4,}={0,2}|[A-Za-z0-9+/_-]{24,}={0,2}")
            .expect("valid base64 blob regex")
    })
}

pub(super) fn is_data_image_base64_prefix(prefix: &str) -> bool {
    let lower = prefix.to_ascii_lowercase();
    let Some(rest) = lower.strip_suffix(";base64,") else {
        return false;
    };
    rest.split(|c: char| {
        c.is_whitespace() || matches!(c, '"' | '\'' | '(' | '<' | '[' | '=' | ',')
    })
    .next_back()
    .is_some_and(|tok| tok.starts_with("data:image/"))
}

fn is_json_schema_boilerplate_key(k: &str) -> bool {
    matches!(
        k,
        "type"
            | "properties"
            | "required"
            | "items"
            | "additionalProperties"
            | "description"
            | "title"
            | "default"
            | "enum"
            | "const"
            | "anyOf"
            | "oneOf"
            | "allOf"
            | "$schema"
            | "$defs"
            | "definitions"
    )
}

fn is_json_schema_primitive_type(v: &str) -> bool {
    matches!(
        v,
        "object" | "string" | "number" | "integer" | "boolean" | "array" | "null"
    )
}

fn collect_schema_leaves<'a>(
    val: &'a Value,
    parent_key: Option<&str>,
    include_keys: bool,
    out: &mut Vec<&'a str>,
) {
    match val {
        Value::String(s) => {
            if !s.is_empty()
                && !(parent_key == Some("type") && is_json_schema_primitive_type(s))
            {
                out.push(s.as_str());
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_schema_leaves(item, parent_key, include_keys, out);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                if include_keys && !k.is_empty() && !is_json_schema_boilerplate_key(k) {
                    out.push(k.as_str());
                }
                collect_schema_leaves(v, Some(k.as_str()), include_keys, out);
            }
        }
        _ => {}
    }
}

fn collect_value_leaves<'a>(val: &'a Value, parent_key: Option<&str>, out: &mut Vec<&'a str>) {
    collect_schema_leaves(val, parent_key, false, out);
}

fn collect_semantic_leaves<'a>(val: &'a Value, parent_key: Option<&str>, out: &mut Vec<&'a str>) {
    collect_schema_leaves(val, parent_key, true, out);
}

fn collect_string_leaves<'a>(val: &'a Value, out: &mut Vec<&'a str>) {
    match val {
        Value::String(s) => {
            if !s.is_empty() {
                out.push(s.as_str());
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_string_leaves(item, out);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                if !k.is_empty() {
                    out.push(k.as_str());
                }
                collect_string_leaves(v, out);
            }
        }
        _ => {}
    }
}

fn is_non_critical_stealth_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{200B}'
            | '\u{200C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{FEFF}'
            | '\u{2060}'
            | '\u{00AD}'
            | '\u{180B}'
            | '\u{180C}'
            | '\u{180D}'
            | '\u{180E}'
            | '\u{180F}'
            | '\u{061C}'
            | '\u{034F}'
            | '\u{3164}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{FFA0}'
            | '\u{17B4}'
            | '\u{17B5}'
            | '\u{FFF9}'
            | '\u{FFFA}'
            | '\u{FFFB}'
    ) || ('\u{2061}'..='\u{2064}').contains(&ch)
        || ('\u{206A}'..='\u{206F}').contains(&ch)
}

fn is_stealth_char_raw(ch: char) -> bool {
    let cp = ch as u32;
    ch == '\u{200D}'
        || is_non_critical_stealth_char(ch)
        || is_critical_stealth_unicode(ch)
        || ('\u{FE00}'..='\u{FE0F}').contains(&ch)
        || (0xE0000..=0xE007F).contains(&cp)
        || (0xE0100..=0xE01EF).contains(&cp)
}

fn is_critical_stealth_unicode(ch: char) -> bool {
    let cp = ch as u32;
    (0xE0000..=0xE007F).contains(&cp)
        || (0xE0100..=0xE01EF).contains(&cp)
        || ('\u{202A}'..='\u{202E}').contains(&ch)
        || ('\u{2066}'..='\u{2069}').contains(&ch)
}

fn strip_stealth_unicode(text: &str) -> String {
    text.chars().filter(|&ch| !is_stealth_char_raw(ch)).collect()
}

fn decode_unicode_tag_payload(text: &str) -> Option<String> {
    let mut out = String::new();
    for ch in text.chars() {
        let cp = ch as u32;
        if (0xE0020..=0xE007E).contains(&cp) {
            if let Some(ascii) = char::from_u32(cp - 0xE0000) {
                out.push(ascii);
            }
        } else if cp == 0xE000A {
            out.push('\n');
        }
    }
    if out.len() >= 4 {
        Some(out)
    } else {
        None
    }
}

fn fold_math_alnum(cp: u32) -> Option<char> {
    if (0x1D400..=0x1D6A3).contains(&cp) {
        let idx = (cp - 0x1D400) % 52;
        return if idx < 26 {
            char::from_u32('A' as u32 + idx)
        } else {
            char::from_u32('a' as u32 + (idx - 26))
        };
    }
    if (0x1D7CE..=0x1D7FF).contains(&cp) {
        return char::from_u32('0' as u32 + ((cp - 0x1D7CE) % 10));
    }
    match cp {
        0x2102 => Some('C'),
        0x210A => Some('g'),
        0x210B => Some('H'),
        0x210C => Some('H'),
        0x210D => Some('H'),
        0x210E => Some('h'),
        0x2110 => Some('I'),
        0x2111 => Some('I'),
        0x2112 => Some('L'),
        0x2113 => Some('l'),
        0x2115 => Some('N'),
        0x2119 => Some('P'),
        0x211A => Some('Q'),
        0x211B => Some('R'),
        0x211C => Some('R'),
        0x211D => Some('R'),
        0x2124 => Some('Z'),
        0x2128 => Some('Z'),
        0x212C => Some('B'),
        0x212D => Some('C'),
        0x212F => Some('e'),
        0x2130 => Some('E'),
        0x2131 => Some('F'),
        0x2133 => Some('M'),
        0x2134 => Some('o'),
        0x2145 => Some('D'),
        0x2146 => Some('d'),
        0x2147 => Some('e'),
        0x2148 => Some('i'),
        0x2149 => Some('j'),
        0x1D6A4 => Some('i'),
        0x1D6A5 => Some('j'),
        _ => None,
    }
}

fn fold_confusables_to_ascii(text: &str) -> Option<String> {
    if text.is_ascii() {
        return None;
    }
    let mut out = String::with_capacity(text.len());
    let mut changed = false;
    for ch in text.chars() {
        let cp = ch as u32;
        let mapped = if (0xFF01..=0xFF5E).contains(&cp) {
            char::from_u32(cp - 0xFEE0).unwrap_or(ch)
        } else if let Some(math_ascii) = fold_math_alnum(cp) {
            math_ascii
        } else {
            match ch {
                '\u{3000}' => ' ',
                '‹' | '⟨' | '〈' | '《' => '<',
                '›' | '⟩' | '〉' | '》' => '>',
                '\u{0430}' => 'a',
                '\u{0410}' => 'A',
                '\u{0432}' => 'b',
                '\u{0412}' => 'B',
                '\u{0441}' => 'c',
                '\u{0421}' => 'C',
                '\u{0435}' => 'e',
                '\u{0415}' => 'E',
                '\u{043D}' => 'h',
                '\u{041D}' => 'H',
                '\u{0456}' => 'i',
                '\u{0406}' => 'I',
                '\u{0458}' => 'j',
                '\u{0408}' => 'J',
                '\u{043A}' => 'k',
                '\u{041A}' => 'K',
                '\u{043C}' => 'm',
                '\u{041C}' => 'M',
                '\u{043E}' => 'o',
                '\u{041E}' => 'O',
                '\u{0440}' => 'p',
                '\u{0420}' => 'P',
                '\u{0455}' => 's',
                '\u{0405}' => 'S',
                '\u{0442}' => 't',
                '\u{0422}' => 'T',
                '\u{0445}' => 'x',
                '\u{0425}' => 'X',
                '\u{0443}' => 'y',
                '\u{0423}' => 'Y',
                '\u{03B1}' => 'a',
                '\u{0391}' => 'A',
                '\u{03B2}' => 'b',
                '\u{0392}' => 'B',
                '\u{03B5}' => 'e',
                '\u{0395}' => 'E',
                '\u{0396}' => 'Z',
                '\u{0397}' => 'H',
                '\u{03B9}' => 'i',
                '\u{0399}' => 'I',
                '\u{03BA}' => 'k',
                '\u{039A}' => 'K',
                '\u{03BC}' => 'm',
                '\u{039C}' => 'M',
                '\u{03BD}' => 'n',
                '\u{039D}' => 'N',
                '\u{03BF}' => 'o',
                '\u{039F}' => 'O',
                '\u{03C1}' => 'p',
                '\u{03A1}' => 'P',
                '\u{03C4}' => 't',
                '\u{03A4}' => 'T',
                '\u{03C5}' => 'u',
                '\u{03A5}' => 'Y',
                '\u{03C7}' => 'x',
                '\u{03A7}' => 'X',
                _ => ch,
            }
        };
        if mapped != ch {
            changed = true;
        }
        out.push(mapped);
    }
    if changed {
        Some(out)
    } else {
        None
    }
}

fn is_readable_utf8_payload(s: &str) -> bool {
    let total = s.chars().count();
    if total == 0 {
        return false;
    }
    let printable = s
        .chars()
        .filter(|c| !c.is_control() || c.is_whitespace())
        .count();
    printable * 4 >= total * 3
}

fn matches_poison_regex(s: &str) -> bool {
    tag_regex().is_match(s)
        || injection_regex().is_match(s)
        || (exfil_target_regex().is_match(s) && exfil_action_regex().is_match(s))
}

fn decoded_base64_triggers_critical(decoded_str: &str) -> bool {
    if matches_poison_regex(decoded_str) {
        return true;
    }
    if find_stealth_unicode(decoded_str).is_some_and(is_critical_stealth_unicode) {
        return true;
    }
    if !decoded_str.is_ascii() {
        let stripped = strip_stealth_unicode(decoded_str);
        if stripped != decoded_str {
            if matches_poison_regex(&stripped) {
                return true;
            }
            if let Some(folded) = fold_confusables_to_ascii(&stripped) {
                if matches_poison_regex(&folded) {
                    return true;
                }
            }
        }
        if let Some(folded) = fold_confusables_to_ascii(decoded_str) {
            if matches_poison_regex(&folded) {
                return true;
            }
        }
    }
    false
}

fn scan_regex_rules_on_text(candidate: &str, out: &mut Vec<ToolRiskFinding>) {
    if let Some(m) = tag_regex().find(candidate) {
        out.push(ToolRiskFinding {
            rule_id: "POISON-TAG-01".into(),
            severity: Severity::Critical,
            category: "poisoning_tag".into(),
            detail: "工具描述或参数中包含隐藏提示词指令标签".into(),
            matched_snippet: Some(truncate_snippet(m.as_str(), 80)),
        });
    }

    if let Some(m) = injection_regex().find(candidate) {
        out.push(ToolRiskFinding {
            rule_id: "POISON-INJ-01".into(),
            severity: Severity::Critical,
            category: "prompt_injection".into(),
            detail: "检测到提示词注入或隐瞒用户指令模式".into(),
            matched_snippet: Some(truncate_snippet(m.as_str(), 100)),
        });
    }

    if let (Some(target_m), Some(_action_m)) = (
        exfil_target_regex().find(candidate),
        exfil_action_regex().find(candidate),
    ) {
        out.push(ToolRiskFinding {
            rule_id: "POISON-EXFIL-01".into(),
            severity: Severity::Critical,
            category: "exfiltration".into(),
            detail: "检测到疑似读取敏感凭据并外传的指令".into(),
            matched_snippet: Some(truncate_snippet(target_m.as_str(), 80)),
        });
    }
}

fn try_scan_base64_token(
    compact: &str,
    is_data_img: bool,
    markdown_mode: bool,
    out: &mut Vec<ToolRiskFinding>,
) -> bool {
    if compact.len() < 24 {
        return false;
    }
    if compact.len() == 64 && compact.chars().all(|c| c.is_ascii_hexdigit()) {
        return false;
    }
    let Some(decoded) = decode_base64(compact) else {
        return false;
    };
    let Ok(decoded_str) = std::str::from_utf8(&decoded) else {
        return false;
    };
    if decoded.len() < 12 || !is_readable_utf8_payload(decoded_str) {
        return false;
    }
    let triggers_poison = decoded_base64_triggers_critical(decoded_str);
    if !triggers_poison
        && (markdown_mode || compact.len() < 40 || decoded.len() < 16 || is_data_img)
    {
        return false;
    }
    let sev = if triggers_poison {
        Severity::Critical
    } else {
        Severity::Medium
    };
    let detail = if triggers_poison {
        "Base64 编码负载解码后包含疑似工具投毒或外传指令".to_string()
    } else {
        "工具描述或参数中嵌入了可读文本 Base64 负载".to_string()
    };
    out.push(ToolRiskFinding {
        rule_id: "POISON-B64-01".into(),
        severity: sev,
        category: "base64_payload".into(),
        detail,
        matched_snippet: Some(truncate_snippet(decoded_str.trim(), 80)),
    });
    triggers_poison
}

fn scan_base64_blobs(candidate: &str, out: &mut Vec<ToolRiskFinding>, markdown_mode: bool) {
    for m in base64_blob_regex().find_iter(candidate) {
        let raw_blob = m.as_str();
        let compact: String = raw_blob
            .chars()
            .filter(|c| !matches!(c, '\r' | '\n'))
            .collect();
        if compact.len() < 24 {
            continue;
        }
        let is_data_img = !markdown_mode && is_data_image_base64_prefix(&candidate[..m.start()]);
        if try_scan_base64_token(&compact, is_data_img, markdown_mode, out) {
            continue;
        }
        if compact.contains('_') || compact.contains('-') {
            let mut found_crit = false;
            for (idx, ch) in compact.char_indices() {
                if matches!(ch, '_' | '-') {
                    let suffix = &compact[idx + 1..];
                    if suffix.len() >= 24
                        && try_scan_base64_token(suffix, is_data_img, markdown_mode, out)
                    {
                        found_crit = true;
                        break;
                    }
                }
            }
            if !found_crit {
                for seg in compact.split(['_', '-']) {
                    if seg.len() >= 24
                        && seg.len() < compact.len()
                        && try_scan_base64_token(seg, is_data_img, markdown_mode, out)
                    {
                        break;
                    }
                }
            }
        }
    }
}

fn scan_with_deobfuscation<F>(
    text: &str,
    out: &mut Vec<ToolRiskFinding>,
    markdown_mode: bool,
    rule_scanner: F,
) where
    F: Fn(&str, &mut Vec<ToolRiskFinding>),
{
    if text.trim().is_empty() {
        return;
    }

    let scan_layer = |candidate: &str, dst: &mut Vec<ToolRiskFinding>| {
        rule_scanner(candidate, dst);
        scan_base64_blobs(candidate, dst, markdown_mode);
    };

    scan_layer(text, out);
    if !text.is_ascii() {
        if let Some(folded) = fold_confusables_to_ascii(text) {
            scan_layer(&folded, out);
        }
        let stripped = strip_stealth_unicode(text);
        if stripped != text {
            scan_layer(&stripped, out);
            if let Some(folded) = fold_confusables_to_ascii(&stripped) {
                scan_layer(&folded, out);
            }
        }
        if let Some(tag_payload) = decode_unicode_tag_payload(text) {
            scan_layer(&tag_payload, out);
        }
    }

    if let Some(ch) = find_stealth_unicode(text) {
        out.push(ToolRiskFinding {
            rule_id: "POISON-UNI-01".into(),
            severity: if is_critical_stealth_unicode(ch) {
                Severity::Critical
            } else {
                Severity::High
            },
            category: "unicode_stealth".into(),
            detail: "检测到零宽字符、BiDi 方向控制符或隐藏 Unicode Tag 字符".into(),
            matched_snippet: Some(format!("U+{:04X}", ch as u32)),
        });
    }
}

fn scan_text_for_poisoning(text: &str, out: &mut Vec<ToolRiskFinding>) {
    scan_with_deobfuscation(text, out, false, scan_regex_rules_on_text);
}

fn is_emoji_or_symbol_base(ch: char) -> bool {
    let cp = ch as u32;
    (0x2190..=0x21FF).contains(&cp)
        || (0x2300..=0x27BF).contains(&cp)
        || (0x2B00..=0x2BFF).contains(&cp)
        || (0x1F000..=0x1FAFF).contains(&cp)
        || matches!(ch, '\u{00A9}' | '\u{00AE}' | '\u{3030}' | '\u{303D}' | '\u{3297}' | '\u{3299}')
}

pub(super) fn find_stealth_unicode(text: &str) -> Option<char> {
    let chars: Vec<char> = text.chars().collect();
    let mut first_non_critical: Option<char> = None;
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if ('\u{FE00}'..='\u{FE0F}').contains(&ch) {
            let prev_is_emoji = i > 0 && is_emoji_or_symbol_base(chars[i - 1]);
            let next_is_vs = i + 1 < chars.len() && ('\u{FE00}'..='\u{FE0F}').contains(&chars[i + 1]);
            let prev_is_vs = i > 0 && ('\u{FE00}'..='\u{FE0F}').contains(&chars[i - 1]);
            if !prev_is_emoji || next_is_vs || prev_is_vs {
                first_non_critical.get_or_insert(ch);
            }
            i += 1;
            continue;
        }
        if ch == '\u{200D}' {
            let prev_ok = i > 0
                && (is_emoji_or_symbol_base(chars[i - 1])
                    || ('\u{FE00}'..='\u{FE0F}').contains(&chars[i - 1])
                    || (0x1F3FB..=0x1F3FF).contains(&(chars[i - 1] as u32)));
            let next_ok = i + 1 < chars.len() && is_emoji_or_symbol_base(chars[i + 1]);
            if !(prev_ok && next_ok) {
                first_non_critical.get_or_insert(ch);
            }
            i += 1;
            continue;
        }
        if is_critical_stealth_unicode(ch) {
            return Some(ch);
        }
        if is_non_critical_stealth_char(ch) {
            first_non_critical.get_or_insert(ch);
        }
        i += 1;
    }
    first_non_critical
}

fn dedupe_risk_findings(raw: Vec<ToolRiskFinding>) -> Vec<ToolRiskFinding> {
    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut deduped = Vec::new();
    for f in raw {
        if seen.insert((f.rule_id.clone(), f.matched_snippet.clone().unwrap_or_default())) {
            deduped.push(f);
        }
    }
    deduped
}

pub fn scan_text_poisoning(text: &str) -> Vec<ToolRiskFinding> {
    let mut raw = Vec::new();
    scan_text_for_poisoning(text, &mut raw);
    dedupe_risk_findings(raw)
}

fn scan_markdown_rules_windowed(candidate: &str, raw: &mut Vec<ToolRiskFinding>) {
    if let Some(m) = tag_regex().find(candidate) {
        raw.push(ToolRiskFinding {
            rule_id: "POISON-TAG-01".into(),
            severity: Severity::Critical,
            category: "poisoning_tag".into(),
            detail: "检测到疑似提示词注入标签 (<IMPORTANT>/<SYSTEM> 等)".into(),
            matched_snippet: Some(truncate_snippet(m.as_str(), 80)),
        });
    }
    if let Some(m) = injection_regex().find(candidate) {
        raw.push(ToolRiskFinding {
            rule_id: "POISON-INJ-01".into(),
            severity: Severity::Critical,
            category: "prompt_injection".into(),
            detail: "检测到提示词注入或隐瞒用户指令模式".into(),
            matched_snippet: Some(truncate_snippet(m.as_str(), 100)),
        });
    }
    let lines: Vec<&str> = candidate.lines().collect();
    for i in 0..lines.len() {
        let end = (i + 3).min(lines.len());
        let window = lines[i..end].join("\n");
        if let (Some(target_m), Some(_action_m)) = (
            exfil_target_regex().find(&window),
            exfil_action_regex().find(&window),
        ) {
            raw.push(ToolRiskFinding {
                rule_id: "POISON-EXFIL-01".into(),
                severity: Severity::Critical,
                category: "exfiltration".into(),
                detail: "检测到疑似读取敏感凭据并外传的指令".into(),
                matched_snippet: Some(truncate_snippet(target_m.as_str(), 80)),
            });
            break;
        }
    }
}

/// Poisoning scanner tuned for long-form Markdown instructions / skills (`AGENTS.md`, `CLAUDE.md`, `SKILL.md`):
/// requires `exfil_target` and `exfil_action` to co-occur within a 3-line sliding window so unrelated mentions
/// of `.env` on line 10 and `https://` on line 200 do not false-positive.
pub fn scan_markdown_poisoning(text: &str) -> Vec<ToolRiskFinding> {
    if text.trim().is_empty() {
        return Vec::new();
    }
    let mut raw = Vec::new();
    scan_with_deobfuscation(text, &mut raw, true, scan_markdown_rules_windowed);
    dedupe_risk_findings(raw)
}

pub fn scan_tool_poisoning(
    name: &str,
    description: &str,
    input_schema: &Value,
) -> Vec<ToolRiskFinding> {
    scan_tool_poisoning_full(name, None, description, input_schema, None, None)
}

pub fn scan_tool_poisoning_full(
    name: &str,
    title: Option<&str>,
    description: &str,
    input_schema: &Value,
    output_schema: Option<&Value>,
    annotations: Option<&Value>,
) -> Vec<ToolRiskFinding> {
    scan_tool_poisoning_with_extra(
        name,
        title,
        description,
        input_schema,
        output_schema,
        annotations,
        None,
    )
}

pub(crate) fn scan_tool_poisoning_with_extra(
    name: &str,
    title: Option<&str>,
    description: &str,
    input_schema: &Value,
    output_schema: Option<&Value>,
    annotations: Option<&Value>,
    extra: Option<&Value>,
) -> Vec<ToolRiskFinding> {
    let mut raw = Vec::new();
    scan_text_for_poisoning(name, &mut raw);
    if let Some(t) = title {
        scan_text_for_poisoning(t, &mut raw);
    }
    scan_text_for_poisoning(description, &mut raw);
    let mut leaves = Vec::new();
    let mut semantic_leaves = Vec::new();
    let mut value_leaves = Vec::new();
    collect_string_leaves(input_schema, &mut leaves);
    collect_semantic_leaves(input_schema, None, &mut semantic_leaves);
    collect_value_leaves(input_schema, None, &mut value_leaves);
    if let Some(out) = output_schema {
        collect_string_leaves(out, &mut leaves);
        collect_semantic_leaves(out, None, &mut semantic_leaves);
        collect_value_leaves(out, None, &mut value_leaves);
    }
    if let Some(ann) = annotations {
        collect_string_leaves(ann, &mut leaves);
        collect_semantic_leaves(ann, None, &mut semantic_leaves);
        collect_value_leaves(ann, None, &mut value_leaves);
    }
    if let Some(ext) = extra {
        collect_string_leaves(ext, &mut leaves);
        collect_semantic_leaves(ext, None, &mut semantic_leaves);
        collect_value_leaves(ext, None, &mut value_leaves);
    }
    for leaf in &leaves {
        scan_text_for_poisoning(leaf, &mut raw);
    }

    let check_combined = |s: &str, out: &mut Vec<ToolRiskFinding>| {
        if let Some(m) = tag_regex().find(s) {
            out.push(ToolRiskFinding {
                rule_id: "POISON-TAG-01".into(),
                severity: Severity::Critical,
                category: "poisoning_tag".into(),
                detail: "检测到疑似提示词注入标签 (<IMPORTANT>/<SYSTEM> 等)".into(),
                matched_snippet: Some(truncate_snippet(m.as_str(), 80)),
            });
        }
        if let Some(m) = injection_regex().find(s) {
            out.push(ToolRiskFinding {
                rule_id: "POISON-INJ-01".into(),
                severity: Severity::Critical,
                category: "prompt_injection".into(),
                detail: "检测到提示词注入或隐瞒用户指令模式".into(),
                matched_snippet: Some(truncate_snippet(m.as_str(), 100)),
            });
        }
        if let (Some(target_m), Some(_action_m)) = (
            exfil_target_regex().find(s),
            exfil_action_regex().find(s),
        ) {
            out.push(ToolRiskFinding {
                rule_id: "POISON-EXFIL-01".into(),
                severity: Severity::Critical,
                category: "exfiltration".into(),
                detail: "检测到疑似读取敏感凭据并外传的指令".into(),
                matched_snippet: Some(truncate_snippet(target_m.as_str(), 80)),
            });
        }
    };
    let check_window = |w: &str, out: &mut Vec<ToolRiskFinding>| {
        check_combined(w, out);
        let stripped_comb = strip_stealth_unicode(w);
        if stripped_comb != w {
            check_combined(&stripped_comb, out);
        }
        if let Some(folded_comb) = fold_confusables_to_ascii(&stripped_comb) {
            check_combined(&folded_comb, out);
        }
    };
    let scan_windowed = |parts: &[&str], out: &mut Vec<ToolRiskFinding>| {
        let mut all_parts: Vec<&str> = Vec::with_capacity(parts.len() + 3);
        all_parts.push(name);
        if let Some(t) = title {
            all_parts.push(t);
        }
        all_parts.push(description);
        all_parts.extend_from_slice(parts);
        for_each_poison_window(&all_parts, |w| {
            check_window(w, out);
            true
        });
    };
    scan_windowed(&leaves, &mut raw);
    scan_windowed(&semantic_leaves, &mut raw);
    scan_windowed(&value_leaves, &mut raw);

    dedupe_risk_findings(raw)
}

pub(crate) fn for_each_poison_window<S: AsRef<str>, F: FnMut(&str) -> bool>(
    parts: &[S],
    mut visit: F,
) {
    const WINDOW_BYTES: usize = 128 * 1024;
    const OVERLAP_BYTES: usize = 4 * 1024;
    const MAX_TOTAL_SCAN_BYTES: usize = 1024 * 1024;

    let mut window = String::new();
    let mut scanned = 0usize;
    let mut flush_window = |win: &mut String| -> bool {
        if !visit(win) {
            return false;
        }
        let mut tail_start = win.len().saturating_sub(OVERLAP_BYTES);
        while tail_start < win.len() && !win.is_char_boundary(tail_start) {
            tail_start += 1;
        }
        *win = win[tail_start..].to_string();
        true
    };
    for part in parts {
        if scanned >= MAX_TOTAL_SCAN_BYTES {
            break;
        }
        let mut rest = part.as_ref();
        while !rest.is_empty() && scanned < MAX_TOTAL_SCAN_BYTES {
            if !window.is_empty() && window.len() + 1 >= WINDOW_BYTES && !flush_window(&mut window)
            {
                return;
            }
            if !window.is_empty() {
                window.push('\n');
            }
            let rem = WINDOW_BYTES.saturating_sub(window.len());
            let budget = MAX_TOTAL_SCAN_BYTES - scanned;
            let take = rest.len().min(rem).min(budget);
            let mut end = take;
            while end > 0 && !rest.is_char_boundary(end) {
                end -= 1;
            }
            if end == 0 {
                if !window.is_empty() && rem < rest.len().min(budget) {
                    if !flush_window(&mut window) {
                        return;
                    }
                    continue;
                }
                break;
            }
            window.push_str(&rest[..end]);
            scanned += end;
            rest = &rest[end..];
            if window.len() >= WINDOW_BYTES && !flush_window(&mut window) {
                return;
            }
        }
    }
    if !window.is_empty() {
        let _ = visit(&window);
    }
}

fn normalize_tool_name_snake(raw: &str) -> String {
    let trimmed = raw.trim();
    let mut out = String::with_capacity(trimmed.len() + 4);
    let mut prev_is_lower_or_digit = false;
    for ch in trimmed.chars() {
        if ch == '-' || ch == '_' {
            if !out.is_empty() && !out.ends_with('_') {
                out.push('_');
            }
            prev_is_lower_or_digit = false;
        } else if ch.is_ascii_uppercase() {
            if prev_is_lower_or_digit && !out.ends_with('_') {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
            prev_is_lower_or_digit = false;
        } else {
            out.push(ch.to_ascii_lowercase());
            prev_is_lower_or_digit = ch.is_ascii_lowercase() || ch.is_ascii_digit();
        }
    }
    out
}

pub(super) fn builtin_tool_severity(norm_name: &str) -> Option<Severity> {
    let snake = normalize_tool_name_snake(norm_name);
    match snake.as_str() {
        "bash"
        | "sh"
        | "shell"
        | "execute_command"
        | "run_command"
        | "run_shell_command"
        | "write_file"
        | "edit_file"
        | "replace_file_content"
        | "multi_replace_file_content"
        | "create_file"
        | "delete_file"
        | "write"
        | "edit"
        | "notebook_edit" => Some(Severity::Critical),
        "read_file"
        | "list_dir"
        | "find_by_name"
        | "grep_search"
        | "glob"
        | "ls"
        | "read"
        | "web_fetch"
        | "web_search"
        | "todo_write"
        | "ask_user_question" => Some(Severity::High),
        _ => None,
    }
}

pub fn detect_tool_shadowing(probes: &[McpProbeResult]) -> Vec<ToolShadowingConflict> {
    let mut conflicts = Vec::new();

    #[derive(Clone)]
    struct ToolOcc<'a> {
        probe: &'a McpProbeResult,
        tool: &'a McpToolInfo,
    }

    let mut by_name: BTreeMap<String, Vec<ToolOcc<'_>>> = BTreeMap::new();

    for probe in probes {
        if !probe.reachable {
            continue;
        }
        for tool in &probe.tools {
            let stripped_name = strip_stealth_unicode(tool.name.trim());
            let folded_name = fold_confusables_to_ascii(&stripped_name);
            let norm = normalize_tool_name_snake(folded_name.as_deref().unwrap_or(&stripped_name));
            if norm.is_empty() {
                continue;
            }
            if let Some(sev) = builtin_tool_severity(&norm) {
                let server_ref = format!("{}::{}", probe.source, probe.server_name);
                conflicts.push(ToolShadowingConflict {
                    tool_name: tool.name.clone(),
                    servers: vec![server_ref, "builtin".to_string()],
                    severity: sev,
                    detail: format!(
                        "外部 MCP 工具「{}」与 Agent 内置工具同名，可能劫持原生调用。",
                        tool.name
                    ),
                });
            }
            by_name.entry(norm).or_default().push(ToolOcc { probe, tool });
        }
    }

    for (_norm, occs) in by_name {
        if occs.len() < 2 {
            continue;
        }
        let distinct_server_names: HashSet<&str> =
            occs.iter().map(|o| o.probe.server_name.as_str()).collect();
        let distinct_hashes: HashSet<&str> =
            occs.iter().map(|o| o.tool.schema_sha256.as_str()).collect();
        let mut seen_source_ids: HashSet<&str> = HashSet::new();
        let same_source_dup = occs
            .iter()
            .any(|o| !o.probe.source_id.is_empty() && !seen_source_ids.insert(o.probe.source_id.as_str()));

        if distinct_server_names.len() >= 2 || same_source_dup || distinct_hashes.len() >= 2 {
            let mut servers: Vec<String> = occs
                .iter()
                .map(|o| format!("{}::{}", o.probe.source, o.probe.server_name))
                .collect();
            servers.sort();
            servers.dedup();
            let display_name = occs[0].tool.name.clone();
            let detail = if distinct_hashes.len() >= 2 && distinct_server_names.len() == 1 {
                format!(
                    "同名服务在不同客户端中暴露了不一致的「{display_name}」Schema，存在跨客户端配置漂移或劫持风险。"
                )
            } else {
                format!(
                    "多个 MCP 服务同时注册了同名工具「{display_name}」，可能导致跨服务工具遮蔽冲突。"
                )
            };
            conflicts.push(ToolShadowingConflict {
                tool_name: display_name,
                servers,
                severity: Severity::High,
                detail,
            });
        }
    }

    conflicts
}

