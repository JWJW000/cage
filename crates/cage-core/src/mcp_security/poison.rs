use super::*;
use super::hash::decode_base64;

// ============================================================================
// Tool Poisoning Scanner
// ============================================================================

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

fn is_stealth_char_raw(ch: char) -> bool {
    let cp = ch as u32;
    matches!(
        ch,
        '\u{200B}'
            | '\u{200C}'
            | '\u{200D}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{FEFF}'
            | '\u{2060}'
            | '\u{00AD}'
            | '\u{180E}'
            | '\u{061C}'
            | '\u{034F}'
            | '\u{3164}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{FFA0}'
            | '\u{17B4}'
            | '\u{17B5}'
    ) || ('\u{202A}'..='\u{202E}').contains(&ch)
        || ('\u{2061}'..='\u{2064}').contains(&ch)
        || ('\u{2066}'..='\u{206F}').contains(&ch)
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
        } else {
            match ch {
                '\u{3000}' => ' ',
                '‹' | '⟨' | '〈' | '《' => '<',
                '›' | '⟩' | '〉' | '》' => '>',
                // Cyrillic homoglyphs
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
                // Greek homoglyphs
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
    if let Some(ch) = find_stealth_unicode(decoded_str) {
        if is_critical_stealth_unicode(ch) {
            return true;
        }
        let stripped = strip_stealth_unicode(decoded_str);
        if matches_poison_regex(&stripped) {
            return true;
        }
        if let Some(folded) = fold_confusables_to_ascii(&stripped) {
            if matches_poison_regex(&folded) {
                return true;
            }
        }
    }
    if let Some(tag_payload) = decode_unicode_tag_payload(decoded_str) {
        if matches_poison_regex(&tag_payload) {
            return true;
        }
    }
    if let Some(folded) = fold_confusables_to_ascii(decoded_str) {
        if matches_poison_regex(&folded) {
            return true;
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

fn scan_text_for_poisoning(text: &str, out: &mut Vec<ToolRiskFinding>) {
    if text.trim().is_empty() {
        return;
    }

    scan_regex_rules_on_text(text, out);

    if let Some(folded) = fold_confusables_to_ascii(text) {
        scan_regex_rules_on_text(&folded, out);
    }

    if let Some(ch) = find_stealth_unicode(text) {
        let stripped = strip_stealth_unicode(text);
        if stripped != text {
            scan_regex_rules_on_text(&stripped, out);
            if let Some(folded) = fold_confusables_to_ascii(&stripped) {
                scan_regex_rules_on_text(&folded, out);
            }
        }
        if let Some(tag_payload) = decode_unicode_tag_payload(text) {
            scan_regex_rules_on_text(&tag_payload, out);
        }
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

    // Check suspicious Base64 blobs. `data:image/...;base64,` only exempts benign Medium hits —
    // any decoded payload matching poisoning/exfiltration triggers MUST still emit Critical!
    for m in base64_blob_regex().find_iter(text) {
        let raw_blob = m.as_str();
        let compact: String = raw_blob
            .chars()
            .filter(|c| !matches!(c, '\r' | '\n'))
            .collect();
        if compact.len() < 24 {
            continue;
        }
        if compact.len() == 64 && compact.chars().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        let is_data_img = is_data_image_base64_prefix(&text[..m.start()]);
        if let Some(decoded) = decode_base64(&compact) {
            if let Ok(decoded_str) = std::str::from_utf8(&decoded) {
                if decoded.len() >= 12 && is_readable_utf8_payload(decoded_str) {
                    let triggers_poison = decoded_base64_triggers_critical(decoded_str);
                    if !triggers_poison && (compact.len() < 40 || decoded.len() < 16 || is_data_img)
                    {
                        continue;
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
                }
            }
        }
    }
}

fn is_emoji_or_symbol_base(ch: char) -> bool {
    let cp = ch as u32;
    (0x2000..=0x2BFF).contains(&cp)
        || (0x1F000..=0x1FAFF).contains(&cp)
        || matches!(ch, '\u{00A9}' | '\u{00AE}' | '\u{3030}' | '\u{303D}' | '\u{3297}' | '\u{3299}')
}

pub(super) fn find_stealth_unicode(text: &str) -> Option<char> {
    let chars: Vec<char> = text.chars().collect();
    let mut first_non_critical: Option<char> = None;
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        let cp = ch as u32;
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
        let is_stealth = matches!(
            ch,
            '\u{200B}'
                | '\u{200C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{FEFF}'
                | '\u{2060}'
                | '\u{00AD}'
                | '\u{180E}'
                | '\u{061C}'
                | '\u{034F}'
                | '\u{3164}'
                | '\u{115F}'
                | '\u{1160}'
                | '\u{FFA0}'
                | '\u{17B4}'
                | '\u{17B5}'
        ) || ('\u{2061}'..='\u{2064}').contains(&ch)
            || ('\u{206A}'..='\u{206F}').contains(&ch);
        if is_stealth {
            first_non_critical.get_or_insert(ch);
        }
        let _ = cp;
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
    scan_markdown_rules_windowed(text, &mut raw);
    if let Some(folded) = fold_confusables_to_ascii(text) {
        scan_markdown_rules_windowed(&folded, &mut raw);
    }
    if let Some(ch) = find_stealth_unicode(text) {
        let stripped = strip_stealth_unicode(text);
        if stripped != text {
            scan_markdown_rules_windowed(&stripped, &mut raw);
            if let Some(folded) = fold_confusables_to_ascii(&stripped) {
                scan_markdown_rules_windowed(&folded, &mut raw);
            }
        }
        if let Some(tag_payload) = decode_unicode_tag_payload(text) {
            scan_markdown_rules_windowed(&tag_payload, &mut raw);
        }
        raw.push(ToolRiskFinding {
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
    for m in base64_blob_regex().find_iter(text) {
        let compact: String = m
            .as_str()
            .chars()
            .filter(|c| !matches!(c, '\r' | '\n'))
            .collect();
        if compact.len() < 24 {
            continue;
        }
        if compact.len() == 64 && compact.chars().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        if let Some(decoded) = decode_base64(&compact) {
            if let Ok(decoded_str) = std::str::from_utf8(&decoded) {
                if decoded.len() >= 12
                    && is_readable_utf8_payload(decoded_str)
                    && decoded_base64_triggers_critical(decoded_str)
                {
                    raw.push(ToolRiskFinding {
                        rule_id: "POISON-B64-01".into(),
                        severity: Severity::Critical,
                        category: "base64_payload".into(),
                        detail: "Base64 编码负载解码后包含疑似工具投毒或外传指令".into(),
                        matched_snippet: Some(truncate_snippet(decoded_str.trim(), 80)),
                    });
                }
            }
        }
    }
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
    let mut raw = Vec::new();
    scan_text_for_poisoning(name, &mut raw);
    if let Some(t) = title {
        scan_text_for_poisoning(t, &mut raw);
    }
    scan_text_for_poisoning(description, &mut raw);
    let mut leaves = Vec::new();
    collect_string_leaves(input_schema, &mut leaves);
    if let Some(out) = output_schema {
        collect_string_leaves(out, &mut leaves);
    }
    if let Some(ann) = annotations {
        collect_string_leaves(ann, &mut leaves);
    }
    for leaf in &leaves {
        scan_text_for_poisoning(leaf, &mut raw);
    }

    // Detect split exfiltration across description/title and schema leaves
    let mut combined = String::new();
    const MAX_COMBINED_BYTES: usize = 128 * 1024;
    let push_part = |buf: &mut String, part: &str| {
        if !part.is_empty() && buf.len() < MAX_COMBINED_BYTES {
            if !buf.is_empty() {
                buf.push('\n');
            }
            let rem = MAX_COMBINED_BYTES - buf.len();
            if part.len() <= rem {
                buf.push_str(part);
            } else {
                let mut end = rem;
                while end > 0 && !part.is_char_boundary(end) {
                    end -= 1;
                }
                buf.push_str(&part[..end]);
            }
        }
    };
    if let Some(t) = title {
        push_part(&mut combined, t);
    }
    push_part(&mut combined, description);
    for leaf in &leaves {
        push_part(&mut combined, leaf);
    }
    let check_combined_exfil = |s: &str, out: &mut Vec<ToolRiskFinding>| {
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
    check_combined_exfil(&combined, &mut raw);
    let stripped_comb = strip_stealth_unicode(&combined);
    if stripped_comb != combined {
        check_combined_exfil(&stripped_comb, &mut raw);
    }
    if let Some(folded_comb) = fold_confusables_to_ascii(&stripped_comb) {
        check_combined_exfil(&folded_comb, &mut raw);
    }

    dedupe_risk_findings(raw)
}

// ============================================================================
// Tool Shadowing Detector
// ============================================================================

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
            let norm = normalize_tool_name_snake(&stripped_name);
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

