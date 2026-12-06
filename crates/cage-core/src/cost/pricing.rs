use super::parsers_cli::normalize_model_name;
use super::{CostReport, ModelRates, TokenBucket};
use crate::config::CageConfig;
use chrono::{DateTime, Local, NaiveDateTime, TimeZone, Utc};
use std::path::{Path, PathBuf};

pub(super) fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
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

pub fn lookup_model_rates_with_config(model: &str, cfg: &CageConfig) -> ModelRates {
    if cfg.custom_model_pricing.is_empty() {
        return lookup_model_rates(model);
    }
    let raw_lc = model.trim().to_ascii_lowercase();
    let norm_lc = normalize_model_name(model).to_ascii_lowercase();

    let mut best: Option<((u8, usize, usize), &crate::config::ModelPricingOverride)> = None;
    for ov in &cfg.custom_model_pricing {
        let pat_trimmed = ov.model_pattern.trim();
        if pat_trimmed.is_empty() {
            continue;
        }
        let pat_raw = pat_trimmed.to_ascii_lowercase();
        let has_provider_prefix = pat_raw.contains('/') || pat_raw.contains(':');

        let tier = if has_provider_prefix {
            if raw_lc == pat_raw {
                Some(3u8)
            } else if pat_raw.contains('*') && glob_match(&pat_raw, &raw_lc) {
                Some(2u8)
            } else if !pat_raw.contains('*') && raw_lc.starts_with(&pat_raw) {
                Some(1u8)
            } else if !pat_raw.contains('*') && raw_lc.contains(&pat_raw) {
                Some(0u8)
            } else {
                None
            }
        } else if raw_lc == pat_raw || norm_lc == pat_raw {
            Some(3u8)
        } else if pat_raw.contains('*')
            && (glob_match(&pat_raw, &raw_lc) || glob_match(&pat_raw, &norm_lc))
        {
            Some(2u8)
        } else if !pat_raw.contains('*')
            && (raw_lc.starts_with(&pat_raw) || norm_lc.starts_with(&pat_raw))
        {
            Some(1u8)
        } else if !pat_raw.contains('*')
            && (raw_lc.contains(&pat_raw) || norm_lc.contains(&pat_raw))
        {
            Some(0u8)
        } else {
            None
        };

        if let Some(t) = tier {
            let non_wild_len = pat_raw.chars().filter(|c| *c != '*').count();
            let score = (t, non_wild_len, pat_raw.len());
            if best.map(|(bs, _)| score > bs).unwrap_or(true) {
                best = Some((score, ov));
            }
        }
    }

    if let Some((_, matched)) = best {
        let s = matched.sanitized();
        return ModelRates {
            input: s.input_per_m,
            cache_write: s.cache_write_per_m,
            cache_read: s.cache_read_per_m,
            output: s.output_per_m,
            estimated: false,
        };
    }

    lookup_model_rates(model)
}

pub fn default_cache_rates_for_pattern(model_pattern: &str, input_per_m: f64) -> (f64, f64) {
    let clean_input = if input_per_m.is_finite() && input_per_m >= 0.0 {
        input_per_m
    } else {
        0.0
    };
    let clean_pat = model_pattern.trim();
    if !clean_pat.contains('*') {
        let builtin = lookup_model_rates(clean_pat);
        if !builtin.estimated {
            return (builtin.cache_read, builtin.cache_write);
        }
    }
    let round6 = |v: f64| (v * 1_000_000.0).round() / 1_000_000.0;
    (round6(clean_input * 0.1), round6(clean_input * 1.25))
}

fn has_model_token(model: &str, token: &str) -> bool {
    let bytes = model.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = model[start..].find(token) {
        let idx = start + rel;
        let end = idx + token.len();
        let before_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        let after_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

pub(super) fn lookup_model_rates(model: &str) -> ModelRates {
    let m = normalize_model_name(model).to_ascii_lowercase();

    if m.contains("claude") && m.contains("opus") {
        if m.contains("opus-5") || m.contains("opus 5") || m.contains("opus5") {
            return ModelRates { input: 4.0, cache_write: 5.0, cache_read: 0.20, output: 20.0, estimated: false };
        }
        if m.contains("4-5") || m.contains("4.5") || m.contains("4-6") || m.contains("4.6") {
            return ModelRates { input: 5.0, cache_write: 6.25, cache_read: 0.50, output: 25.0, estimated: false };
        }
        return ModelRates { input: 15.0, cache_write: 18.75, cache_read: 1.50, output: 75.0, estimated: false };
    }
    if m.contains("claude") && m.contains("sonnet") {
        if m.contains("sonnet-5") || m.contains("sonnet 5") || m.contains("sonnet5") {
            return ModelRates { input: 2.0, cache_write: 2.50, cache_read: 0.10, output: 10.0, estimated: false };
        }
        return ModelRates { input: 3.0, cache_write: 3.75, cache_read: 0.30, output: 15.0, estimated: false };
    }
    if m.contains("claude") && m.contains("haiku") {
        if m.contains("haiku-5") || m.contains("haiku 5") || m.contains("haiku5") {
            return ModelRates { input: 0.10, cache_write: 0.125, cache_read: 0.01, output: 0.50, estimated: false };
        }
        return ModelRates { input: 0.80, cache_write: 1.00, cache_read: 0.08, output: 4.0, estimated: false };
    }

    if m.contains("deepseek") && m.contains("flash") {
        return ModelRates { input: 0.30, cache_write: 0.30, cache_read: 0.006, output: 1.20, estimated: false };
    }
    if m.contains("deepseek") && (m.contains("reasoner") || m.contains("r1") || m.contains("pro")) {
        return ModelRates { input: 0.55, cache_write: 0.55, cache_read: 0.14, output: 2.19, estimated: false };
    }
    if m.contains("deepseek") {
        return ModelRates { input: 0.27, cache_write: 0.27, cache_read: 0.07, output: 1.10, estimated: false };
    }

    if m.contains("gpt-5-nano") {
        return ModelRates { input: 0.05, cache_write: 0.05, cache_read: 0.005, output: 0.40, estimated: false };
    }
    if m.contains("gpt-5-mini") {
        return ModelRates { input: 0.25, cache_write: 0.25, cache_read: 0.025, output: 2.00, estimated: false };
    }
    if m.contains("o3-mini") {
        return ModelRates { input: 1.10, cache_write: 1.10, cache_read: 0.55, output: 4.40, estimated: false };
    }
    if m.contains("o4-mini") || m.contains("gpt-4.1-mini") || m.contains("gpt-4o-mini") {
        return ModelRates { input: 0.40, cache_write: 0.40, cache_read: 0.10, output: 1.60, estimated: false };
    }
    if m.contains("gpt-6") || m.contains("gpt-5") || m.contains("codex-1") || has_model_token(&m, "o3") {
        return ModelRates { input: 2.0, cache_write: 2.0, cache_read: 0.50, output: 8.0, estimated: false };
    }
    if m.contains("gpt-4") {
        return ModelRates { input: 2.50, cache_write: 2.50, cache_read: 1.25, output: 10.0, estimated: false };
    }

    if m.contains("gemini") && m.contains("flash") {
        return ModelRates { input: 0.15, cache_write: 0.15, cache_read: 0.0375, output: 0.60, estimated: false };
    }
    if m.contains("gemini") {
        return ModelRates { input: 1.25, cache_write: 1.25, cache_read: 0.31, output: 10.0, estimated: false };
    }

    if m.contains("grok") {
        return ModelRates { input: 2.0, cache_write: 2.0, cache_read: 0.50, output: 10.0, estimated: true };
    }

    if m.contains("glm") && m.contains("flash") {
        return ModelRates { input: 0.10, cache_write: 0.10, cache_read: 0.02, output: 0.40, estimated: true };
    }
    if m.contains("glm") || m.contains("qwen") || m.contains("minimax") || m.contains("kimi") {
        return ModelRates { input: 0.50, cache_write: 0.50, cache_read: 0.10, output: 2.00, estimated: true };
    }

    ModelRates {
        input: 1.0,
        cache_write: 1.25,
        cache_read: 0.10,
        output: 4.0,
        estimated: true,
    }
}

pub(crate) fn parse_timestamp_utc(ts: Option<&str>) -> Option<DateTime<Utc>> {
    let s = ts?.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Some(dt.with_timezone(&Utc));
    }
    for fmt in ["%Y-%m-%d %H:%M:%S%.f%:z", "%Y-%m-%d %H:%M:%S%:z"] {
        if let Ok(dt) = DateTime::parse_from_str(s, fmt) {
            return Some(dt.with_timezone(&Utc));
        }
    }
    for fmt in ["%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%d %H:%M:%S"] {
        if let Ok(ndt) = NaiveDateTime::parse_from_str(s, fmt) {
            if let Some(local_dt) = Local
                .from_local_datetime(&ndt)
                .earliest()
                .or_else(|| Local.from_local_datetime(&ndt).latest())
            {
                return Some(local_dt.with_timezone(&Utc));
            }
        }
    }
    None
}

pub fn export_cost_json(report: &CostReport) -> crate::Result<String> {
    Ok(serde_json::to_string_pretty(report)?)
}

pub(super) fn csv_escape_text(raw: &str) -> String {
    let needs_quote_prefix = raw.starts_with(['=', '+', '-', '@', '\t', '\r', '\n'])
        || raw.trim_start().starts_with(['=', '+', '-', '@']);
    let safe = if needs_quote_prefix {
        format!("'{raw}")
    } else {
        raw.to_string()
    };
    if safe.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", safe.replace('"', "\"\""))
    } else {
        safe
    }
}

pub(super) fn format_csv_usd(v: f64) -> String {
    let clean = if v.is_finite() { v } else { 0.0 };
    format!("{clean:.6}")
}

pub fn export_cost_csv(report: &CostReport) -> String {
    let mut out = String::from(
        "section,label,source,model,project,session_id,turns,input_tokens,cache_write_tokens,cache_read_tokens,output_tokens,cost_usd,cache_savings_usd,no_cache_penalty_usd,estimated_pricing\n",
    );

    if report.total.turns == 0
        && report.by_day.is_empty()
        && report.by_source.is_empty()
        && report.by_model.is_empty()
        && report.by_project.is_empty()
        && report.top_sessions.is_empty()
    {
        return out;
    }

    let push_bucket_row = |buf: &mut String,
                           section: &str,
                           label: &str,
                           source: &str,
                           model: &str,
                           project: &str,
                           session_id: &str,
                           bucket: &TokenBucket,
                           estimated: &str| {
        buf.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}\n",
            csv_escape_text(section),
            csv_escape_text(label),
            csv_escape_text(source),
            csv_escape_text(model),
            csv_escape_text(project),
            csv_escape_text(session_id),
            bucket.turns,
            bucket.input_tokens,
            bucket.cache_write_tokens,
            bucket.cache_read_tokens,
            bucket.output_tokens,
            format_csv_usd(bucket.cost_usd),
            format_csv_usd(bucket.cache_savings_usd),
            format_csv_usd(bucket.no_cache_penalty_usd),
            csv_escape_text(estimated),
        ));
    };

    let window_label = match report.days_window {
        Some(d) => format!("{d}d"),
        None => "all".to_string(),
    };
    push_bucket_row(
        &mut out,
        "summary",
        &window_label,
        "",
        "",
        "",
        "",
        &report.total,
        "",
    );

    for d in &report.by_day {
        push_bucket_row(&mut out, "daily", &d.date, "", "", "", "", &d.usage, "");
    }

    for s in &report.by_source {
        push_bucket_row(
            &mut out,
            "source",
            &s.sessions.to_string(),
            &s.source,
            "",
            "",
            "",
            &s.usage,
            "",
        );
    }

    for m in &report.by_model {
        let est = if m.estimated_pricing { "true" } else { "false" };
        push_bucket_row(
            &mut out,
            "model",
            "",
            &m.source,
            &m.model,
            "",
            "",
            &m.usage,
            est,
        );
    }

    for p in &report.by_project {
        push_bucket_row(
            &mut out,
            "project",
            "",
            "",
            "",
            &p.project,
            "",
            &p.usage,
            "",
        );
    }

    for sess in &report.top_sessions {
        let bucket = TokenBucket {
            input_tokens: sess.input_tokens,
            cache_write_tokens: sess.cache_write_tokens,
            cache_read_tokens: sess.cache_read_tokens,
            output_tokens: sess.output_tokens,
            cost_usd: sess.cost_usd,
            cache_savings_usd: 0.0,
            no_cache_penalty_usd: 0.0,
            turns: sess.turns,
        };
        push_bucket_row(
            &mut out,
            "session",
            &sess.last_active.to_rfc3339(),
            &sess.source,
            &sess.model,
            &sess.project,
            &sess.session_id,
            &bucket,
            "",
        );
    }

    out
}

pub(super) fn file_mtime_utc(path: &Path) -> DateTime<Utc> {
    path.metadata()
        .and_then(|m| m.modified())
        .map(DateTime::<Utc>::from)
        .unwrap_or_else(|_| Utc::now())
}

pub(super) fn short_project_name(cwd: &str) -> String {
    PathBuf::from(cwd)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| cwd.to_string())
}

pub(super) fn project_name_from_claude_path(path: &Path) -> String {
    path.parent()
        .and_then(|p| p.file_name())
        .map(|s| s.to_string_lossy().into_owned())
        .map(|s| s.rsplit('-').next().unwrap_or(&s).to_string())
        .unwrap_or_else(|| "claude".to_string())
}

