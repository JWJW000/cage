use super::CiCheckReport;
use crate::audit::Severity;
use serde_json::{json, Value};
use std::collections::BTreeMap;

fn percent_encode_sarif_uri(uri: &str) -> String {
    let mut out = String::with_capacity(uri.len());
    for b in uri.as_bytes() {
        let ch = *b as char;
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '.' | '_' | '~' | '/') {
            out.push(ch);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn escape_gh_property(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
        .replace(':', "%3A")
        .replace(',', "%2C")
}

fn escape_gh_data(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

fn sanitize_md_inline(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('[', "&#91;")
        .replace(']', "&#93;")
        .replace(['\r', '\n'], " ")
        .replace('|', "\\|")
        .replace('`', "'")
}

fn sarif_rule_short_description(rule_id: &str, engine: &str) -> String {
    match engine {
        "secrets" => format!("Cage Secret Gate ({rule_id})"),
        "trust" => format!("Cage Repository Trust Audit ({rule_id})"),
        "policy" => format!("Cage Repository Policy Check ({rule_id})"),
        "impact" => format!("Cage Change Impact Analysis ({rule_id})"),
        "memory" => format!("Cage Project Memory Verification ({rule_id})"),
        _ => format!("Cage Security Check ({rule_id})"),
    }
}

/// Render a standards-compliant SARIF 2.1.0 JSON report suitable for GitHub Code Scanning.
pub fn render_sarif(report: &CiCheckReport) -> String {
    let mut rule_map: BTreeMap<String, Value> = BTreeMap::new();
    let mut results: Vec<Value> = Vec::new();

    for f in &report.findings {
        let level = match f.severity {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low | Severity::Info => "note",
        };
        rule_map.entry(f.rule_id.clone()).or_insert_with(|| {
            json!({
                "id": f.rule_id,
                "name": f.rule_id,
                "shortDescription": { "text": sarif_rule_short_description(&f.rule_id, &f.engine) },
                "help": { "text": format!("See Cage rule {} ({}) remediation in each finding message.", f.rule_id, f.engine) },
                "defaultConfiguration": { "level": level },
                "properties": { "tags": ["security", "cage", f.engine] }
            })
        });

        let mut res = json!({
            "ruleId": f.rule_id,
            "level": level,
            "message": { "text": format!("{} — {}", f.title, f.detail) }
        });
        if let Some(ref uri) = f.file {
            let trimmed = uri.trim();
            let is_safe_rel = !trimmed.is_empty()
                && !trimmed.starts_with('/')
                && !trimmed.starts_with('\\')
                && !std::path::Path::new(trimmed).components().any(|c| {
                    matches!(
                        c,
                        std::path::Component::ParentDir
                            | std::path::Component::RootDir
                            | std::path::Component::Prefix(_)
                    )
                });
            if is_safe_rel {
                let mut phys = json!({
                    "artifactLocation": { "uri": percent_encode_sarif_uri(trimmed) }
                });
                if let Some(ln) = f.line {
                    phys["region"] = json!({ "startLine": ln.max(1) });
                }
                res["locations"] = json!([{ "physicalLocation": phys }]);
            }
        }
        results.push(res);
    }

    let sarif = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Cage",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/JWJW000/cage",
                    "rules": rule_map.into_values().collect::<Vec<Value>>()
                }
            },
            "results": results
        }]
    });
    serde_json::to_string_pretty(&sarif).unwrap_or_else(|_| "{}".into())
}

/// Render a clean PR summary Markdown table for `$GITHUB_STEP_SUMMARY` or PR comments.
pub fn render_pr_markdown(report: &CiCheckReport) -> String {
    let badge = if report.passed { "PASSED" } else { "BLOCKED" };
    let mut out = format!(
        "## Cage CI Gate · **{badge}**\n\n- Critical: **{}** · High: **{}** · Medium: **{}** · Low: **{}** · Threshold: `{}` · {} ms\n\n",
        report.critical_count,
        report.high_count,
        report.medium_count,
        report.low_count,
        report.fail_on,
        report.latency_ms
    );
    out.push_str("| Engine | Status | Findings | Summary |\n| --- | --- | ---: | --- |\n");
    for e in &report.engines {
        out.push_str(&format!(
            "| `{}` | `{}` | {} | {} |\n",
            e.engine,
            e.status.to_ascii_uppercase(),
            e.finding_count,
            sanitize_md_inline(&e.detail)
        ));
    }
    if !report.findings.is_empty() {
        out.push_str("\n### Findings\n\n");
        for f in report.findings.iter().take(40) {
            let loc = match (&f.file, f.line) {
                (Some(fp), Some(ln)) => format!(" `{}:{}`", sanitize_md_inline(fp), ln),
                (Some(fp), None) => format!(" `{}`", sanitize_md_inline(fp)),
                _ => String::new(),
            };
            out.push_str(&format!(
                "- **[{} · `{}`]**{} {} — {}\n",
                format!("{:?}", f.severity).to_ascii_uppercase(),
                sanitize_md_inline(&f.rule_id),
                loc,
                sanitize_md_inline(&f.title),
                sanitize_md_inline(&f.detail)
            ));
        }
    }
    out
}

/// Render GitHub Actions workflow log annotations (`::error ...` / `::warning ...`).
pub fn render_github_annotations(report: &CiCheckReport) -> String {
    let mut lines = Vec::new();
    for f in &report.findings {
        let level = match f.severity {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low | Severity::Info => "notice",
        };
        let mut meta = Vec::new();
        if let Some(ref fp) = f.file {
            meta.push(format!("file={}", escape_gh_property(fp)));
        }
        if let Some(ln) = f.line {
            meta.push(format!("line={}", ln.max(1)));
        }
        let header = if meta.is_empty() {
            format!("::{level}::")
        } else {
            format!("::{level} {}::", meta.join(","))
        };
        let msg = escape_gh_data(&format!("[{}] {} — {}", f.rule_id, f.title, f.detail));
        lines.push(format!("{header}{msg}"));
    }
    lines.join("\n")
}
