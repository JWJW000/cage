use crate::audit::{assemble_audit_report, run_audit_fs_part, run_audit_runtime_parts, Severity};
use crate::config::{load_config, CageConfig};
use crate::cost::{aggregate_events, load_usage_events_shared, CostReport};
use crate::guard::{read_guard_events, GuardDecision};
use crate::memory::get_memory_overview_cached;
use crate::orphans::scan_orphan_processes;
use crate::Result;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WeeklyReportResult {
    pub format: String,
    pub days: u32,
    pub generated_at: String,
    pub content: String,
    pub written_path: Option<String>,
    pub summary: String,
}

fn fmt_money(usd: f64, cfg: &CageConfig) -> String {
    let val = cfg.effective_amount(usd);
    if cfg.currency.eq_ignore_ascii_case("CNY") {
        format!("¥{val:.2}")
    } else {
        format!("${val:.2}")
    }
}

pub(crate) fn escape_html(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn escape_md_cell(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\|"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '[' => out.push_str("\\["),
            ']' => out.push_str("\\]"),
            '`' => out.push('\''),
            '\r' | '\n' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn escape_md_code_span(raw: &str) -> String {
    let mut cleaned = String::with_capacity(raw.len());
    let mut max_bt_run = 0usize;
    let mut cur_bt_run = 0usize;
    for c in raw.chars() {
        match c {
            '|' => {
                cur_bt_run = 0;
                cleaned.push_str("\\|");
            }
            '\r' | '\n' => {
                cur_bt_run = 0;
                cleaned.push(' ');
            }
            c if c.is_control() => {
                cur_bt_run = 0;
            }
            '`' => {
                cur_bt_run += 1;
                max_bt_run = max_bt_run.max(cur_bt_run);
                cleaned.push('`');
            }
            c => {
                cur_bt_run = 0;
                cleaned.push(c);
            }
        }
    }
    let fence = "`".repeat(max_bt_run + 1);
    let needs_pad = cleaned.starts_with('`')
        || cleaned.ends_with('`')
        || (cleaned.starts_with(' ') && cleaned.ends_with(' ') && !cleaned.trim().is_empty());
    if needs_pad {
        format!("{fence} {cleaned} {fence}")
    } else {
        format!("{fence}{cleaned}{fence}")
    }
}

/// Generate a standalone offline Markdown or self-contained HTML security & AI cost report.
pub fn generate_weekly_report(
    days: u32,
    format: &str,
    out_path: Option<&Path>,
) -> Result<WeeklyReportResult> {
    let (norm_fmt, _ext, allowed_exts) =
        crate::system::resolve_markdown_or_html_export_format(format);
    let safe_out = if let Some(path) = out_path {
        Some(crate::system::validate_safe_cli_export_path(
            path,
            allowed_exts,
        )?)
    } else {
        None
    };
    let window_days = days.clamp(1, 365);
    let cfg = load_config();
    let home = dirs::home_dir();
    let cutoff = Utc::now() - chrono::Duration::days(window_days as i64);

    let now = Utc::now();
    let (cost, quotas, memory, guard_events, orphans, audit_rt) = std::thread::scope(|s| {
        let cfg_ref = &cfg;
        let home_ref = home.as_deref();
        let h_cost_quotas = s.spawn(move || {
            let snap = load_usage_events_shared(cfg_ref, false);
            let cost_rep = aggregate_events(&snap.events, snap.files_scanned, Some(window_days), cfg_ref);
            let quota_list = home_ref
                .map(|h| crate::quota::collect_offline_quotas_from_events(h, &snap.events, cfg_ref, now))
                .unwrap_or_default();
            (cost_rep, quota_list)
        });
        let h_mem = s.spawn(|| get_memory_overview_cached(&[], Duration::from_secs(30)));
        let h_guard = s.spawn(move || {
            read_guard_events(0)
                .into_iter()
                .filter(|e| e.timestamp >= cutoff)
                .collect::<Vec<_>>()
        });
        let h_orphans = s.spawn(scan_orphan_processes);
        let h_audit_rt = s.spawn(|| run_audit_runtime_parts(true, true));
        let (cost_rep, quota_list) = h_cost_quotas.join().unwrap_or_else(|_| {
            let snap = load_usage_events_shared(cfg_ref, false);
            let c = aggregate_events(&snap.events, snap.files_scanned, Some(window_days), cfg_ref);
            let q = home_ref
                .map(|h| crate::quota::collect_offline_quotas_from_events(h, &snap.events, cfg_ref, now))
                .unwrap_or_default();
            (c, q)
        });
        (
            cost_rep,
            quota_list,
            h_mem.join().unwrap_or_else(|_| crate::memory::MemoryOverview {
                projects: vec![],
                total_projects: 0,
                total_sources: 0,
                total_hallucinations: 0,
                total_conflicts: 0,
            }),
            h_guard.join().unwrap_or_default(),
            h_orphans.join().unwrap_or_default(),
            h_audit_rt.join().unwrap_or_default(),
        )
    });

    let project_paths: Vec<std::path::PathBuf> = memory
        .projects
        .iter()
        .filter(|p| !p.is_global)
        .map(|p| std::path::PathBuf::from(&p.path))
        .filter(|p| p.is_dir())
        .take(8)
        .collect();
    let audit_fs = run_audit_fs_part(dirs::home_dir().as_deref(), &project_paths);
    let audit = assemble_audit_report(audit_fs, audit_rt);

    let generated_at = Utc::now().to_rfc3339();
    let blocked_count = guard_events
        .iter()
        .filter(|e| e.decision == GuardDecision::Block)
        .count();
    let high_audit = audit
        .findings
        .iter()
        .filter(|f| matches!(f.severity, Severity::Critical | Severity::High))
        .count();
    let med_audit = audit
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Medium)
        .count();
    let real_projects: Vec<_> = memory.projects.iter().filter(|p| !p.is_global).collect();
    let avg_trust = if real_projects.is_empty() {
        100
    } else {
        real_projects
            .iter()
            .map(|p| p.trust_score as usize)
            .sum::<usize>()
            / real_projects.len()
    };

    let top_findings: Vec<(String, String, String)> = audit
        .findings
        .iter()
        .filter(|f| matches!(f.severity, Severity::Critical | Severity::High | Severity::Medium))
        .take(10)
        .map(|f| {
            (
                format!("{:?}", f.severity),
                crate::guard::redact_secrets_in_text(&f.title),
                crate::guard::redact_secrets_in_text(&f.target),
            )
        })
        .collect();

    let render_ctx = ReportRenderCtx {
        days: window_days,
        generated_at: &generated_at,
        cfg: &cfg,
        cost: &cost,
        high_audit,
        med_audit,
        blocked_count,
        avg_trust,
        total_projects: memory.total_projects,
        total_memory_issues: memory.total_hallucinations + memory.total_conflicts,
        orphan_count: orphans.len(),
        quota_count: quotas.len(),
        top_findings: &top_findings,
    };
    let content = if norm_fmt == "html" {
        render_html_report(&render_ctx)
    } else {
        render_markdown_report(&render_ctx)
    };

    let written_path = if let Some(path) = safe_out {
        crate::system::ensure_non_symlink_parent_dirs(&path)?;
        crate::system::write_private_export_file(&path, content.as_bytes())?;
        Some(path.display().to_string())
    } else {
        None
    };

    let summary = format!(
        "近 {window_days} 天 AI 消耗 {} · 缓存省 {} · 高危审计 {high_audit} · 护栏拦截 {blocked_count} · 记忆均分 {avg_trust}",
        fmt_money(cost.total.cost_usd, &cfg),
        fmt_money(cost.total.cache_savings_usd, &cfg)
    );

    Ok(WeeklyReportResult {
        format: norm_fmt.into(),
        days: window_days,
        generated_at,
        content,
        written_path,
        summary,
    })
}

struct ReportRenderCtx<'a> {
    days: u32,
    generated_at: &'a str,
    cfg: &'a CageConfig,
    cost: &'a CostReport,
    high_audit: usize,
    med_audit: usize,
    blocked_count: usize,
    avg_trust: usize,
    total_projects: usize,
    total_memory_issues: usize,
    orphan_count: usize,
    quota_count: usize,
    top_findings: &'a [(String, String, String)],
}

fn render_markdown_report(ctx: &ReportRenderCtx<'_>) -> String {
    let ReportRenderCtx {
        days,
        generated_at,
        cfg,
        cost,
        high_audit,
        med_audit,
        blocked_count,
        avg_trust,
        total_projects,
        total_memory_issues,
        orphan_count,
        quota_count,
        top_findings,
    } = *ctx;
    let mut md = format!(
        "# Cage 安全与 AI 成本周报 · 近 {days} 天\n\n- 生成时间：`{generated_at}`\n- 总消耗：**{}** · Prompt Cache 节省 **{}** · {} 轮对话\n- 安全态势：高危/严重审计 **{}** · 中危 **{}** · 护栏拦截 **{}** · 孤儿进程 **{}**\n- 项目记忆：**{}** 个项目 · 平均可信度 **{} / 100** · 待处理漂移/冲突 **{}**\n- 已追踪订阅配额：**{}** 项\n\n",
        fmt_money(cost.total.cost_usd, cfg),
        fmt_money(cost.total.cache_savings_usd, cfg),
        cost.total.turns,
        high_audit,
        med_audit,
        blocked_count,
        orphan_count,
        total_projects,
        avg_trust,
        total_memory_issues,
        quota_count,
    );

    let md_cell = |s: &str| escape_md_cell(&crate::guard::redact_secrets_in_text(s));
    let md_code = |s: &str| escape_md_code_span(&crate::guard::redact_secrets_in_text(s));

    if !cost.by_source.is_empty() {
        md.push_str("## 按 Agent 消耗分布\n\n| Agent | 消耗 | 会话数 | 对话轮数 |\n| --- | ---: | ---: | ---: |\n");
        for s in &cost.by_source {
            md.push_str(&format!(
                "| {} | {} | {} | {} |\n",
                md_cell(&s.source),
                fmt_money(s.usage.cost_usd, cfg),
                s.sessions,
                s.usage.turns
            ));
        }
        md.push('\n');
    }

    if !cost.by_project.is_empty() {
        md.push_str("## Top 项目消耗\n\n| 项目 | 消耗 | 轮数 | 缓存节省 |\n| --- | ---: | ---: | ---: |\n");
        for p in cost.by_project.iter().take(10) {
            md.push_str(&format!(
                "| {} | {} | {} | {} |\n",
                md_code(&p.project),
                fmt_money(p.usage.cost_usd, cfg),
                p.usage.turns,
                fmt_money(p.usage.cache_savings_usd, cfg)
            ));
        }
        md.push('\n');
    }

    if !cost.top_sessions.is_empty() {
        md.push_str("## 高耗能会话诊断\n\n| 项目 | Agent | 模型 | 消耗 | 轮数 | 诊断 |\n| --- | --- | --- | ---: | ---: | --- |\n");
        for s in cost.top_sessions.iter().take(10) {
            md.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} |\n",
                md_code(&s.project),
                md_cell(&s.source),
                md_code(&s.model),
                fmt_money(s.cost_usd, cfg),
                s.turns,
                md_cell(&s.diagnosis_code)
            ));
        }
        md.push('\n');
    }

    if !top_findings.is_empty() {
        md.push_str("## 重点安全体检项\n\n| 级别 | 标题 | 目标 |\n| --- | --- | --- |\n");
        for (sev, title, target) in top_findings {
            md.push_str(&format!(
                "| {} | {} | {} |\n",
                md_cell(sev),
                md_cell(title),
                md_code(target)
            ));
        }
        md.push('\n');
    }

    md
}

fn render_html_report(ctx: &ReportRenderCtx<'_>) -> String {
    let ReportRenderCtx {
        days,
        generated_at,
        cfg,
        cost,
        high_audit,
        med_audit,
        blocked_count,
        avg_trust,
        total_projects,
        total_memory_issues,
        orphan_count,
        quota_count,
        top_findings,
    } = *ctx;
    let html_safe = |s: &str| escape_html(&crate::guard::redact_secrets_in_text(s));
    let mut source_rows = String::new();
    for s in &cost.by_source {
        source_rows.push_str(&format!(
            "<tr><td>{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td></tr>",
            html_safe(&s.source),
            escape_html(&fmt_money(s.usage.cost_usd, cfg)),
            s.sessions,
            s.usage.turns
        ));
    }
    let mut proj_rows = String::new();
    for p in cost.by_project.iter().take(10) {
        proj_rows.push_str(&format!(
            "<tr><td><code>{}</code></td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td></tr>",
            html_safe(&p.project),
            escape_html(&fmt_money(p.usage.cost_usd, cfg)),
            p.usage.turns,
            escape_html(&fmt_money(p.usage.cache_savings_usd, cfg))
        ));
    }
    let mut session_rows = String::new();
    for s in cost.top_sessions.iter().take(10) {
        session_rows.push_str(&format!(
            "<tr><td><code>{}</code></td><td>{}</td><td><code>{}</code></td><td class=\"num\">{}</td><td class=\"num\">{}</td><td>{}</td></tr>",
            html_safe(&s.project),
            html_safe(&s.source),
            html_safe(&s.model),
            escape_html(&fmt_money(s.cost_usd, cfg)),
            s.turns,
            html_safe(&s.diagnosis_code)
        ));
    }
    let mut finding_rows = String::new();
    for (sev, title, target) in top_findings {
        finding_rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td><code>{}</code></td></tr>",
            html_safe(sev),
            html_safe(title),
            html_safe(target)
        ));
    }
    let source_section = if source_rows.is_empty() {
        String::new()
    } else {
        format!("<h2>按 Agent 消耗分布</h2><table><thead><tr><th>Agent</th><th class=\"num\">消耗</th><th class=\"num\">会话</th><th class=\"num\">轮数</th></tr></thead><tbody>{source_rows}</tbody></table>")
    };
    let proj_section = if proj_rows.is_empty() {
        String::new()
    } else {
        format!("<h2>Top 项目消耗</h2><table><thead><tr><th>项目</th><th class=\"num\">消耗</th><th class=\"num\">轮数</th><th class=\"num\">缓存节省</th></tr></thead><tbody>{proj_rows}</tbody></table>")
    };
    let sessions_section = if session_rows.is_empty() {
        String::new()
    } else {
        format!("<h2>高耗能会话诊断</h2><table><thead><tr><th>项目</th><th>Agent</th><th>模型</th><th class=\"num\">消耗</th><th class=\"num\">轮数</th><th>诊断</th></tr></thead><tbody>{session_rows}</tbody></table>")
    };
    let findings_section = if finding_rows.is_empty() {
        String::new()
    } else {
        format!("<h2>重点安全体检项</h2><table><thead><tr><th>级别</th><th>问题</th><th>目标</th></tr></thead><tbody>{finding_rows}</tbody></table>")
    };
    format!(
        r#"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Cage 安全与 AI 成本周报</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", sans-serif; color: #1d1d1f; background: #f5f5f7; margin: 0; padding: 32px; }}
  .wrap {{ max-width: 920px; margin: 0 auto; background: #fff; border-radius: 14px; padding: 28px 32px; box-shadow: 0 2px 12px rgba(0,0,0,0.06); }}
  h1 {{ font-size: 22px; margin: 0 0 6px; }}
  .meta {{ color: #6e6e73; font-size: 13px; margin-bottom: 22px; }}
  .grid {{ display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; margin-bottom: 24px; }}
  .kpi {{ background: #f5f5f7; border-radius: 10px; padding: 14px; }}
  .kpi .k {{ font-size: 12px; color: #6e6e73; }}
  .kpi .v {{ font-size: 20px; font-weight: 700; margin-top: 4px; font-variant-numeric: tabular-nums; }}
  h2 {{ font-size: 15px; margin: 22px 0 10px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #e5e5ea; }}
  th {{ color: #6e6e73; font-weight: 600; }}
  .num {{ text-align: right; font-variant-numeric: tabular-nums; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>Cage 安全与 AI 成本周报 · 近 {days} 天</h1>
  <div class="meta">生成时间 {} · 订阅配额追踪 {quota_count} 项 · 孤儿进程 {orphan_count}</div>
  <div class="grid">
    <div class="kpi"><div class="k">总消耗</div><div class="v">{}</div></div>
    <div class="kpi"><div class="k">缓存节省</div><div class="v">{}</div></div>
    <div class="kpi"><div class="k">高危审计 / 拦截</div><div class="v">{high_audit} / {blocked_count}</div></div>
    <div class="kpi"><div class="k">记忆均分 · {total_projects} 项目</div><div class="v">{avg_trust} / 100</div></div>
  </div>
  <div class="meta">中危审计 {med_audit} · 记忆漂移/冲突 {total_memory_issues} · 累计对话 {} 轮</div>
  {source_section}
  {proj_section}
  {sessions_section}
  {findings_section}
</div>
</body>
</html>
"#,
        escape_html(generated_at),
        escape_html(&fmt_money(cost.total.cost_usd, cfg)),
        escape_html(&fmt_money(cost.total.cache_savings_usd, cfg)),
        cost.total.turns
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn renders_markdown_and_escaped_html_reports() {
        let cfg = CageConfig::default();
        let cost = CostReport {
            days_window: Some(7),
            files_scanned: 1,
            total: Default::default(),
            by_day: vec![],
            by_model: vec![],
            by_project: vec![crate::cost::ProjectCostRow {
                project: "<script>alert(1)</script>".into(),
                usage: Default::default(),
            }],
            by_source: vec![],
            top_sessions: vec![],
            notes: vec![],
        };
        let findings = vec![(
            "Critical".to_string(),
            "未忽略 .env".to_string(),
            "/repo/.env".to_string(),
        )];
        let ctx = ReportRenderCtx {
            days: 7,
            generated_at: "2026-12-01T00:00:00Z",
            cfg: &cfg,
            cost: &cost,
            high_audit: 1,
            med_audit: 2,
            blocked_count: 3,
            avg_trust: 94,
            total_projects: 4,
            total_memory_issues: 0,
            orphan_count: 1,
            quota_count: 2,
            top_findings: &findings,
        };
        let md = render_markdown_report(&ctx);
        assert!(md.contains("Cage 安全与 AI 成本周报"));
        assert!(md.contains("94 / 100"));
        assert!(md.contains("重点安全体检项"));

        let html = render_html_report(&ctx);
        assert!(html.contains("<!doctype html>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("重点安全体检项"));

        let escaped = escape_md_cell("foo\\|bar <img src=x> [click](https://evil)\x07\nnext");
        assert_eq!(
            escaped,
            "foo\\\\\\|bar &lt;img src=x&gt; \\[click\\](https://evil) next"
        );
        assert_eq!(
            escape_md_code_span("/repo/<demo>[1]|a"),
            "`/repo/<demo>[1]\\|a`"
        );
        assert_eq!(
            escape_md_code_span("has `tick` inside"),
            "``has `tick` inside``"
        );
        assert!(
            md.contains("| `<script>alert(1)</script>` |"),
            "markdown code spans must not double-escape angle brackets into literal &lt;: {md}"
        );
    }

    #[test]
    fn generate_weekly_report_rejects_symlinks_and_sensitive_targets() {
        let base = std::env::temp_dir().join(format!("cage_rep_sec_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let victim = base.join("victim.md");
        fs::write(&victim, "KEEP\n").unwrap();

        #[cfg(unix)]
        {
            let sym = base.join("sym_report.md");
            std::os::unix::fs::symlink(&victim, &sym).unwrap();
            assert!(generate_weekly_report(7, "md", Some(&sym)).is_err());
            assert_eq!(fs::read_to_string(&victim).unwrap(), "KEEP\n");
        }

        assert!(generate_weekly_report(7, "md", Some(&base.join(".zshrc"))).is_err());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn read_guard_events_zero_returns_all_and_refuses_symlink() {
        let base = std::env::temp_dir().join(format!("cage_guard_zero_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let log = base.join("guard-events.jsonl");
        let ev1 = crate::guard::GuardEvent {
            timestamp: Utc::now(),
            tool_name: "Bash".into(),
            decision: GuardDecision::Block,
            rule_id: Some("RM_RF".into()),
            excerpt: "rm -rf /".into(),
            reason: "blocked".into(),
        };
        let ev2 = crate::guard::GuardEvent {
            timestamp: Utc::now(),
            tool_name: "Bash".into(),
            decision: GuardDecision::Warn,
            rule_id: Some("CURL".into()),
            excerpt: "curl example.com".into(),
            reason: "warn".into(),
        };
        let body = format!(
            "{}\n{}\n",
            serde_json::to_string(&ev1).unwrap(),
            serde_json::to_string(&ev2).unwrap()
        );
        fs::write(&log, body).unwrap();

        let all = crate::guard::read_guard_events_from_path(&log, 0);
        assert_eq!(all.len(), 2, "limit == 0 must return all guard events for weekly reports");
        assert_eq!(
            all.iter().filter(|e| e.decision == GuardDecision::Block).count(),
            1
        );
        let one = crate::guard::read_guard_events_from_path(&log, 1);
        assert_eq!(one.len(), 1);

        #[cfg(unix)]
        {
            let sym = base.join("sym-guard.jsonl");
            std::os::unix::fs::symlink(&log, &sym).unwrap();
            assert!(
                crate::guard::read_guard_events_from_path(&sym, 0).is_empty(),
                "symlinked guard log must be refused"
            );
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn phase25_report_redacts_secrets_in_markdown_and_html() {
        let secret = ["sk-proj-", "AbCdEfGhIjKlMnOpQrStUvWxYz123456"].concat();
        let now = Utc::now();
        let cfg = CageConfig::default();
        let ev = crate::cost::UsageEvent {
            session_id: "s1".into(),
            source: "Claude Code".into(),
            model: format!("custom-{secret}"),
            raw_model: None,
            project: format!("/work/proj-{secret}"),
            timestamp: now,
            date: now.date_naive(),
            input_tokens: 1000,
            cache_write_tokens: 0,
            cache_read_tokens: 0,
            output_tokens: 500,
            dedup_id: None,
        };
        let cost = crate::cost::aggregate_events(&[ev], 1, Some(7), &cfg);
        let findings = vec![(
            "High".into(),
            format!("Leaked {secret}"),
            ["https://user", ":", &secret, "@example.com"].concat(),
        )];
        let ctx = ReportRenderCtx {
            days: 7,
            generated_at: "2026-12-01T00:00:00Z",
            cfg: &cfg,
            cost: &cost,
            high_audit: 1,
            med_audit: 0,
            blocked_count: 0,
            avg_trust: 100,
            total_projects: 1,
            total_memory_issues: 0,
            orphan_count: 0,
            quota_count: 0,
            top_findings: &findings,
        };
        let md = render_markdown_report(&ctx);
        let html = render_html_report(&ctx);
        assert!(!md.contains(&secret), "markdown report leaked secret: {md}");
        assert!(!html.contains(&secret), "html report leaked secret: {html}");
    }
}
