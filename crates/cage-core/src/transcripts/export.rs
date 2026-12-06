use super::*;
use super::replay::replay_session_transcript_in;

/// Export a session replay as a DLP-redacted Markdown or self-contained HTML report.
pub fn export_session_transcript(
    session_ref: &str,
    format: &str,
    redact: bool,
    anonymize_paths: bool,
    out_path: Option<&Path>,
) -> Result<SessionExportResult> {
    let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("/"));
    let cfg = load_config();
    export_session_transcript_in(
        &home,
        &cfg,
        session_ref,
        format,
        redact,
        anonymize_paths,
        out_path,
    )
}

pub(crate) fn export_session_transcript_in(
    home: &Path,
    cfg: &CageConfig,
    session_ref: &str,
    format: &str,
    redact: bool,
    anonymize_paths: bool,
    out_path: Option<&Path>,
) -> Result<SessionExportResult> {
    let trimmed_fmt = format.trim();
    let is_html =
        trimmed_fmt.eq_ignore_ascii_case("html") || trimmed_fmt.eq_ignore_ascii_case("htm");
    let norm_fmt = if is_html { "html" } else { "markdown" };
    let allowed_exts: &[&str] = if is_html {
        &["html", "htm"]
    } else {
        &["md", "markdown"]
    };
    let safe_out = if let Some(path) = out_path {
        Some(crate::system::validate_safe_cli_export_path_in(
            path,
            allowed_exts,
            Some(home),
            &std::env::temp_dir(),
            false,
        )?)
    } else {
        None
    };

    let replay = replay_session_transcript_in(home, cfg, session_ref, redact, anonymize_paths, 400)?;

    let content = if norm_fmt == "html" {
        render_replay_html(&replay)
    } else {
        render_replay_markdown(&replay)
    };

    let written_path = if let Some(path) = safe_out {
        crate::system::ensure_non_symlink_parent_dirs(&path)?;
        crate::system::write_private_export_file(&path, content.as_bytes())?;
        Some(path.display().to_string())
    } else {
        None
    };

    let summary = format!(
        "{} · {} · {} 轮 · ${:.3}{}",
        replay.agent_name,
        replay.project,
        replay.total_turns,
        replay.total_cost_usd,
        if redact { " · 已脱敏" } else { "" }
    );

    Ok(SessionExportResult {
        session_id: replay.session_id,
        format: norm_fmt.into(),
        redacted: redact,
        anonymized_paths: anonymize_paths,
        written_path,
        content,
        summary,
    })
}

pub(crate) fn sanitize_inline_md(raw: &str) -> String {
    raw.chars()
        .map(|c| match c {
            '\r' | '\n' | '\t' => ' ',
            '`' => '\'',
            c if c.is_control() => ' ',
            other => other,
        })
        .collect::<String>()
        .trim()
        .to_string()
}

pub(crate) fn sanitize_md_prose(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in sanitize_inline_md(raw).chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '[' | ']' | '\\' | '!' => {
                out.push('\\');
                out.push(c);
            }
            other => out.push(other),
        }
    }
    out
}

pub(crate) fn dynamic_md_fence(body: &str) -> String {
    let mut max_run = 0usize;
    let mut cur = 0usize;
    for b in body.bytes() {
        if b == b'`' {
            cur += 1;
            if cur > max_run {
                max_run = cur;
            }
        } else {
            cur = 0;
        }
    }
    "`".repeat(max_run.max(3) + 1)
}

fn render_replay_markdown(r: &SessionReplayReport) -> String {
    let mut md = format!(
        "# 会话回放 · {} ({})\n\n- 项目：`{}`\n- 模型：`{}`\n- 轮次：**{}** · 总费用：**${:.4}** · 缓存命中：**{}%** · 估算缓存浪费：**${:.4}**\n- DLP 脱敏：{}\n\n---\n\n",
        sanitize_md_prose(&r.agent_name),
        sanitize_md_prose(&r.session_id),
        sanitize_inline_md(&r.project),
        sanitize_inline_md(r.model.as_deref().unwrap_or("—")),
        r.total_turns,
        r.total_cost_usd,
        r.cache_hit_pct,
        r.total_wasted_usd,
        if r.redacted { "已启用" } else { "关闭" },
    );

    for t in &r.turns {
        let role_label = match t.role.as_str() {
            "user" => "用户",
            "tool" => "工具输出",
            _ => "助手",
        };
        let ts = sanitize_md_prose(t.timestamp.as_deref().unwrap_or(""));
        let cost_part = if t.turn_cost_usd > 0.0 {
            format!(" · ${:.4}", t.turn_cost_usd)
        } else {
            String::new()
        };
        md.push_str(&format!("### #{}: {role_label} {ts}{cost_part}\n\n", t.turn_index));
        if !t.tools_called.is_empty() {
            let safe_tools: Vec<String> = t
                .tools_called
                .iter()
                .map(|x| sanitize_inline_md(x))
                .collect();
            md.push_str(&format!("**调用工具**：`{}`\n\n", safe_tools.join("`, `")));
        }
        if let Some(ref hint) = t.cache_waste_hint {
            md.push_str(&format!(
                "> 缓存浪费告警（+${:.4}）：{}\n\n",
                t.cache_waste_usd,
                sanitize_md_prose(hint)
            ));
        }
        if !t.text.is_empty() {
            let fence = dynamic_md_fence(&t.text);
            md.push_str(&format!("{fence}text\n{}\n{fence}\n\n", t.text));
        }
    }
    md
}

fn render_replay_html(r: &SessionReplayReport) -> String {
    let mut cards = String::new();
    for t in &r.turns {
        let role_cls = match t.role.as_str() {
            "user" => "user",
            "tool" => "tool",
            _ => "assistant",
        };
        let role_label = match t.role.as_str() {
            "user" => "用户",
            "tool" => "工具输出",
            _ => "助手",
        };
        let tools_html = if t.tools_called.is_empty() {
            String::new()
        } else {
            format!(
                "<div class=\"tools\">工具：{}</div>",
                t.tools_called
                    .iter()
                    .map(|x| format!("<code>{}</code>", escape_html(x)))
                    .collect::<Vec<_>>()
                    .join(" ")
            )
        };
        let waste_html = if let Some(ref hint) = t.cache_waste_hint {
            format!(
                "<div class=\"waste\">缓存浪费 +${:.4} · {}</div>",
                t.cache_waste_usd,
                escape_html(hint)
            )
        } else {
            String::new()
        };
        let cost_html = if t.turn_cost_usd > 0.0 {
            format!("<span class=\"cost\">${:.4}</span>", t.turn_cost_usd)
        } else {
            String::new()
        };
        cards.push_str(&format!(
            "<div class=\"turn {role_cls}\"><div class=\"hd\"><strong>#{} {role_label}</strong><span class=\"ts\">{}</span>{cost_html}</div>{tools_html}{waste_html}<pre>{}</pre></div>",
            t.turn_index,
            escape_html(t.timestamp.as_deref().unwrap_or("")),
            escape_html(&t.text)
        ));
    }
    format!(
        r#"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Cage 会话回放 · {}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", sans-serif; color: #1d1d1f; background: #f5f5f7; margin: 0; padding: 28px; }}
  .wrap {{ max-width: 920px; margin: 0 auto; background: #fff; border-radius: 14px; padding: 26px 30px; box-shadow: 0 2px 12px rgba(0,0,0,0.06); }}
  h1 {{ font-size: 20px; margin: 0 0 6px; }}
  .meta {{ color: #6e6e73; font-size: 13px; margin-bottom: 18px; }}
  .turn {{ border: 1px solid #e5e5ea; border-radius: 10px; padding: 12px 14px; margin-bottom: 12px; }}
  .turn.user {{ background: #f5f9ff; border-color: #d6e4ff; }}
  .turn.tool {{ background: #fafafa; }}
  .hd {{ display: flex; gap: 10px; align-items: center; font-size: 12px; margin-bottom: 6px; }}
  .ts {{ color: #6e6e73; }}
  .cost {{ margin-left: auto; font-variant-numeric: tabular-nums; font-weight: 600; }}
  .tools {{ font-size: 12px; color: #6e6e73; margin-bottom: 6px; }}
  .waste {{ background: #fff3e0; color: #a15c00; padding: 6px 10px; border-radius: 6px; font-size: 12px; margin-bottom: 8px; }}
  pre {{ white-space: pre-wrap; word-break: break-word; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px; margin: 0; line-height: 1.5; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>{} · {}</h1>
  <div class="meta">项目 {} · {} 轮 · 总计 ${:.4} · 缓存命中 {}% · 浪费 ${:.4}{}</div>
  {cards}
</div>
</body>
</html>
"#,
        escape_html(&r.session_id),
        escape_html(&r.agent_name),
        escape_html(&r.session_id),
        escape_html(&r.project),
        r.total_turns,
        r.total_cost_usd,
        r.cache_hit_pct,
        r.total_wasted_usd,
        if r.redacted { " · 已 DLP 脱敏" } else { "" },
    )
}

