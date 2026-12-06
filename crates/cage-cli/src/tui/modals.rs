use super::state::{AppState, CheckpointDiffModalState, DiffModalState, KillTarget};
use crate::format::format_bytes;
use cage_core::approval::PendingApprovalRequest;
use cage_core::checkpoint::CheckpointItem;
use cage_core::guard::redact_secrets_in_text;
use chrono::{Local, Utc};
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};
use ratatui::Frame;

pub(super) fn draw_global_approval_strip(
    f: &mut Frame,
    area: Rect,
    req: &PendingApprovalRequest,
    total: usize,
    app: &mut AppState,
) {
    let rem_secs = (req.expires_at - Utc::now()).num_seconds().max(0);
    let summary = redact_secrets_in_text(&req.summary);
    let project = redact_secrets_in_text(&req.project);
    let badge = format!(" APPROVAL · {total} · {rem_secs}s ");
    let line1 = Line::from(vec![
        Span::styled(
            badge,
            Style::default()
                .fg(Color::Black)
                .bg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(" {} · {} · {} ", req.agent, project, req.tool_name),
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(summary),
    ]);

    let allow_lbl = " [A] Allow ";
    let deny_lbl = " [D] Deny ";
    let inspect_lbl = " [v] Inspect ";
    let line2 = Line::from(vec![
        Span::styled(
            allow_lbl,
            Style::default()
                .fg(Color::Black)
                .bg(Color::Green)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
        Span::styled(
            deny_lbl,
            Style::default()
                .fg(Color::White)
                .bg(Color::Red)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
        Span::styled(
            inspect_lbl,
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("  id: {}", req.request_id),
            Style::default().fg(Color::Gray),
        ),
    ]);

    let btn_y = area.y.saturating_add(1);
    if area.height >= 2 {
        let ax = area.x;
        let aw = allow_lbl.chars().count() as u16;
        let dx = ax.saturating_add(aw).saturating_add(1);
        let dw = deny_lbl.chars().count() as u16;
        let ix = dx.saturating_add(dw).saturating_add(1);
        let iw = inspect_lbl.chars().count() as u16;
        app.approval_allow_rect = Rect::new(ax, btn_y, aw, 1);
        app.approval_deny_rect = Rect::new(dx, btn_y, dw, 1);
        app.approval_inspect_rect = Rect::new(ix, btn_y, iw, 1);
    }

    let strip = Paragraph::new(vec![line1, line2]).style(Style::default().bg(Color::DarkGray));
    f.render_widget(strip, area);
}

pub(super) fn draw_approval_inspect_modal(f: &mut Frame, req: &PendingApprovalRequest) {
    let popup = centered_rect_min(74, 54, 54, 14, f.area());
    f.render_widget(Clear, popup);
    let rem_secs = (req.expires_at - Utc::now()).num_seconds().max(0);
    let created_local = req.created_at.with_timezone(&Local).format("%H:%M:%S");
    let mut lines = vec![
        Line::from(Span::styled(
            format!("{} · {} · {}", req.agent, req.tool_name, req.request_id),
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
        )),
        Line::from(format!(
            "Project: {} · Created: {} · Expires in: {}s",
            redact_secrets_in_text(&req.project),
            created_local,
            rem_secs
        )),
    ];
    if let Some(ref cwd) = req.cwd {
        lines.push(Line::from(format!("CWD: {}", redact_secrets_in_text(cwd))));
    }
    if let Some(ref verdict) = req.rule_verdict {
        lines.push(Line::from(Span::styled(
            format!("Rule Verdict: {}", redact_secrets_in_text(verdict)),
            Style::default().fg(Color::Cyan),
        )));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Request Summary",
        Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
    )));
    lines.push(Line::from(redact_secrets_in_text(&req.summary)));
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "[A/y] Allow   [D/n] Deny   [Esc/v] Close",
        Style::default().fg(Color::White).add_modifier(Modifier::BOLD),
    )));

    let modal = Paragraph::new(lines)
        .wrap(Wrap { trim: true })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" PermissionRequest Inspector ")
                .border_style(Style::default().fg(Color::Yellow)),
        );
    f.render_widget(modal, popup);
}

pub(super) fn draw_prune_modal(f: &mut Frame, keep: usize, total: usize) {
    let popup = centered_rect_min(60, 32, 46, 9, f.area());
    f.render_widget(Clear, popup);
    let to_remove = total.saturating_sub(keep);
    let text = vec![
        Line::from(Span::styled(
            format!("Prune old shadow checkpoints keeping newest {keep}?"),
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(format!(
            "Current snapshots: {total} · Will remove: {to_remove} · Keep: {keep}"
        )),
        Line::from(""),
        Line::from(Span::styled(
            "Press [y] or [Enter] to prune, [n] or [Esc] to cancel.",
            Style::default().fg(Color::White),
        )),
    ];
    let modal = Paragraph::new(text)
        .wrap(Wrap { trim: true })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Confirm Checkpoint Prune ")
                .border_style(Style::default().fg(Color::Yellow)),
        );
    f.render_widget(modal, popup);
}

pub(super) fn draw_restore_modal(f: &mut Frame, ckpt: &CheckpointItem) {
    let popup = centered_rect_min(62, 34, 48, 10, f.area());
    f.render_widget(Clear, popup);
    let text = vec![
        Line::from(Span::styled(
            format!("Restore working tree to checkpoint {}?", ckpt.id),
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(format!(
            "Label: {} · Branch: {} · Files: {}",
            redact_secrets_in_text(&ckpt.label),
            redact_secrets_in_text(&ckpt.branch),
            ckpt.changed_files
        )),
        Line::from("An automatic pre-restore safety snapshot will be created first."),
        Line::from(""),
        Line::from(Span::styled(
            "Press [y] to restore, [n] or [Esc] to cancel.",
            Style::default().fg(Color::White),
        )),
    ];
    let modal = Paragraph::new(text)
        .wrap(Wrap { trim: true })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Confirm Checkpoint Restore ")
                .border_style(Style::default().fg(Color::Yellow)),
        );
    f.render_widget(modal, popup);
}

fn char_display_width(ch: char) -> usize {
    let mut buf = [0u8; 4];
    Span::raw(&*ch.encode_utf8(&mut buf)).width()
}

pub(super) fn wrapped_line_count(lines: &[Line], inner_width: u16) -> usize {
    let max_w = (inner_width.max(1)) as usize;
    let mut total = 0usize;
    for line in lines {
        let text: String = line.spans.iter().map(|s| s.content.as_ref()).collect();
        if text.is_empty() {
            total += 1;
            continue;
        }
        let mut rows = 1usize;
        let mut col = 0usize;
        let mut chars = text.chars().peekable();
        while let Some(&ch) = chars.peek() {
            if ch.is_whitespace() {
                chars.next();
                let cw = char_display_width(ch).max(1);
                if col + cw > max_w {
                    rows += 1;
                    col = cw.min(max_w);
                } else {
                    col += cw;
                }
                continue;
            }
            let mut word = String::new();
            let mut word_w = 0usize;
            while let Some(&c) = chars.peek() {
                if c.is_whitespace() {
                    break;
                }
                chars.next();
                word.push(c);
                word_w += char_display_width(c);
            }
            if col > 0 && col + word_w > max_w {
                rows += 1;
                col = 0;
            }
            if word_w <= max_w {
                col += word_w;
            } else {
                for wc in word.chars() {
                    let cw = char_display_width(wc);
                    if col > 0 && col + cw > max_w {
                        rows += 1;
                        col = cw;
                    } else {
                        col += cw;
                    }
                }
            }
        }
        total += rows;
    }
    total
}

pub(super) fn draw_checkpoint_diff_modal(f: &mut Frame, modal: &mut CheckpointDiffModalState) {
    let popup = centered_rect_min(86, 82, 58, 14, f.area());
    f.render_widget(Clear, popup);
    let inner_w = popup.width.saturating_sub(2);
    let inner_h = popup.height.saturating_sub(2) as usize;
    let mut lines: Vec<Line> = Vec::new();
    let title = if let Some(ref rep) = modal.report {
        lines.push(Line::from(Span::styled(
            format!(
                "Checkpoint {} · {} · {} files · +{} -{}",
                rep.checkpoint_id,
                redact_secrets_in_text(&rep.label),
                rep.changed_files.len(),
                rep.additions,
                rep.deletions
            ),
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(""));
        if rep.patch.trim().is_empty() {
            lines.push(Line::from("Working tree matches this shadow checkpoint."));
        } else {
            for raw_line in rep.patch.lines().take(240) {
                let safe = redact_secrets_in_text(raw_line);
                let style = if safe.starts_with('+') && !safe.starts_with("+++") {
                    Style::default().fg(Color::Green)
                } else if safe.starts_with('-') && !safe.starts_with("---") {
                    Style::default().fg(Color::Red)
                } else if safe.starts_with("@@") {
                    Style::default().fg(Color::Cyan)
                } else {
                    Style::default().fg(Color::Gray)
                };
                lines.push(Line::from(Span::styled(safe, style)));
            }
        }
        let visual_lines = wrapped_line_count(&lines, inner_w);
        let max_scroll = visual_lines
            .saturating_sub(inner_h.max(1))
            .min(u16::MAX as usize) as u16;
        if modal.scroll > max_scroll {
            modal.scroll = max_scroll;
        }
        format!(
            " Checkpoint Diff — {} · L{}/{} · Esc/d Close ",
            rep.checkpoint_id,
            (modal.scroll as usize + 1).min(visual_lines.max(1)),
            visual_lines.max(1)
        )
    } else if modal.loading {
        modal.scroll = 0;
        lines.push(Line::from(Span::styled(
            "Loading checkpoint diff...",
            Style::default().fg(Color::Yellow),
        )));
        format!(" Checkpoint Diff — {} · Esc/d Close ", modal.checkpoint_id)
    } else {
        let err = modal.error.as_deref().unwrap_or("Unable to load checkpoint diff.");
        lines.push(Line::from(Span::styled(
            redact_secrets_in_text(err),
            Style::default().fg(Color::Red),
        )));
        let visual_lines = wrapped_line_count(&lines, inner_w);
        let max_scroll = visual_lines
            .saturating_sub(inner_h.max(1))
            .min(u16::MAX as usize) as u16;
        if modal.scroll > max_scroll {
            modal.scroll = max_scroll;
        }
        format!(" Checkpoint Diff Error — {} · Esc/d Close ", modal.checkpoint_id)
    };

    let widget = Paragraph::new(lines)
        .scroll((modal.scroll, 0))
        .wrap(Wrap { trim: false })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(title)
                .border_style(Style::default().fg(Color::Cyan)),
        );
    f.render_widget(widget, popup);
}

pub(super) fn draw_help_modal(f: &mut Frame) {
    let popup = centered_rect_min(68, 72, 54, 16, f.area());
    f.render_widget(Clear, popup);
    let lines = vec![
        Line::from(Span::styled(
            "Navigation & Views",
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        )),
        Line::from("  1-7 / Tab / Shift+Tab   Switch tabs or click tab bar"),
        Line::from("  j / k / PgUp / PgDn     Move selection · g / G jump top / bottom"),
        Line::from("  /                       Live filter current tab rows"),
        Line::from("  r                       Full background refresh"),
        Line::from(""),
        Line::from(Span::styled(
            "Global Approvals & Actions",
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        )),
        Line::from("  A / D / v               Allow / Deny / Inspect approval on any tab"),
        Line::from("  x                       Terminate selected session or port"),
        Line::from("  a                       Ack attention on Sessions · Toggle All on Ports"),
        Line::from("  t                       Toggle Guard Events vs Tool Trace"),
        Line::from("  Enter / d               Open Diff modal on Worktrees or Checkpoints"),
        Line::from("  n / R / p               Create / Restore / Prune snapshot on Checkpoints"),
        Line::from("  ? / Esc / q / Ctrl+C    Help / Close modal or filter / Quit"),
    ];
    let modal = Paragraph::new(lines)
        .wrap(Wrap { trim: true })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Cage TUI Shortcuts · Esc/? Close ")
                .border_style(Style::default().fg(Color::Cyan)),
        );
    f.render_widget(modal, popup);
}

pub(super) fn draw_kill_modal(f: &mut Frame, target: &KillTarget) {
    let popup = centered_rect_min(58, 32, 46, 9, f.area());
    f.render_widget(Clear, popup);
    let (title, header_line, detail_line) = match target {
        KillTarget::Port(p) => (
            " Confirm Port Release ",
            format!("Send SIGTERM to PID {} on port :{}?", p.pid, p.port),
            format!(
                "Process: {} · {} · RAM: {}",
                p.process_name,
                p.framework,
                format_bytes(p.memory_bytes)
            ),
        ),
        KillTarget::Session {
            pid,
            agent_name,
            project_name,
            memory_bytes,
        } => (
            " Confirm Session Termination ",
            format!("Send SIGTERM to PID {} · {}?", pid, agent_name),
            format!(
                "Project: {} · RAM: {}",
                redact_secrets_in_text(project_name),
                format_bytes(*memory_bytes)
            ),
        ),
    };
    let text = vec![
        Line::from(Span::styled(
            header_line,
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(detail_line),
        Line::from(""),
        Line::from(Span::styled(
            "Press [y] to terminate, [n] or [Esc] to cancel.",
            Style::default().fg(Color::White),
        )),
    ];
    let modal = Paragraph::new(text)
        .wrap(Wrap { trim: true })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(title)
                .border_style(Style::default().fg(Color::Red)),
        );
    f.render_widget(modal, popup);
}

pub(super) fn draw_diff_modal(f: &mut Frame, modal: &mut DiffModalState) {
    let popup = centered_rect_min(86, 82, 58, 14, f.area());
    f.render_widget(Clear, popup);
    let inner_w = popup.width.saturating_sub(2);
    let inner_h = popup.height.saturating_sub(2) as usize;

    let mut lines: Vec<Line> = Vec::new();
    let title = if let Some(ref rep) = modal.report {
        lines.push(Line::from(vec![
            Span::styled(
                format!(
                    "Branch: {} · Base: {} · ",
                    redact_secrets_in_text(&rep.branch),
                    redact_secrets_in_text(&rep.base_ref)
                ),
                Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!(
                "{} files · +{} -{} · Secrets: {}",
                rep.total_files,
                rep.total_additions,
                rep.total_deletions,
                rep.secret_scan.findings.len()
            )),
        ]));
        if !rep.secret_scan.findings.is_empty() {
            for sf in &rep.secret_scan.findings {
                lines.push(Line::from(Span::styled(
                    format!(
                        "[SECRET:{:?}] {}:{} [{}] {}",
                        sf.severity,
                        redact_secrets_in_text(&sf.file),
                        sf.line,
                        sf.rule_id,
                        sf.masked_preview
                    ),
                    Style::default().fg(Color::Red),
                )));
            }
        }
        lines.push(Line::from(""));
        if rep.files.is_empty() {
            lines.push(Line::from("Working tree has no uncommitted changes."));
        } else {
            for file in &rep.files {
                lines.push(Line::from(Span::styled(
                    format!(
                        "[{}] {} · +{} -{}{}{}",
                        file.status,
                        redact_secrets_in_text(&file.path),
                        file.additions,
                        file.deletions,
                        if file.is_binary { " · binary" } else { "" },
                        if file.truncated { " · truncated" } else { "" }
                    ),
                    Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
                )));
                for raw_line in file.patch.lines().take(80) {
                    let safe = redact_secrets_in_text(raw_line);
                    let style = if safe.starts_with('+') && !safe.starts_with("+++") {
                        Style::default().fg(Color::Green)
                    } else if safe.starts_with('-') && !safe.starts_with("---") {
                        Style::default().fg(Color::Red)
                    } else if safe.starts_with("@@") {
                        Style::default().fg(Color::Cyan)
                    } else {
                        Style::default().fg(Color::Gray)
                    };
                    lines.push(Line::from(Span::styled(safe, style)));
                }
                lines.push(Line::from(""));
            }
        }
        let visual_lines = wrapped_line_count(&lines, inner_w);
        let max_scroll = visual_lines
            .saturating_sub(inner_h.max(1))
            .min(u16::MAX as usize) as u16;
        if modal.scroll > max_scroll {
            modal.scroll = max_scroll;
        }
        format!(
            " Diff Preview — {} · L{}/{} · Esc Close ",
            redact_secrets_in_text(&rep.branch),
            (modal.scroll as usize + 1).min(visual_lines.max(1)),
            visual_lines.max(1)
        )
    } else if modal.loading {
        modal.scroll = 0;
        lines.push(Line::from(Span::styled(
            "Loading worktree diff...",
            Style::default().fg(Color::Yellow),
        )));
        format!(
            " Diff Preview — {} · Esc/d Close ",
            redact_secrets_in_text(&modal.worktree_path)
        )
    } else {
        let err_msg = modal
            .error
            .as_deref()
            .unwrap_or("Unable to load worktree diff.");
        lines.push(Line::from(Span::styled(
            redact_secrets_in_text(err_msg),
            Style::default().fg(Color::Red),
        )));
        let visual_lines = wrapped_line_count(&lines, inner_w);
        let max_scroll = visual_lines
            .saturating_sub(inner_h.max(1))
            .min(u16::MAX as usize) as u16;
        if modal.scroll > max_scroll {
            modal.scroll = max_scroll;
        }
        format!(
            " Diff Preview Error — {} · Esc/d Close ",
            redact_secrets_in_text(&modal.worktree_path)
        )
    };

    let widget = Paragraph::new(lines)
        .scroll((modal.scroll, 0))
        .wrap(Wrap { trim: false })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(title)
                .border_style(Style::default().fg(Color::Cyan)),
        );
    f.render_widget(widget, popup);
}


pub(super) fn centered_rect_min(percent_x: u16, percent_y: u16, min_w: u16, min_h: u16, r: Rect) -> Rect {
    let target_w = ((r.width as u32 * percent_x as u32) / 100) as u16;
    let w = target_w.max(min_w).min(r.width);
    let target_h = ((r.height as u32 * percent_y as u32) / 100) as u16;
    let h = target_h.max(min_h).min(r.height);
    let x = r.x + r.width.saturating_sub(w) / 2;
    let y = r.y + r.height.saturating_sub(h) / 2;
    Rect::new(x, y, w, h)
}

