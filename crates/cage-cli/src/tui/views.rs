use super::modals::{
    draw_approval_inspect_modal, draw_checkpoint_diff_modal, draw_diff_modal,
    draw_global_approval_strip, draw_help_modal, draw_kill_modal, draw_prune_modal,
    draw_restore_modal,
};
use super::state::{AppState, Tab};
use crate::format::{format_bytes, format_countdown, format_tokens, format_usd};
use cage_core::attention::AttentionKind;
use cage_core::audit::Severity;
use cage_core::guard::redact_secrets_in_text;
use cage_core::ports::PortEntry;
use cage_core::sessions::LiveAgentSession;
use cage_core::worktrees::WorktreeItem;
use chrono::Local;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, Tabs, Wrap};
use ratatui::Frame;

const TAB_TITLES_WIDE: [&str; 7] = [
    " [1]Overview ",
    " [2]Sessions ",
    " [3]Worktrees ",
    " [4]Ports ",
    " [5]Cost ",
    " [6]Guard ",
    " [7]Checkpoints ",
];

const TAB_TITLES_STD: [&str; 7] = [
    "[1]Overview",
    "[2]Sessions",
    "[3]Worktrees",
    "[4]Ports",
    "[5]Cost",
    "[6]Guard",
    "[7]Checkpoints",
];

const TAB_TITLES_COMPACT: [&str; 7] = [
    "[1]Over",
    "[2]Sess",
    "[3]WT",
    "[4]Ports",
    "[5]Cost",
    "[6]Guard",
    "[7]Ckpt",
];

pub(super) fn draw_ui(f: &mut Frame, app: &mut AppState) {
    let has_appr = !app.pending_approvals.is_empty();
    let area = f.area();
    let chunks = if has_appr {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Length(2),
                Constraint::Min(8),
                Constraint::Length(3),
            ])
            .split(area)
    } else {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Min(10),
                Constraint::Length(3),
            ])
            .split(area)
    };

    app.tab_bar_rect = chunks[0];
    app.main_table_rect = Rect::default();
    app.approval_allow_rect = Rect::default();
    app.approval_deny_rect = Rect::default();
    app.approval_inspect_rect = Rect::default();

    let titles: &[&str; 7] = if area.width >= 96 {
        &TAB_TITLES_WIDE
    } else if area.width >= 79 {
        &TAB_TITLES_STD
    } else {
        &TAB_TITLES_COMPACT
    };

    // Record exact hitboxes matching `.padding("", "").divider("│")`
    app.tab_hitboxes.clear();
    let mut cursor_x = chunks[0].x.saturating_add(1);
    let max_x = chunks[0].x.saturating_add(chunks[0].width.saturating_sub(1));
    for (idx, title) in titles.iter().enumerate() {
        let w = title.chars().count() as u16;
        let end_x = cursor_x.saturating_add(w).min(max_x);
        if cursor_x < max_x {
            app.tab_hitboxes.push((Tab::from_index(idx), cursor_x, end_x));
        }
        cursor_x = cursor_x.saturating_add(w).saturating_add(1);
    }

    let header_title = if app.refreshing {
        " CAGE · Refreshing... ".to_string()
    } else if area.width < 96 {
        format!(" CAGE · {} ", app.last_updated_local)
    } else {
        format!(
            " CAGE — Runtime Guardian & Control Plane · {} ",
            app.last_updated_local
        )
    };
    let tabs = Tabs::new(titles.to_vec())
        .padding("", "")
        .divider("│")
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(header_title)
                .border_style(Style::default().fg(Color::Cyan)),
        )
        .select(app.tab as usize)
        .highlight_style(
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        );
    f.render_widget(tabs, chunks[0]);

    let (body_rect, footer_rect) = if has_appr {
        let top_req = app.pending_approvals[0].clone();
        let total = app.pending_approvals.len();
        draw_global_approval_strip(f, chunks[1], &top_req, total, app);
        (chunks[2], chunks[3])
    } else {
        (chunks[1], chunks[2])
    };

    match app.tab {
        Tab::Overview => draw_overview(f, body_rect, app),
        Tab::Sessions => draw_sessions(f, body_rect, app),
        Tab::Worktrees => draw_worktrees(f, body_rect, app),
        Tab::Ports => draw_ports(f, body_rect, app),
        Tab::Cost => draw_cost(f, body_rect, app),
        Tab::Guard => draw_guard(f, body_rect, app),
        Tab::Checkpoints => draw_checkpoints(f, body_rect, app),
    }

    let safe_toast = redact_secrets_in_text(&app.toast);
    let footer_text = if app.filter_mode {
        format!("Filter: {}_   │   {}", app.filter_query, app.context_keybar())
    } else if !app.filter_query.is_empty() {
        format!(
            "Filter: [{}]   │   {}   │   {}",
            app.filter_query,
            safe_toast,
            app.context_keybar()
        )
    } else {
        format!("{}   │   {}", app.context_keybar(), safe_toast)
    };
    let footer = Paragraph::new(footer_text)
        .style(Style::default().fg(if app.filter_mode {
            Color::Yellow
        } else {
            Color::Gray
        }))
        .block(Block::default().borders(Borders::ALL).title(if app.filter_mode {
            " Search Filter "
        } else {
            " Keys & Status "
        }));
    f.render_widget(footer, footer_rect);

    if let Some(ref mut modal) = app.diff_modal {
        draw_diff_modal(f, modal);
    }

    if let Some(ref mut modal) = app.checkpoint_diff_modal {
        draw_checkpoint_diff_modal(f, modal);
    }

    if let Some(ref target) = app.confirm_kill {
        draw_kill_modal(f, target);
    }

    if let Some(ref ckpt) = app.confirm_restore {
        draw_restore_modal(f, ckpt);
    }

    if let Some(keep) = app.confirm_prune {
        draw_prune_modal(f, keep, app.checkpoints.len());
    }

    if let Some(ref req) = app.approval_inspect_modal {
        draw_approval_inspect_modal(f, req);
    }

    if app.help_modal {
        draw_help_modal(f);
    }
}


fn render_empty_table_state(f: &mut Frame, area: Rect, title: String, message: &str) {
    let block = Block::default().borders(Borders::ALL).title(title);
    let inner = block.inner(area);
    f.render_widget(block, area);
    if inner.height == 0 || inner.width == 0 {
        return;
    }
    let pad_top = inner.height / 2;
    let msg_rect = Rect::new(inner.x, inner.y.saturating_add(pad_top), inner.width, 1);
    let p = Paragraph::new(Line::from(Span::styled(
        message,
        Style::default().fg(Color::DarkGray),
    )))
    .alignment(Alignment::Center);
    f.render_widget(p, msg_rect);
}

fn draw_overview(f: &mut Frame, area: Rect, app: &AppState) {
    let narrow = area.width < 96;
    let has_loops = !app.tool_trace.loop_alerts.is_empty();
    let mut constraints: Vec<Constraint> = Vec::new();
    if has_loops {
        constraints.push(Constraint::Length(3));
    }
    if narrow {
        constraints.push(Constraint::Length(12));
        constraints.push(Constraint::Min(6));
    } else {
        constraints.push(Constraint::Length(7));
        constraints.push(Constraint::Min(6));
    }

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(area);
    let mut row_i = 0usize;
    if has_loops {
        let top = &app.tool_trace.loop_alerts[0];
        let banner = Paragraph::new(Line::from(vec![
            Span::styled(
                format!(" LOOP ALERT · {} ", app.tool_trace.loop_alerts.len()),
                Style::default()
                    .fg(Color::White)
                    .bg(Color::Red)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!(
                " {}::{} ×{} — {} ",
                redact_secrets_in_text(&top.server),
                redact_secrets_in_text(&top.tool),
                top.repeat_count,
                redact_secrets_in_text(&top.detail)
            )),
        ]))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Red)),
        );
        f.render_widget(banner, rows[row_i]);
        row_i += 1;
    }

    let cards = if narrow {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(4),
                Constraint::Length(4),
                Constraint::Length(4),
            ])
            .split(rows[row_i])
    } else {
        Layout::default()
            .direction(Direction::Horizontal)
            .constraints([
                Constraint::Percentage(33),
                Constraint::Percentage(34),
                Constraint::Percentage(33),
            ])
            .split(rows[row_i])
    };
    let bottom_area = rows[row_i + 1];

    let snap = &app.snapshot;
    let unacked_attn = app.attention_events.iter().filter(|e| !e.acknowledged).count();

    let runtime_lines = if narrow {
        vec![
            Line::from(Span::styled(
                format!(
                    "CPU {:.0}% · RAM {:.0}% · Ports {}/{}",
                    snap.system.cpu_percent,
                    snap.system.memory_percent,
                    snap.dev_port_count,
                    snap.ports.len()
                ),
                Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
            )),
            Line::from(format!(
                "RAM {} · Orphans {} · Worktrees {}",
                format_bytes(snap.total_dev_memory_bytes),
                app.orphans.len(),
                app.worktrees.total_worktrees
            )),
        ]
    } else {
        vec![
            Line::from(Span::styled(
                format!(
                    "CPU {:.0}% · RAM {:.0}%",
                    snap.system.cpu_percent, snap.system.memory_percent
                ),
                Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
            )),
            Line::from(format!(
                "Ports · {} dev · {} total · RAM {}",
                snap.dev_port_count,
                snap.ports.len(),
                format_bytes(snap.total_dev_memory_bytes)
            )),
            Line::from(format!(
                "Orphans: {} · Worktrees: {}",
                app.orphans.len(),
                app.worktrees.total_worktrees
            )),
        ]
    };
    let runtime_card = Paragraph::new(runtime_lines)
        .block(Block::default().borders(Borders::ALL).title(" System & Runtime "));
    f.render_widget(runtime_card, cards[0]);

    let block_label = if snap.active_block_5h.active {
        if snap.active_block_5h.limit_usd > 0.0 {
            format!(
                "5h Block: {} / {}",
                format_usd(snap.active_block_5h.cost_usd),
                format_usd(snap.active_block_5h.limit_usd)
            )
        } else {
            format!("5h Block: {}", format_usd(snap.active_block_5h.cost_usd))
        }
    } else {
        "5h Block: idle".to_string()
    };
    let cost_lines = if narrow {
        vec![
            Line::from(Span::styled(
                format!(
                    "Today {} · 30d {} · {}",
                    format_usd(snap.today_cost_usd),
                    format_usd(snap.cost_30d.total.cost_usd),
                    block_label
                ),
                Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
            )),
            Line::from(format!(
                "Cache Saved: {} · Tokens: {}",
                format_usd(snap.cost_30d.total.cache_savings_usd),
                format_tokens(snap.cost_30d.total.total_tokens())
            )),
        ]
    } else {
        vec![
            Line::from(Span::styled(
                format!(
                    "Today: {} · 30d: {}",
                    format_usd(snap.today_cost_usd),
                    format_usd(snap.cost_30d.total.cost_usd)
                ),
                Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
            )),
            Line::from(block_label),
            Line::from(format!(
                "Cache Saved: {} · Tokens: {}",
                format_usd(snap.cost_30d.total.cache_savings_usd),
                format_tokens(snap.cost_30d.total.total_tokens())
            )),
        ]
    };
    let cost_card = Paragraph::new(cost_lines)
        .block(Block::default().borders(Borders::ALL).title(" AI Spend "));
    f.render_widget(cost_card, cards[1]);

    let grade_color = match snap.audit.grade.as_str() {
        "A" => Color::Green,
        "B" => Color::Cyan,
        "C" => Color::Yellow,
        _ => Color::Red,
    };
    let hooks_state = if snap.guard_installed { "ARMED" } else { "OFF" };
    let sec_lines = if narrow {
        vec![
            Line::from(Span::styled(
                format!(
                    "Live {} · Wait {} · Attn {} · Audit {} {}/100",
                    app.sessions.total_count,
                    app.sessions.waiting_count,
                    unacked_attn,
                    snap.audit.grade,
                    snap.audit.score
                ),
                Style::default().fg(grade_color).add_modifier(Modifier::BOLD),
            )),
            Line::from(format!(
                "Doctor {}/100 · MCP {} · Hooks: {}",
                app.doctor.score,
                snap.audit.mcp_servers.len(),
                hooks_state
            )),
        ]
    } else {
        vec![
            Line::from(Span::styled(
                format!(
                    "Live: {} · Wait: {} · Attn: {}",
                    app.sessions.total_count, app.sessions.waiting_count, unacked_attn
                ),
                Style::default().fg(Color::Magenta).add_modifier(Modifier::BOLD),
            )),
            Line::from(Span::styled(
                format!(
                    "Audit: Grade {} · {}/100 · Findings: {}",
                    snap.audit.grade,
                    snap.audit.score,
                    snap.audit.findings.len()
                ),
                Style::default().fg(grade_color),
            )),
            Line::from(format!(
                "Doctor: {}/100 · MCP: {} · Hooks: {}",
                app.doctor.score,
                snap.audit.mcp_servers.len(),
                hooks_state
            )),
        ]
    };
    let sec_card = Paragraph::new(sec_lines)
        .block(Block::default().borders(Borders::ALL).title(" Sessions & Security "));
    f.render_widget(sec_card, cards[2]);

    let bottom = if narrow {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
            .split(bottom_area)
    } else {
        Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
            .split(bottom_area)
    };

    let mut session_lines: Vec<Line> = Vec::new();
    let filtered_sessions = app.filtered_sessions();
    if filtered_sessions.is_empty() {
        let msg = if app.filter_query.is_empty() {
            "No active coding-agent sessions detected."
        } else {
            "No active sessions match current filter."
        };
        session_lines.push(Line::from(Span::styled(
            msg,
            Style::default().fg(Color::DarkGray),
        )));
    } else {
        for s in filtered_sessions.into_iter().take(6) {
            let tool = redact_secrets_in_text(s.last_tool.as_deref().unwrap_or("-"));
            session_lines.push(Line::from(format!(
                "[{}] {} · {} · ctx {}% · {}",
                s.state,
                s.agent_name,
                redact_secrets_in_text(&s.project_name),
                s.context_pct,
                tool
            )));
        }
    }
    if app.worktrees.collision_count > 0 {
        session_lines.push(Line::from(Span::styled(
            format!(
                "Worktree collisions · {} · {} critical",
                app.worktrees.collision_count, app.worktrees.critical_collisions
            ),
            Style::default().fg(Color::Yellow),
        )));
    }
    let sessions_box = Paragraph::new(session_lines)
        .wrap(Wrap { trim: true })
        .block(Block::default().borders(Borders::ALL).title(" Top Live Sessions & Worktrees "));
    f.render_widget(sessions_box, bottom[0]);

    let filtered_findings: Vec<_> = snap
        .audit
        .findings
        .iter()
        .filter(|item| {
            app.matches_filter(&format!(
                "{} {} {} {:?}",
                item.title, item.category, item.target, item.severity
            ))
        })
        .collect();
    let finding_lines: Vec<Line> = if filtered_findings.is_empty() {
        let (msg, col) = if app.filter_query.is_empty() {
            ("✓ No security issues detected.", Color::Green)
        } else {
            ("No security findings match current filter.", Color::DarkGray)
        };
        vec![Line::from(Span::styled(msg, Style::default().fg(col)))]
    } else {
        filtered_findings
            .into_iter()
            .take(8)
            .map(|item| {
                let col = match item.severity {
                    Severity::Critical | Severity::High => Color::Red,
                    Severity::Medium => Color::Yellow,
                    _ => Color::Cyan,
                };
                Line::from(vec![
                    Span::styled(format!("[{:?}] ", item.severity), Style::default().fg(col)),
                    Span::raw(redact_secrets_in_text(&item.title)),
                ])
            })
            .collect()
    };
    let findings_box = Paragraph::new(finding_lines)
        .wrap(Wrap { trim: true })
        .block(Block::default().borders(Borders::ALL).title(" Top Security Findings "));
    f.render_widget(findings_box, bottom[1]);
}

fn draw_sessions(f: &mut Frame, area: Rect, app: &mut AppState) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
        .split(area);
    let (sess_rect, attn_rect) = (rows[0], rows[1]);
    app.main_table_rect = sess_rect;

    let s_title = format!(
        " Live Sessions · {} total · {} wait · {} work ",
        app.sessions.total_count, app.sessions.waiting_count, app.sessions.working_count
    );
    let filtered = app.filtered_sessions();
    if filtered.is_empty() {
        render_empty_table_state(
            f,
            sess_rect,
            s_title,
            if app.filter_query.is_empty() {
                "No active coding-agent sessions"
            } else {
                "No sessions match current filter"
            },
        );
    } else {
        let s_header = Row::new(["STATE", "AGENT", "PROJECT", "BRANCH", "CTX%", "COST", "PID", "LAST TOOL"])
            .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));
        let s_rows: Vec<Row> = filtered
            .into_iter()
            .map(|s: &LiveAgentSession| {
                let tool = redact_secrets_in_text(s.last_tool.as_deref().unwrap_or("-"));
                let branch = redact_secrets_in_text(s.git_branch.as_deref().unwrap_or("-"));
                let proj = redact_secrets_in_text(&s.project_name);
                let pid_str = s.pid.map(|p| p.to_string()).unwrap_or_else(|| "-".into());
                Row::new(vec![
                    Cell::from(s.state.clone()),
                    Cell::from(s.agent_name.clone()),
                    Cell::from(proj),
                    Cell::from(branch),
                    Cell::from(format!("{}%", s.context_pct)),
                    Cell::from(format_usd(s.session_cost_usd)),
                    Cell::from(pid_str),
                    Cell::from(tool),
                ])
            })
            .collect();

        let s_table = Table::new(
            s_rows,
            [
                Constraint::Length(16),
                Constraint::Length(12),
                Constraint::Length(18),
                Constraint::Length(14),
                Constraint::Length(6),
                Constraint::Length(8),
                Constraint::Length(7),
                Constraint::Min(14),
            ],
        )
        .header(s_header)
        .block(Block::default().borders(Borders::ALL).title(s_title))
        .row_highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        );
        f.render_stateful_widget(s_table, sess_rect, &mut app.session_table);
    }

    let a_title = format!(" Attention Events · {} ", app.attention_events.len());
    if app.attention_events.is_empty() {
        render_empty_table_state(f, attn_rect, a_title, "No attention events recorded");
    } else {
        let a_header = Row::new(["STATUS", "TYPE", "AGENT", "PROJECT", "MESSAGE"])
            .style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD));
        let a_rows: Vec<Row> = app
            .attention_events
            .iter()
            .take(20)
            .map(|ev| {
                let status = if ev.acknowledged { "ack" } else { "NEW" };
                let kind = match ev.event_type {
                    AttentionKind::ApprovalWait => "ApprovalWait",
                    AttentionKind::TaskCompleted => "TaskCompleted",
                };
                Row::new(vec![
                    Cell::from(status),
                    Cell::from(kind),
                    Cell::from(ev.agent.clone()),
                    Cell::from(redact_secrets_in_text(&ev.project)),
                    Cell::from(redact_secrets_in_text(&ev.message)),
                ])
            })
            .collect();

        let a_table = Table::new(
            a_rows,
            [
                Constraint::Length(7),
                Constraint::Length(14),
                Constraint::Length(12),
                Constraint::Length(18),
                Constraint::Min(24),
            ],
        )
        .header(a_header)
        .block(Block::default().borders(Borders::ALL).title(a_title));
        f.render_widget(a_table, attn_rect);
    }
}

fn draw_worktrees(f: &mut Frame, area: Rect, app: &mut AppState) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(6), Constraint::Min(8)])
        .split(area);

    let mut summary_lines = vec![Line::from(format!(
        "Repos: {} · Worktrees: {} · Collisions: {} · Critical: {} · Missing .env: {} · Prunable: {}",
        app.worktrees.total_repos,
        app.worktrees.total_worktrees,
        app.worktrees.collision_count,
        app.worktrees.critical_collisions,
        app.worktrees.missing_env_count,
        app.worktrees.prunable_count
    ))];
    if app.worktrees.collisions.is_empty() {
        summary_lines.push(Line::from(Span::styled(
            "No cross-worktree file collisions detected.",
            Style::default().fg(Color::Green),
        )));
    } else {
        for c in app.worktrees.collisions.iter().take(3) {
            summary_lines.push(Line::from(Span::styled(
                format!(
                    "[{}] {} · {} — {}",
                    c.severity.to_ascii_uppercase(),
                    c.repo_name,
                    redact_secrets_in_text(&c.file_path),
                    redact_secrets_in_text(&c.detail)
                ),
                Style::default().fg(Color::Yellow),
            )));
        }
    }
    let radar_box = Paragraph::new(summary_lines)
        .wrap(Wrap { trim: true })
        .block(Block::default().borders(Borders::ALL).title(" Worktree Radar & Collisions "));
    f.render_widget(radar_box, rows[0]);

    app.main_table_rect = rows[1];
    let items: Vec<(String, WorktreeItem)> = app
        .worktree_items()
        .into_iter()
        .map(|(repo, wt)| (repo.to_string(), wt.clone()))
        .collect();
    let wt_title = format!(" Worktrees · {} · [Enter/d] Diff ", items.len());
    if items.is_empty() {
        let msg = if app.filter_query.is_empty() {
            "No Git worktrees discovered".to_string()
        } else {
            format!("No worktrees match filter \"{}\"", app.filter_query)
        };
        render_empty_table_state(f, rows[1], wt_title, &msg);
        return;
    }

    let wt_header = Row::new(["REPO", "BRANCH", "HEAD", "DIRTY", "AGENTS", "PORTS", "FLAGS"])
        .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));

    let wt_rows: Vec<Row> = items
        .iter()
        .map(|(repo_name, wt)| {
            let mut flags = Vec::new();
            if wt.is_main {
                flags.push("main".to_string());
            }
            if wt.is_locked {
                flags.push("locked".to_string());
            }
            if wt.is_prunable {
                flags.push("prunable".to_string());
            }
            if !wt.missing_env_files.is_empty() {
                flags.push(format!("env_miss={}", wt.missing_env_files.len()));
            }
            Row::new(vec![
                Cell::from(repo_name.clone()),
                Cell::from(redact_secrets_in_text(&wt.branch)),
                Cell::from(wt.head_short.clone()),
                Cell::from(wt.dirty_count.to_string()),
                Cell::from(wt.active_sessions.len().to_string()),
                Cell::from(wt.active_ports.len().to_string()),
                Cell::from(flags.join(", ")),
            ])
        })
        .collect();

    let wt_table = Table::new(
        wt_rows,
        [
            Constraint::Length(18),
            Constraint::Length(22),
            Constraint::Length(9),
            Constraint::Length(6),
            Constraint::Length(7),
            Constraint::Length(6),
            Constraint::Min(16),
        ],
    )
    .header(wt_header)
    .block(Block::default().borders(Borders::ALL).title(wt_title))
    .row_highlight_style(
        Style::default()
            .bg(Color::DarkGray)
            .add_modifier(Modifier::BOLD),
    );
    f.render_stateful_widget(wt_table, rows[1], &mut app.worktree_table);
}

fn draw_ports(f: &mut Frame, area: Rect, app: &mut AppState) {
    let rows_split = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(65), Constraint::Percentage(35)])
        .split(area);

    let ports: Vec<PortEntry> = app.visible_ports().into_iter().cloned().collect();
    let title = if app.show_all_ports {
        format!(" Listening Ports · ALL · {} ", ports.len())
    } else {
        format!(" Listening Ports · DEV ONLY · {} ", ports.len())
    };
    app.main_table_rect = rows_split[0];

    if ports.is_empty() {
        let msg = if !app.filter_query.is_empty() {
            format!("No ports match filter \"{}\"", app.filter_query)
        } else if app.show_all_ports {
            "No listening ports found".to_string()
        } else {
            "No dev ports listening · press [a] for all".to_string()
        };
        render_empty_table_state(f, rows_split[0], title, &msg);
    } else {
        let header = Row::new(["PORT", "PID", "FRAMEWORK", "PROCESS", "RAM", "REPO / DIR"])
            .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));
        let rows: Vec<Row> = ports
            .iter()
            .map(|p| {
                let loc = p
                    .git_repo
                    .as_deref()
                    .map(|r| format!("git:{r}"))
                    .or_else(|| p.cwd.clone())
                    .unwrap_or_else(|| "-".into());
                Row::new(vec![
                    Cell::from(format!(":{}", p.port)),
                    Cell::from(p.pid.to_string()),
                    Cell::from(p.framework.clone()),
                    Cell::from(p.process_name.clone()),
                    Cell::from(format_bytes(p.memory_bytes)),
                    Cell::from(redact_secrets_in_text(&loc)),
                ])
            })
            .collect();

        let table = Table::new(
            rows,
            [
                Constraint::Length(8),
                Constraint::Length(8),
                Constraint::Length(17),
                Constraint::Length(16),
                Constraint::Length(10),
                Constraint::Min(20),
            ],
        )
        .header(header)
        .block(Block::default().borders(Borders::ALL).title(title))
        .row_highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        );
        f.render_stateful_widget(table, rows_split[0], &mut app.port_table);
    }

    let o_title = format!(" Orphan Processes · {} ", app.orphans.len());
    if app.orphans.is_empty() {
        render_empty_table_state(f, rows_split[1], o_title, "No orphan agent processes detected");
    } else {
        let o_header = Row::new(["PID", "CATEGORY", "PROCESS", "RAM", "COMMAND"])
            .style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD));
        let o_rows: Vec<Row> = app
            .orphans
            .iter()
            .map(|o| {
                Row::new(vec![
                    Cell::from(o.pid.to_string()),
                    Cell::from(o.category.clone()),
                    Cell::from(o.name.clone()),
                    Cell::from(format_bytes(o.memory_kb * 1024)),
                    Cell::from(redact_secrets_in_text(&o.cmd)),
                ])
            })
            .collect();
        let o_table = Table::new(
            o_rows,
            [
                Constraint::Length(8),
                Constraint::Length(16),
                Constraint::Length(18),
                Constraint::Length(10),
                Constraint::Min(20),
            ],
        )
        .header(o_header)
        .block(Block::default().borders(Borders::ALL).title(o_title));
        f.render_widget(o_table, rows_split[1]);
    }
}

fn draw_cost(f: &mut Frame, area: Rect, app: &AppState) {
    let narrow = area.width < 96;
    let rows_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
        .split(area);

    let top_cols = Layout::default()
        .direction(if narrow {
            Direction::Vertical
        } else {
            Direction::Horizontal
        })
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(rows_layout[0]);

    if app.snapshot.cost_30d.by_model.is_empty() {
        render_empty_table_state(
            f,
            top_cols[0],
            " 30-Day Model Breakdown ".into(),
            "No model usage recorded in last 30 days",
        );
    } else {
        let header = Row::new(["SOURCE", "MODEL", "TURNS", "TOKENS", "USD"])
            .style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD));
        let rows: Vec<Row> = app
            .snapshot
            .cost_30d
            .by_model
            .iter()
            .map(|m| {
                Row::new(vec![
                    Cell::from(m.source.clone()),
                    Cell::from(m.model.clone()),
                    Cell::from(m.usage.turns.to_string()),
                    Cell::from(format_tokens(m.usage.total_tokens())),
                    Cell::from(format_usd(m.usage.cost_usd)),
                ])
            })
            .collect();

        let model_table = Table::new(
            rows,
            [
                Constraint::Length(12),
                Constraint::Min(18),
                Constraint::Length(7),
                Constraint::Length(9),
                Constraint::Length(9),
            ],
        )
        .header(header)
        .block(Block::default().borders(Borders::ALL).title(" 30-Day Model Breakdown "));
        f.render_widget(model_table, top_cols[0]);
    }

    if app.snapshot.cost_30d.by_project.is_empty() {
        render_empty_table_state(
            f,
            top_cols[1],
            " 30-Day Spend by Project ".into(),
            "No project spend recorded",
        );
    } else {
        let proj_header = Row::new(["PROJECT", "TURNS", "USD"])
            .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));
        let proj_rows: Vec<Row> = app
            .snapshot
            .cost_30d
            .by_project
            .iter()
            .take(15)
            .map(|p| {
                Row::new(vec![
                    Cell::from(redact_secrets_in_text(&p.project)),
                    Cell::from(p.usage.turns.to_string()),
                    Cell::from(format_usd(p.usage.cost_usd)),
                ])
            })
            .collect();

        let proj_table = Table::new(
            proj_rows,
            [
                Constraint::Min(18),
                Constraint::Length(7),
                Constraint::Length(9),
            ],
        )
        .header(proj_header)
        .block(Block::default().borders(Borders::ALL).title(" 30-Day Spend by Project "));
        f.render_widget(proj_table, top_cols[1]);
    }

    let bot_cols = Layout::default()
        .direction(if narrow {
            Direction::Vertical
        } else {
            Direction::Horizontal
        })
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(rows_layout[1]);

    if app.quotas.is_empty() {
        render_empty_table_state(
            f,
            bot_cols[0],
            " Subscription Quotas ".into(),
            "No subscription quota windows configured",
        );
    } else {
        let q_header = Row::new(["PROVIDER", "PLAN", "WIN", "USED", "RESET", "STATUS"])
            .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));
        let q_rows: Vec<Row> = app
            .quotas
            .iter()
            .map(|q| {
                Row::new(vec![
                    Cell::from(q.provider.clone()),
                    Cell::from(q.plan.clone()),
                    Cell::from(q.window_label.clone()),
                    Cell::from(format!("{:.0}%", q.used_pct)),
                    Cell::from(format_countdown(q.reset_in_secs)),
                    Cell::from(q.burn_rate_status.clone()),
                ])
            })
            .collect();
        let q_table = Table::new(
            q_rows,
            [
                Constraint::Length(12),
                Constraint::Length(10),
                Constraint::Length(5),
                Constraint::Length(6),
                Constraint::Length(8),
                Constraint::Min(10),
            ],
        )
        .header(q_header)
        .block(Block::default().borders(Borders::ALL).title(" Subscription Quotas "));
        f.render_widget(q_table, bot_cols[0]);
    }

    let w = &app.cache_waste;
    let waste_lines = vec![
        Line::from(format!(
            "Total: {} · Wasted: {} · Hit: {}%",
            format_usd(w.total_cost_usd),
            format_usd(w.total_wasted_usd),
            w.overall_cache_hit_pct
        )),
        Line::from(format!(
            "5m TTL: {} · {} events · Thrash: {} · {} events",
            format_usd(w.ttl_expiry_waste_usd),
            w.ttl_expiry_events,
            format_usd(w.cache_thrash_waste_usd),
            w.thrash_events
        )),
        Line::from(format!(
            "Uncompacted >120k: {} · {} turns",
            format_usd(w.uncompacted_tail_waste_usd),
            w.uncompacted_turns
        )),
    ];
    let waste_box = Paragraph::new(waste_lines)
        .wrap(Wrap { trim: true })
        .block(Block::default().borders(Borders::ALL).title(" Cache Waste Forensics · 30d "));
    f.render_widget(waste_box, bot_cols[1]);
}

fn draw_guard(f: &mut Frame, area: Rect, app: &mut AppState) {
    let narrow = area.width < 96;
    let has_loops = !app.tool_trace.loop_alerts.is_empty();
    let constraints = if has_loops {
        vec![
            Constraint::Length(3),
            Constraint::Percentage(46),
            Constraint::Percentage(54),
        ]
    } else {
        vec![Constraint::Percentage(45), Constraint::Percentage(55)]
    };
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(area);
    let (top_rect, bot_rect) = if has_loops {
        let top = &app.tool_trace.loop_alerts[0];
        let banner = Paragraph::new(Line::from(vec![
            Span::styled(
                format!(" LOOP ALERT · {} ", app.tool_trace.loop_alerts.len()),
                Style::default()
                    .fg(Color::White)
                    .bg(Color::Red)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!(
                " {}::{} ×{} — {} ",
                redact_secrets_in_text(&top.server),
                redact_secrets_in_text(&top.tool),
                top.repeat_count,
                redact_secrets_in_text(&top.detail)
            )),
        ]))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Red)),
        );
        f.render_widget(banner, rows[0]);
        (rows[1], rows[2])
    } else {
        (rows[0], rows[1])
    };
    app.main_table_rect = top_rect;

    if app.guard_show_trace {
        let t_title = format!(
            " Tool Trace · {} calls · {}% err · {} alerts · [t] Guard ",
            app.tool_trace.total_calls,
            app.tool_trace.error_rate_pct,
            app.tool_trace.loop_alerts.len()
        );
        let events = app.filtered_trace_events();
        if events.is_empty() {
            let msg = if app.filter_query.is_empty() {
                "No tool trace events recorded".to_string()
            } else {
                format!("No trace events match filter \"{}\"", app.filter_query)
            };
            render_empty_table_state(f, top_rect, t_title, &msg);
        } else {
            let t_header = Row::new(["TIME", "STATUS", "SERVER", "TOOL", "MS", "TOK", "EXCERPT"])
                .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));
            let t_rows: Vec<Row> = events
                .into_iter()
                .map(|ev| {
                    Row::new(vec![
                        Cell::from(ev.timestamp.with_timezone(&Local).format("%H:%M:%S").to_string()),
                        Cell::from(ev.status.clone()),
                        Cell::from(redact_secrets_in_text(&ev.server)),
                        Cell::from(redact_secrets_in_text(&ev.tool)),
                        Cell::from(ev.latency_ms.to_string()),
                        Cell::from(ev.response_tokens_est.to_string()),
                        Cell::from(redact_secrets_in_text(&ev.excerpt)),
                    ])
                })
                .collect();
            let t_table = Table::new(
                t_rows,
                [
                    Constraint::Length(9),
                    Constraint::Length(8),
                    Constraint::Length(12),
                    Constraint::Length(16),
                    Constraint::Length(6),
                    Constraint::Length(7),
                    Constraint::Min(18),
                ],
            )
            .header(t_header)
            .block(Block::default().borders(Borders::ALL).title(t_title))
            .row_highlight_style(
                Style::default()
                    .bg(Color::DarkGray)
                    .add_modifier(Modifier::BOLD),
            );
            f.render_stateful_widget(t_table, top_rect, &mut app.guard_table);
        }
    } else {
        let g_title = format!(
            " Guard Events · {} · [t] Trace · {} ",
            app.snapshot.guard_events.len(),
            app.tool_trace.total_calls
        );
        let events = app.filtered_guard_events();
        if events.is_empty() {
            let msg = if app.filter_query.is_empty() {
                "No guard interceptions recorded".to_string()
            } else {
                format!("No guard events match filter \"{}\"", app.filter_query)
            };
            render_empty_table_state(f, top_rect, g_title, &msg);
        } else {
            let g_header = Row::new(["TIME", "DECISION", "RULE", "TOOL", "EXCERPT / REASON"])
                .style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD));
            let g_rows: Vec<Row> = events
                .into_iter()
                .map(|ev| {
                    let excerpt = redact_secrets_in_text(&ev.excerpt);
                    let reason = redact_secrets_in_text(&ev.reason);
                    let summary = if excerpt.is_empty() {
                        reason
                    } else {
                        format!("{excerpt} · {reason}")
                    };
                    Row::new(vec![
                        Cell::from(ev.timestamp.with_timezone(&Local).format("%H:%M:%S").to_string()),
                        Cell::from(format!("{:?}", ev.decision)),
                        Cell::from(ev.rule_id.as_deref().unwrap_or("-").to_string()),
                        Cell::from(redact_secrets_in_text(&ev.tool_name)),
                        Cell::from(summary),
                    ])
                })
                .collect();
            let g_table = Table::new(
                g_rows,
                [
                    Constraint::Length(9),
                    Constraint::Length(9),
                    Constraint::Length(10),
                    Constraint::Length(12),
                    Constraint::Min(24),
                ],
            )
            .header(g_header)
            .block(Block::default().borders(Borders::ALL).title(g_title))
            .row_highlight_style(
                Style::default()
                    .bg(Color::DarkGray)
                    .add_modifier(Modifier::BOLD),
            );
            f.render_stateful_widget(g_table, top_rect, &mut app.guard_table);
        }
    }

    let bot_cols = Layout::default()
        .direction(if narrow {
            Direction::Vertical
        } else {
            Direction::Horizontal
        })
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(bot_rect);

    let f_title = format!(
        " Security Audit · Grade {} · {}/100 ",
        app.snapshot.audit.grade, app.snapshot.audit.score
    );
    if app.snapshot.audit.findings.is_empty() {
        render_empty_table_state(f, bot_cols[0], f_title, "No audit findings");
    } else {
        let f_header = Row::new(["SEV", "ID", "FINDING", "TARGET"])
            .style(Style::default().fg(Color::Red).add_modifier(Modifier::BOLD));
        let f_rows: Vec<Row> = app
            .snapshot
            .audit
            .findings
            .iter()
            .map(|item| {
                Row::new(vec![
                    Cell::from(format!("{:?}", item.severity)),
                    Cell::from(item.id.clone()),
                    Cell::from(redact_secrets_in_text(&item.title)),
                    Cell::from(redact_secrets_in_text(&item.target)),
                ])
            })
            .collect();
        let f_table = Table::new(
            f_rows,
            [
                Constraint::Length(9),
                Constraint::Length(12),
                Constraint::Percentage(50),
                Constraint::Percentage(30),
            ],
        )
        .header(f_header)
        .block(Block::default().borders(Borders::ALL).title(f_title));
        f.render_widget(f_table, bot_cols[0]);
    }

    let m_title = format!(" MCP Servers · {} ", app.snapshot.audit.mcp_servers.len());
    if app.snapshot.audit.mcp_servers.is_empty() {
        render_empty_table_state(f, bot_cols[1], m_title, "No MCP servers discovered");
    } else {
        let m_header = Row::new(["SOURCE", "MCP SERVER", "TYPE", "RISKS"])
            .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));
        let m_rows: Vec<Row> = app
            .snapshot
            .audit
            .mcp_servers
            .iter()
            .map(|s| {
                let risk = if s.risk_flags.is_empty() {
                    "clean".to_string()
                } else {
                    redact_secrets_in_text(&s.risk_flags.join(", "))
                };
                Row::new(vec![
                    Cell::from(s.source.clone()),
                    Cell::from(s.name.clone()),
                    Cell::from(s.transport.clone()),
                    Cell::from(risk),
                ])
            })
            .collect();
        let m_table = Table::new(
            m_rows,
            [
                Constraint::Length(14),
                Constraint::Length(18),
                Constraint::Length(8),
                Constraint::Min(14),
            ],
        )
        .header(m_header)
        .block(Block::default().borders(Borders::ALL).title(m_title));
        f.render_widget(m_table, bot_cols[1]);
    }
}

fn draw_checkpoints(f: &mut Frame, area: Rect, app: &mut AppState) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(8)])
        .split(area);

    let repo_label = app
        .cwd
        .as_ref()
        .map(|p| redact_secrets_in_text(&p.display().to_string()))
        .unwrap_or_else(|| "-".into());
    let summary = Paragraph::new(Line::from(format!(
        "Workspace: {} · Snapshots: {}",
        repo_label,
        app.checkpoints.len()
    )))
    .block(Block::default().borders(Borders::ALL).title(" Shadow Checkpoints "));
    f.render_widget(summary, rows[0]);

    app.main_table_rect = rows[1];
    let items = app.filtered_checkpoints();
    let title = format!(" Snapshots · {} · [n] New  [Enter/d] Diff  [R] Restore  [p] Prune ", items.len());
    if items.is_empty() {
        let msg = if app.filter_query.is_empty() {
            "No shadow checkpoints yet · press [n] to create one".to_string()
        } else {
            format!("No checkpoints match filter \"{}\"", app.filter_query)
        };
        render_empty_table_state(f, rows[1], title, &msg);
        return;
    }

    let header = Row::new(["ID", "LABEL", "BRANCH", "FILES", "AGENT", "CREATED"])
        .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));
    let ckpt_rows: Vec<Row> = items
        .into_iter()
        .map(|c| {
            Row::new(vec![
                Cell::from(c.id.clone()),
                Cell::from(redact_secrets_in_text(&c.label)),
                Cell::from(redact_secrets_in_text(&c.branch)),
                Cell::from(c.changed_files.to_string()),
                Cell::from(c.agent.clone()),
                Cell::from(
                    c.created_at
                        .with_timezone(&Local)
                        .format("%m-%d %H:%M:%S")
                        .to_string(),
                ),
            ])
        })
        .collect();
    let table = Table::new(
        ckpt_rows,
        [
            Constraint::Length(25),
            Constraint::Min(18),
            Constraint::Length(16),
            Constraint::Length(6),
            Constraint::Length(12),
            Constraint::Length(15),
        ],
    )
    .header(header)
    .block(Block::default().borders(Borders::ALL).title(title))
    .row_highlight_style(
        Style::default()
            .bg(Color::DarkGray)
            .add_modifier(Modifier::BOLD),
    );
    f.render_stateful_widget(table, rows[1], &mut app.checkpoint_table);
}

