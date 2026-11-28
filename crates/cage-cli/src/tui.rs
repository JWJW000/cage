use crate::format::{format_bytes, format_tokens, format_usd};
use cage_core::audit::Severity;
use cage_core::ports::{kill_port, PortEntry};
use cage_core::{collect_status, StatusSnapshot};
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Clear, Paragraph, Row, Table, TableState, Tabs, Wrap};
use ratatui::{Frame, Terminal};
use std::io;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview = 0,
    Ports = 1,
    Cost = 2,
    Audit = 3,
}

impl Tab {
    fn from_index(i: usize) -> Self {
        match i % 4 {
            0 => Tab::Overview,
            1 => Tab::Ports,
            2 => Tab::Cost,
            _ => Tab::Audit,
        }
    }
}

struct AppState {
    tab: Tab,
    snapshot: StatusSnapshot,
    cwd: Option<PathBuf>,
    show_all_ports: bool,
    port_table: TableState,
    confirm_kill: Option<PortEntry>,
    banner: String,
}

impl AppState {
    fn new(cwd: Option<PathBuf>) -> Self {
        let snapshot = collect_status(cwd.as_deref());
        let mut port_table = TableState::default();
        port_table.select(Some(0));
        Self {
            tab: Tab::Overview,
            snapshot,
            cwd,
            show_all_ports: false,
            port_table,
            confirm_kill: None,
            banner: "Keys: [1-4/Tab] Switch  [r] Refresh  [a] Toggle All Ports  [x] Kill Port  [q] Quit".into(),
        }
    }

    fn visible_ports(&self) -> Vec<&PortEntry> {
        self.snapshot
            .ports
            .iter()
            .filter(|p| self.show_all_ports || p.is_dev)
            .collect()
    }

    fn refresh(&mut self) {
        self.snapshot = collect_status(self.cwd.as_deref());
        let len = self.visible_ports().len();
        if len == 0 {
            self.port_table.select(None);
        } else {
            let cur = self.port_table.selected().unwrap_or(0).min(len - 1);
            self.port_table.select(Some(cur));
        }
        self.banner = format!(
            "Refreshed at {}",
            self.snapshot.generated_at.format("%H:%M:%S UTC")
        );
    }

    fn move_selection(&mut self, delta: isize) {
        let len = self.visible_ports().len();
        if len == 0 {
            self.port_table.select(None);
            return;
        }
        let cur = self.port_table.selected().unwrap_or(0) as isize;
        let next = (cur + delta).rem_euclid(len as isize) as usize;
        self.port_table.select(Some(next));
    }
}

pub fn run_tui(cwd: Option<PathBuf>) -> io::Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut app = AppState::new(cwd);
    let run_result = event_loop(&mut terminal, &mut app);

    // Always restore terminal cleanly
    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
    let _ = terminal.show_cursor();

    run_result
}

fn event_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut AppState,
) -> io::Result<()> {
    loop {
        terminal.draw(|f| draw_ui(f, app))?;

        if event::poll(Duration::from_millis(250))? {
            if let Event::Key(key) = event::read()? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }

                // Modal confirmation takes precedence
                if let Some(target) = app.confirm_kill.clone() {
                    match key.code {
                        KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                            match kill_port(target.port, false, false) {
                                Ok(res) => {
                                    app.banner = res.message;
                                    app.confirm_kill = None;
                                    app.refresh();
                                }
                                Err(err) => {
                                    app.banner = format!("Kill aborted: {err}");
                                    app.confirm_kill = None;
                                }
                            }
                        }
                        KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                            app.confirm_kill = None;
                            app.banner = "Port termination cancelled.".into();
                        }
                        _ => {}
                    }
                    continue;
                }

                match key.code {
                    KeyCode::Char('q') | KeyCode::Esc => break,
                    KeyCode::Tab => app.tab = Tab::from_index(app.tab as usize + 1),
                    KeyCode::BackTab => app.tab = Tab::from_index(app.tab as usize + 3),
                    KeyCode::Char('1') => app.tab = Tab::Overview,
                    KeyCode::Char('2') => app.tab = Tab::Ports,
                    KeyCode::Char('3') => app.tab = Tab::Cost,
                    KeyCode::Char('4') => app.tab = Tab::Audit,
                    KeyCode::Char('r') => app.refresh(),
                    KeyCode::Char('a') => {
                        app.show_all_ports = !app.show_all_ports;
                        let len = app.visible_ports().len();
                        app.port_table.select(if len > 0 { Some(0) } else { None });
                        app.banner = if app.show_all_ports {
                            "Showing ALL listening ports.".into()
                        } else {
                            "Showing DEV ports only.".into()
                        };
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        if app.tab == Tab::Ports {
                            app.move_selection(1);
                        }
                    }
                    KeyCode::Up | KeyCode::Char('k') => {
                        if app.tab == Tab::Ports {
                            app.move_selection(-1);
                        }
                    }
                    KeyCode::Char('x') if app.tab == Tab::Ports => {
                        if let Some(idx) = app.port_table.selected() {
                            if let Some(entry) = app.visible_ports().get(idx) {
                                app.confirm_kill = Some((*entry).clone());
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

fn draw_ui(f: &mut Frame, app: &mut AppState) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(10),
            Constraint::Length(3),
        ])
        .split(f.area());

    let titles = [
        " [1] Overview ",
        " [2] Ports ",
        " [3] AI Cost ",
        " [4] Security Audit ",
    ];
    let tabs = Tabs::new(titles)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" CAGE — Runtime Guardian & Dev Control Plane ")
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

    match app.tab {
        Tab::Overview => draw_overview(f, chunks[1], app),
        Tab::Ports => draw_ports(f, chunks[1], app),
        Tab::Cost => draw_cost(f, chunks[1], app),
        Tab::Audit => draw_audit(f, chunks[1], app),
    }

    let footer = Paragraph::new(app.banner.as_str())
        .style(Style::default().fg(Color::Gray))
        .block(Block::default().borders(Borders::ALL).title(" Status "));
    f.render_widget(footer, chunks[2]);

    if let Some(target) = &app.confirm_kill {
        let popup = centered_rect(58, 30, f.area());
        f.render_widget(Clear, popup);
        let text = vec![
            Line::from(Span::styled(
                format!("Send SIGTERM to PID {} on port :{}?", target.pid, target.port),
                Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
            )),
            Line::from(""),
            Line::from(format!(
                "Process: {} ({})  RAM: {}",
                target.process_name,
                target.framework,
                format_bytes(target.memory_bytes)
            )),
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
                    .title(" Confirm Port Release ")
                    .border_style(Style::default().fg(Color::Red)),
            );
        f.render_widget(modal, popup);
    }
}

fn draw_overview(f: &mut Frame, area: Rect, app: &AppState) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(7), Constraint::Min(6)])
        .split(area);

    let cards = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(33),
            Constraint::Percentage(34),
            Constraint::Percentage(33),
        ])
        .split(rows[0]);

    let snap = &app.snapshot;

    let runtime_card = Paragraph::new(vec![
        Line::from(Span::styled(
            format!("{} dev port(s)", snap.dev_port_count),
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        )),
        Line::from(format!("{} total listeners", snap.ports.len())),
        Line::from(format!("Dev RAM: {}", format_bytes(snap.total_dev_memory_bytes))),
        Line::from(format!("AI Procs: {}", snap.audit.ai_processes.len())),
    ])
    .block(Block::default().borders(Borders::ALL).title(" Dev Runtime "));
    f.render_widget(runtime_card, cards[0]);

    let cost_card = Paragraph::new(vec![
        Line::from(Span::styled(
            format!("30d: {}", format_usd(snap.cost_30d.total.cost_usd)),
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
        )),
        Line::from(format!("7d:  {}", format_usd(snap.cost_7d.total.cost_usd))),
        Line::from(format!(
            "Cache Saved: {}",
            format_usd(snap.cost_30d.total.cache_savings_usd)
        )),
        Line::from(format!(
            "Tokens (30d): {}",
            format_tokens(snap.cost_30d.total.total_tokens())
        )),
    ])
    .block(Block::default().borders(Borders::ALL).title(" AI Spend (Offline) "));
    f.render_widget(cost_card, cards[1]);

    let grade_color = match snap.audit.grade.as_str() {
        "A" => Color::Green,
        "B" => Color::Cyan,
        "C" => Color::Yellow,
        _ => Color::Red,
    };
    let sec_card = Paragraph::new(vec![
        Line::from(Span::styled(
            format!("Grade {} ({}/100)", snap.audit.grade, snap.audit.score),
            Style::default().fg(grade_color).add_modifier(Modifier::BOLD),
        )),
        Line::from(format!("Findings: {}", snap.audit.findings.len())),
        Line::from(format!("MCP Servers: {}", snap.audit.mcp_servers.len())),
        Line::from(format!(
            "Hook Guard: {}",
            if snap.guard_installed { "ARMED" } else { "OFF" }
        )),
    ])
    .block(Block::default().borders(Borders::ALL).title(" Security "));
    f.render_widget(sec_card, cards[2]);

    // Bottom split: top findings + top models
    let bottom = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(rows[1]);

    let finding_lines: Vec<Line> = if snap.audit.findings.is_empty() {
        vec![Line::from(Span::styled(
            "✓ No security issues detected.",
            Style::default().fg(Color::Green),
        ))]
    } else {
        snap.audit
            .findings
            .iter()
            .take(8)
            .map(|item| {
                let col = match item.severity {
                    Severity::Critical | Severity::High => Color::Red,
                    Severity::Medium => Color::Yellow,
                    _ => Color::Cyan,
                };
                Line::from(vec![
                    Span::styled(format!("[{:?}] ", item.severity), Style::default().fg(col)),
                    Span::raw(item.title.clone()),
                ])
            })
            .collect()
    };
    let findings_box = Paragraph::new(finding_lines)
        .wrap(Wrap { trim: true })
        .block(Block::default().borders(Borders::ALL).title(" Top Security Findings "));
    f.render_widget(findings_box, bottom[0]);

    let model_lines: Vec<Line> = if snap.cost_30d.by_model.is_empty() {
        vec![Line::from("No local AI logs found in last 30d.")]
    } else {
        snap.cost_30d
            .by_model
            .iter()
            .take(8)
            .map(|m| {
                Line::from(format!(
                    "{:<20} {:>8} ({})",
                    m.model.chars().take(20).collect::<String>(),
                    format_usd(m.usage.cost_usd),
                    format_tokens(m.usage.total_tokens())
                ))
            })
            .collect()
    };
    let models_box = Paragraph::new(model_lines)
        .block(Block::default().borders(Borders::ALL).title(" 30d Spend by Model "));
    f.render_widget(models_box, bottom[1]);
}

fn draw_ports(f: &mut Frame, area: Rect, app: &mut AppState) {
    let ports: Vec<PortEntry> = app.visible_ports().into_iter().cloned().collect();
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
                Cell::from(loc),
            ])
        })
        .collect();

    let title = if app.show_all_ports {
        " Listening Ports (ALL) — [j/k] Select  [x] Kill  [a] Dev Only "
    } else {
        " Listening Ports (DEV ONLY) — [j/k] Select  [x] Kill  [a] Show All "
    };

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

    f.render_stateful_widget(table, area, &mut app.port_table);
}

fn draw_cost(f: &mut Frame, area: Rect, app: &AppState) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(area);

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
    f.render_widget(model_table, cols[0]);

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
                Cell::from(p.project.clone()),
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
    f.render_widget(proj_table, cols[1]);
}

fn draw_audit(f: &mut Frame, area: Rect, app: &AppState) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(area);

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
                Cell::from(item.title.clone()),
                Cell::from(item.target.clone()),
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
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(format!(
                " Findings (Grade {} · {}/100) ",
                app.snapshot.audit.grade, app.snapshot.audit.score
            )),
    );
    f.render_widget(f_table, rows[0]);

    let m_header = Row::new(["SOURCE", "MCP SERVER", "TRANSPORT", "RISKS"])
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
                s.risk_flags.join(", ")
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
            Constraint::Length(16),
            Constraint::Length(20),
            Constraint::Length(10),
            Constraint::Min(20),
        ],
    )
    .header(m_header)
    .block(Block::default().borders(Borders::ALL).title(" Discovered MCP Servers "));
    f.render_widget(m_table, rows[1]);
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(popup_layout[1])[1]
}
