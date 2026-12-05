mod input;
mod modals;
mod state;
mod views;

#[cfg(test)]
mod tests;

use crossterm::event::{self, DisableMouseCapture, EnableMouseCapture, Event, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use input::{handle_key_event_with_mods, handle_mouse_event};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use state::{AppState, FAST_REFRESH_INTERVAL, SLOW_REFRESH_INTERVAL};
use std::io::{self, IsTerminal};
use std::path::PathBuf;
use std::time::{Duration, Instant};
use views::draw_ui;

struct TuiTerminalGuard;

impl Drop for TuiTerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let mut out = io::stdout();
        let _ = execute!(out, DisableMouseCapture, LeaveAlternateScreen);
    }
}

pub fn run_tui(cwd: Option<PathBuf>) -> io::Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cage tui requires an interactive TTY (stdin and stdout must be terminals)",
        ));
    }

    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let mut out = io::stdout();
        let _ = execute!(out, DisableMouseCapture, LeaveAlternateScreen);
        prev_hook(info);
    }));

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
    let _guard = TuiTerminalGuard;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut app = AppState::new(cwd);
    let run_result = event_loop(&mut terminal, &mut app);
    let _ = terminal.show_cursor();

    run_result
}

fn event_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut AppState,
) -> io::Result<()> {
    let mut dirty = true;
    loop {
        if app.poll_diff_rx() {
            dirty = true;
        }
        if app.poll_refresh_rx() {
            dirty = true;
        }
        if app.poll_approvals_async() {
            dirty = true;
        }
        if app.poll_approval_resolve_rx() {
            dirty = true;
        }
        if app.poll_ckpt_action_rx() {
            dirty = true;
        }
        if !app.pending_approvals.is_empty()
            && app.last_countdown_tick.elapsed() >= Duration::from_secs(1)
        {
            app.last_countdown_tick = Instant::now();
            dirty = true;
        }
        if !app.refreshing {
            if app.last_slow_refresh.elapsed() >= SLOW_REFRESH_INTERVAL {
                app.trigger_async_refresh(false, false);
                dirty = true;
            } else if app.last_refresh.elapsed() >= FAST_REFRESH_INTERVAL {
                app.trigger_fast_refresh();
            }
        }
        if dirty {
            terminal.draw(|f| draw_ui(f, app))?;
            dirty = false;
        }

        if event::poll(Duration::from_millis(120))? {
            match event::read()? {
                Event::Key(key) => {
                    if key.kind != KeyEventKind::Press {
                        continue;
                    }
                    dirty = true;
                    if handle_key_event_with_mods(app, key.code, key.modifiers).is_break() {
                        break;
                    }
                }
                Event::Mouse(mouse) => {
                    if handle_mouse_event(app, mouse) {
                        dirty = true;
                    }
                }
                Event::Resize(_, _) => {
                    dirty = true;
                }
                _ => {}
            }
        }
    }
    Ok(())
}

pub(super) const TAB_TITLES_WIDE: [&str; 7] = [
    " [1]Overview ",
    " [2]Sessions ",
    " [3]Worktrees ",
    " [4]Ports ",
    " [5]Cost ",
    " [6]Guard ",
    " [7]Checkpoints ",
];

pub(super) const TAB_TITLES_STD: [&str; 7] = [
    "[1]Overview",
    "[2]Sessions",
    "[3]Worktrees",
    "[4]Ports",
    "[5]Cost",
    "[6]Guard",
    "[7]Checkpoints",
];

pub(super) const TAB_TITLES_COMPACT: [&str; 7] = [
    "[1]Over",
    "[2]Sess",
    "[3]WT",
    "[4]Ports",
    "[5]Cost",
    "[6]Guard",
    "[7]Ckpt",
];

