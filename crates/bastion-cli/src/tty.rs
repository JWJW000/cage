use base64::Engine as _;
use bastion_core::ssh::{ConnectHooks, ConnectRequest, SshSessionRegistry};
use bastion_core::Result;
use crossterm::event::{
    self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEvent, KeyEventKind,
    KeyModifiers,
};
use crossterm::terminal;
use std::io::Write;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

enum InputMsg {
    Bytes(Vec<u8>),
    Resize(u16, u16),
}

pub(crate) async fn run_interactive_ssh(
    mut req: ConnectRequest,
    hooks: ConnectHooks,
) -> Result<i32> {
    let (cols, rows) = terminal::size().unwrap_or((120, 32));
    req.cols = u32::from(cols);
    req.rows = u32::from(rows);

    let registry = Arc::new(SshSessionRegistry::new());
    let (out_tx, mut out_rx) = mpsc::unbounded_channel();
    let (exit_tx, mut exit_rx) = mpsc::unbounded_channel();

    let summary = registry
        .connect_with_shell_with_hooks(req, out_tx, exit_tx, hooks)
        .await?;
    let sid = summary.session_id.clone();

    struct RawModeGuard;
    impl Drop for RawModeGuard {
        fn drop(&mut self) {
            let mut out = std::io::stdout();
            let _ = crossterm::execute!(out, DisableBracketedPaste);
            let _ = terminal::disable_raw_mode();
        }
    }
    let _ = terminal::enable_raw_mode();
    let _ = crossterm::execute!(std::io::stdout(), EnableBracketedPaste);
    let _guard = RawModeGuard;

    let stdout_task = tokio::spawn(async move {
        let mut out = std::io::stdout();
        while let Some(chunk) = out_rx.recv().await {
            if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(&chunk.data_b64) {
                let _ = out.write_all(&bytes);
                let _ = out.flush();
            }
        }
    });

    let (input_tx, mut input_rx) = mpsc::unbounded_channel::<InputMsg>();
    std::thread::spawn(move || {
        loop {
            match event::poll(Duration::from_millis(50)) {
                Ok(true) => {
                    if let Ok(ev) = event::read() {
                        match ev {
                            Event::Key(ke) => {
                                if let Some(bytes) = key_event_to_bytes(ke) {
                                    if input_tx.send(InputMsg::Bytes(bytes)).is_err() {
                                        break;
                                    }
                                }
                            }
                            Event::Paste(text) => {
                                if !text.is_empty()
                                    && input_tx.send(InputMsg::Bytes(text.into_bytes())).is_err()
                                {
                                    break;
                                }
                            }
                            Event::Resize(c, r)
                                if input_tx.send(InputMsg::Resize(c, r)).is_err() =>
                            {
                                break;
                            }
                            _ => {}
                        }
                    }
                }
                Ok(false) => {
                    if input_tx.is_closed() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let mut exit_code = 0i32;
    loop {
        tokio::select! {
            Some(msg) = input_rx.recv() => {
                match msg {
                    InputMsg::Bytes(b) => {
                        if registry.write(&sid, &b).await.is_err() {
                            break;
                        }
                    }
                    InputMsg::Resize(c, r) => {
                        let _ = registry.resize(&sid, u32::from(c), u32::from(r)).await;
                    }
                }
            }
            maybe_exit = exit_rx.recv() => {
                if let Some(evt) = maybe_exit {
                    exit_code = parse_exit_code_from_reason(&evt.reason);
                }
                break;
            }
        }
    }

    let _ = registry.disconnect(&sid).await;
    drop(input_rx);
    let _ = tokio::time::timeout(Duration::from_millis(200), stdout_task).await;
    Ok(exit_code)
}

pub(crate) fn parse_exit_code_from_reason(reason: &str) -> i32 {
    if let Some(idx) = reason.find("(code ") {
        let rest = &reason[idx + "(code ".len()..];
        if let Some(end) = rest.find(')') {
            if let Ok(code) = rest[..end].trim().parse::<u32>() {
                return i32::try_from(code).unwrap_or(1);
            }
        }
    }
    if let Some(rest) = reason.strip_prefix("exit ") {
        if let Ok(code) = rest.trim().parse::<u32>() {
            return i32::try_from(code).unwrap_or(1);
        }
    }
    if reason.contains("收到信号") {
        let upper = reason.to_ascii_uppercase();
        if upper.contains("HUP") {
            return 129;
        }
        if upper.contains("INT") {
            return 130;
        }
        if upper.contains("QUIT") {
            return 131;
        }
        if upper.contains("KILL") {
            return 137;
        }
        if upper.contains("TERM") {
            return 143;
        }
        return 128;
    }
    0
}

pub(crate) fn key_event_to_bytes(ke: KeyEvent) -> Option<Vec<u8>> {
    if ke.kind == KeyEventKind::Release {
        return None;
    }
    let has_ctrl = ke.modifiers.contains(KeyModifiers::CONTROL);
    let has_alt = ke.modifiers.contains(KeyModifiers::ALT);
    let has_shift = ke.modifiers.contains(KeyModifiers::SHIFT);

    if has_ctrl {
        if let KeyCode::Char(c) = ke.code {
            let ctrl_byte = match c {
                'a'..='z' => Some((c as u8) - b'a' + 1),
                'A'..='Z' => Some((c as u8) - b'A' + 1),
                ' ' | '@' => Some(0x00),
                '[' => Some(0x1b),
                '\\' => Some(0x1c),
                ']' => Some(0x1d),
                '^' => Some(0x1e),
                '_' => Some(0x1f),
                _ => None,
            };
            if let Some(b) = ctrl_byte {
                return if has_alt {
                    Some(vec![0x1b, b])
                } else {
                    Some(vec![b])
                };
            }
        }
    }

    if has_alt {
        match ke.code {
            KeyCode::Up => return Some(b"\x1b[1;3A".to_vec()),
            KeyCode::Down => return Some(b"\x1b[1;3B".to_vec()),
            KeyCode::Right => return Some(b"\x1b[1;3C".to_vec()),
            KeyCode::Left => return Some(b"\x1b[1;3D".to_vec()),
            _ => {}
        }
    }

    let mut out = match ke.code {
        KeyCode::Char(c) => c.to_string().into_bytes(),
        KeyCode::Enter => vec![b'\r'],
        KeyCode::Backspace => vec![0x7f],
        KeyCode::Tab if has_shift => b"\x1b[Z".to_vec(),
        KeyCode::Tab => vec![b'\t'],
        KeyCode::BackTab => b"\x1b[Z".to_vec(),
        KeyCode::Esc => vec![0x1b],
        KeyCode::Up => b"\x1b[A".to_vec(),
        KeyCode::Down => b"\x1b[B".to_vec(),
        KeyCode::Right => b"\x1b[C".to_vec(),
        KeyCode::Left => b"\x1b[D".to_vec(),
        KeyCode::Home => b"\x1b[H".to_vec(),
        KeyCode::End => b"\x1b[F".to_vec(),
        KeyCode::Insert => b"\x1b[2~".to_vec(),
        KeyCode::Delete => b"\x1b[3~".to_vec(),
        KeyCode::PageUp => b"\x1b[5~".to_vec(),
        KeyCode::PageDown => b"\x1b[6~".to_vec(),
        KeyCode::F(1) => b"\x1bOP".to_vec(),
        KeyCode::F(2) => b"\x1bOQ".to_vec(),
        KeyCode::F(3) => b"\x1bOR".to_vec(),
        KeyCode::F(4) => b"\x1bOS".to_vec(),
        KeyCode::F(5) => b"\x1b[15~".to_vec(),
        KeyCode::F(6) => b"\x1b[17~".to_vec(),
        KeyCode::F(7) => b"\x1b[18~".to_vec(),
        KeyCode::F(8) => b"\x1b[19~".to_vec(),
        KeyCode::F(9) => b"\x1b[20~".to_vec(),
        KeyCode::F(10) => b"\x1b[21~".to_vec(),
        KeyCode::F(11) => b"\x1b[23~".to_vec(),
        KeyCode::F(12) => b"\x1b[24~".to_vec(),
        _ => return None,
    };

    if has_alt && !out.starts_with(&[0x1b]) {
        out.insert(0, 0x1b);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_event_filters_release_and_handles_extended_keys() {
        let mut rel = KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE);
        rel.kind = KeyEventKind::Release;
        assert_eq!(key_event_to_bytes(rel), None);

        let alt_b = KeyEvent::new(KeyCode::Char('b'), KeyModifiers::ALT);
        assert_eq!(key_event_to_bytes(alt_b), Some(vec![0x1b, b'b']));

        let alt_left = KeyEvent::new(KeyCode::Left, KeyModifiers::ALT);
        assert_eq!(key_event_to_bytes(alt_left), Some(b"\x1b[1;3D".to_vec()));

        let shift_tab = KeyEvent::new(KeyCode::BackTab, KeyModifiers::SHIFT);
        assert_eq!(key_event_to_bytes(shift_tab), Some(b"\x1b[Z".to_vec()));

        let shift_tab_raw = KeyEvent::new(KeyCode::Tab, KeyModifiers::SHIFT);
        assert_eq!(key_event_to_bytes(shift_tab_raw), Some(b"\x1b[Z".to_vec()));

        let ctrl_space = KeyEvent::new(KeyCode::Char(' '), KeyModifiers::CONTROL);
        assert_eq!(key_event_to_bytes(ctrl_space), Some(vec![0x00]));

        let pgup = KeyEvent::new(KeyCode::PageUp, KeyModifiers::NONE);
        assert_eq!(key_event_to_bytes(pgup), Some(b"\x1b[5~".to_vec()));

        let pgdn = KeyEvent::new(KeyCode::PageDown, KeyModifiers::NONE);
        assert_eq!(key_event_to_bytes(pgdn), Some(b"\x1b[6~".to_vec()));

        let ins = KeyEvent::new(KeyCode::Insert, KeyModifiers::NONE);
        assert_eq!(key_event_to_bytes(ins), Some(b"\x1b[2~".to_vec()));

        let f1 = KeyEvent::new(KeyCode::F(1), KeyModifiers::NONE);
        assert_eq!(key_event_to_bytes(f1), Some(b"\x1bOP".to_vec()));

        let f12 = KeyEvent::new(KeyCode::F(12), KeyModifiers::NONE);
        assert_eq!(key_event_to_bytes(f12), Some(b"\x1b[24~".to_vec()));
    }

    #[test]
    fn parses_remote_exit_codes_from_shell_exit_reasons() {
        assert_eq!(parse_exit_code_from_reason("远端 Shell 退出 (code 0)"), 0);
        assert_eq!(parse_exit_code_from_reason("远端 Shell 退出 (code 42)"), 42);
        assert_eq!(parse_exit_code_from_reason("远端 Shell 退出 (code 127)"), 127);
        assert_eq!(parse_exit_code_from_reason("远端 Shell 收到信号 (TERM)"), 143);
        assert_eq!(parse_exit_code_from_reason("远端 Shell 收到信号 (KILL)"), 137);
        assert_eq!(parse_exit_code_from_reason("用户主动断开"), 0);
    }
}
