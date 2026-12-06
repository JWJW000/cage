pub(crate) mod billing;
pub(crate) mod mcp_agents;
pub(crate) mod memory;
pub(crate) mod runtime;
pub(crate) mod security;
pub(crate) mod worktrees;

use std::process;

pub(crate) fn print_json<T: serde::Serialize>(val: &T) {
    match serde_json::to_string_pretty(val) {
        Ok(s) => println!("{s}"),
        Err(err) => {
            eprintln!("JSON serialization error: {err}");
            process::exit(1);
        }
    }
}

pub(crate) fn emit_cli_err(err: cage_core::CageError, json: bool) -> ! {
    if json {
        print_json(&err.to_error_json());
    } else {
        eprintln!("Error: {err}");
    }
    process::exit(1);
}

pub(crate) fn emit_cli_msg_err(code: &str, msg: impl std::fmt::Display, json: bool) -> ! {
    if json {
        print_json(&serde_json::json!({
            "ok": false,
            "error_code": code,
            "message": msg.to_string(),
        }));
    } else {
        eprintln!("Error: {msg}");
    }
    process::exit(1);
}

pub(crate) fn validate_terminal_id(raw: &str) -> Result<String, String> {
    let norm = raw.trim().to_ascii_lowercase();
    match norm.as_str() {
        "auto" | "ghostty" | "iterm2" | "warp" | "wezterm" | "terminal" => Ok(norm),
        _ => Err(format!(
            "unsupported terminal '{raw}' (expected: auto | ghostty | iterm2 | warp | wezterm | terminal)"
        )),
    }
}

pub(crate) fn shell_quote_cli_arg(s: &str) -> String {
    if !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-' | '/'))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\"'\"'"))
    }
}
