use super::classify::*;
use super::kill::*;
use super::lsof::*;
use std::path::Path;

#[test]
fn parses_lsof_fields_correctly() {
    let sample = "p12345\ncnode\nn*:3000\nn[::1]:3000\np6789\ncpython3\nn127.0.0.1:8000\n";
    let parsed = parse_lsof_fields(sample);
    assert_eq!(parsed.len(), 3);
    assert_eq!(parsed[0], (12345, "node".into(), "*".into(), 3000));
    assert_eq!(parsed[1], (12345, "node".into(), "[::1]".into(), 3000));
    assert_eq!(parsed[2], (6789, "python3".into(), "127.0.0.1".into(), 8000));
}

#[test]
fn classifies_common_dev_frameworks() {
    assert_eq!(
        classify_process("node", "node /app/node_modules/.bin/next dev", 3000),
        ("Next.js".into(), true)
    );
    assert_eq!(
        classify_process("node", "node server-mcp.js", 4100),
        ("MCP Server".into(), true)
    );
    assert_eq!(
        classify_process("ControlCenter", "/System/Library/CoreServices/ControlCenter.app", 7000),
        ("macOS System".into(), false)
    );
}

#[test]
fn redacts_secrets_in_port_command_before_truncation() {
    let token = format!("{}{}", "sk-ant-api03-", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789");
    let raw = format!("node server.js --api-key={token} --port 3000");
    let sanitized = sanitize_port_command(&raw);
    assert!(
        !sanitized.contains(&token) && !sanitized.contains("AbCdEfGhIjKlMnOpQrStUvWxYz"),
        "port command must redact secret token before truncation: {sanitized}"
    );
    assert_ne!(sanitized, raw);
}

#[test]
fn protects_self_cage_and_system_exe_paths() {
    assert!(is_self_or_cage_process(std::process::id(), "python3", "python3 app.py", None));
    assert!(is_self_or_cage_process(99999, "cage", "/usr/local/bin/cage status", None));
    assert!(is_self_or_cage_process(
        99999,
        "helper",
        "/Applications/Cage.app/Contents/MacOS/cage-desktop",
        Some(Path::new("/Applications/Cage.app/Contents/MacOS/cage-desktop")),
    ));
    assert!(is_system_exe_path(Path::new("/System/Library/CoreServices/ControlCenter.app/Contents/MacOS/ControlCenter")));
    assert!(is_system_exe_path(Path::new("/usr/libexec/rapportd")));
    assert!(!is_system_exe_path(Path::new("/opt/homebrew/bin/node")));
}

#[test]
fn send_signal_rejects_pid_zero_and_one() {
    assert_eq!(send_signal_to_pid(0, SignalKind::Probe), SignalOutcome::PermissionDenied);
    assert_eq!(send_signal_to_pid(1, SignalKind::Term), SignalOutcome::PermissionDenied);
}

#[test]
fn phase8_ports_classification_ipv6_and_truncated_lsof_hardening() {
    assert_eq!(
        classify_process_with_sys("remotepairingd", "/usr/libexec/remotepairingd", 5000, true),
        ("macOS System".into(), false)
    );
    assert_eq!(
        classify_process("UVCAssistant", "/System/Library/Frameworks/CoreMediaIO/UVCAssistant", 7777),
        ("macOS System".into(), false)
    );
    assert_eq!(
        classify_process("McpService", "/Applications/Lark.app/Contents/XPCServices/McpService.xpc/Contents/MacOS/McpService", 4321),
        ("macOS System".into(), false)
    );
    assert_eq!(
        classify_process("Cursor", "/Applications/Cursor.app/Contents/MacOS/Cursor /Users/claire/vite-mcp", 3000),
        ("AI/IDE Helper".into(), false)
    );
    assert_eq!(
        classify_process("mihomo", "/opt/homebrew/bin/mihomo -d /Users/claire/config", 7890),
        ("Local Proxy".into(), false)
    );
    assert_eq!(
        classify_process("AirMail", "/Applications/AirMail.app/Contents/MacOS/AirMail --pair", 7001),
        ("Other".into(), false)
    );
    assert_eq!(
        classify_process("air", "/Users/dev/go/bin/air -c .air.toml", 8080),
        ("Go".into(), true)
    );

    assert_eq!(parse_host_port("::1"), None);
    assert_eq!(parse_host_port("fe80::2000"), None);
    assert_eq!(parse_host_port("[::1]:8080"), Some(("[::1]".into(), 8080)));
    assert_eq!(
        parse_host_port("127.0.0.1:3000->127.0.0.1:54321"),
        Some(("127.0.0.1".into(), 3000))
    );

    let mut partial = b"p12345\ncnode\nn127.0.0.1:3000\np987".to_vec();
    truncate_incomplete_trailing_line(&mut partial);
    assert_eq!(String::from_utf8(partial).unwrap(), "p12345\ncnode\nn127.0.0.1:3000\n");
}
