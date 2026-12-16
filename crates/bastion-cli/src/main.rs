use base64::Engine as _;
use bastion_core::keychain;
use bastion_core::ssh::sftp;
use bastion_core::ssh::tunnel::TunnelManager;
use bastion_core::ssh::{
    parse_host_port, ConnectRequest, ConnectedSshSession, HostKeyPolicy, SshSessionRegistry,
};
use bastion_core::ssh_config::{
    deduplicate_ssh_config_hosts, parse_default_ssh_config, scan_local_ssh_keys,
};
use bastion_core::test_server::{start_test_server, TestServerConfig};
use bastion_core::vault::{self, HostProfile, TunnelSpec};
use bastion_core::{BastionError, Result};
use clap::{Parser, Subcommand};
use colored::Colorize;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::terminal;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

#[derive(Parser)]
#[command(
    name = "bastion",
    version,
    about = "Bastion — Native SSH, SFTP & Port Forwarding Workbench CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// List saved hosts and ~/.ssh/config entries
    Hosts {
        #[arg(long)]
        json: bool,
    },
    /// Save a host profile to the local vault
    Add {
        /// Display name (e.g. prod-api)
        name: String,
        /// Target in [user@]host[:port] format
        target: String,
        #[arg(long, default_value = "默认")]
        group: String,
        #[arg(short = 'i', long)]
        key: Option<String>,
        #[arg(short = 'J', long)]
        jump: Option<String>,
    },
    /// Remove a saved host from the vault
    Remove {
        /// Host ID or exact name
        id_or_name: String,
    },
    /// Open an interactive SSH terminal session
    Ssh {
        /// Host name, ~/.ssh/config alias, or [user@]host[:port]
        target: String,
        #[arg(short = 'p', long)]
        port: Option<u16>,
        #[arg(short = 'i', long)]
        key: Option<String>,
        #[arg(short = 'J', long)]
        jump: Option<String>,
        /// Automatically trust and save unknown host keys (TOFU)
        #[arg(long)]
        trust: bool,
        /// Enable SSH agent forwarding (-A)
        #[arg(short = 'A', long)]
        forward_agent: bool,
    },
    /// Execute a command on a remote host over SSH
    Exec {
        /// Host name, ~/.ssh/config alias, or [user@]host[:port]
        target: String,
        #[arg(short = 'p', long)]
        port: Option<u16>,
        #[arg(short = 'i', long)]
        key: Option<String>,
        #[arg(short = 'J', long)]
        jump: Option<String>,
        #[arg(long)]
        trust: bool,
        #[arg(long)]
        json: bool,
        /// Command and arguments to execute remotely
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },
    /// Transfer and inspect files over SFTP
    Sftp {
        #[command(subcommand)]
        action: SftpAction,
    },
    /// Start multiplexed SSH port forwarding tunnels (-L / -R / -D)
    Tunnel {
        /// Host name, ~/.ssh/config alias, or [user@]host[:port]
        target: String,
        #[arg(short = 'p', long)]
        port: Option<u16>,
        #[arg(short = 'i', long)]
        key: Option<String>,
        #[arg(short = 'J', long)]
        jump: Option<String>,
        /// Local forward: [bind_host:]bind_port:target_host:target_port
        #[arg(short = 'L', long = "local")]
        local: Vec<String>,
        /// Remote forward: [bind_host:]bind_port:target_host:target_port
        #[arg(short = 'R', long = "remote")]
        remote: Vec<String>,
        /// Dynamic SOCKS5 proxy: [bind_host:]bind_port
        #[arg(short = 'D', long = "dynamic")]
        dynamic: Vec<String>,
        #[arg(long)]
        trust: bool,
        /// Optional JSON file to write bound tunnel info once active
        #[arg(long, hide = true)]
        ready_file: Option<PathBuf>,
    },
    /// Inspect local ~/.ssh keys and ssh-agent availability
    Keys {
        #[arg(long)]
        json: bool,
    },
    /// List saved command snippets
    Snippets {
        #[arg(long)]
        json: bool,
    },
    /// Start an in-process SSH/SFTP/TCP-Forward server for automated E2E tests
    #[command(hide = true)]
    TestServer {
        #[arg(long, default_value = "127.0.0.1:0")]
        bind: String,
        #[arg(long)]
        root: PathBuf,
        #[arg(long, default_value = "testuser")]
        user: String,
        #[arg(long)]
        password: Option<String>,
        #[arg(long)]
        ready_file: Option<PathBuf>,
    },
    /// Run a zero-trust self-hosted Bastion Relay server for cross-network peer connections
    Relay {
        /// TCP listen address (default 0.0.0.0:24433)
        #[arg(long, default_value = "0.0.0.0:24433")]
        listen: String,
        /// Shared access token & account registration invite code (or set BASTION_RELAY_TOKEN env var)
        #[arg(long)]
        token: Option<String>,
        /// Persistent data directory for self-hosted relay accounts (default ~/.local/share/bastion-relay)
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// GitHub OAuth App Client ID for Device Flow login (or BASTION_GITHUB_CLIENT_ID env var)
        #[arg(long)]
        github_client_id: Option<String>,
        /// Comma-separated GitHub usernames allowed to sign in without an invite code (or BASTION_GITHUB_ALLOW)
        #[arg(long)]
        github_allow: Option<String>,
        /// Allow unauthenticated relay access and open account registration (for isolated local testing only)
        #[arg(long)]
        allow_open: bool,
    },
}

#[derive(Subcommand)]
enum SftpAction {
    /// List remote directory contents
    Ls {
        target: String,
        #[arg(default_value = ".")]
        path: String,
        #[arg(short = 'p', long)]
        port: Option<u16>,
        #[arg(short = 'i', long)]
        key: Option<String>,
        #[arg(long)]
        limit: Option<usize>,
        #[arg(long)]
        search: Option<String>,
        #[arg(long)]
        trust: bool,
        #[arg(long)]
        json: bool,
    },
    /// Print a remote text file
    Cat {
        target: String,
        remote_path: String,
        #[arg(short = 'p', long)]
        port: Option<u16>,
        #[arg(short = 'i', long)]
        key: Option<String>,
        #[arg(long)]
        trust: bool,
    },
    /// Download a remote file to a local path
    Get {
        target: String,
        remote_path: String,
        local_path: PathBuf,
        #[arg(short = 'p', long)]
        port: Option<u16>,
        #[arg(short = 'i', long)]
        key: Option<String>,
        #[arg(long)]
        trust: bool,
    },
    /// Upload a local file to a remote path
    Put {
        target: String,
        local_path: PathBuf,
        remote_path: String,
        #[arg(short = 'p', long)]
        port: Option<u16>,
        #[arg(short = 'i', long)]
        key: Option<String>,
        #[arg(long)]
        trust: bool,
    },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let exit_code = match run(cli).await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("{} {}", "error:".red().bold(), err);
            1
        }
    };
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}

async fn run(cli: Cli) -> Result<i32> {
    match cli.command {
        Commands::Hosts { json } => cmd_hosts(json),
        Commands::Add {
            name,
            target,
            group,
            key,
            jump,
        } => cmd_add(name, &target, group, key, jump),
        Commands::Remove { id_or_name } => cmd_remove(&id_or_name),
        Commands::Ssh {
            target,
            port,
            key,
            jump,
            trust,
            forward_agent,
        } => cmd_ssh(&target, port, key, jump, trust, forward_agent).await,
        Commands::Exec {
            target,
            port,
            key,
            jump,
            trust,
            json,
            cmd,
        } => cmd_exec(&target, port, key, jump, trust, json, &cmd).await,
        Commands::Sftp { action } => cmd_sftp(action).await,
        Commands::Tunnel {
            target,
            port,
            key,
            jump,
            local,
            remote,
            dynamic,
            trust,
            ready_file,
        } => cmd_tunnel(&target, port, key, jump, local, remote, dynamic, trust, ready_file).await,
        Commands::Keys { json } => cmd_keys(json),
        Commands::Snippets { json } => cmd_snippets(json),
        Commands::TestServer {
            bind,
            root,
            user,
            password,
            ready_file,
        } => cmd_test_server(&bind, root, user, password, ready_file).await,
        Commands::Relay {
            listen,
            token,
            data_dir,
            github_client_id,
            github_allow,
            allow_open,
        } => cmd_relay(&listen, token, data_dir, github_client_id, github_allow, allow_open).await,
    }
}

fn cmd_hosts(json: bool) -> Result<i32> {
    let mut vault_data = vault::load_vault();
    let mut ssh_cfg = deduplicate_ssh_config_hosts(parse_default_ssh_config());

    let mut accounts = Vec::with_capacity(vault_data.hosts.len() + ssh_cfg.len());
    for h in &vault_data.hosts {
        accounts.push(keychain::host_account_key(h));
    }
    for h in &ssh_cfg {
        accounts.push(keychain::host_account_key(h));
    }
    let saved = keychain::existing_password_accounts(&accounts);
    for h in &mut vault_data.hosts {
        h.has_saved_password = saved.contains(&keychain::host_account_key(h));
    }
    for h in &mut ssh_cfg {
        h.has_saved_password = saved.contains(&keychain::host_account_key(h));
    }

    if json {
        let out = serde_json::json!({
            "vault_hosts": vault_data.hosts,
            "ssh_config_hosts": ssh_cfg,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(0);
    }

    if vault_data.hosts.is_empty() && ssh_cfg.is_empty() {
        println!("{}", "暂无主机配置，使用 `bastion add <name> <user@host>` 添加。".dimmed());
        return Ok(0);
    }

    if !vault_data.hosts.is_empty() {
        println!("{}", "已保存主机".bold());
        for h in &vault_data.hosts {
            println!(
                "  {}  {}@{}:{}  {}",
                h.name.cyan().bold(),
                h.username,
                h.hostname,
                h.port,
                h.group.dimmed()
            );
        }
    }
    if !ssh_cfg.is_empty() {
        if !vault_data.hosts.is_empty() {
            println!();
        }
        println!("{}", "SSH Config".bold());
        for h in &ssh_cfg {
            println!(
                "  {}  {}@{}:{}",
                h.name.green().bold(),
                h.username,
                h.hostname,
                h.port
            );
        }
    }
    Ok(0)
}

fn cmd_add(
    name: String,
    target: &str,
    group: String,
    key: Option<String>,
    jump: Option<String>,
) -> Result<i32> {
    let (user, host, port) = parse_target_spec(target)?;
    let profile = HostProfile {
        id: format!("host-{}", uuid::Uuid::new_v4().simple()),
        name: name.clone(),
        group,
        hostname: host,
        port,
        username: user,
        auth_kind: if key.is_some() { "key".into() } else { "auto".into() },
        identity_file: key,
        proxy_jump: jump,
        ..HostProfile::default()
    };
    let saved = vault::upsert_host(profile)?;
    println!(
        "{} {} ({}@{}:{})",
        "已保存".green().bold(),
        saved.name,
        saved.username,
        saved.hostname,
        saved.port
    );
    Ok(0)
}

fn cmd_remove(id_or_name: &str) -> Result<i32> {
    let v = vault::load_vault();
    let target_id = v
        .hosts
        .iter()
        .find(|h| h.id == id_or_name || h.name == id_or_name)
        .map(|h| h.id.clone())
        .ok_or_else(|| BastionError::NotFound(format!("未找到主机: {id_or_name}")))?;
    vault::delete_host(&target_id)?;
    println!("{} {}", "已移除".yellow().bold(), id_or_name);
    Ok(0)
}

fn resolve_connect_request(
    target: &str,
    port_override: Option<u16>,
    key_override: Option<String>,
    jump_override: Option<String>,
    trust: bool,
) -> Result<ConnectRequest> {
    let v = vault::load_vault();
    let ssh_cfg = parse_default_ssh_config();

    let mut req = if let Some(h) = v
        .hosts
        .iter()
        .find(|h| h.name == target || h.id == target)
        .or_else(|| ssh_cfg.iter().find(|h| h.name == target))
    {
        ConnectRequest::from_host_profile(h, 120, 32)
    } else {
        let (user, host, port) = parse_target_spec(target)?;
        ConnectRequest {
            hostname: host,
            port,
            username: user,
            ..Default::default()
        }
    };

    if let Some(p) = port_override {
        req.port = p;
    }
    if let Some(k) = key_override {
        req.identity_file = Some(k);
        req.auth_kind = "auto".into();
    }
    if let Some(j) = jump_override {
        req.proxy_jump = Some(j);
    }
    if let Ok(pw) = std::env::var("BASTION_PASSWORD") {
        if !pw.is_empty() {
            req.password = Some(pw);
        }
    }
    if trust {
        req.host_key_policy = HostKeyPolicy::TrustAndSave;
    }
    Ok(req)
}

async fn cmd_ssh(
    target: &str,
    port: Option<u16>,
    key: Option<String>,
    jump: Option<String>,
    trust: bool,
    forward_agent: bool,
) -> Result<i32> {
    let (cols, rows) = terminal::size().unwrap_or((120, 32));
    let mut req = resolve_connect_request(target, port, key, jump, trust)?;
    if forward_agent {
        req.forward_agent = true;
    }
    req.cols = u32::from(cols);
    req.rows = u32::from(rows);

    let registry = Arc::new(SshSessionRegistry::new());
    let (out_tx, mut out_rx) = mpsc::unbounded_channel();
    let (exit_tx, mut exit_rx) = mpsc::unbounded_channel();

    let summary = registry.connect_with_shell(req, out_tx, exit_tx).await?;
    let sid = summary.session_id.clone();

    struct RawModeGuard;
    impl Drop for RawModeGuard {
        fn drop(&mut self) {
            let _ = terminal::disable_raw_mode();
        }
    }
    let _ = terminal::enable_raw_mode();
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
            _ = exit_rx.recv() => {
                break;
            }
        }
    }

    let _ = registry.disconnect(&sid).await;
    drop(input_rx);
    let _ = tokio::time::timeout(Duration::from_millis(200), stdout_task).await;
    Ok(0)
}

enum InputMsg {
    Bytes(Vec<u8>),
    Resize(u16, u16),
}

fn key_event_to_bytes(ke: KeyEvent) -> Option<Vec<u8>> {
    if ke.kind == KeyEventKind::Release {
        return None;
    }
    let has_ctrl = ke.modifiers.contains(KeyModifiers::CONTROL);
    let has_alt = ke.modifiers.contains(KeyModifiers::ALT);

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

    let mut out = match ke.code {
        KeyCode::Char(c) => c.to_string().into_bytes(),
        KeyCode::Enter => vec![b'\r'],
        KeyCode::Backspace => vec![0x7f],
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

async fn cmd_exec(
    target: &str,
    port: Option<u16>,
    key: Option<String>,
    jump: Option<String>,
    trust: bool,
    json: bool,
    cmd: &[String],
) -> Result<i32> {
    let req = resolve_connect_request(target, port, key, jump, trust)?;
    let session = ConnectedSshSession::connect(&req).await?;
    let command_str = cmd.join(" ");
    let (code, stdout, stderr) = session.exec_command(&command_str, 60).await?;
    let _ = session.disconnect().await;

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "exit_code": code,
                "stdout": stdout,
                "stderr": stderr,
            }))?
        );
    } else {
        if !stdout.is_empty() {
            print!("{stdout}");
        }
        if !stderr.is_empty() {
            eprint!("{stderr}");
        }
    }
    Ok(code as i32)
}

async fn cmd_sftp(action: SftpAction) -> Result<i32> {
    match action {
        SftpAction::Ls {
            target,
            path,
            port,
            key,
            limit,
            search,
            trust,
            json,
        } => {
            let req = resolve_connect_request(&target, port, key, None, trust)?;
            let session = ConnectedSshSession::connect(&req).await?;
            let listing = if let Some(ref query) = search {
                sftp::search_dir(
                    &session,
                    &path,
                    query,
                    limit.unwrap_or(sftp::DEFAULT_SEARCH_LIMIT),
                )
                .await?
            } else if let Some(lim) = limit {
                sftp::list_dir_limited(&session, &path, lim).await?
            } else {
                sftp::list_dir(&session, &path).await?
            };
            let _ = session.disconnect().await;
            if json {
                println!("{}", serde_json::to_string_pretty(&listing)?);
            } else {
                println!("{}", listing.cwd.bold());
                for e in &listing.entries {
                    println!(
                        "  {:>10}  {:>10}  {}",
                        e.permissions_text,
                        e.size,
                        if e.is_dir {
                            e.name.cyan().bold().to_string()
                        } else {
                            e.name.clone()
                        }
                    );
                }
                if listing.truncated {
                    println!(
                        "  {}",
                        format!(
                            "… 仅显示前 {} 项（可使用 --limit 或 --search 精确查找）",
                            listing.entries.len()
                        )
                        .dimmed()
                    );
                }
            }
            Ok(0)
        }
        SftpAction::Cat {
            target,
            remote_path,
            port,
            key,
            trust,
        } => {
            let req = resolve_connect_request(&target, port, key, None, trust)?;
            let session = ConnectedSshSession::connect(&req).await?;
            let content = sftp::read_text_file(&session, &remote_path, 4 * 1024 * 1024).await?;
            let _ = session.disconnect().await;
            print!("{content}");
            Ok(0)
        }
        SftpAction::Get {
            target,
            remote_path,
            local_path,
            port,
            key,
            trust,
        } => {
            let req = resolve_connect_request(&target, port, key, None, trust)?;
            let session = ConnectedSshSession::connect(&req).await?;
            sftp::download_file(&session, &remote_path, &local_path, "cli-get".into(), |_| {})
                .await?;
            let _ = session.disconnect().await;
            println!(
                "{} {} -> {}",
                "已下载".green().bold(),
                remote_path,
                local_path.display()
            );
            Ok(0)
        }
        SftpAction::Put {
            target,
            local_path,
            remote_path,
            port,
            key,
            trust,
        } => {
            let req = resolve_connect_request(&target, port, key, None, trust)?;
            let session = ConnectedSshSession::connect(&req).await?;
            sftp::upload_file(&session, &local_path, &remote_path, "cli-put".into(), |_| {})
                .await?;
            let _ = session.disconnect().await;
            println!(
                "{} {} -> {}",
                "已上传".green().bold(),
                local_path.display(),
                remote_path
            );
            Ok(0)
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn cmd_tunnel(
    target: &str,
    port: Option<u16>,
    key: Option<String>,
    jump: Option<String>,
    local: Vec<String>,
    remote: Vec<String>,
    dynamic: Vec<String>,
    trust: bool,
    ready_file: Option<PathBuf>,
) -> Result<i32> {
    if local.is_empty() && remote.is_empty() && dynamic.is_empty() {
        return Err(BastionError::InvalidInput(
            "请至少指定一个 -L / -R / -D 转发规则".into(),
        ));
    }
    let req = resolve_connect_request(target, port, key, jump, trust)?;
    let session = Arc::new(ConnectedSshSession::connect(&req).await?);
    let manager = TunnelManager::new();
    let mut active = Vec::new();

    for spec_str in local {
        let spec = parse_forward_spec(&spec_str, "local")?;
        active.push(
            manager
                .start_tunnel("cli".into(), Arc::clone(&session), spec)
                .await?,
        );
    }
    for spec_str in remote {
        let spec = parse_forward_spec(&spec_str, "remote")?;
        active.push(
            manager
                .start_tunnel("cli".into(), Arc::clone(&session), spec)
                .await?,
        );
    }
    for spec_str in dynamic {
        let spec = parse_dynamic_spec(&spec_str)?;
        active.push(
            manager
                .start_tunnel("cli".into(), Arc::clone(&session), spec)
                .await?,
        );
    }

    if let Some(rf) = ready_file {
        let json = serde_json::to_string_pretty(&active)?;
        std::fs::write(rf, json)?;
    }

    for t in &active {
        println!(
            "{} {} {}:{} -> {}:{}",
            "转发就绪".green().bold(),
            t.kind,
            t.bind_host,
            t.bind_port,
            t.target_host,
            t.target_port
        );
    }

    wait_for_tunnel_shutdown(&session).await?;
    manager.stop_for_session("cli").await;
    let _ = session.disconnect().await;
    Ok(0)
}

async fn wait_for_tunnel_shutdown(session: &ConnectedSshSession) -> Result<()> {
    let wait_closed = async {
        while !session.handle.is_closed() {
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    };
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .map_err(|e| BastionError::Ssh(format!("注册 SIGTERM 失败: {e}")))?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => {
                res.map_err(|e| BastionError::Ssh(format!("信号等待失败: {e}")))?;
            }
            _ = sigterm.recv() => {}
            _ = wait_closed => {}
        }
    }
    #[cfg(not(unix))]
    {
        tokio::select! {
            res = tokio::signal::ctrl_c() => {
                res.map_err(|e| BastionError::Ssh(format!("信号等待失败: {e}")))?;
            }
            _ = wait_closed => {}
        }
    }
    Ok(())
}

fn cmd_keys(json: bool) -> Result<i32> {
    let keys = scan_local_ssh_keys();
    let agent = bastion_core::ssh_agent_available();
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "ssh_agent_available": agent,
                "keys": keys,
            }))?
        );
    } else {
        println!(
            "ssh-agent: {}",
            if agent { "已连接".green() } else { "未运行".dimmed() }
        );
        for k in &keys {
            println!(
                "  {}  {}  {}",
                k.name.cyan().bold(),
                k.key_type,
                k.path.dimmed()
            );
        }
    }
    Ok(0)
}

fn cmd_snippets(json: bool) -> Result<i32> {
    let v = vault::load_vault();
    if json {
        println!("{}", serde_json::to_string_pretty(&v.snippets)?);
    } else {
        for s in &v.snippets {
            println!("  {}  {}  {}", s.name.cyan().bold(), s.group.dimmed(), s.command);
        }
    }
    Ok(0)
}

async fn cmd_test_server(
    bind: &str,
    root: PathBuf,
    user: String,
    password: Option<String>,
    ready_file: Option<PathBuf>,
) -> Result<i32> {
    let srv = start_test_server(
        bind,
        TestServerConfig {
            username: user,
            password,
            authorized_keys: vec![],
            sftp_root: root,
            host_key: None,
        },
    )
    .await?;

    let info = serde_json::json!({
        "addr": srv.addr.to_string(),
        "port": srv.addr.port(),
        "fingerprint": srv.host_fingerprint,
    });
    if let Some(rf) = ready_file {
        std::fs::write(rf, serde_json::to_string_pretty(&info)?)?;
    }
    println!("{}", serde_json::to_string(&info)?);
    let _ = std::io::stdout().flush();

    tokio::signal::ctrl_c()
        .await
        .map_err(|e| BastionError::Ssh(format!("信号等待失败: {e}")))?;
    srv.shutdown().await;
    Ok(0)
}

fn parse_target_spec(spec: &str) -> Result<(String, String, u16)> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(BastionError::InvalidInput("目标地址不能为空".into()));
    }
    let default_user = std::env::var("USER").unwrap_or_else(|_| "root".into());
    let (user, host_port) = match trimmed.split_once('@') {
        Some((u, rest)) if !u.trim().is_empty() => (u.trim().to_string(), rest.trim()),
        _ => (default_user, trimmed),
    };
    let (host, port) = parse_host_port(host_port, 22);
    if host.is_empty() {
        return Err(BastionError::InvalidInput(format!("无效主机地址: {spec}")));
    }
    Ok((user, host, port))
}

/// Splits a colon-delimited OpenSSH `-L`/`-R` spec while keeping bracketed IPv6 literals
/// like `[::1]` intact as a single token.
fn split_forward_tokens(raw: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_brackets = false;
    for ch in raw.trim().chars() {
        match ch {
            '[' if !in_brackets && cur.is_empty() => {
                in_brackets = true;
            }
            ']' if in_brackets => {
                in_brackets = false;
            }
            ':' if !in_brackets => {
                tokens.push(std::mem::take(&mut cur));
            }
            _ => cur.push(ch),
        }
    }
    tokens.push(cur);
    tokens
}

fn parse_forward_spec(raw: &str, kind: &str) -> Result<TunnelSpec> {
    let parts = split_forward_tokens(raw);
    let slices: Vec<&str> = parts.iter().map(String::as_str).collect();
    let (bind_host, bind_port, target_host, target_port) = match slices.as_slice() {
        [bp, th, tp] => (
            "127.0.0.1".to_string(),
            bp.parse::<u16>()
                .map_err(|_| BastionError::InvalidInput(format!("无效端口: {bp}")))?,
            (*th).to_string(),
            tp.parse::<u16>()
                .map_err(|_| BastionError::InvalidInput(format!("无效目标端口: {tp}")))?,
        ),
        [bh, bp, th, tp] => (
            if bh.trim().is_empty() {
                "127.0.0.1".to_string()
            } else {
                (*bh).to_string()
            },
            bp.parse::<u16>()
                .map_err(|_| BastionError::InvalidInput(format!("无效端口: {bp}")))?,
            (*th).to_string(),
            tp.parse::<u16>()
                .map_err(|_| BastionError::InvalidInput(format!("无效目标端口: {tp}")))?,
        ),
        _ => {
            return Err(BastionError::InvalidInput(format!(
                "转发规则格式应为 [bind_host:]bind_port:target_host:target_port，收到: {raw}"
            )));
        }
    };
    Ok(TunnelSpec {
        id: format!("cli-tun-{}", uuid::Uuid::new_v4().simple()),
        name: raw.to_string(),
        host_id: String::new(),
        kind: kind.to_string(),
        bind_host,
        bind_port,
        target_host,
        target_port,
        auto_start: false,
    })
}

fn parse_dynamic_spec(raw: &str) -> Result<TunnelSpec> {
    let trimmed = raw.trim();
    let (bind_host, bind_port) = if let Ok(port_only) = trimmed.parse::<u16>() {
        ("127.0.0.1".to_string(), port_only)
    } else {
        let tokens = split_forward_tokens(trimmed);
        match tokens.as_slice() {
            [h, p] => (
                if h.trim().is_empty() {
                    "127.0.0.1".to_string()
                } else {
                    h.clone()
                },
                p.parse::<u16>()
                    .map_err(|_| BastionError::InvalidInput(format!("无效端口: {p}")))?,
            ),
            _ => {
                return Err(BastionError::InvalidInput(format!("无效 SOCKS5 监听地址: {raw}")));
            }
        }
    };
    Ok(TunnelSpec {
        id: format!("cli-socks-{}", uuid::Uuid::new_v4().simple()),
        name: format!("SOCKS5 :{bind_port}"),
        host_id: String::new(),
        kind: "dynamic".into(),
        bind_host,
        bind_port,
        target_host: String::new(),
        target_port: 0,
        auto_start: false,
    })
}

async fn cmd_relay(
    listen: &str,
    token: Option<String>,
    data_dir: Option<PathBuf>,
    github_client_id: Option<String>,
    github_allow: Option<String>,
    allow_open: bool,
) -> Result<i32> {
    let resolved_token = token
        .or_else(|| std::env::var("BASTION_RELAY_TOKEN").ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    if resolved_token.is_empty() && !allow_open {
        return Err(BastionError::InvalidInput(
            "请通过 --token 或环境变量 BASTION_RELAY_TOKEN 指定中继访问令牌（仅本地测试可使用 --allow-open）"
                .into(),
        ));
    }

    let resolved_data_dir = data_dir
        .or_else(|| {
            std::env::var("BASTION_RELAY_DATA_DIR")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
        })
        .or_else(|| dirs::home_dir().map(|h| h.join(".local/share/bastion-relay")));

    let resolved_gh_id = github_client_id
        .or_else(|| std::env::var("BASTION_GITHUB_CLIENT_ID").ok())
        .unwrap_or_else(|| bastion_core::peer::DEFAULT_GITHUB_CLIENT_ID.to_string());
    let resolved_gh_id = resolved_gh_id.trim().to_string();

    let resolved_gh_allow: Vec<String> = github_allow
        .or_else(|| std::env::var("BASTION_GITHUB_ALLOW").ok())
        .unwrap_or_default()
        .split([',', ' ', '\n'])
        .map(|s| s.trim().trim_start_matches('@').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    let cfg = bastion_core::peer::RelayServerConfig {
        relay_token: resolved_token,
        data_dir: resolved_data_dir.clone(),
        github_client_id: if resolved_gh_id.is_empty() {
            None
        } else {
            Some(resolved_gh_id)
        },
        github_allowlist: resolved_gh_allow.clone(),
        ..Default::default()
    };

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let listen_owned = listen.to_string();
    let server = tokio::spawn(async move {
        bastion_core::peer::run_relay_server_with_config(&listen_owned, cfg, Some(ready_tx)).await
    });

    match ready_rx.await {
        Ok(addr) => {
            let allow_note = if resolved_gh_allow.is_empty() {
                "invite-gated".to_string()
            } else {
                format!("allow={}", resolved_gh_allow.join(","))
            };
            println!(
                "{} Bastion Relay listening on {} (E2E bridge + accounts + GitHub OAuth {}, data={})",
                "ready:".green().bold(),
                addr,
                allow_note,
                resolved_data_dir
                    .as_deref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "memory".into())
            );
        }
        Err(_) => {
            if let Ok(Err(e)) = server.await {
                return Err(e);
            }
            return Err(BastionError::Desktop("中继服务启动失败".into()));
        }
    }

    tokio::select! {
        res = server => {
            match res {
                Ok(Ok(())) => Ok(0),
                Ok(Err(e)) => Err(e),
                Err(e) => Err(BastionError::Desktop(format!("中继任务异常终止: {e}"))),
            }
        }
        _ = tokio::signal::ctrl_c() => {
            println!("{}", "Bastion Relay stopped.".dimmed());
            Ok(0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv6_targets_and_forward_specs() {
        let (u1, h1, p1) = parse_target_spec("ops@[::1]:2222").unwrap();
        assert_eq!((u1.as_str(), h1.as_str(), p1), ("ops", "::1", 2222));

        let (u2, h2, p2) = parse_target_spec("ops@2001:db8::1").unwrap();
        assert_eq!((u2.as_str(), h2.as_str(), p2), ("ops", "2001:db8::1", 22));

        let fwd = parse_forward_spec("[::1]:8080:[2001:db8::2]:443", "local").unwrap();
        assert_eq!(fwd.bind_host, "::1");
        assert_eq!(fwd.bind_port, 8080);
        assert_eq!(fwd.target_host, "2001:db8::2");
        assert_eq!(fwd.target_port, 443);

        let dyn_v6 = parse_dynamic_spec("[::1]:1080").unwrap();
        assert_eq!(dyn_v6.bind_host, "::1");
        assert_eq!(dyn_v6.bind_port, 1080);
    }

    #[test]
    fn key_event_filters_release_and_handles_extended_keys() {
        let mut rel = KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE);
        rel.kind = KeyEventKind::Release;
        assert_eq!(key_event_to_bytes(rel), None);

        let alt_b = KeyEvent::new(KeyCode::Char('b'), KeyModifiers::ALT);
        assert_eq!(key_event_to_bytes(alt_b), Some(vec![0x1b, b'b']));

        let shift_tab = KeyEvent::new(KeyCode::BackTab, KeyModifiers::SHIFT);
        assert_eq!(key_event_to_bytes(shift_tab), Some(b"\x1b[Z".to_vec()));

        let ctrl_space = KeyEvent::new(KeyCode::Char(' '), KeyModifiers::CONTROL);
        assert_eq!(key_event_to_bytes(ctrl_space), Some(vec![0x00]));
    }
}
