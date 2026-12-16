mod commands;
mod spec;
mod tty;

use bastion_core::Result;
use clap::{Parser, Subcommand};
use colored::Colorize;
use std::path::PathBuf;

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
        /// Overwrite an existing host with the same name
        #[arg(short = 'f', long)]
        force: bool,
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
        /// Command execution timeout in seconds
        #[arg(long, default_value_t = 60)]
        timeout: u64,
        /// Enable SSH agent forwarding (-A)
        #[arg(short = 'A', long)]
        forward_agent: bool,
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
pub(crate) enum SftpAction {
    /// List remote directory contents
    Ls {
        target: String,
        #[arg(default_value = ".")]
        path: String,
        #[arg(short = 'p', long)]
        port: Option<u16>,
        #[arg(short = 'i', long)]
        key: Option<String>,
        #[arg(short = 'J', long)]
        jump: Option<String>,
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
        #[arg(short = 'J', long)]
        jump: Option<String>,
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
        #[arg(short = 'J', long)]
        jump: Option<String>,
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
        #[arg(short = 'J', long)]
        jump: Option<String>,
        #[arg(long)]
        trust: bool,
    },
    /// Create a remote directory
    Mkdir {
        target: String,
        remote_path: String,
        #[arg(short = 'p', long)]
        port: Option<u16>,
        #[arg(short = 'i', long)]
        key: Option<String>,
        #[arg(short = 'J', long)]
        jump: Option<String>,
        #[arg(long)]
        trust: bool,
    },
    /// Remove a remote file or empty directory
    Rm {
        target: String,
        remote_path: String,
        /// Force removal as an empty directory (rmdir)
        #[arg(short = 'd', long)]
        dir: bool,
        #[arg(short = 'p', long)]
        port: Option<u16>,
        #[arg(short = 'i', long)]
        key: Option<String>,
        #[arg(short = 'J', long)]
        jump: Option<String>,
        #[arg(long)]
        trust: bool,
    },
    /// Rename or move a remote file or directory
    Mv {
        target: String,
        old_path: String,
        new_path: String,
        #[arg(short = 'p', long)]
        port: Option<u16>,
        #[arg(short = 'i', long)]
        key: Option<String>,
        #[arg(short = 'J', long)]
        jump: Option<String>,
        #[arg(long)]
        trust: bool,
    },
    /// Change remote file permissions (octal mode, e.g. 644 or 0755)
    Chmod {
        target: String,
        mode: String,
        remote_path: String,
        #[arg(short = 'p', long)]
        port: Option<u16>,
        #[arg(short = 'i', long)]
        key: Option<String>,
        #[arg(short = 'J', long)]
        jump: Option<String>,
        #[arg(long)]
        trust: bool,
    },
    /// Inspect metadata for a single remote path
    Stat {
        target: String,
        remote_path: String,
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
        Commands::Hosts { json } => commands::cmd_hosts(json),
        Commands::Add {
            name,
            target,
            group,
            key,
            jump,
            force,
        } => commands::cmd_add(name, &target, group, key, jump, force),
        Commands::Remove { id_or_name } => commands::cmd_remove(&id_or_name),
        Commands::Ssh {
            target,
            port,
            key,
            jump,
            trust,
            forward_agent,
        } => commands::cmd_ssh(&target, port, key, jump, trust, forward_agent).await,
        Commands::Exec {
            target,
            port,
            key,
            jump,
            timeout,
            forward_agent,
            trust,
            json,
            cmd,
        } => commands::cmd_exec(&target, port, key, jump, timeout, forward_agent, trust, json, &cmd).await,
        Commands::Sftp { action } => commands::cmd_sftp(action).await,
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
        } => {
            commands::cmd_tunnel(
                &target,
                port,
                key,
                jump,
                local,
                remote,
                dynamic,
                trust,
                ready_file,
            )
            .await
        }
        Commands::Keys { json } => commands::cmd_keys(json),
        Commands::Snippets { json } => commands::cmd_snippets(json),
        Commands::TestServer {
            bind,
            root,
            user,
            password,
            ready_file,
        } => commands::cmd_test_server(&bind, root, user, password, ready_file).await,
        Commands::Relay {
            listen,
            token,
            data_dir,
            github_client_id,
            github_allow,
            allow_open,
        } => {
            commands::cmd_relay(
                &listen,
                token,
                data_dir,
                github_client_id,
                github_allow,
                allow_open,
            )
            .await
        }
    }
}
