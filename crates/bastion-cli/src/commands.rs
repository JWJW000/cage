use crate::spec::{
    parse_dynamic_spec, parse_forward_spec, parse_octal_mode, parse_target_spec,
    resolve_connect_request,
};
use crate::tty::run_interactive_ssh;
use crate::SftpAction;
use bastion_core::keychain;
use bastion_core::ssh::sftp;
use bastion_core::ssh::tunnel::TunnelManager;
use bastion_core::ssh::ConnectedSshSession;
use bastion_core::ssh_config::{
    deduplicate_ssh_config_hosts, parse_default_ssh_config, scan_local_ssh_keys,
};
use bastion_core::test_server::{start_test_server, TestServerConfig};
use bastion_core::vault::{self, HostProfile};
use bastion_core::{BastionError, Result};
use colored::Colorize;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

pub(crate) fn cmd_hosts(json: bool) -> Result<i32> {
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
        println!(
            "{}",
            "暂无主机配置，使用 `bastion add <name> <user@host>` 添加。".dimmed()
        );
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

pub(crate) fn cmd_add(
    name: String,
    target: &str,
    group: String,
    key: Option<String>,
    jump: Option<String>,
    force: bool,
) -> Result<i32> {
    let trimmed_name = name.trim().to_string();
    let (user, host, port) = parse_target_spec(target)?;

    let existing_id = vault::load_vault()
        .hosts
        .into_iter()
        .find(|h| h.name.trim().eq_ignore_ascii_case(&trimmed_name))
        .map(|h| h.id);

    if existing_id.is_some() && !force {
        return Err(BastionError::InvalidInput(format!(
            "主机名已存在: {trimmed_name}（使用 --force 覆盖更新）"
        )));
    }

    let profile = HostProfile {
        id: existing_id.unwrap_or_else(|| format!("host-{}", uuid::Uuid::new_v4().simple())),
        name: trimmed_name,
        group,
        hostname: host,
        port,
        username: user,
        auth_kind: if key.is_some() {
            "key".into()
        } else {
            "auto".into()
        },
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

pub(crate) fn cmd_remove(id_or_name: &str) -> Result<i32> {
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

pub(crate) async fn cmd_ssh(
    target: &str,
    port: Option<u16>,
    key: Option<String>,
    jump: Option<String>,
    trust: bool,
    forward_agent: bool,
) -> Result<i32> {
    let mut req = resolve_connect_request(target, port, key, jump, trust)?;
    if forward_agent {
        req.forward_agent = true;
    }
    run_interactive_ssh(req).await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn cmd_exec(
    target: &str,
    port: Option<u16>,
    key: Option<String>,
    jump: Option<String>,
    timeout: u64,
    forward_agent: bool,
    trust: bool,
    json: bool,
    cmd: &[String],
) -> Result<i32> {
    let mut req = resolve_connect_request(target, port, key, jump, trust)?;
    if forward_agent {
        req.forward_agent = true;
    }
    let session = ConnectedSshSession::connect(&req).await?;
    let command_str = cmd.join(" ");
    let (code, stdout, stderr) = session.exec_command(&command_str, timeout.max(1)).await?;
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

pub(crate) async fn cmd_sftp(action: SftpAction) -> Result<i32> {
    match action {
        SftpAction::Ls {
            target,
            path,
            port,
            key,
            jump,
            limit,
            search,
            trust,
            json,
        } => {
            let req = resolve_connect_request(&target, port, key, jump, trust)?;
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
            jump,
            trust,
        } => {
            let req = resolve_connect_request(&target, port, key, jump, trust)?;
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
            jump,
            trust,
        } => {
            let req = resolve_connect_request(&target, port, key, jump, trust)?;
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
            jump,
            trust,
        } => {
            let req = resolve_connect_request(&target, port, key, jump, trust)?;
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
        SftpAction::Mkdir {
            target,
            remote_path,
            port,
            key,
            jump,
            trust,
        } => {
            let req = resolve_connect_request(&target, port, key, jump, trust)?;
            let session = ConnectedSshSession::connect(&req).await?;
            sftp::mkdir(&session, &remote_path).await?;
            let _ = session.disconnect().await;
            println!("{} {}", "已创建目录".green().bold(), remote_path);
            Ok(0)
        }
        SftpAction::Rm {
            target,
            remote_path,
            dir,
            port,
            key,
            jump,
            trust,
        } => {
            let req = resolve_connect_request(&target, port, key, jump, trust)?;
            let session = ConnectedSshSession::connect(&req).await?;
            let is_dir = if dir {
                true
            } else {
                match sftp::stat_entry(&session, &remote_path).await {
                    Ok(entry) => entry.is_dir && !entry.is_symlink,
                    Err(_) => false,
                }
            };
            sftp::remove_entry(&session, &remote_path, is_dir).await?;
            let _ = session.disconnect().await;
            println!("{} {}", "已删除".yellow().bold(), remote_path);
            Ok(0)
        }
        SftpAction::Mv {
            target,
            old_path,
            new_path,
            port,
            key,
            jump,
            trust,
        } => {
            let req = resolve_connect_request(&target, port, key, jump, trust)?;
            let session = ConnectedSshSession::connect(&req).await?;
            sftp::rename(&session, &old_path, &new_path).await?;
            let _ = session.disconnect().await;
            println!("{} {} -> {}", "已重命名".green().bold(), old_path, new_path);
            Ok(0)
        }
        SftpAction::Chmod {
            target,
            mode,
            remote_path,
            port,
            key,
            jump,
            trust,
        } => {
            let parsed_mode = parse_octal_mode(&mode)?;
            let req = resolve_connect_request(&target, port, key, jump, trust)?;
            let session = ConnectedSshSession::connect(&req).await?;
            sftp::chmod(&session, &remote_path, parsed_mode).await?;
            let _ = session.disconnect().await;
            println!(
                "{} {:04o} {}",
                "已修改权限".green().bold(),
                parsed_mode,
                remote_path
            );
            Ok(0)
        }
        SftpAction::Stat {
            target,
            remote_path,
            port,
            key,
            jump,
            trust,
            json,
        } => {
            let req = resolve_connect_request(&target, port, key, jump, trust)?;
            let session = ConnectedSshSession::connect(&req).await?;
            let entry = sftp::stat_entry(&session, &remote_path).await?;
            let _ = session.disconnect().await;
            if json {
                println!("{}", serde_json::to_string_pretty(&entry)?);
            } else {
                let kind = if entry.is_symlink {
                    if entry.is_dir {
                        "symlink -> dir"
                    } else {
                        "symlink"
                    }
                } else if entry.is_dir {
                    "dir"
                } else {
                    "file"
                };
                println!("  path: {}", entry.path.bold());
                println!("  type: {kind}");
                println!("  size: {}", entry.size);
                println!("  mode: {} ({:04o})", entry.permissions_text, entry.permissions);
                if let Some(mtime) = entry.modified_at {
                    println!("  mtime: {mtime}");
                }
            }
            Ok(0)
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn cmd_tunnel(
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
    let _ = std::io::stdout().flush();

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

pub(crate) fn cmd_keys(json: bool) -> Result<i32> {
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
            if agent {
                "已连接".green()
            } else {
                "未运行".dimmed()
            }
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

pub(crate) fn cmd_snippets(json: bool) -> Result<i32> {
    let v = vault::load_vault();
    if json {
        println!("{}", serde_json::to_string_pretty(&v.snippets)?);
    } else {
        for s in &v.snippets {
            println!(
                "  {}  {}  {}",
                s.name.cyan().bold(),
                s.group.dimmed(),
                s.command
            );
        }
    }
    Ok(0)
}

pub(crate) async fn cmd_test_server(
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
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c()
            .await
            .map_err(|e| BastionError::Ssh(format!("信号等待失败: {e}")))?;
    }
    srv.shutdown().await;
    Ok(0)
}

pub(crate) async fn cmd_relay(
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
            let _ = std::io::stdout().flush();
        }
        Err(_) => {
            if let Ok(Err(e)) = server.await {
                return Err(e);
            }
            return Err(BastionError::Desktop("中继服务启动失败".into()));
        }
    }

    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .map_err(|e| BastionError::Desktop(format!("注册 SIGTERM 失败: {e}")))?;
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
            _ = sigterm.recv() => {
                println!("{}", "Bastion Relay stopped.".dimmed());
                Ok(0)
            }
        }
    }
    #[cfg(not(unix))]
    {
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
}
