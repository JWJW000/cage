use crate::spec::{
    parse_dynamic_spec, parse_forward_spec, parse_octal_mode, parse_target_spec,
    resolve_connect_request_with_hooks,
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
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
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
    let (mut req, hooks) =
        resolve_connect_request_with_hooks(target, port, key, jump, trust)?;
    if forward_agent {
        req.forward_agent = true;
    }
    run_interactive_ssh(req, hooks).await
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
    let (mut req, hooks) =
        resolve_connect_request_with_hooks(target, port, key, jump, trust)?;
    if forward_agent {
        req.forward_agent = true;
    }
    let session = ConnectedSshSession::connect_with_hooks(&req, hooks).await?;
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

fn join_remote_cli_path(base: &str, child: &str) -> String {
    let trimmed = child.trim();
    if trimmed.is_empty() || trimmed == "." {
        return base.to_string();
    }
    if trimmed.starts_with('/') {
        return normalize_remote_cli_path(trimmed);
    }
    let joined = if base == "/" {
        format!("/{trimmed}")
    } else if base.is_empty() || base == "." {
        trimmed.to_string()
    } else {
        format!("{}/{trimmed}", base.trim_end_matches('/'))
    };
    if joined.starts_with('/') {
        normalize_remote_cli_path(&joined)
    } else {
        joined
    }
}

fn normalize_remote_cli_path(path: &str) -> String {
    if !path.starts_with('/') {
        return path.to_string();
    }
    let mut stack: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            stack.pop();
        } else {
            stack.push(seg);
        }
    }
    if stack.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", stack.join("/"))
    }
}

fn remote_basename(remote_path: &str) -> Option<&str> {
    let clean = remote_path.trim().trim_end_matches('/');
    if clean.is_empty() || clean == "/" {
        None
    } else {
        clean.rsplit('/').next().filter(|s| !s.is_empty())
    }
}

fn local_basename(local_path: &Path) -> Option<String> {
    local_path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Optimistic 1-RTT remote removal: tries `FXP_REMOVE` directly when `!dir`, falling back to
/// `FXP_RMDIR` only when file removal fails (eliminates 2–3 RTT pre-`rm` `stat_entry` RPCs).
async fn optimistic_remove_remote(
    session: &ConnectedSshSession,
    remote_path: &str,
    force_dir: bool,
) -> Result<()> {
    if force_dir {
        return sftp::remove_entry(session, remote_path, true).await;
    }
    match sftp::remove_entry(session, remote_path, false).await {
        Ok(()) => Ok(()),
        Err(file_err) => match sftp::remove_entry(session, remote_path, true).await {
            Ok(()) => Ok(()),
            Err(_) => Err(file_err),
        },
    }
}

async fn execute_cli_put_paths(
    session: &ConnectedSshSession,
    local_sources: &[PathBuf],
    remote_dst: &str,
    recursive: bool,
) -> Result<u64> {
    if local_sources.is_empty() {
        return Err(BastionError::InvalidInput("缺少本地源文件路径".into()));
    }
    let mut any_dir = false;
    for src in local_sources {
        let meta = std::fs::symlink_metadata(src).map_err(BastionError::Io)?;
        if meta.is_dir() {
            if !recursive {
                return Err(BastionError::InvalidInput(format!(
                    "本地路径是目录，请添加 -r / --recursive 递归上传: {}",
                    src.display()
                )));
            }
            any_dir = true;
        }
    }

    if local_sources.len() == 1 && !any_dir {
        let src = &local_sources[0];
        let target_remote = if remote_dst.ends_with('/') {
            let name = local_basename(src).ok_or_else(|| {
                BastionError::InvalidInput(format!("无效本地文件名: {}", src.display()))
            })?;
            join_remote_cli_path(remote_dst, &name)
        } else {
            remote_dst.to_string()
        };
        return sftp::upload_file(session, src, &target_remote, "cli-put".into(), |_| {}).await;
    }

    let dst_is_existing_dir = remote_dst.ends_with('/')
        || sftp::stat_entry(session, remote_dst)
            .await
            .is_ok_and(|e| e.is_dir);

    let mut items = Vec::with_capacity(local_sources.len());
    for src in local_sources {
        let dest_path = if local_sources.len() > 1 || dst_is_existing_dir {
            let name = local_basename(src).ok_or_else(|| {
                BastionError::InvalidInput(format!("无效本地路径: {}", src.display()))
            })?;
            join_remote_cli_path(remote_dst, &name)
        } else {
            remote_dst.to_string()
        };
        items.push(sftp::SftpBatchItem {
            local_path: src.clone(),
            remote_path: dest_path,
        });
    }

    let res = sftp::transfer_batch(
        session,
        sftp::SftpBatchDirection::Upload,
        items,
        "cli-batch-put".into(),
        |_| {},
    )
    .await?;
    Ok(res.bytes_transferred)
}

async fn execute_cli_get_paths(
    session: &ConnectedSshSession,
    remote_sources: &[String],
    local_dst: &Path,
    recursive: bool,
) -> Result<u64> {
    if remote_sources.is_empty() {
        return Err(BastionError::InvalidInput("缺少远端源文件路径".into()));
    }
    if remote_sources.len() == 1 && !recursive {
        let rsrc = &remote_sources[0];
        let target_local = if local_dst.is_dir() {
            let name = remote_basename(rsrc).ok_or_else(|| {
                BastionError::InvalidInput(format!("无效远端文件名: {rsrc}"))
            })?;
            local_dst.join(name)
        } else {
            local_dst.to_path_buf()
        };
        return sftp::download_file(session, rsrc, &target_local, "cli-get".into(), |_| {}).await;
    }

    if !recursive {
        for rsrc in remote_sources {
            if sftp::stat_entry(session, rsrc)
                .await
                .is_ok_and(|e| e.is_dir)
            {
                return Err(BastionError::InvalidInput(format!(
                    "远端路径是目录，请添加 -r / --recursive 递归下载: {rsrc}"
                )));
            }
        }
    }

    if remote_sources.len() > 1 {
        std::fs::create_dir_all(local_dst).map_err(BastionError::Io)?;
    }
    let dst_is_existing_dir = local_dst.is_dir();

    let mut items = Vec::with_capacity(remote_sources.len());
    for rsrc in remote_sources {
        let ltarget = if remote_sources.len() > 1 || dst_is_existing_dir {
            let name = remote_basename(rsrc).ok_or_else(|| {
                BastionError::InvalidInput(format!("无效远端路径: {rsrc}"))
            })?;
            local_dst.join(name)
        } else {
            local_dst.to_path_buf()
        };
        items.push(sftp::SftpBatchItem {
            local_path: ltarget,
            remote_path: rsrc.clone(),
        });
    }

    let res = sftp::transfer_batch(
        session,
        sftp::SftpBatchDirection::Download,
        items,
        "cli-batch-get".into(),
        |_| {},
    )
    .await?;
    Ok(res.bytes_transferred)
}

pub(crate) fn parse_batch_tokens(line: &str) -> Result<Vec<String>> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut token_started = false;
    let mut chars = line.chars().peekable();
    let mut in_single = false;
    let mut in_double = false;

    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                cur.push(ch);
            }
            continue;
        }
        if in_double {
            if ch == '"' {
                in_double = false;
            } else if ch == '\\' {
                if let Some(&next) = chars.peek() {
                    if matches!(next, '"' | '\\' | '$' | '`') {
                        cur.push(chars.next().unwrap());
                        continue;
                    }
                }
                cur.push(ch);
            } else {
                cur.push(ch);
            }
            continue;
        }

        match ch {
            c if c.is_whitespace() => {
                if token_started {
                    tokens.push(std::mem::take(&mut cur));
                    token_started = false;
                }
            }
            '#' if !token_started => break,
            '\'' => {
                in_single = true;
                token_started = true;
            }
            '"' => {
                in_double = true;
                token_started = true;
            }
            '\\' => {
                token_started = true;
                if let Some(escaped) = chars.next() {
                    cur.push(escaped);
                }
            }
            _ => {
                token_started = true;
                cur.push(ch);
            }
        }
    }

    if in_single || in_double {
        return Err(BastionError::InvalidInput(format!(
            "批处理命令存在未闭合引号: {line}"
        )));
    }
    if token_started {
        tokens.push(cur);
    }
    Ok(tokens)
}

async fn run_sftp_batch_script(
    session: &ConnectedSshSession,
    script: &str,
    keep_going: bool,
    json: bool,
) -> Result<i32> {
    let mut remote_cwd = ".".to_string();
    let mut local_cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut executed = 0usize;
    let mut succeeded = 0usize;
    let mut failed = 0usize;
    let mut results = Vec::new();

    for (idx, raw_line) in script.lines().enumerate() {
        let line_no = idx + 1;
        let tokens = parse_batch_tokens(raw_line)?;
        if tokens.is_empty() {
            continue;
        }

        let (ignore_err, verb_raw, args): (bool, &str, &[String]) = if tokens[0] == "-" {
            if tokens.len() < 2 {
                continue;
            }
            (true, tokens[1].as_str(), &tokens[2..])
        } else if let Some(stripped) = tokens[0].strip_prefix('-') {
            if stripped.is_empty() {
                continue;
            }
            (true, stripped, &tokens[1..])
        } else {
            (false, tokens[0].as_str(), &tokens[1..])
        };

        let verb = verb_raw.to_ascii_lowercase();
        if matches!(verb.as_str(), "quit" | "exit" | "bye") {
            break;
        }

        executed += 1;
        let op_res: Result<serde_json::Value> = async {
            match verb.as_str() {
                "pwd" => {
                    if remote_cwd == "." {
                        if let Ok(entry) = sftp::stat_entry(session, ".").await {
                            remote_cwd = entry.path;
                        }
                    }
                    if !json {
                        println!("{remote_cwd}");
                    }
                    Ok(serde_json::json!({ "cwd": remote_cwd }))
                }
                "lpwd" => {
                    if !json {
                        println!("{}", local_cwd.display());
                    }
                    Ok(serde_json::json!({ "local_cwd": local_cwd.display().to_string() }))
                }
                "cd" => {
                    let target = args.first().map(String::as_str).unwrap_or(".");
                    let next = join_remote_cli_path(&remote_cwd, target);
                    let entry = sftp::stat_entry(session, &next).await?;
                    if !entry.is_dir {
                        return Err(BastionError::InvalidInput(format!(
                            "远端路径不是目录: {}",
                            entry.path
                        )));
                    }
                    remote_cwd = entry.path.clone();
                    Ok(serde_json::json!({ "cwd": remote_cwd }))
                }
                "lcd" => {
                    let target = args.first().ok_or_else(|| {
                        BastionError::InvalidInput("lcd 需要指定本地目录".into())
                    })?;
                    let candidate = local_cwd.join(target);
                    let canon = std::fs::canonicalize(&candidate).map_err(BastionError::Io)?;
                    if !canon.is_dir() {
                        return Err(BastionError::InvalidInput(format!(
                            "本地路径不是目录: {}",
                            canon.display()
                        )));
                    }
                    local_cwd = canon;
                    Ok(serde_json::json!({ "local_cwd": local_cwd.display().to_string() }))
                }
                "ls" => {
                    let target = args
                        .first()
                        .map(|p| join_remote_cli_path(&remote_cwd, p))
                        .unwrap_or_else(|| remote_cwd.clone());
                    let listing = sftp::list_dir(session, &target).await?;
                    if !json {
                        println!("{}", listing.cwd.bold());
                        for e in &listing.entries {
                            println!("  {:>10}  {:>10}  {}", e.permissions_text, e.size, e.name);
                        }
                    }
                    Ok(serde_json::json!({
                        "cwd": listing.cwd,
                        "count": listing.entries.len(),
                        "truncated": listing.truncated,
                    }))
                }
                "cat" => {
                    let p = args.first().ok_or_else(|| {
                        BastionError::InvalidInput("cat 需要指定远端文件路径".into())
                    })?;
                    let resolved = join_remote_cli_path(&remote_cwd, p);
                    let content =
                        sftp::read_text_file(session, &resolved, 4 * 1024 * 1024).await?;
                    if !json {
                        print!("{content}");
                    }
                    Ok(serde_json::json!({ "path": resolved, "bytes": content.len() }))
                }
                "mkdir" => {
                    let p = args.first().ok_or_else(|| {
                        BastionError::InvalidInput("mkdir 需要指定远端目录路径".into())
                    })?;
                    let resolved = join_remote_cli_path(&remote_cwd, p);
                    sftp::mkdir(session, &resolved).await?;
                    if !json {
                        println!("{} {}", "已创建目录".green().bold(), resolved);
                    }
                    Ok(serde_json::json!({ "path": resolved }))
                }
                "rmdir" => {
                    let p = args.first().ok_or_else(|| {
                        BastionError::InvalidInput("rmdir 需要指定远端目录路径".into())
                    })?;
                    let resolved = join_remote_cli_path(&remote_cwd, p);
                    sftp::remove_entry(session, &resolved, true).await?;
                    if !json {
                        println!("{} {}", "已删除".yellow().bold(), resolved);
                    }
                    Ok(serde_json::json!({ "path": resolved }))
                }
                "rm" => {
                    let mut force_dir = false;
                    let mut positional = Vec::new();
                    for a in args {
                        if a == "-d" || a == "--dir" {
                            force_dir = true;
                        } else {
                            positional.push(a.as_str());
                        }
                    }
                    if positional.is_empty() {
                        return Err(BastionError::InvalidInput(
                            "rm 需要指定至少一个远端路径".into(),
                        ));
                    }
                    for raw_p in &positional {
                        let resolved = join_remote_cli_path(&remote_cwd, raw_p);
                        optimistic_remove_remote(session, &resolved, force_dir).await?;
                        if !json {
                            println!("{} {}", "已删除".yellow().bold(), resolved);
                        }
                    }
                    Ok(serde_json::json!({ "removed": positional.len() }))
                }
                "mv" | "rename" => {
                    if args.len() != 2 {
                        return Err(BastionError::InvalidInput(
                            "mv 需要指定 <old_path> <new_path>".into(),
                        ));
                    }
                    let old_p = join_remote_cli_path(&remote_cwd, &args[0]);
                    let new_p = join_remote_cli_path(&remote_cwd, &args[1]);
                    sftp::rename(session, &old_p, &new_p).await?;
                    if !json {
                        println!("{} {} -> {}", "已重命名".green().bold(), old_p, new_p);
                    }
                    Ok(serde_json::json!({ "old_path": old_p, "new_path": new_p }))
                }
                "chmod" => {
                    if args.len() != 2 {
                        return Err(BastionError::InvalidInput(
                            "chmod 需要指定 <mode> <remote_path>".into(),
                        ));
                    }
                    let mode = parse_octal_mode(&args[0])?;
                    let resolved = join_remote_cli_path(&remote_cwd, &args[1]);
                    sftp::chmod(session, &resolved, mode).await?;
                    if !json {
                        println!(
                            "{} {:04o} {}",
                            "已修改权限".green().bold(),
                            mode,
                            resolved
                        );
                    }
                    Ok(serde_json::json!({ "mode": format!("{mode:04o}"), "path": resolved }))
                }
                "stat" => {
                    let p = args.first().ok_or_else(|| {
                        BastionError::InvalidInput("stat 需要指定远端路径".into())
                    })?;
                    let resolved = join_remote_cli_path(&remote_cwd, p);
                    let entry = sftp::stat_entry(session, &resolved).await?;
                    if !json {
                        println!("  path: {} ({} bytes)", entry.path.bold(), entry.size);
                    }
                    serde_json::to_value(&entry).map_err(BastionError::from)
                }
                "put" => {
                    let mut recursive = false;
                    let mut pos = Vec::new();
                    for a in args {
                        if matches!(a.as_str(), "-r" | "-R" | "--recursive") {
                            recursive = true;
                        } else {
                            pos.push(a.as_str());
                        }
                    }
                    if pos.is_empty() {
                        return Err(BastionError::InvalidInput(
                            "put 需要指定本地源路径".into(),
                        ));
                    }
                    let (local_srcs, rdst) = if pos.len() == 1 {
                        let lp = local_cwd.join(pos[0]);
                        let name = local_basename(&lp).ok_or_else(|| {
                            BastionError::InvalidInput(format!("无效本地路径: {}", pos[0]))
                        })?;
                        (vec![lp], join_remote_cli_path(&remote_cwd, &name))
                    } else {
                        let (srcs, last) = pos.split_at(pos.len() - 1);
                        let lps: Vec<PathBuf> = srcs.iter().map(|s| local_cwd.join(s)).collect();
                        (lps, join_remote_cli_path(&remote_cwd, last[0]))
                    };
                    let bytes =
                        execute_cli_put_paths(session, &local_srcs, &rdst, recursive).await?;
                    if !json {
                        println!("{} -> {} ({} B)", "已上传".green().bold(), rdst, bytes);
                    }
                    Ok(serde_json::json!({ "remote_path": rdst, "bytes": bytes }))
                }
                "get" => {
                    let mut recursive = false;
                    let mut pos = Vec::new();
                    for a in args {
                        if matches!(a.as_str(), "-r" | "-R" | "--recursive") {
                            recursive = true;
                        } else {
                            pos.push(a.as_str());
                        }
                    }
                    if pos.is_empty() {
                        return Err(BastionError::InvalidInput(
                            "get 需要指定远端源路径".into(),
                        ));
                    }
                    let (remote_srcs, ldst) = if pos.len() == 1 {
                        let rp = join_remote_cli_path(&remote_cwd, pos[0]);
                        let name = remote_basename(&rp).ok_or_else(|| {
                            BastionError::InvalidInput(format!("无效远端路径: {}", pos[0]))
                        })?;
                        let dst = local_cwd.join(name);
                        (vec![rp], dst)
                    } else {
                        let (srcs, last) = pos.split_at(pos.len() - 1);
                        let rps: Vec<String> = srcs
                            .iter()
                            .map(|s| join_remote_cli_path(&remote_cwd, s))
                            .collect();
                        (rps, local_cwd.join(last[0]))
                    };
                    let bytes =
                        execute_cli_get_paths(session, &remote_srcs, &ldst, recursive).await?;
                    if !json {
                        println!(
                            "{} -> {} ({} B)",
                            "已下载".green().bold(),
                            ldst.display(),
                            bytes
                        );
                    }
                    Ok(serde_json::json!({
                        "local_path": ldst.display().to_string(),
                        "bytes": bytes,
                    }))
                }
                other => Err(BastionError::InvalidInput(format!(
                    "未知 SFTP 批处理命令 (第 {line_no} 行): {other}"
                ))),
            }
        }
        .await;

        match op_res {
            Ok(detail) => {
                succeeded += 1;
                if json {
                    results.push(serde_json::json!({
                        "line": line_no,
                        "command": verb,
                        "ok": true,
                        "result": detail,
                    }));
                }
            }
            Err(err) => {
                failed += 1;
                if json {
                    results.push(serde_json::json!({
                        "line": line_no,
                        "command": verb,
                        "ok": false,
                        "ignored": ignore_err,
                        "error": err.to_string(),
                    }));
                } else if ignore_err {
                    eprintln!(
                        "{} 第 {line_no} 行 ({verb}): {err}",
                        "忽略错误:".yellow()
                    );
                } else {
                    eprintln!("{} 第 {line_no} 行 ({verb}): {err}", "失败:".red().bold());
                }
                if !ignore_err && !keep_going {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "executed": executed,
                                "succeeded": succeeded,
                                "failed": failed,
                                "results": results,
                            }))?
                        );
                        return Ok(1);
                    }
                    return Err(err);
                }
            }
        }
    }

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "executed": executed,
                "succeeded": succeeded,
                "failed": failed,
                "results": results,
            }))?
        );
    }
    Ok(if failed > 0 && !keep_going { 1 } else { 0 })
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
            let (req, hooks) =
                resolve_connect_request_with_hooks(&target, port, key, jump, trust)?;
            let session = ConnectedSshSession::connect_with_hooks(&req, hooks).await?;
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
            let (req, hooks) =
                resolve_connect_request_with_hooks(&target, port, key, jump, trust)?;
            let session = ConnectedSshSession::connect_with_hooks(&req, hooks).await?;
            let content = sftp::read_text_file(&session, &remote_path, 4 * 1024 * 1024).await?;
            let _ = session.disconnect().await;
            print!("{content}");
            Ok(0)
        }
        SftpAction::Get {
            target,
            paths,
            recursive,
            port,
            key,
            jump,
            trust,
        } => {
            let (remote_srcs, last) = paths.split_at(paths.len() - 1);
            let local_dst = PathBuf::from(&last[0]);
            let (req, hooks) =
                resolve_connect_request_with_hooks(&target, port, key, jump, trust)?;
            let session = ConnectedSshSession::connect_with_hooks(&req, hooks).await?;
            execute_cli_get_paths(&session, remote_srcs, &local_dst, recursive).await?;
            let _ = session.disconnect().await;
            println!(
                "{} {} -> {}",
                "已下载".green().bold(),
                remote_srcs.join(" "),
                local_dst.display()
            );
            Ok(0)
        }
        SftpAction::Put {
            target,
            paths,
            recursive,
            port,
            key,
            jump,
            trust,
        } => {
            let (local_raw, last) = paths.split_at(paths.len() - 1);
            let local_srcs: Vec<PathBuf> = local_raw.iter().map(PathBuf::from).collect();
            let remote_dst = &last[0];
            let (req, hooks) =
                resolve_connect_request_with_hooks(&target, port, key, jump, trust)?;
            let session = ConnectedSshSession::connect_with_hooks(&req, hooks).await?;
            execute_cli_put_paths(&session, &local_srcs, remote_dst, recursive).await?;
            let _ = session.disconnect().await;
            println!(
                "{} {} -> {}",
                "已上传".green().bold(),
                local_raw.join(" "),
                remote_dst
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
            let (req, hooks) =
                resolve_connect_request_with_hooks(&target, port, key, jump, trust)?;
            let session = ConnectedSshSession::connect_with_hooks(&req, hooks).await?;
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
            let (req, hooks) =
                resolve_connect_request_with_hooks(&target, port, key, jump, trust)?;
            let session = ConnectedSshSession::connect_with_hooks(&req, hooks).await?;
            optimistic_remove_remote(&session, &remote_path, dir).await?;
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
            let (req, hooks) =
                resolve_connect_request_with_hooks(&target, port, key, jump, trust)?;
            let session = ConnectedSshSession::connect_with_hooks(&req, hooks).await?;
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
            let (req, hooks) =
                resolve_connect_request_with_hooks(&target, port, key, jump, trust)?;
            let session = ConnectedSshSession::connect_with_hooks(&req, hooks).await?;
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
            let (req, hooks) =
                resolve_connect_request_with_hooks(&target, port, key, jump, trust)?;
            let session = ConnectedSshSession::connect_with_hooks(&req, hooks).await?;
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
        SftpAction::Batch {
            target,
            file,
            keep_going,
            port,
            key,
            jump,
            trust,
            json,
        } => {
            let script = match file {
                Some(ref p) if p.as_os_str() != "-" => {
                    std::fs::read_to_string(p).map_err(BastionError::Io)?
                }
                _ => {
                    let mut buf = String::new();
                    std::io::stdin()
                        .read_to_string(&mut buf)
                        .map_err(BastionError::Io)?;
                    buf
                }
            };
            let (req, hooks) =
                resolve_connect_request_with_hooks(&target, port, key, jump, trust)?;
            let session = ConnectedSshSession::connect_with_hooks(&req, hooks).await?;
            let code = run_sftp_batch_script(&session, &script, keep_going, json).await;
            let _ = session.disconnect().await;
            code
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
    let (req, hooks) = resolve_connect_request_with_hooks(target, port, key, jump, trust)?;
    let session = Arc::new(ConnectedSshSession::connect_with_hooks(&req, hooks).await?);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_tokenizer_handles_quotes_escapes_and_comments() {
        assert!(parse_batch_tokens("   # comment line").unwrap().is_empty());
        assert_eq!(
            parse_batch_tokens(r#"put -r "local dir/my file.txt" '/remote/a # not comment/b.txt' # trailing"#)
                .unwrap(),
            vec![
                "put",
                "-r",
                "local dir/my file.txt",
                "/remote/a # not comment/b.txt",
            ]
        );
        assert_eq!(
            parse_batch_tokens(r#"-mkdir /tmp/new\ folder"#).unwrap(),
            vec!["-mkdir", "/tmp/new folder"]
        );
        assert!(parse_batch_tokens(r#"put "unclosed"#).is_err());
    }

    #[test]
    fn remote_cli_path_joining_normalizes_segments() {
        assert_eq!(join_remote_cli_path("/var/log", "nginx/access.log"), "/var/log/nginx/access.log");
        assert_eq!(join_remote_cli_path("/var/log/nginx", "../app.log"), "/var/log/app.log");
        assert_eq!(join_remote_cli_path(".", "sub/file.txt"), "sub/file.txt");
        assert_eq!(join_remote_cli_path("/var/log", "/etc/hosts"), "/etc/hosts");
        assert_eq!(remote_basename("/var/log/app.conf"), Some("app.conf"));
        assert_eq!(remote_basename("/"), None);
    }
}
