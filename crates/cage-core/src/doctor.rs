use crate::approval::default_approval_socket_path;
use crate::cache::SingleFlightTtlCache;
use crate::guard::{
    install_agent_hook, install_cage_cli_to_path, list_agent_hooks,
};
use crate::mcp_gateway::{
    get_mcp_gateway_clients_status, get_mcp_gateway_status, migrate_client_to_gateway,
    register_gateway_multi,
};
use crate::mcp_security::{default_pin_store_path, McpPinStore};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

const MAX_MCP_PINS_READ_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug, Clone)]
struct CachedDoctorEntry {
    override_approval_online: Option<bool>,
    cwd: Option<PathBuf>,
    report: DoctorReport,
}

static DOCTOR_REPORT_CACHE: SingleFlightTtlCache<CachedDoctorEntry> = SingleFlightTtlCache::new();

pub fn invalidate_doctor_cache() {
    DOCTOR_REPORT_CACHE.invalidate();
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorCheckItem {
    pub id: String,
    pub title: String,
    pub status: String, // "ok" | "warn" | "fail"
    pub detail: String,
    pub fixable: bool,
    pub fix_applied: bool,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    pub generated_at: DateTime<Utc>,
    pub score: u8,
    pub healthy_count: usize,
    pub warn_count: usize,
    pub fail_count: usize,
    pub fixed_count: usize,
    pub checks: Vec<DoctorCheckItem>,
}

fn find_cage_in_path() -> Option<PathBuf> {
    let path_env = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_env) {
        let cand = dir.join("cage");
        if let Ok(meta) = fs::metadata(&cand) {
            if meta.is_file() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if meta.permissions().mode() & 0o111 != 0 {
                        return Some(cand);
                    }
                }
                #[cfg(not(unix))]
                {
                    return Some(cand);
                }
            }
        }
    }
    None
}

fn check_cage_config_dir_confined(
    home: &Path,
    create_if_missing: bool,
) -> std::result::Result<Option<PathBuf>, &'static str> {
    let dot_config = home.join(".config");
    match fs::symlink_metadata(&dot_config) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err("~/.config 为符号链接或非目录，已拒绝遍历与修改权限");
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if !create_if_missing {
                return Ok(None);
            }
            if fs::create_dir(&dot_config).is_err() {
                return Err("无法创建 ~/.config 目录");
            }
        }
        Err(_) => return Err("无法读取 ~/.config 目录状态"),
    }

    let cage_dir = dot_config.join("cage");
    match fs::symlink_metadata(&cage_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err("~/.config/cage 为符号链接或非目录，已拒绝遍历与修改权限");
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if !create_if_missing {
                return Ok(None);
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                if fs::DirBuilder::new().mode(0o700).create(&cage_dir).is_err() {
                    return Err("无法创建 ~/.config/cage 目录");
                }
            }
            #[cfg(not(unix))]
            {
                if fs::create_dir(&cage_dir).is_err() {
                    return Err("无法创建 ~/.config/cage 目录");
                }
            }
        }
        Err(_) => return Err("无法读取 ~/.config/cage 目录状态"),
    }

    crate::system::confined_non_symlink_under(home, &cage_dir, true)
        .map(Some)
        .ok_or("~/.config/cage 路径越界或包含符号链接，已拒绝遍历与修改权限")
}

#[cfg(unix)]
fn fchmod_nofollow(path: &Path, is_dir: bool, mode: u32) -> bool {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut opts = OpenOptions::new();
    opts.read(true);
    let flags = if is_dir {
        libc::O_NOFOLLOW | libc::O_DIRECTORY
    } else {
        libc::O_NOFOLLOW | libc::O_NONBLOCK
    };
    opts.custom_flags(flags);
    let Ok(file) = opts.open(path) else {
        return false;
    };
    let Ok(meta) = file.metadata() else {
        return false;
    };
    if is_dir && !meta.is_dir() {
        return false;
    }
    if !is_dir && !meta.is_file() {
        return false;
    }
    file.set_permissions(fs::Permissions::from_mode(mode)).is_ok()
}

fn is_path_confined_in_cage_dir(home: &Path, path: &Path) -> bool {
    let Ok(Some(canon_cage)) = check_cage_config_dir_confined(home, false) else {
        return false;
    };
    let Some(parent) = path.parent() else {
        return false;
    };
    let canon_home = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    let Some(canon_parent) = crate::system::confined_non_symlink_under(&canon_home, parent, true)
        .or_else(|| crate::system::confined_non_symlink_under(home, parent, true))
    else {
        return false;
    };
    canon_parent == canon_cage || canon_parent.starts_with(&canon_cage)
}

fn read_pin_store_safe(home: &Path, path: &Path) -> bool {
    if !is_path_confined_in_cage_dir(home, path) {
        return match fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                check_cage_config_dir_confined(home, false).is_ok()
            }
            _ => false,
        };
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return true,
        Err(_) => return false,
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return false;
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let Ok(f) = opts.open(path) else {
        return false;
    };
    if !f.metadata().is_ok_and(|m| m.is_file()) {
        return false;
    }
    let mut buf = Vec::new();
    if f.take(MAX_MCP_PINS_READ_BYTES + 1)
        .read_to_end(&mut buf)
        .is_err()
        || buf.len() as u64 > MAX_MCP_PINS_READ_BYTES
    {
        return false;
    }
    let Ok(s) = std::str::from_utf8(&buf) else {
        return false;
    };
    serde_json::from_str::<McpPinStore>(s).is_ok()
}

/// Run a unified self-healing environment check across CLI PATH, multi-agent hooks,
/// Desktop live approval socket, isolation sandbox, Lazy MCP Gateway, MCP pins,
/// config permissions, repo policy, and loop-breaker telemetry.
pub fn run_doctor(fix: bool) -> DoctorReport {
    run_doctor_with_options(fix, None)
}

/// Cached read-only doctor scan (45s default TTL) used by Desktop dashboard refreshes so
/// polling never re-runs full diagnostics or self-connects `approval.sock`.
pub fn run_doctor_cached(ttl: Duration, override_approval_online: Option<bool>) -> DoctorReport {
    let cur_cwd = std::env::current_dir().ok();
    let entry = DOCTOR_REPORT_CACHE.get_or_load(ttl, ttl.is_zero(), || CachedDoctorEntry {
        override_approval_online,
        cwd: cur_cwd.clone(),
        report: run_doctor_with_options(false, override_approval_online),
    });
    if entry.override_approval_online != override_approval_online || entry.cwd != cur_cwd {
        let refreshed = DOCTOR_REPORT_CACHE.get_or_load(ttl, true, || CachedDoctorEntry {
            override_approval_online,
            cwd: cur_cwd.clone(),
            report: run_doctor_with_options(false, override_approval_online),
        });
        return refreshed.report.clone();
    }
    entry.report.clone()
}

pub fn run_doctor_with_options(
    fix: bool,
    override_approval_online: Option<bool>,
) -> DoctorReport {
    if fix {
        DOCTOR_REPORT_CACHE.invalidate();
    }
    let mut checks = Vec::new();
    let mut fixed_count = 0usize;

    let mut cli_path = find_cage_in_path().map(|p| p.display().to_string());
    let mut cli_fixed = false;
    if cli_path.is_none() && fix && install_cage_cli_to_path().is_ok() {
        cli_path = find_cage_in_path().map(|p| p.display().to_string());
        cli_fixed = cli_path.is_some();
        if cli_fixed {
            fixed_count += 1;
        }
    }
    checks.push(DoctorCheckItem {
        id: "DOC-CLI".into(),
        title: "cage 命令行工具".into(),
        status: if cli_path.is_some() { "ok" } else { "warn" }.into(),
        detail: cli_path
            .as_deref()
            .map(|p| format!("已就绪 · {p}"))
            .unwrap_or_else(|| "当前 PATH 中未检测到 cage 可执行文件".into()),
        fixable: cli_path.is_none(),
        fix_applied: cli_fixed,
        remediation: "在设置中点击安装到 PATH 或执行 cage doctor --fix".into(),
    });

    let home_dir = dirs::home_dir();
    let mut cfg_status = "ok";
    let mut cfg_detail = "配置目录与敏感文件权限正常".to_string();
    #[allow(unused_mut)]
    let mut cfg_fixed = false;
    #[allow(unused_mut)]
    let mut cfg_fixable = false;
    if let Some(ref home) = home_dir {
        match check_cage_config_dir_confined(home, fix) {
            Err(reason) => {
                cfg_status = "fail";
                cfg_detail = reason.into();
            }
            Ok(Some(dir)) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
                    let mut loose_items = 0usize;
                    let mut fixed_items = 0usize;
                    let mut unsafe_entries = 0usize;
                    if let Ok(meta) = fs::symlink_metadata(&dir) {
                        if meta.permissions().mode() & 0o077 != 0 {
                            if fix && fchmod_nofollow(&dir, true, 0o700) {
                                fixed_items += 1;
                            } else {
                                loose_items += 1;
                            }
                        }
                    }
                    let mut walker = walkdir::WalkDir::new(&dir)
                        .min_depth(1)
                        .max_depth(3)
                        .follow_links(false)
                        .into_iter();
                    let mut visited = 0usize;
                    while let Some(entry_res) = walker.next() {
                        if visited >= 512 {
                            break;
                        }
                        let Ok(entry) = entry_res else {
                            continue;
                        };
                        visited += 1;
                        let fp = entry.path();
                        if entry.depth() == 1 && entry.file_name() == "trash" {
                            if let Ok(meta) = fs::symlink_metadata(fp) {
                                let ft = meta.file_type();
                                if ft.is_symlink() || !ft.is_dir() {
                                    unsafe_entries += 1;
                                } else if meta.permissions().mode() & 0o077 != 0 {
                                    if fix && fchmod_nofollow(fp, true, 0o700) {
                                        fixed_items += 1;
                                    } else {
                                        loose_items += 1;
                                    }
                                }
                            }
                            walker.skip_current_dir();
                            continue;
                        }
                        if let Ok(meta) = fs::symlink_metadata(fp) {
                            let ft = meta.file_type();
                            if ft.is_symlink() {
                                unsafe_entries += 1;
                            } else if ft.is_socket() {
                                if meta.permissions().mode() & 0o077 != 0 {
                                    if fix
                                        && fs::set_permissions(fp, fs::Permissions::from_mode(0o600))
                                            .is_ok()
                                    {
                                        fixed_items += 1;
                                    } else {
                                        loose_items += 1;
                                    }
                                }
                            } else if !ft.is_file() && !ft.is_dir() {
                                unsafe_entries += 1;
                            } else if meta.permissions().mode() & 0o077 != 0 {
                                let is_dir = ft.is_dir();
                                let target_mode = if is_dir { 0o700 } else { 0o600 };
                                if fix && fchmod_nofollow(fp, is_dir, target_mode) {
                                    fixed_items += 1;
                                } else {
                                    loose_items += 1;
                                }
                            }
                        }
                    }
                    if fixed_items > 0 {
                        cfg_fixed = true;
                        fixed_count += 1;
                        cfg_detail = format!("已收紧 {fixed_items} 项配置目录或敏感文件访问权限");
                    }
                    if unsafe_entries > 0 {
                        cfg_status = "fail";
                        cfg_fixable = false;
                        cfg_detail = format!(
                            "发现 {unsafe_entries} 项符号链接或非普通文件形态的敏感配置 · 已拒绝自动修改，请手工排查"
                        );
                    } else if loose_items > 0 {
                        cfg_status = "warn";
                        cfg_fixable = true;
                        cfg_detail =
                            format!("发现 {loose_items} 项配置权限偏宽 · 建议仅限当前用户访问");
                    }
                }
            }
            Ok(None) => {}
        }
    }
    checks.push(DoctorCheckItem {
        id: "DOC-CONFIG".into(),
        title: "配置目录隔离".into(),
        status: cfg_status.into(),
        detail: cfg_detail,
        fixable: cfg_fixable,
        fix_applied: cfg_fixed,
        remediation: "执行 cage doctor --fix 收紧 ~/.config/cage 访问权限".into(),
    });

    let mut hooks = list_agent_hooks();
    let collect_needing_fix = |items: &[crate::guard::AgentHookInfo]| -> Vec<String> {
        items
            .iter()
            .filter(|h| (h.config_exists && !h.installed) || (h.installed && !h.hook_complete))
            .map(|h| h.agent_id.clone())
            .collect()
    };
    let mut needing_fix = collect_needing_fix(&hooks);
    let mut hooks_fixed = false;
    if !needing_fix.is_empty() && fix {
        for aid in &needing_fix {
            if install_agent_hook(aid, false, None).is_ok() {
                hooks_fixed = true;
            }
        }
        if hooks_fixed {
            fixed_count += 1;
            hooks = list_agent_hooks();
            needing_fix = collect_needing_fix(&hooks);
        }
    }
    let installed_count = hooks.iter().filter(|h| h.installed).count();
    let complete_count = hooks.iter().filter(|h| h.hook_complete).count();
    let detected_count = hooks.iter().filter(|h| h.config_exists).count();
    checks.push(DoctorCheckItem {
        id: "DOC-HOOKS".into(),
        title: "Agent 主动护栏钩子".into(),
        status: if (detected_count == 0 && installed_count == 0) || needing_fix.is_empty() {
            "ok"
        } else {
            "warn"
        }
        .into(),
        detail: if detected_count == 0 && installed_count == 0 {
            "未检测到本地 Agent 配置文件".into()
        } else if needing_fix.is_empty() {
            format!("已完整布防 {complete_count} / {} 个 Agent", detected_count.max(installed_count))
        } else {
            format!(
                "完整 {complete_count} / {} · 待补全或升级：{}",
                detected_count.max(installed_count),
                needing_fix.join("、")
            )
        },
        fixable: !needing_fix.is_empty(),
        fix_applied: hooks_fixed,
        remediation: "执行 cage guard install --agent all 或 cage doctor --fix".into(),
    });

    #[allow(unused_mut)]
    let mut sock_online = override_approval_online.unwrap_or(false);
    #[allow(unused_mut)]
    let mut sock_stale = false;
    #[allow(unused_mut)]
    let mut sock_fixed = false;
    #[allow(unused_mut)]
    let mut sock_invalid = false;
    #[allow(unused_mut)]
    let mut sock_fixable = false;
    #[cfg(unix)]
    if override_approval_online.is_none() {
        use std::os::unix::fs::FileTypeExt;
        if let Some(p) = default_approval_socket_path() {
            let confined_in_cage = home_dir
                .as_deref()
                .is_some_and(|h| is_path_confined_in_cage_dir(h, &p));
            let cfg_dir_compromised = home_dir
                .as_deref()
                .is_some_and(|h| check_cage_config_dir_confined(h, false).is_err());
            if cfg_dir_compromised {
                sock_invalid = true;
            } else if let Ok(meta) = fs::symlink_metadata(&p) {
                if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                    sock_invalid = true;
                } else {
                    match std::os::unix::net::UnixStream::connect(&p) {
                        Ok(stream) => {
                            if crate::approval::verify_peer_uid(&stream).is_ok() {
                                sock_online = true;
                            } else {
                                sock_invalid = true;
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                            sock_stale = true;
                            sock_fixable = confined_in_cage;
                            if fix && confined_in_cage && fs::remove_file(&p).is_ok() {
                                sock_stale = false;
                                sock_fixable = false;
                                sock_fixed = true;
                                fixed_count += 1;
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                            sock_online = false;
                            sock_stale = false;
                        }
                        Err(_) => {
                            sock_online = false;
                        }
                    }
                }
            }
        }
    }
    checks.push(DoctorCheckItem {
        id: "DOC-APPROVAL".into(),
        title: "桌面端实时审批通道".into(),
        status: if sock_invalid {
            "fail"
        } else if sock_online {
            "ok"
        } else {
            "warn"
        }
        .into(),
        detail: if sock_invalid {
            "approval.sock 位于符号链接目录或为非法形态 · 已拒绝自动删除".into()
        } else if sock_online {
            "实时审批通道在线".into()
        } else if sock_fixed {
            "已清理残留审批套接字 · 启动桌面端即可上线".into()
        } else if sock_stale {
            "检测到失效的残留审批套接字 · 可清理后重启桌面端".into()
        } else {
            "桌面端未运行 · 当前处于被动通知降级模式".into()
        },
        fixable: sock_fixable,
        fix_applied: sock_fixed,
        remediation: if sock_stale {
            "执行 cage doctor --fix 清理失效套接字并重启 Cage 桌面端".into()
        } else {
            "启动 Cage 桌面端即可自动开启交互式审批卡片".into()
        },
    });

    let sb_ready = cfg!(target_os = "macos") && Path::new("/usr/bin/sandbox-exec").is_file();
    checks.push(DoctorCheckItem {
        id: "DOC-SANDBOX".into(),
        title: "隔离沙箱运行环境".into(),
        status: if sb_ready { "ok" } else { "warn" }.into(),
        detail: if sb_ready {
            "隔离沙箱就绪 · 支持 workspace / strict / offline / review".into()
        } else if cfg!(target_os = "macos") {
            "未找到 /usr/bin/sandbox-exec".into()
        } else {
            "当前非 macOS 平台 · 仅使用应用层护栏".into()
        },
        fixable: false,
        fix_applied: false,
        remediation: "使用 cage run --profile strict -- <agent> 启动隔离沙箱".into(),
    });

    let mut gw_status = get_mcp_gateway_status(None);
    let mut gw_reg = get_mcp_gateway_clients_status();
    let mut gw_registered = gw_reg
        .targets
        .iter()
        .filter(|t| t.registered && t.enabled)
        .count();
    let mut gw_fixed = false;
    let gw_needs_reg = gw_status.upstream_server_count > 1 && gw_registered == 0;
    if gw_needs_reg && fix && register_gateway_multi("all", false).is_ok() {
        gw_reg = get_mcp_gateway_clients_status();
        gw_registered = gw_reg
            .targets
            .iter()
            .filter(|t| t.registered && t.enabled)
            .count();
        if gw_registered > 0 {
            gw_fixed = true;
            fixed_count += 1;
            gw_status = get_mcp_gateway_status(None);
        }
    }
    let gw_still_unreg = gw_status.upstream_server_count > 1 && gw_registered == 0;
    checks.push(DoctorCheckItem {
        id: "DOC-GATEWAY".into(),
        title: "MCP 按需代理网关".into(),
        status: if !gw_still_unreg { "ok" } else { "warn" }.into(),
        detail: format!(
            "{} 上游 · {} 已接入 · 预估节省 {}% Token",
            gw_status.upstream_server_count, gw_registered, gw_status.token_savings_pct
        ),
        fixable: gw_still_unreg,
        fix_applied: gw_fixed,
        remediation: "执行 cage mcp gateway register all 一键接入按需网关".into(),
    });

    let mut dup_fixed = false;
    if !gw_fixed
        && !gw_status.duplicate_direct_servers.is_empty()
        && fix
        && migrate_client_to_gateway("all", false, false).is_ok()
    {
        gw_status = get_mcp_gateway_status(None);
        dup_fixed = gw_status.duplicate_direct_servers.is_empty();
        if dup_fixed {
            fixed_count += 1;
        }
    }
    if !gw_status.duplicate_direct_servers.is_empty() || dup_fixed {
        checks.push(DoctorCheckItem {
            id: "DOC-GATEWAY-DUP".into(),
            title: "MCP 直连与网关重复加载".into(),
            status: if gw_status.duplicate_direct_servers.is_empty() {
                "ok"
            } else {
                "warn"
            }
            .into(),
            detail: if gw_status.duplicate_direct_servers.is_empty() {
                "已将直连 MCP 迁移至网关 Vault，避免重复注入上下文".into()
            } else {
                format!(
                    "检测到 {} 个直连 MCP 与按需网关并存 · 迁移后可真正释放上下文空间",
                    gw_status.duplicate_direct_servers.len()
                )
            },
            fixable: !gw_status.duplicate_direct_servers.is_empty(),
            fix_applied: dup_fixed,
            remediation: "执行 cage mcp gateway migrate 一键迁移至网关 Vault".into(),
        });
    }

    let pin_ok = match (home_dir.as_deref(), default_pin_store_path()) {
        (Some(home), Some(p)) => read_pin_store_safe(home, &p),
        _ => true,
    };
    checks.push(DoctorCheckItem {
        id: "DOC-MCP-PINS".into(),
        title: "MCP 工具定义锁定库".into(),
        status: if pin_ok { "ok" } else { "fail" }.into(),
        detail: if pin_ok {
            "锁定存储完整可读".into()
        } else {
            "~/.config/cage/mcp-pins.json 结构损坏或为非法链接".into()
        },
        fixable: false,
        fix_applied: false,
        remediation: "备份并重新执行 cage mcp scan 与 cage mcp pin".into(),
    });

    let trace_rep = crate::trace::summarize_tool_traces(1, 20);
    let has_loops = !trace_rep.loop_alerts.is_empty();
    checks.push(DoctorCheckItem {
        id: "DOC-TRACE".into(),
        title: "工具调用与死循环熔断".into(),
        status: if has_loops { "warn" } else { "ok" }.into(),
        detail: if has_loops {
            format!("近 5 分钟检测到 {} 项异常循环告警", trace_rep.loop_alerts.len())
        } else {
            format!("近 1 小时追踪 {} 次调用 · 无失控循环", trace_rep.total_calls)
        },
        fixable: false,
        fix_applied: false,
        remediation: "执行 cage trace 查看详细调用耗时、错误率与循环告警".into(),
    });

    if let Ok(cwd) = std::env::current_dir() {
        let pol_target = crate::policy::find_repo_policy_root(&cwd).or_else(|| {
            if fs::symlink_metadata(cwd.join(".cage.toml")).is_ok() {
                Some(cwd.clone())
            } else {
                None
            }
        });
        if let Some(pol_root) = pol_target {
            match crate::policy::inspect_repo_policy(&pol_root.display().to_string()) {
                Ok(rep) => {
                    let (st, det) = if let Some(ref pe) = rep.parse_error {
                        (
                            "fail",
                            format!(
                                "策略语法错误 · {}",
                                crate::guard::redact_secrets_in_text(pe)
                            ),
                        )
                    } else if rep.trust_state == "tampered" {
                        ("warn", "检测到 .cage.toml 已被修改 · 放宽项已自动失效".into())
                    } else if !rep.high_risk_relaxations.is_empty() {
                        (
                            "warn",
                            format!(
                                "策略包含 {} 项高危放宽项 · 建议核查 allowed_write_paths / pass_env",
                                rep.high_risk_relaxations.len()
                            ),
                        )
                    } else if rep.trust_state == "untrusted" && !rep.ignored_relaxations.is_empty()
                    {
                        (
                            "warn",
                            format!(
                                "未信任策略 · 生效 {} 项收紧 · 拦截 {} 项放宽",
                                rep.applied_tightenings.len(),
                                rep.ignored_relaxations.len()
                            ),
                        )
                    } else {
                        (
                            "ok",
                            format!(
                                "{} · 生效 {} 项收紧",
                                if rep.trust_state == "trusted" {
                                    "已信任"
                                } else {
                                    "仅收紧模式"
                                },
                                rep.applied_tightenings.len()
                            ),
                        )
                    };
                    checks.push(DoctorCheckItem {
                        id: "DOC-POLICY".into(),
                        title: "仓库 .cage.toml 策略".into(),
                        status: st.into(),
                        detail: det,
                        fixable: false,
                        fix_applied: false,
                        remediation: "执行 cage policy show 核查策略并按需 cage policy trust".into(),
                    });
                }
                Err(err) => {
                    checks.push(DoctorCheckItem {
                        id: "DOC-POLICY".into(),
                        title: "仓库 .cage.toml 策略".into(),
                        status: "fail".into(),
                        detail: format!(
                            "策略读取安全拦截 · {}",
                            crate::guard::redact_secrets_in_text(&err.to_string())
                        ),
                        fixable: false,
                        fix_applied: false,
                        remediation: "检查 .cage.toml 是否为仓内普通文件且未超过 128 KB 安全上限".into(),
                    });
                }
            }
        }
    }

    let healthy_count = checks.iter().filter(|c| c.status == "ok").count();
    let warn_count = checks.iter().filter(|c| c.status == "warn").count();
    let fail_count = checks.iter().filter(|c| c.status == "fail").count();
    let penalty = (fail_count * 25 + warn_count * 8).min(100);
    let score = (100usize.saturating_sub(penalty)) as u8;

    let report = DoctorReport {
        generated_at: Utc::now(),
        score,
        healthy_count,
        warn_count,
        fail_count,
        fixed_count,
        checks,
    };
    if fix {
        DOCTOR_REPORT_CACHE.invalidate();
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doctor_returns_bounded_score_and_all_core_checks() {
        let rep = run_doctor(false);
        assert!(rep.score <= 100);
        assert_eq!(
            rep.healthy_count + rep.warn_count + rep.fail_count,
            rep.checks.len()
        );
        assert!(rep.checks.iter().any(|c| c.id == "DOC-CLI"));
        assert!(rep.checks.iter().any(|c| c.id == "DOC-HOOKS"));
        assert!(rep.checks.iter().any(|c| c.id == "DOC-SANDBOX"));
        assert!(rep.checks.iter().any(|c| c.id == "DOC-TRACE"));
    }

    #[test]
    fn doctor_confinement_blocks_symlinked_dot_config_and_out_of_scope_socket() {
        let root = std::env::temp_dir().join(format!("cage_doc_confine_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let fake_home = root.join("home");
        let outside = root.join("outside");
        fs::create_dir_all(&fake_home).unwrap();
        fs::create_dir_all(&outside).unwrap();

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, fake_home.join(".config")).unwrap();
            assert!(
                check_cage_config_dir_confined(&fake_home, true).is_err(),
                "symlinked ~/.config must fail confinement"
            );
            assert!(
                !is_path_confined_in_cage_dir(&fake_home, &fake_home.join(".config/cage/approval.sock")),
                "socket under symlinked ~/.config must not be confined"
            );
            assert!(
                !read_pin_store_safe(&fake_home, &fake_home.join(".config/cage/mcp-pins.json")),
                "pin store under symlinked ~/.config must fail closed"
            );
            fs::remove_file(fake_home.join(".config")).unwrap();

            let cage_dir = check_cage_config_dir_confined(&fake_home, true).unwrap().unwrap();
            assert!(is_path_confined_in_cage_dir(&fake_home, &cage_dir.join("approval.sock")));
            assert!(!is_path_confined_in_cage_dir(&fake_home, &outside.join("other.sock")));
        }

        let _ = fs::remove_dir_all(&root);
    }
}
