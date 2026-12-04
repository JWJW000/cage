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
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

static DOCTOR_REPORT_CACHE: SingleFlightTtlCache<DoctorReport> = SingleFlightTtlCache::new();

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

/// Run a unified self-healing environment check across CLI PATH, multi-agent hooks,
/// Desktop live approval socket, isolation sandbox, Lazy MCP Gateway, MCP pins,
/// config permissions, repo policy, and loop-breaker telemetry.
pub fn run_doctor(fix: bool) -> DoctorReport {
    run_doctor_with_options(fix, None)
}

/// Cached read-only doctor scan (45s default TTL) used by Desktop dashboard refreshes so
/// polling never re-runs full diagnostics or self-connects `approval.sock`.
pub fn run_doctor_cached(ttl: Duration, override_approval_online: Option<bool>) -> DoctorReport {
    let force = ttl.is_zero();
    (*DOCTOR_REPORT_CACHE.get_or_load(ttl, force, || {
        run_doctor_with_options(false, override_approval_online)
    }))
    .clone()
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

    // 1. CLI in real $PATH (not just current_exe fallback)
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

    // 2. ~/.config/cage directory & sensitive file permissions
    let cfg_dir = dirs::home_dir().map(|h| h.join(".config").join("cage"));
    #[allow(unused_mut)]
    let mut cfg_status = "ok";
    #[allow(unused_mut)]
    let mut cfg_detail = "配置目录与敏感文件权限正常".to_string();
    #[allow(unused_mut)]
    let mut cfg_fixed = false;
    #[allow(unused_mut)]
    let mut cfg_fixable = false;
    if let Some(ref dir) = cfg_dir {
        if fs::symlink_metadata(dir).is_err() && fix {
            let _ = fs::create_dir_all(dir);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut loose_items = 0usize;
            let mut fixed_items = 0usize;
            let mut unsafe_links = 0usize;
            let mut dir_safe = false;
            match fs::symlink_metadata(dir) {
                Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
                    cfg_status = "fail";
                    cfg_detail = "~/.config/cage 为符号链接或非目录，已拒绝遍历与修改权限".into();
                }
                Ok(meta) => {
                    dir_safe = true;
                    if meta.permissions().mode() & 0o077 != 0 {
                        if fix && fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).is_ok()
                        {
                            fixed_items += 1;
                        } else {
                            loose_items += 1;
                        }
                    }
                }
                Err(_) => {}
            }
            if dir_safe {
                for fname in [
                    "config.json",
                    "license.json",
                    "trusted-policies.json",
                    "trusted-policies.lock",
                    "mcp-pins.json",
                    "gateway-upstreams.json",
                    "approval-admin.token",
                    "tool-trace.jsonl",
                    "tool-trace.lock",
                    "attention-events.jsonl",
                    "guard-events.jsonl",
                ] {
                    let fp = dir.join(fname);
                    if let Ok(meta) = fs::symlink_metadata(&fp) {
                        if meta.file_type().is_symlink() {
                            unsafe_links += 1;
                        } else if meta.is_file() && (meta.permissions().mode() & 0o077 != 0) {
                            if fix
                                && fs::set_permissions(&fp, fs::Permissions::from_mode(0o600))
                                    .is_ok()
                            {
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
                if unsafe_links > 0 {
                    cfg_status = "fail";
                    cfg_fixable = false;
                    cfg_detail = format!(
                        "发现 {unsafe_links} 项符号链接形态的敏感配置文件 · 已拒绝自动修改，请手工排查"
                    );
                } else if loose_items > 0 {
                    cfg_status = "warn";
                    cfg_fixable = true;
                    cfg_detail = format!("发现 {loose_items} 项配置权限偏宽 · 建议仅限当前用户访问");
                }
            }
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

    // 3. Multi-agent guardrail hooks (detect both uninstalled AND incomplete/legacy hooks!)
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

    // 4. Desktop live approval bridge socket (in-process override avoids Desktop self-connecting,
    // and strict `is_socket()` ensures we NEVER unlink a regular file or symlink)
    #[allow(unused_mut)]
    let mut sock_online = override_approval_online.unwrap_or(false);
    #[allow(unused_mut)]
    let mut sock_stale = false;
    #[allow(unused_mut)]
    let mut sock_fixed = false;
    #[allow(unused_mut)]
    let mut sock_invalid = false;
    #[cfg(unix)]
    if override_approval_online.is_none() {
        use std::os::unix::fs::FileTypeExt;
        if let Some(p) = default_approval_socket_path() {
            if let Ok(meta) = fs::symlink_metadata(&p) {
                if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                    sock_invalid = true;
                } else {
                    match std::os::unix::net::UnixStream::connect(&p) {
                        Ok(_) => sock_online = true,
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::ConnectionRefused
                                    | std::io::ErrorKind::NotFound
                            ) =>
                        {
                            sock_stale = true;
                            if fix && fs::remove_file(&p).is_ok() {
                                sock_stale = false;
                                sock_fixed = true;
                                fixed_count += 1;
                            }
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
            "approval.sock 为非法符号链接或普通文件 · 已拒绝自动删除".into()
        } else if sock_online {
            "实时审批通道在线".into()
        } else if sock_fixed {
            "已清理残留审批套接字 · 启动桌面端即可上线".into()
        } else if sock_stale {
            "检测到失效的残留审批套接字 · 可清理后重启桌面端".into()
        } else {
            "桌面端未运行 · 当前处于被动通知降级模式".into()
        },
        fixable: sock_stale,
        fix_applied: sock_fixed,
        remediation: if sock_stale {
            "执行 cage doctor --fix 清理失效套接字并重启 Cage 桌面端".into()
        } else {
            "启动 Cage 桌面端即可自动开启交互式审批卡片".into()
        },
    });

    // 5. Native isolation sandbox readiness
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

    // 6. Lazy MCP Gateway registration, catalog & duplicate direct MCP check
    let mut gw_status = get_mcp_gateway_status(None);
    let mut gw_reg = get_mcp_gateway_clients_status();
    let mut gw_registered = gw_reg.targets.iter().filter(|t| t.registered).count();
    let mut gw_fixed = false;
    let gw_needs_reg = gw_status.upstream_server_count > 1 && gw_registered == 0;
    if gw_needs_reg && fix && register_gateway_multi("all", false).is_ok() {
        gw_reg = get_mcp_gateway_clients_status();
        gw_registered = gw_reg.targets.iter().filter(|t| t.registered).count();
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

    // 6b. Duplicate direct MCP servers alongside registered `cage-gateway`
    let mut dup_fixed = false;
    if !gw_status.duplicate_direct_servers.is_empty()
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

    // 7. MCP Schema Pin store strict structural health
    let pin_ok = default_pin_store_path().is_none_or(|p| {
        let Ok(meta) = fs::symlink_metadata(&p) else {
            return true;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return false;
        }
        fs::read_to_string(&p)
            .ok()
            .and_then(|s| serde_json::from_str::<McpPinStore>(&s).ok())
            .is_some()
    });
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

    // 8. Tool trace loop-breaker check (trailing 5 min)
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

    // 9. Workspace `.cage.toml` policy integrity check (also surfaces oversized or escaping-symlink `.cage.toml`)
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
                        ("fail", format!("策略语法错误 · {pe}"))
                    } else if rep.trust_state == "tampered" {
                        ("warn", "检测到 .cage.toml 已被修改 · 放宽项已自动失效".into())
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
                        detail: format!("策略读取安全拦截 · {err}"),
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

    DoctorReport {
        generated_at: Utc::now(),
        score,
        healthy_count,
        warn_count,
        fail_count,
        fixed_count,
        checks,
    }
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
}
