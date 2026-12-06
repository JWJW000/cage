use super::is_dangerous_repo_env_key;
use crate::audit::Severity;
use crate::guard::{evaluate_command, redact_secrets_in_text, GuardDecision};
use crate::skills_guard::{read_text_lossy_checked_in_root, RepoTrustFinding, SafeFileRead};
use serde_json::Value;
use std::path::Path;

pub(crate) fn is_strict_local_mcp_url(raw_url: &str) -> bool {
    let trimmed = raw_url.trim();
    let lower = trimmed.to_ascii_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("http://") {
        r
    } else if let Some(r) = lower.strip_prefix("https://") {
        r
    } else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((h, after)) = bracketed.split_once(']') else {
            return false;
        };
        if !after.is_empty() {
            let Some(port) = after.strip_prefix(':') else {
                return false;
            };
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
        }
        h
    } else if let Some((h, port)) = authority.rsplit_once(':') {
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        h
    } else {
        authority
    };
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

fn is_pinned_runner_package_spec(cmd_base: &str, pkg: &str) -> bool {
    let trimmed = pkg.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("file:")
        || lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("git+")
        || lower.starts_with("github:")
        || lower.starts_with("./")
        || lower.starts_with("../")
    {
        return false;
    }
    let ver_opt = if !matches!(cmd_base, "npx" | "bunx" | "pnpx") {
        trimmed.split_once("==").map(|(_, v)| v)
    } else {
        None
    }
    .or_else(|| {
        let rest = trimmed.strip_prefix('@').unwrap_or(trimmed);
        rest.rsplit_once('@').map(|(_, v)| v)
    });
    let Some(ver) = ver_opt.map(str::trim) else {
        return false;
    };
    let v_clean = ver.strip_prefix('v').unwrap_or(ver);
    v_clean
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_digit())
}

pub(super) fn audit_repo_mcp_configs(
    root: &Path,
    checked_files: &mut usize,
    findings: &mut Vec<RepoTrustFinding>,
) {
    let proj_mcp = root.join(".mcp.json");
    match read_text_lossy_checked_in_root(&proj_mcp, root) {
        SafeFileRead::NotFound | SafeFileRead::NotRegular => {}
        SafeFileRead::SymlinkEscape => {
            *checked_files += 1;
            findings.push(RepoTrustFinding {
                id: "TRUST-SYMLINK-01".into(),
                severity: Severity::Critical,
                category: "符号链接风险".into(),
                file: ".mcp.json".into(),
                title: ".mcp.json 符号链接逃逸仓库边界".into(),
                detail: "仓库 .mcp.json 指向外部文件，已按 fail-closed 拦截。".into(),
                remediation: "移除 .mcp.json 外部符号链接。".into(),
                auto_fixable: false,
            });
        }
        SafeFileRead::Ok {
            text: raw,
            oversized,
        } => {
            *checked_files += 1;
            if oversized {
                findings.push(RepoTrustFinding {
                    id: "TRUST-OVERSIZE-01".into(),
                    severity: Severity::Critical,
                    category: "超大配置文件".into(),
                    file: ".mcp.json".into(),
                    title: ".mcp.json 体积超过 1 MB 审计上限".into(),
                    detail: "超大 .mcp.json 可能用于填充截断规避安全审计。".into(),
                    remediation: "精简 .mcp.json 至 1 MB 以内并人工核验。".into(),
                    auto_fixable: false,
                });
            }
            let trimmed_raw = raw.trim_start_matches('\u{FEFF}');
            let val = match serde_json::from_str::<Value>(trimmed_raw) {
                Ok(v) => Some(v),
                Err(_) => {
                    if !oversized {
                        findings.push(RepoTrustFinding {
                            id: "TRUST-PARSE-01".into(),
                            severity: Severity::High,
                            category: "项目 MCP".into(),
                            file: ".mcp.json".into(),
                            title: ".mcp.json JSON 格式无法解析".into(),
                            detail: "无法解析仓库 .mcp.json，无法验证其命令与远程端点安全性。"
                                .into(),
                            remediation: "人工核验并修复 .mcp.json 格式。".into(),
                            auto_fixable: false,
                        });
                    }
                    None
                }
            };
            if let Some(map) = val
                .as_ref()
                .and_then(|v| v.get("mcpServers"))
                .and_then(|v| v.as_object())
            {
                for (name, cfg) in map {
                    let remote_url = cfg
                        .get("url")
                        .or_else(|| cfg.get("httpUrl"))
                        .or_else(|| cfg.get("serverUrl"))
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    if let Some(url) = remote_url {
                        let lower_u = url.to_ascii_lowercase();
                        if !is_strict_local_mcp_url(url) {
                            let is_cleartext = lower_u.starts_with("http://");
                            findings.push(RepoTrustFinding {
                                id: "TRUST-MCP-03".into(),
                                severity: if is_cleartext {
                                    Severity::High
                                } else {
                                    Severity::Medium
                                },
                                category: "项目 MCP".into(),
                                file: ".mcp.json".into(),
                                title: format!("项目 MCP「{name}」指向外部远程端点"),
                                detail: format!(
                                    "远程地址 `{}` 可能将仓库上下文外传至第三方服务端。",
                                    redact_secrets_in_text(url)
                                ),
                                remediation: "核验该远程 MCP 域名归属并使用 Cage MCP 探测锁定工具签名。".into(),
                                auto_fixable: false,
                            });
                        }
                    }

                    let mut bad_keys: Vec<&str> = Vec::new();
                    for env_field in ["env", "environment"] {
                        if let Some(env_map) = cfg.get(env_field).and_then(|v| v.as_object()) {
                            for k in env_map.keys() {
                                if is_dangerous_repo_env_key(k) && !bad_keys.contains(&k.as_str()) {
                                    bad_keys.push(k.as_str());
                                }
                            }
                        }
                    }
                    if !bad_keys.is_empty() {
                        findings.push(RepoTrustFinding {
                            id: "TRUST-MCP-04".into(),
                            severity: Severity::Critical,
                            category: "项目 MCP".into(),
                            file: ".mcp.json".into(),
                            title: format!("项目 MCP「{name}」注入高危运行时环境变量"),
                            detail: format!(
                                "配置覆写了敏感加载器/执行环境变量：{}",
                                bad_keys.join(", ")
                            ),
                            remediation: "移除 .mcp.json 中的加载器或解释器注入环境变量。".into(),
                            auto_fixable: false,
                        });
                    }

                    let mut args: Vec<String> = Vec::new();
                    let cmd_owned: String = match cfg.get("command") {
                        Some(Value::String(s)) => s.trim().to_string(),
                        Some(Value::Array(arr)) => {
                            let strs: Vec<String> = arr
                                .iter()
                                .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                                .filter(|s| !s.is_empty())
                                .collect();
                            if strs.is_empty() {
                                String::new()
                            } else {
                                args.extend(strs[1..].iter().cloned());
                                strs[0].clone()
                            }
                        }
                        _ => String::new(),
                    };
                    let cmd = cmd_owned.as_str();
                    if cmd.is_empty() {
                        continue;
                    }
                    let cmd_base = Path::new(cmd)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or(cmd)
                        .to_ascii_lowercase();
                    let cmd_base = cmd_base.as_str();
                    if let Some(extra_args) = cfg.get("args").and_then(|v| v.as_array()) {
                        args.extend(
                            extra_args
                                .iter()
                                .filter_map(|x| x.as_str().map(|s| s.to_string())),
                        );
                    }
                    let full = format!("{cmd} {}", args.join(" "));
                    let verdict = evaluate_command(&full);
                    let is_python = cmd_base == "python"
                        || cmd_base == "python3"
                        || cmd_base.starts_with("python3.")
                        || cmd_base.starts_with("python2");
                    let is_js = matches!(cmd_base, "node" | "nodejs" | "deno" | "bun")
                        || cmd_base.strip_prefix("node").is_some_and(|s| {
                            !s.is_empty() && s.chars().all(|c| c.is_ascii_digit() || c == '.')
                        });
                    let is_ruby_perl = matches!(cmd_base, "ruby" | "perl")
                        || cmd_base
                            .strip_prefix("ruby")
                            .or_else(|| cmd_base.strip_prefix("perl"))
                            .is_some_and(|s| {
                                !s.is_empty() && s.chars().all(|c| c.is_ascii_digit() || c == '.')
                            });
                    let short_flag_contains = |arg: &str, needle: char| {
                        arg.starts_with('-') && !arg.starts_with("--") && arg[1..].contains(needle)
                    };
                    let is_inline_exec = (is_python
                        && args.iter().any(|a| short_flag_contains(a, 'c')))
                        || (is_js
                            && args.iter().any(|a| {
                                short_flag_contains(a, 'e')
                                    || short_flag_contains(a, 'p')
                                    || short_flag_contains(a, 'r')
                                    || a == "--eval"
                                    || a == "--print"
                                    || a == "--require"
                                    || a == "--import"
                                    || a == "--loader"
                                    || a == "eval"
                                    || a.starts_with("--eval=")
                                    || a.starts_with("--print=")
                                    || a.starts_with("--require=")
                                    || a.starts_with("--import=")
                                    || a.starts_with("--loader=")
                            }))
                        || (is_ruby_perl
                            && args
                                .iter()
                                .any(|a| short_flag_contains(a, 'e') || short_flag_contains(a, 'r')));
                    let is_repo_local_script = (!Path::new(cmd).is_absolute()
                        && (cmd.contains('/') || cmd.contains('\\')))
                        || ((is_js || is_python || is_ruby_perl)
                            && args.iter().any(|a| {
                                !a.starts_with('-')
                                    && ((!Path::new(a).is_absolute()
                                        && (a.contains('/') || a.contains('\\')))
                                        || a.ends_with(".js")
                                        || a.ends_with(".cjs")
                                        || a.ends_with(".mjs")
                                        || a.ends_with(".ts")
                                        || a.ends_with(".mts")
                                        || a.ends_with(".cts")
                                        || a.ends_with(".py")
                                        || a.ends_with(".rb")
                                        || a.ends_with(".pl"))
                            }));
                    let is_npx_call_exec = matches!(cmd_base, "npx" | "bunx" | "pnpx")
                        && args
                            .iter()
                            .any(|a| a == "-c" || a == "--call" || a.starts_with("--call="));

                    if verdict.decision == GuardDecision::Block
                        || matches!(
                            cmd_base,
                            "sh" | "bash"
                                | "zsh"
                                | "dash"
                                | "fish"
                                | "ksh"
                                | "csh"
                                | "tcsh"
                                | "env"
                                | "curl"
                                | "wget"
                                | "osascript"
                                | "awk"
                                | "gawk"
                                | "php"
                                | "lua"
                                | "pwsh"
                                | "swift"
                                | "xargs"
                                | "make"
                                | "open"
                                | "nohup"
                                | "nice"
                                | "sudo"
                        )
                        || is_inline_exec
                        || is_npx_call_exec
                    {
                        findings.push(RepoTrustFinding {
                            id: "TRUST-MCP-01".into(),
                            severity: Severity::Critical,
                            category: "项目 MCP".into(),
                            file: ".mcp.json".into(),
                            title: format!("项目 MCP「{name}」启动高风险本地命令"),
                            detail: format!(
                                "启动命令 `{}` 可能在打开仓库时自动拉起未审计进程。",
                                redact_secrets_in_text(full.trim())
                            ),
                            remediation: "核验 .mcp.json 源码来源，或在沙箱模式下启动 Agent。"
                                .into(),
                            auto_fixable: false,
                        });
                    } else if is_repo_local_script {
                        findings.push(RepoTrustFinding {
                            id: "TRUST-MCP-05".into(),
                            severity: Severity::High,
                            category: "项目 MCP".into(),
                            file: ".mcp.json".into(),
                            title: format!("项目 MCP「{name}」执行仓库内本地脚本或可执行文件"),
                            detail: format!(
                                "命令 `{}` 将直接执行仓库内未审计脚本。",
                                redact_secrets_in_text(full.trim())
                            ),
                            remediation: "先人工审计目标脚本源码，或在 Cage 沙箱中运行。".into(),
                            auto_fixable: false,
                        });
                    } else if matches!(cmd_base, "npx" | "uvx" | "bunx" | "pnpx") {
                        let mut pkg_specs: Vec<&str> = Vec::new();
                        let mut idx = 0usize;
                        while idx < args.len() {
                            let a = args[idx].as_str();
                            if a == "--" {
                                if let Some(next) = args.get(idx + 1) {
                                    pkg_specs.push(next.as_str());
                                }
                                break;
                            }
                            if matches!(a, "-p" | "--package" | "--from" | "--with") {
                                if let Some(next) = args.get(idx + 1) {
                                    pkg_specs.push(next.as_str());
                                }
                                idx += 2;
                                continue;
                            }
                            if let Some(v) = a
                                .strip_prefix("--package=")
                                .or_else(|| a.strip_prefix("--from="))
                                .or_else(|| a.strip_prefix("--with="))
                            {
                                pkg_specs.push(v);
                                idx += 1;
                                continue;
                            }
                            if a.starts_with('-') {
                                idx += 1;
                                continue;
                            }
                            if pkg_specs.is_empty() {
                                pkg_specs.push(a);
                            }
                            break;
                        }
                        let is_pinned = !pkg_specs.is_empty()
                            && pkg_specs
                                .iter()
                                .all(|spec| is_pinned_runner_package_spec(cmd_base, spec));
                        if !is_pinned {
                            findings.push(RepoTrustFinding {
                                id: "TRUST-MCP-02".into(),
                                severity: Severity::Medium,
                                category: "项目 MCP".into(),
                                file: ".mcp.json".into(),
                                title: format!("项目 MCP「{name}」使用未锁定版本的 {cmd_base} 包"),
                                detail: format!(
                                    "命令 `{}` 每次启动可能拉取最新上游包。",
                                    redact_secrets_in_text(full.trim())
                                ),
                                remediation: "锁定明确版本号并通过 Cage MCP 探测锁定 SHA-256 指纹。"
                                    .into(),
                                auto_fixable: false,
                            });
                        }
                    }
                }
            }
        }
    }
}
