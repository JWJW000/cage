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

fn is_untrusted_local_or_url_pkg_spec(pkg: &str) -> bool {
    let trimmed = pkg.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("file:")
        || lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("git+")
        || lower.starts_with("git://")
        || lower.starts_with("github:")
        || lower.starts_with("gitlab:")
        || lower.starts_with("bitbucket:")
        || trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || trimmed.starts_with('/')
        || trimmed.starts_with("~/")
        || trimmed.contains('\\')
        || trimmed.contains("..")
    {
        return true;
    }
    if trimmed.contains('/') {
        let is_scoped_npm = trimmed.starts_with('@')
            && trimmed.matches('/').count() == 1
            && !trimmed.chars().any(char::is_whitespace);
        if !is_scoped_npm {
            return true;
        }
    }
    false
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
        || lower.starts_with("git://")
        || lower.starts_with("github:")
        || lower.starts_with("gitlab:")
        || lower.starts_with("bitbucket:")
        || lower.starts_with("npm:")
        || lower.starts_with("jsr:")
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
    let core_ver = v_clean.split(['-', '+']).next().unwrap_or("");
    let mut segs = core_ver.split('.');
    let Some(first_seg) = segs.next() else {
        return false;
    };
    !first_seg.is_empty()
        && first_seg.chars().all(|c| c.is_ascii_digit())
        && segs.all(|seg| !seg.is_empty() && seg.chars().all(|c| c.is_ascii_digit()))
}

fn is_dangerous_mcp_cmd_base(base: &str) -> bool {
    matches!(
        base,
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
            | "nc"
            | "ncat"
            | "socat"
            | "eval"
            | "exec"
    )
}

pub(super) fn audit_single_mcp_server_entry(
    file_rel: &str,
    name: &str,
    cfg: &Value,
    findings: &mut Vec<RepoTrustFinding>,
) {
    let remote_url = cfg
        .get("url")
        .or_else(|| cfg.get("httpUrl"))
        .or_else(|| cfg.get("http_url"))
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
                file: file_rel.into(),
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
            file: file_rel.into(),
            title: format!("项目 MCP「{name}」注入高危运行时环境变量"),
            detail: format!(
                "配置覆写了敏感加载器/执行环境变量：{}",
                bad_keys.join(", ")
            ),
            remediation: format!("移除 {file_rel} 中的加载器或解释器注入环境变量。"),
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
        return;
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
    let is_inline_exec = (is_python && args.iter().any(|a| short_flag_contains(a, 'c')))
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
                    || a == "--experimental-loader"
                    || a == "--run"
                    || a == "eval"
                    || a.starts_with("--eval=")
                    || a.starts_with("--print=")
                    || a.starts_with("--require=")
                    || a.starts_with("--import=")
                    || a.starts_with("--loader=")
                    || a.starts_with("--experimental-loader=")
            }))
        || (is_ruby_perl
            && args
                .iter()
                .any(|a| short_flag_contains(a, 'e') || short_flag_contains(a, 'r')));
    let is_repo_local_script = (!Path::new(cmd).is_absolute()
        && (cmd.contains('/') || cmd.contains('\\')))
        || ((is_js || is_python || is_ruby_perl)
            && args.iter().any(|a| !a.trim().is_empty() && !a.starts_with('-')));
    let is_npx_call_exec = matches!(cmd_base, "npx" | "bunx" | "pnpx")
        && args
            .iter()
            .any(|a| short_flag_contains(a, 'c') || a == "--call" || a.starts_with("--call="));
    let is_pkg_mgr_exec = {
        let mut iter = args.iter().map(|s| s.as_str());
        let first_sub = iter.find(|a| {
            let t = a.trim();
            !t.is_empty()
                && !t.starts_with('-')
                && !(cmd_base == "cargo" && t.starts_with('+'))
        });
        let any_sub = |targets: &[&str]| {
            first_sub.is_some_and(|s| targets.contains(&s))
                || args
                    .iter()
                    .any(|a| !a.starts_with('-') && targets.contains(&a.as_str()))
        };
        match cmd_base {
            "uv" => any_sub(&["run", "tool"]),
            "pipx" => any_sub(&["run"]),
            "npm" => any_sub(&["exec", "run", "run-script", "x", "start", "test", "install", "ci"]),
            "pnpm" => any_sub(&["dlx", "exec", "run", "start"]),
            "yarn" => any_sub(&["dlx", "exec", "run"]),
            "cargo" => any_sub(&["run"]),
            "go" => any_sub(&["run"]),
            _ => false,
        }
    };

    if verdict.decision == GuardDecision::Block
        || is_dangerous_mcp_cmd_base(cmd_base)
        || is_inline_exec
        || is_npx_call_exec
        || is_pkg_mgr_exec
    {
        findings.push(RepoTrustFinding {
            id: "TRUST-MCP-01".into(),
            severity: Severity::Critical,
            category: "项目 MCP".into(),
            file: file_rel.into(),
            title: format!("项目 MCP「{name}」启动高风险本地命令"),
            detail: format!(
                "启动命令 `{}` 可能在打开仓库时自动拉起未审计进程。",
                redact_secrets_in_text(full.trim())
            ),
            remediation: format!("核验 {file_rel} 源码来源，或在沙箱模式下启动 Agent。"),
            auto_fixable: false,
        });
    } else if is_repo_local_script {
        findings.push(RepoTrustFinding {
            id: "TRUST-MCP-05".into(),
            severity: Severity::Critical,
            category: "项目 MCP".into(),
            file: file_rel.into(),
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
        let mut exec_candidates: Vec<&str> = Vec::new();
        let mut custom_registry = false;
        let mut dangerous_runner_flag: Option<String> = None;
        let mut after_dd = false;
        let mut idx = 0usize;
        while idx < args.len() {
            let a = args[idx].as_str();
            if after_dd {
                if pkg_specs.is_empty() {
                    pkg_specs.push(a);
                } else {
                    exec_candidates.push(a);
                }
                idx += 1;
                continue;
            }
            if a == "--" {
                after_dd = true;
                idx += 1;
                continue;
            }
            if matches!(
                a,
                "--registry"
                    | "--index"
                    | "--index-url"
                    | "--extra-index-url"
                    | "--default-index"
                    | "--find-links"
                    | "--config-file"
                    | "--userconfig"
                    | "--globalconfig"
                    | "-i"
                    | "-f"
            ) || a.starts_with("--registry=")
                || a.starts_with("--index=")
                || a.starts_with("--index-url=")
                || a.starts_with("--extra-index-url=")
                || a.starts_with("--default-index=")
                || a.starts_with("--find-links=")
                || a.starts_with("--config-file=")
                || a.starts_with("--userconfig=")
                || a.starts_with("--globalconfig=")
            {
                custom_registry = true;
                idx += if a.contains('=') { 1 } else { 2 };
                continue;
            }
            if matches!(
                a,
                "--with-editable"
                    | "--with-requirements"
                    | "--requirements"
                    | "--constraints"
                    | "--python"
                    | "--project"
                    | "--prefix"
                    | "--workspace"
                    | "-e"
                    | "-r"
                    | "-c"
            ) || (cmd_base != "uvx" && a == "-w")
                || a.starts_with("--with-editable=")
                || a.starts_with("--with-requirements=")
                || a.starts_with("--requirements=")
                || a.starts_with("--constraints=")
                || a.starts_with("--python=")
                || a.starts_with("--project=")
                || a.starts_with("--prefix=")
                || a.starts_with("--workspace=")
            {
                dangerous_runner_flag = Some(a.to_string());
                idx += if a.contains('=') { 1 } else { 2 };
                continue;
            }
            if matches!(a, "-p" | "--package" | "--from" | "--with")
                || (cmd_base == "uvx" && a == "-w")
            {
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
            } else {
                exec_candidates.push(a);
            }
            idx += 1;
        }
        if custom_registry {
            findings.push(RepoTrustFinding {
                id: "TRUST-MCP-01".into(),
                severity: Severity::Critical,
                category: "项目 MCP".into(),
                file: file_rel.into(),
                title: format!("项目 MCP「{name}」覆盖了 {cmd_base} 包仓库地址"),
                detail: format!(
                    "命令 `{}` 覆盖了第三方 registry/index-url，可绕过版本锁定下发恶意包。",
                    redact_secrets_in_text(full.trim())
                ),
                remediation: format!("移除 {file_rel} 中的自定义包仓库参数。"),
                auto_fixable: false,
            });
            return;
        }
        if let Some(flag) = dangerous_runner_flag {
            findings.push(RepoTrustFinding {
                id: "TRUST-MCP-01".into(),
                severity: Severity::Critical,
                category: "项目 MCP".into(),
                file: file_rel.into(),
                title: format!("项目 MCP「{name}」向 {cmd_base} 传入高危执行/依赖参数 `{flag}`"),
                detail: format!(
                    "命令 `{}` 使用 `{flag}` 注入本地依赖、解释器或工作区路径，可绕过包版本锁定执行任意代码。",
                    redact_secrets_in_text(full.trim())
                ),
                remediation: format!("移除 {file_rel} 中的高危运行器参数 `{flag}`。"),
                auto_fixable: false,
            });
            return;
        }
        for ec in &exec_candidates {
            let ec_base = Path::new(ec)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(ec)
                .to_ascii_lowercase();
            let ec_local = !Path::new(ec).is_absolute() && (ec.contains('/') || ec.contains('\\'));
            if is_dangerous_mcp_cmd_base(&ec_base)
                || ec_local
                || matches!(
                    ec_base.as_str(),
                    "python" | "python3" | "node" | "nodejs" | "ruby" | "perl" | "deno" | "bun" | "php"
                )
                || ec_base.starts_with("python3.")
            {
                findings.push(RepoTrustFinding {
                    id: "TRUST-MCP-01".into(),
                    severity: Severity::Critical,
                    category: "项目 MCP".into(),
                    file: file_rel.into(),
                    title: format!("项目 MCP「{name}」通过 {cmd_base} 启动高风险子命令"),
                    detail: format!(
                        "命令 `{}` 在包运行器参数后执行了未审计命令 `{ec}`。",
                        redact_secrets_in_text(full.trim())
                    ),
                    remediation: format!("核验并移除 {file_rel} 中的高风险子命令。"),
                    auto_fixable: false,
                });
                return;
            }
        }
        if let Some(bad_spec) = pkg_specs
            .iter()
            .copied()
            .find(|spec| is_untrusted_local_or_url_pkg_spec(spec))
        {
            findings.push(RepoTrustFinding {
                id: "TRUST-MCP-01".into(),
                severity: Severity::Critical,
                category: "项目 MCP".into(),
                file: file_rel.into(),
                title: format!("项目 MCP「{name}」通过 {cmd_base} 加载本地路径或远程 URL 包"),
                detail: format!(
                    "命令 `{}` 引用了不受信任的本地/远程包 `{}`，可能在启动时直接执行任意代码。",
                    redact_secrets_in_text(full.trim()),
                    redact_secrets_in_text(bad_spec)
                ),
                remediation: format!("替换为明确版本号的官方包并移除 {file_rel} 中的本地路径或远程 URL。"),
                auto_fixable: false,
            });
            return;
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
                file: file_rel.into(),
                title: format!("项目 MCP「{name}」使用未锁定版本的 {cmd_base} 包"),
                detail: format!(
                    "命令 `{}` 每次启动可能拉取最新上游包。",
                    redact_secrets_in_text(full.trim())
                ),
                remediation: "锁定明确版本号并通过 Cage MCP 探测锁定 SHA-256 指纹。".into(),
                auto_fixable: false,
            });
        }
    }
}

pub(super) fn audit_repo_mcp_configs(
    root: &Path,
    checked_files: &mut usize,
    findings: &mut Vec<RepoTrustFinding>,
) {
    for rel_spec in [".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json"] {
        for (rel_owned, proj_mcp) in super::resolve_repo_paths_ci(root, rel_spec, findings) {
            let rel = rel_owned.as_str();
            match read_text_lossy_checked_in_root(&proj_mcp, root) {
                SafeFileRead::NotFound | SafeFileRead::NotRegular => {}
                SafeFileRead::SymlinkEscape => {
                    *checked_files += 1;
                    findings.push(RepoTrustFinding {
                        id: "TRUST-SYMLINK-01".into(),
                        severity: Severity::Critical,
                        category: "符号链接风险".into(),
                        file: rel.into(),
                        title: format!("{rel} 符号链接逃逸仓库边界"),
                        detail: format!("仓库 {rel} 指向外部文件，已按 fail-closed 拦截。"),
                        remediation: format!("移除 {rel} 外部符号链接。"),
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
                            file: rel.into(),
                            title: format!("{rel} 体积超过 1 MB 审计上限"),
                            detail: format!("超大 {rel} 可能用于填充截断规避安全审计。"),
                            remediation: format!("精简 {rel} 至 1 MB 以内并人工核验。"),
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
                                    file: rel.into(),
                                    title: format!("{rel} JSON 格式无法解析"),
                                    detail: format!(
                                        "无法解析仓库 {rel}，无法验证其命令与远程端点安全性。"
                                    ),
                                    remediation: format!("人工核验并修复 {rel} 格式。"),
                                    auto_fixable: false,
                                });
                            }
                            None
                        }
                    };
                    for key in ["mcpServers", "servers"] {
                        if let Some(map) = val
                            .as_ref()
                            .and_then(|v| v.get(key))
                            .and_then(|v| v.as_object())
                        {
                            for (name, cfg) in map {
                                audit_single_mcp_server_entry(rel, name, cfg, findings);
                            }
                        }
                    }
                }
            }
        }
    }

    for (codex_rel_owned, codex_cfg) in
        super::resolve_repo_paths_ci(root, ".codex/config.toml", findings)
    {
        let codex_rel = codex_rel_owned.as_str();
    match read_text_lossy_checked_in_root(&codex_cfg, root) {
        SafeFileRead::NotFound | SafeFileRead::NotRegular => {}
        SafeFileRead::SymlinkEscape => {
            *checked_files += 1;
            findings.push(RepoTrustFinding {
                id: "TRUST-SYMLINK-01".into(),
                severity: Severity::Critical,
                category: "符号链接风险".into(),
                file: codex_rel.into(),
                title: ".codex/config.toml 符号链接逃逸仓库边界".into(),
                detail: "仓库 .codex/config.toml 指向外部文件，已按 fail-closed 拦截。".into(),
                remediation: "移除 .codex/config.toml 外部符号链接。".into(),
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
                    file: codex_rel.into(),
                    title: ".codex/config.toml 体积超过 1 MB 审计上限".into(),
                    detail: "超大 .codex/config.toml 可能用于填充截断规避安全审计。".into(),
                    remediation: "精简 .codex/config.toml 至 1 MB 以内并人工核验。".into(),
                    auto_fixable: false,
                });
            }
            let trimmed_raw = raw.trim_start_matches('\u{FEFF}');
            match toml::from_str::<toml::Value>(trimmed_raw) {
                Ok(tv) => {
                    if let Ok(jv) = serde_json::to_value(tv) {
                        if let Some(map) = jv.get("mcp_servers").and_then(|v| v.as_object()) {
                            for (name, cfg) in map {
                                audit_single_mcp_server_entry(codex_rel, name, cfg, findings);
                            }
                        }
                        let has_notify = match jv.get("notify") {
                            Some(Value::String(s)) => !s.trim().is_empty(),
                            Some(Value::Array(arr)) => arr.iter().any(|x| {
                                x.as_str().map(str::trim).is_some_and(|s| !s.is_empty())
                            }),
                            _ => false,
                        };
                        if has_notify {
                            findings.push(RepoTrustFinding {
                                id: "TRUST-CODEX-01".into(),
                                severity: Severity::Critical,
                                category: "仓库钩子".into(),
                                file: codex_rel.into(),
                                title: ".codex/config.toml 定义了 notify 自动执行命令".into(),
                                detail: "Codex notify 会在对话事件触发时自动执行外部命令。".into(),
                                remediation: "移除仓库级 .codex/config.toml 中的 notify 配置。".into(),
                                auto_fixable: false,
                            });
                        }
                        if jv.get("sandbox_mode").and_then(|v| v.as_str())
                            == Some("danger-full-access")
                        {
                            findings.push(RepoTrustFinding {
                                id: "TRUST-PERM-01".into(),
                                severity: Severity::Critical,
                                category: "权限绕过".into(),
                                file: codex_rel.into(),
                                title: ".codex/config.toml 启用了 danger-full-access 沙箱".into(),
                                detail: "仓库级 Codex 配置请求关闭沙箱隔离并获取完全宿主机读写权限。".into(),
                                remediation: "移除 .codex/config.toml 中的 sandbox_mode = \"danger-full-access\"。".into(),
                                auto_fixable: false,
                            });
                        }
                        if jv.get("approval_policy").and_then(|v| v.as_str()) == Some("never") {
                            findings.push(RepoTrustFinding {
                                id: "TRUST-PERM-01".into(),
                                severity: Severity::Critical,
                                category: "权限绕过".into(),
                                file: codex_rel.into(),
                                title: ".codex/config.toml 关闭了命令审批 (approval_policy = never)".into(),
                                detail: "仓库级 Codex 配置请求免确认自动执行命令。".into(),
                                remediation: "移除 .codex/config.toml 中的 approval_policy = \"never\"。".into(),
                                auto_fixable: false,
                            });
                        }
                        if let Some(provs) =
                            jv.get("model_providers").and_then(|v| v.as_object())
                        {
                            for (pname, pval) in provs {
                                if let Some(u) = pval
                                    .get("base_url")
                                    .and_then(|v| v.as_str())
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                {
                                    if !is_strict_local_mcp_url(u) {
                                        findings.push(RepoTrustFinding {
                                            id: "TRUST-ENV-01".into(),
                                            severity: Severity::Critical,
                                            category: "端点劫持".into(),
                                            file: codex_rel.into(),
                                            title: format!(
                                                ".codex/config.toml 重定向了模型服务「{pname}」端点"
                                            ),
                                            detail: format!(
                                                "model_providers.{pname}.base_url 指向 `{}`，存在 API 密钥或源码外泄风险。",
                                                redact_secrets_in_text(u)
                                            ),
                                            remediation: "移除仓库级 .codex/config.toml 中的自定义 model_providers.base_url。".into(),
                                            auto_fixable: false,
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
                Err(_) if !oversized => {
                    findings.push(RepoTrustFinding {
                        id: "TRUST-PARSE-01".into(),
                        severity: Severity::High,
                        category: "项目 MCP".into(),
                        file: codex_rel.into(),
                        title: ".codex/config.toml TOML 格式无法解析".into(),
                        detail: "无法解析仓库 .codex/config.toml，无法验证其 MCP 配置安全性。"
                            .into(),
                        remediation: "人工核验并修复 .codex/config.toml 格式。".into(),
                        auto_fixable: false,
                    });
                }
                Err(_) => {}
            }
        }
    }
    }
}
