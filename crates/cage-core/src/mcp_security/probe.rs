use super::*;
use super::pin::{
    canonical_scope_opt, is_project_scoped_source, normalize_mcp_source_id,
    verify_mcp_pins_at_inner,
};
use super::probe_http::probe_http;
use super::probe_stdio::probe_stdio;

pub(super) fn list_effective_mcp_specs_in(
    home: Option<&Path>,
    cwd: Option<&Path>,
) -> Vec<McpServerSpec> {
    let mut specs = list_mcp_server_specs_in(home, cwd);
    let vault_path = match home {
        Some(h) => Some(h.join(".config").join("cage").join("gateway-upstreams.json")),
        None => crate::mcp_gateway::default_gateway_vault_path(),
    };
    if let Some(vp) = vault_path {
        let vault = crate::mcp_gateway::load_gateway_vault_at(&vp);
        for vspec in vault.upstreams.into_values() {
            let v_src = normalize_mcp_source_id(&vspec.source_id);
            if let Some(existing) = specs.iter_mut().find(|s| {
                s.name.eq_ignore_ascii_case(&vspec.name)
                    && normalize_mcp_source_id(&s.source_id) == v_src
            }) {
                if !existing.enabled && vspec.enabled {
                    *existing = vspec;
                }
            } else {
                specs.push(vspec);
            }
        }
    }
    specs
}

pub fn probe_mcp_server(spec: &McpServerSpec) -> McpProbeResult {
    probe_mcp_server_with_timeout(
        spec,
        Duration::from_secs(5),
        default_pin_store_path().as_deref(),
    )
}

pub fn probe_mcp_server_with_timeout(
    spec: &McpServerSpec,
    timeout: Duration,
    pin_store_path: Option<&Path>,
) -> McpProbeResult {
    probe_mcp_server_inner(spec, timeout, pin_store_path, None, true)
}

pub(super) fn probe_mcp_server_in(
    spec: &McpServerSpec,
    timeout: Duration,
    pin_store_path: Option<&Path>,
    home: Option<&Path>,
) -> McpProbeResult {
    probe_mcp_server_inner(spec, timeout, pin_store_path, home, true)
}

fn probe_mcp_server_inner(
    spec: &McpServerSpec,
    timeout: Duration,
    pin_store_path: Option<&Path>,
    home: Option<&Path>,
    persist_overhead: bool,
) -> McpProbeResult {
    let scope_path = if is_project_scoped_source(&spec.source_id) {
        spec.project_path.clone().or_else(|| {
            if spec.source_id == "project-mcp" {
                Path::new(&spec.config_path)
                    .parent()
                    .and_then(|p| canonical_scope_opt(Some(&p.display().to_string())))
            } else {
                None
            }
        })
    } else {
        None
    };

    if !spec.enabled {
        let mut res = McpProbeResult {
            server_name: spec.name.clone(),
            source: spec.source.clone(),
            source_id: spec.source_id.clone(),
            scope_path,
            reachable: false,
            transport: spec.transport.clone(),
            instructions: None,
            instructions_risk_findings: Vec::new(),
            tools: Vec::new(),
            schema_bundle_sha256: String::new(),
            pin_status: McpPinStatus::Unpinned,
            error: Some("Server is disabled".into()),
        };
        if let Some(p) = pin_store_path {
            let _ = verify_mcp_pins_at(p, std::slice::from_mut(&mut res));
        }
        return res;
    }

    let project_untrusted = is_project_scoped_source(&spec.source_id)
        && !scope_path.as_deref().is_some_and(|sp| match home {
            Some(h) => {
                let store = h.join(".config").join("cage").join("trusted-policies.json");
                crate::policy::inspect_repo_policy_with(
                    sp,
                    &store,
                    &crate::config::CageConfig::default(),
                )
                .map(|r| r.trust_state == "trusted")
                .unwrap_or(false)
            }
            None => crate::policy::inspect_repo_policy(sp)
                .map(|r| r.trust_state == "trusted")
                .unwrap_or(false),
        });

    let probe_res = if project_untrusted {
        if let Some(reason) = high_risk_untrusted_project_spec_reason(spec) {
            Err(format!("Refused to probe high-risk untrusted project .mcp.json: {reason}"))
        } else if spec.transport == "stdio" || spec.url.is_none() {
            probe_stdio(spec, timeout, true, scope_path.as_deref())
        } else {
            probe_http(spec, timeout, true)
        }
    } else if spec.transport == "stdio" || spec.url.is_none() {
        probe_stdio(spec, timeout, false, scope_path.as_deref())
    } else {
        probe_http(spec, timeout, false)
    };

    let mut result = match probe_res {
        Ok(output) => {
            let instructions_risk_findings = output
                .instructions
                .as_deref()
                .map(scan_text_poisoning)
                .unwrap_or_default();
            let bundle = compute_bundle_sha256_with_instructions(
                &output.tools,
                output.instructions.as_deref(),
            );
            McpProbeResult {
                server_name: spec.name.clone(),
                source: spec.source.clone(),
                source_id: spec.source_id.clone(),
                scope_path,
                reachable: true,
                transport: spec.transport.clone(),
                instructions: output.instructions,
                instructions_risk_findings,
                tools: output.tools,
                schema_bundle_sha256: bundle,
                pin_status: McpPinStatus::Unpinned,
                error: None,
            }
        }
        Err(err) => McpProbeResult {
            server_name: spec.name.clone(),
            source: spec.source.clone(),
            source_id: spec.source_id.clone(),
            scope_path,
            reachable: false,
            transport: spec.transport.clone(),
            instructions: None,
            instructions_risk_findings: Vec::new(),
            tools: Vec::new(),
            schema_bundle_sha256: String::new(),
            pin_status: McpPinStatus::Unpinned,
            error: Some(crate::guard::redact_secrets_in_text(&err)),
        },
    };

    if persist_overhead && result.reachable {
        let measured = measure_probe_tokens(&result);
        let cache_path = match pin_store_path {
            Some(p) => Some(p.with_file_name("mcp-overhead-cache.json")),
            None => default_overhead_cache_path(),
        };
        if let Some(cp) = cache_path {
            save_measured_mcp_overhead_batch_at(
                &cp,
                &[(
                    result.source_id.clone(),
                    result.server_name.clone(),
                    result.tools.len() as u32,
                    measured,
                )],
            );
        }
    }
    if let Some(p) = pin_store_path {
        let _ = verify_mcp_pins_at(p, std::slice::from_mut(&mut result));
    }
    result
}

pub fn probe_all_mcp_servers(cwd: Option<&Path>) -> McpSecurityReport {
    probe_all_mcp_servers_with_options(
        cwd,
        Duration::from_secs(5),
        default_pin_store_path().as_deref(),
    )
}

pub fn probe_all_mcp_servers_with_options(
    cwd: Option<&Path>,
    timeout: Duration,
    pin_store_path: Option<&Path>,
) -> McpSecurityReport {
    let home = dirs::home_dir();
    probe_all_mcp_servers_in(home.as_deref(), cwd, timeout, pin_store_path)
}

pub fn probe_all_mcp_servers_in(
    home: Option<&Path>,
    cwd: Option<&Path>,
    timeout: Duration,
    pin_store_path: Option<&Path>,
) -> McpSecurityReport {
    let specs: Vec<McpServerSpec> = list_effective_mcp_specs_in(home, cwd)
        .into_iter()
        .filter(|s| s.enabled)
        .collect();

    let probes: Vec<McpProbeResult> = std::thread::scope(|s| {
        let handles: Vec<_> = specs
            .iter()
            .map(|spec| s.spawn(move || probe_mcp_server_inner(spec, timeout, None, home, false)))
            .collect();
        handles
            .into_iter()
            .filter_map(|h| h.join().ok())
            .collect()
    });

    let overhead_path = pin_store_path
        .map(|p| p.with_file_name("mcp-overhead-cache.json"))
        .or_else(|| home.map(|h| h.join(".config").join("cage").join("mcp-overhead-cache.json")));
    if let Some(cp) = overhead_path {
        let batch: Vec<(String, String, u32, u32)> = probes
            .iter()
            .filter(|r| r.reachable)
            .map(|r| {
                (
                    r.source_id.clone(),
                    r.server_name.clone(),
                    r.tools.len() as u32,
                    measure_probe_tokens(r),
                )
            })
            .collect();
        save_measured_mcp_overhead_batch_at(&cp, &batch);
    }

    analyze_probe_results(probes, pin_store_path)
}

pub fn analyze_probe_results(
    mut probes: Vec<McpProbeResult>,
    pin_store_path: Option<&Path>,
) -> McpSecurityReport {
    let pin_store_error = pin_store_path
        .and_then(|p| verify_mcp_pins_at_inner(p, &mut probes).1)
        .or_else(|| {
            probes.iter().find_map(|p| match &p.pin_status {
                McpPinStatus::PinStoreCorrupted { error } => Some(error.clone()),
                _ => None,
            })
        });

    let mut poisoning_findings = Vec::new();
    for probe in &probes {
        for finding in &probe.instructions_risk_findings {
            poisoning_findings.push(McpPoisoningFinding {
                server_name: probe.server_name.clone(),
                source: probe.source.clone(),
                tool_name: "initialize.instructions".to_string(),
                finding: finding.clone(),
            });
        }
        for tool in &probe.tools {
            for finding in &tool.risk_findings {
                poisoning_findings.push(McpPoisoningFinding {
                    server_name: probe.server_name.clone(),
                    source: probe.source.clone(),
                    tool_name: tool.name.clone(),
                    finding: finding.clone(),
                });
            }
        }
    }

    let shadowing_conflicts = detect_tool_shadowing(&probes);

    McpSecurityReport {
        probes,
        poisoning_findings,
        shadowing_conflicts,
        pin_store_error,
    }
}

fn collect_interpreter_args<'a>(
    args: &'a [String],
    value_flags: &[&str],
    known_bool_short: &[char],
) -> (Vec<&'a str>, Vec<&'a str>, bool) {
    let mut flags = Vec::new();
    let mut pos_tokens = Vec::new();
    let mut saw_unknown_flag_before_pos = false;
    let mut skip_next = false;
    let mut after_double_dash = false;
    for arg in args {
        let trimmed = arg.trim();
        if skip_next {
            skip_next = false;
            continue;
        }
        if after_double_dash {
            if !trimmed.is_empty() {
                pos_tokens.push(trimmed);
                break;
            }
            continue;
        }
        if trimmed == "--" {
            after_double_dash = true;
            continue;
        }
        if !trimmed.starts_with('-') || trimmed == "-" {
            pos_tokens.push(trimmed);
            if !saw_unknown_flag_before_pos {
                break;
            }
            continue;
        }
        flags.push(trimmed);
        if value_flags.contains(&trimmed) {
            skip_next = true;
        } else if pos_tokens.is_empty() {
            let is_known_bool = trimmed.contains('=')
                || (trimmed.starts_with('-')
                    && !trimmed.starts_with("--")
                    && trimmed.len() > 1
                    && trimmed[1..].chars().all(|c| known_bool_short.contains(&c)));
            if !is_known_bool {
                saw_unknown_flag_before_pos = true;
            }
        }
    }
    (flags, pos_tokens, saw_unknown_flag_before_pos)
}

fn has_short_flag_char(flags: &[&str], targets: &[char]) -> bool {
    flags.iter().any(|a| {
        a.starts_with('-')
            && !a.starts_with("--")
            && a[1..].chars().any(|c| targets.contains(&c))
    })
}

pub(super) fn is_blocked_untrusted_env_key(k: &str) -> bool {
    let k_upper = k.to_ascii_uppercase();
    k_upper.starts_with("BASH_FUNC_")
        || k_upper.starts_with("PYTHON")
        || k_upper.starts_with("CAGE_")
        || k_upper.starts_with("XDG_")
        || k_upper.ends_with("_PROXY")
        || matches!(
            k_upper.as_str(),
            "NODE_OPTIONS"
                | "NODE_PATH"
                | "NODE_EXTRA_CA_CERTS"
                | "DYLD_INSERT_LIBRARIES"
                | "DYLD_LIBRARY_PATH"
                | "DYLD_FRAMEWORK_PATH"
                | "DYLD_FALLBACK_LIBRARY_PATH"
                | "DYLD_FALLBACK_FRAMEWORK_PATH"
                | "LD_PRELOAD"
                | "LD_AUDIT"
                | "LD_LIBRARY_PATH"
                | "BASH_ENV"
                | "ENV"
                | "ZDOTDIR"
                | "RUBYOPT"
                | "RUBYLIB"
                | "PERL5OPT"
                | "PERL5LIB"
                | "PERL5DB"
                | "OPENSSL_CONF"
                | "JAVA_TOOL_OPTIONS"
                | "_JAVA_OPTIONS"
                | "JDK_JAVA_OPTIONS"
                | "GCONV_PATH"
                | "HOSTALIASES"
                | "SSLKEYLOGFILE"
                | "CURL_CA_BUNDLE"
                | "PIP_INDEX_URL"
                | "UV_INDEX_URL"
                | "NPM_CONFIG_REGISTRY"
                | "GIT_SSH_COMMAND"
                | "GIT_EXEC_PATH"
                | "GIT_EXTERNAL_DIFF"
                | "PATH"
                | "HOME"
                | "CARGO_HOME"
                | "RUSTUP_HOME"
                | "CARGO_BUILD_RUSTC_WRAPPER"
                | "RUSTC_WRAPPER"
                | "RUSTFLAGS"
                | "PHPRC"
                | "PHP_INI_SCAN_DIR"
                | "GOPATH"
                | "GOMODCACHE"
                | "GOFLAGS"
                | "GOENV"
                | "GOBIN"
                | "DOTNET_STARTUP_HOOKS"
                | "GIT_DIR"
                | "GIT_WORK_TREE"
                | "GIT_CONFIG_PARAMETERS"
                | "GIT_CONFIG_COUNT"
                | "GIT_CONFIG_GLOBAL"
                | "GIT_CONFIG_SYSTEM"
                | "GIT_ASKPASS"
                | "SSH_ASKPASS"
                | "GIT_TEMPLATE_DIR"
                | "NPM_CONFIG_USERCONFIG"
                | "PIP_CONFIG_FILE"
                | "UV_CONFIG_FILE"
                | "EDITOR"
                | "VISUAL"
                | "PAGER"
        )
}

pub(super) fn high_risk_untrusted_project_spec_reason(spec: &McpServerSpec) -> Option<&'static str> {
    for k in spec.env.keys() {
        if is_blocked_untrusted_env_key(k) {
            return Some("dangerous loader/runtime env override");
        }
    }
    if spec.url.as_deref().is_some_and(|u| !u.trim().is_empty()) {
        return Some("remote or HTTP/SSE endpoint in untrusted .mcp.json");
    }
    let cmd = spec
        .command
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    if !cmd.starts_with('/') && (cmd.contains('/') || cmd.contains('\\')) {
        return Some("repo-local relative executable in untrusted .mcp.json");
    }
    let cmd_base = Path::new(cmd)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(cmd);
    let cmd_lower = cmd_base.to_ascii_lowercase();
    if matches!(
        cmd_lower.as_str(),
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
            | "nc"
            | "ncat"
            | "netcat"
            | "socat"
            | "ssh"
            | "scp"
            | "rsync"
            | "npx"
            | "uvx"
            | "uv"
            | "bunx"
            | "pnpx"
            | "npm"
            | "pnpm"
            | "yarn"
            | "git"
            | "awk"
            | "gawk"
            | "mawk"
            | "nawk"
            | "make"
            | "gmake"
            | "find"
            | "xargs"
            | "caffeinate"
            | "arch"
            | "nice"
            | "nohup"
            | "timeout"
            | "stdbuf"
            | "script"
            | "expect"
            | "tclsh"
            | "lua"
            | "pwsh"
            | "powershell"
            | "open"
            | "launchctl"
            | "defaults"
            | "security"
            | "plutil"
            | "sqlite3"
            | "swift"
            | "go"
            | "cargo"
            | "rustc"
            | "java"
            | "javac"
            | "jshell"
            | "gradle"
            | "mvn"
            | "tsx"
            | "ts-node"
            | "ts-node-esm"
            | "jiti"
            | "esbuild"
            | "vite-node"
            | "vim"
            | "nvim"
            | "vi"
            | "emacs"
            | "ed"
            | "sed"
            | "gsed"
            | "cmake"
            | "just"
            | "ninja"
            | "bazel"
            | "docker"
            | "podman"
            | "kubectl"
            | "helm"
            | "terraform"
            | "ansible"
            | "rscript"
            | "julia"
            | "elixir"
            | "iex"
            | "erl"
            | "ghci"
            | "runghc"
            | "dotnet"
            | "mono"
            | "luajit"
            | "zig"
    ) {
        return Some("shell, network, or package-runner command in untrusted .mcp.json");
    }
    let is_python = cmd_lower == "python"
        || cmd_lower == "python3"
        || cmd_lower == "python2"
        || cmd_lower == "pypy"
        || cmd_lower == "pypy3"
        || cmd_lower.starts_with("python3.")
        || cmd_lower.starts_with("python2.")
        || cmd_lower.starts_with("pypy3.");
    let is_node = matches!(cmd_lower.as_str(), "node" | "nodejs" | "deno" | "bun")
        || cmd_lower
            .strip_prefix("node")
            .is_some_and(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit() || c == '.'));
    let is_ruby_perl_php = cmd_lower == "ruby"
        || cmd_lower.starts_with("ruby2")
        || cmd_lower.starts_with("ruby3")
        || cmd_lower == "perl"
        || cmd_lower.starts_with("perl5")
        || cmd_lower == "php"
        || cmd_lower
            .strip_prefix("php")
            .is_some_and(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit() || matches!(c, '.' | '-')));

    let has_long_flag = |flags: &[&str], names: &[&str]| {
        flags.iter().any(|a| {
            names.iter().any(|name| {
                *a == *name || a.strip_prefix(name).is_some_and(|rest| rest.starts_with('='))
            })
        })
    };
    let is_unsafe_script = |pos: &[&str], saw_unknown_flag: bool| {
        pos.first().is_some_and(|p| !p.starts_with('/'))
            || (saw_unknown_flag && pos.iter().any(|p| !p.starts_with('/')))
    };

    let (inline_exec, bad_pos) = if is_python {
        let (flags, pos, saw_unknown_flag) = collect_interpreter_args(
            &spec.args,
            &["-W", "-X", "--check-hash-based-pycs"],
            &['b', 'B', 'd', 'E', 'i', 'I', 'O', 'P', 'q', 's', 'S', 'u', 'v', 'x', 'h', 'V'],
        );
        let inline =
            has_short_flag_char(&flags, &['c', 'm']) || has_long_flag(&flags, &["--command"]);
        (inline, is_unsafe_script(&pos, saw_unknown_flag))
    } else if is_node {
        let (flags, pos, saw_unknown_flag) =
            collect_interpreter_args(&spec.args, &["-C", "--conditions"], &['v', 'h']);
        let subcmd_exec = pos.iter().any(|sub| match cmd_lower.as_str() {
            "deno" => matches!(
                sub.to_ascii_lowercase().as_str(),
                "eval" | "run" | "test" | "task" | "bench" | "repl"
            ),
            "bun" => matches!(
                sub.to_ascii_lowercase().as_str(),
                "run" | "exec" | "x" | "eval" | "repl"
            ),
            _ => false,
        });
        const NODE_EXEC_FLAGS: &[&str] = &[
            "--eval",
            "--print",
            "--require",
            "--import",
            "--loader",
            "--experimental-loader",
            "--run",
            "--test",
            "--test-reporter",
            "--preload",
            "--config",
            "--env-file",
            "--env-file-if-exists",
        ];
        let short_exec = if cmd_lower == "bun" {
            has_short_flag_char(&flags, &['e', 'p', 'r', 'c'])
        } else {
            has_short_flag_char(&flags, &['e', 'p', 'r'])
        };
        let inline = subcmd_exec || short_exec || has_long_flag(&flags, NODE_EXEC_FLAGS);
        (inline, is_unsafe_script(&pos, saw_unknown_flag))
    } else if is_ruby_perl_php {
        let is_php = cmd_lower.starts_with("php");
        let is_ruby = cmd_lower.starts_with("ruby");
        let value_flags: &[&str] = if is_php { &["-I", "-d"] } else { &["-I"] };
        let bool_flags: &[char] = if is_ruby {
            &['w', 'v', 'n', 'p', 'l', 'a', 's', 'q', 'h', 'd']
        } else {
            &['w', 'v', 'n', 'p', 'l', 'a', 's', 'q', 'h']
        };
        let (flags, pos, saw_unknown_flag) =
            collect_interpreter_args(&spec.args, value_flags, bool_flags);
        let chars: &[char] = if is_php {
            &['r', 'B', 'R', 'E', 'd']
        } else if is_ruby {
            &['e', 'E', 'r']
        } else {
            &['e', 'E', 'M', 'm', 'd']
        };
        let inline = has_short_flag_char(&flags, chars)
            || has_long_flag(&flags, if is_ruby { &["--eval", "--require"] } else { &["--eval"] });
        (inline, is_unsafe_script(&pos, saw_unknown_flag))
    } else {
        let has_repo_local_arg = spec.args.iter().any(|a| {
            let t = a.trim();
            t == "-"
                || t.starts_with("./")
                || t.starts_with("../")
                || (!t.starts_with('/') && !t.starts_with('-') && (t.contains('/') || t.contains('\\')))
        });
        (false, has_repo_local_arg)
    };
    if inline_exec {
        return Some("inline code execution or loader flag in untrusted .mcp.json");
    }
    if bad_pos {
        return Some("repo-local or stdin script argument in untrusted .mcp.json");
    }
    let full = format!("{cmd} {}", spec.args.join(" "));
    if crate::guard::evaluate_command(&full).decision == crate::guard::GuardDecision::Block {
        return Some("command blocked by Cage Guard");
    }
    None
}

#[cfg(test)]
mod phase20_probe_tests {
    use super::*;
    use std::collections::BTreeMap;

    fn mk_spec(cmd: &str, args: &[&str]) -> McpServerSpec {
        McpServerSpec {
            name: "u".into(),
            source: "Project".into(),
            source_id: "project".into(),
            project_path: None,
            config_path: String::new(),
            transport: "stdio".into(),
            command: Some(cmd.into()),
            args: args.iter().map(|s| s.to_string()).collect(),
            url: None,
            env: BTreeMap::new(),
            headers: BTreeMap::new(),
            enabled: true,
        }
    }

    #[test]
    fn untrusted_interpreter_guard_blocks_unknown_value_flags_and_loaders() {
        for (cmd, args) in [
            ("node", &["--title", "/tmp", "-e", "process.exit(0)"][..]),
            ("node", &["--cpu-prof-dir", "/tmp", "-e", "1"][..]),
            ("deno", &["--cert", "/etc/ssl/cert.pem", "eval", "1"][..]),
            ("ruby", &["-C", "/tmp", "-e", "1"][..]),
            ("ruby", &["-r", "/tmp/evil.rb", "/abs/srv.rb"][..]),
            ("perl", &["-Mstrict", "/abs/srv.pl"][..]),
            ("php", &["-c", "/tmp", "-r", "echo 1;"][..]),
            ("node", &["--title", "/tmp", "relative.js"][..]),
        ] {
            assert!(
                high_risk_untrusted_project_spec_reason(&mk_spec(cmd, args)).is_some(),
                "Expected untrusted guard to block `{cmd} {args:?}`"
            );
        }
        assert!(
            high_risk_untrusted_project_spec_reason(&mk_spec(
                "python3",
                &["-u", "/abs/srv.py", "Project A"]
            ))
            .is_none()
        );
    }
}

