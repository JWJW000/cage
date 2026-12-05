use super::*;
use super::pin::{canonical_scope_opt, is_project_scoped_source, verify_mcp_pins_at_inner};
use super::probe_http::probe_http;
use super::probe_stdio::probe_stdio;

// ============================================================================
// Public Probing, Analysis, and Pinning APIs
// ============================================================================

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
    probe_mcp_server_inner(spec, timeout, pin_store_path, true)
}

fn probe_mcp_server_inner(
    spec: &McpServerSpec,
    timeout: Duration,
    pin_store_path: Option<&Path>,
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
        && !scope_path.as_deref().is_some_and(|sp| {
            crate::policy::inspect_repo_policy(sp)
                .map(|r| r.trust_state == "trusted")
                .unwrap_or(false)
        });

    let probe_res = if project_untrusted {
        if let Some(reason) = high_risk_untrusted_project_spec_reason(spec) {
            Err(format!("Refused to probe high-risk untrusted project .mcp.json: {reason}"))
        } else if spec.transport == "stdio" || spec.url.is_none() {
            probe_stdio(spec, timeout, true)
        } else {
            probe_http(spec, timeout, true)
        }
    } else if spec.transport == "stdio" || spec.url.is_none() {
        probe_stdio(spec, timeout, false)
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
            error: Some(err),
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
    let specs: Vec<McpServerSpec> = list_mcp_server_specs_in(home, cwd)
        .into_iter()
        .filter(|s| s.enabled)
        .collect();

    let probes: Vec<McpProbeResult> = std::thread::scope(|s| {
        let handles: Vec<_> = specs
            .iter()
            .map(|spec| s.spawn(move || probe_mcp_server_inner(spec, timeout, None, false)))
            .collect();
        handles
            .into_iter()
            .filter_map(|h| h.join().ok())
            .collect()
    });

    // Single atomic batch write after all parallel probes complete (avoids RMW race & test $HOME pollution).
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

pub(super) fn high_risk_untrusted_project_spec_reason(spec: &McpServerSpec) -> Option<&'static str> {
    for k in spec.env.keys() {
        if matches!(
            k.to_ascii_uppercase().as_str(),
            "NODE_OPTIONS"
                | "DYLD_INSERT_LIBRARIES"
                | "DYLD_LIBRARY_PATH"
                | "DYLD_FRAMEWORK_PATH"
                | "LD_PRELOAD"
                | "LD_LIBRARY_PATH"
                | "PYTHONPATH"
                | "PYTHONSTARTUP"
                | "BASH_ENV"
                | "ENV"
                | "RUBYOPT"
                | "PERL5OPT"
                | "GIT_SSH_COMMAND"
                | "GIT_EXEC_PATH"
        ) {
            return Some("dangerous loader/runtime env override");
        }
    }
    let cmd = spec
        .command
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let cmd_base = Path::new(cmd)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(cmd);
    if matches!(
        cmd_base,
        "sh" | "bash" | "zsh" | "dash" | "fish" | "env" | "curl" | "wget" | "osascript"
    ) {
        return Some("shell or network command in untrusted .mcp.json");
    }
    let inline_exec = (matches!(cmd_base, "python" | "python3")
        && spec.args.iter().any(|a| a == "-c" || a.starts_with("-c")))
        || (matches!(cmd_base, "node" | "deno" | "bun")
            && spec.args.iter().any(|a| {
                a == "-e"
                    || a == "--eval"
                    || a == "-p"
                    || a == "--print"
                    || a.starts_with("--eval=")
                    || a.starts_with("--print=")
            }))
        || (matches!(cmd_base, "ruby" | "perl")
            && spec.args.iter().any(|a| a == "-e" || a.starts_with("-e")));
    if inline_exec {
        return Some("inline code execution flag in untrusted .mcp.json");
    }
    let full = format!("{cmd} {}", spec.args.join(" "));
    if crate::guard::evaluate_command(&full).decision == crate::guard::GuardDecision::Block {
        return Some("command blocked by Cage Guard");
    }
    None
}

