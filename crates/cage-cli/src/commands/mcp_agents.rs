use crate::cli::{AgentCommands, Commands, GatewayCommands, LlmCommands, McpCommands, SkillCommands};
use crate::commands::print_json;
use crate::format;
use cage_core::agents::{discover_local_agents, uninstall_agent};
use cage_core::config::load_config;
use cage_core::llm::{
    discover_local_sources, import_local_sources, mask_api_key, test_provider_model,
    LocalImportPick,
};
use cage_core::mcp::{
    discover_skills_and_rules, get_cage_mcp_status, list_mcp_server_specs, list_mcp_servers,
    register_cage_mcp_multi, sync_mcp_servers, toggle_mcp_server, uninstall_mcp_server,
    uninstall_skill_or_rule,
};
use cage_core::mcp_gateway::{
    get_mcp_gateway_clients_status, get_mcp_gateway_status, migrate_client_to_gateway,
    refresh_gateway_catalog, register_gateway_multi, serve_gateway_stdio, GatewaySecurityPolicy,
};
use cage_core::mcp_security::{
    default_pin_store_path, diff_mcp_pin_with_options, pin_mcp_server_with_options,
    probe_all_mcp_servers_with_options, probe_mcp_server_with_timeout,
    unpin_mcp_server_with_options,
};
use cage_core::mcp_server::serve_stdio;
use cage_core::skills_guard::{scan_skills_security, sync_skill_to_agents};
use std::process;
use std::time::Duration;

pub(crate) fn run(cmd: Commands, cwd: Option<&std::path::Path>) {
    let cwd = cwd.map(std::path::Path::to_path_buf);
    match cmd {
        Commands::Mcp { action } => match action {
            McpCommands::List { json } => {
                let servers = list_mcp_servers();
                if json {
                    print_json(&servers);
                } else {
                    format::print_mcp_list(&servers);
                }
            }
            McpCommands::Disable {
                name,
                source,
                dry_run,
                json,
            } => match toggle_mcp_server(&source, &name, false, dry_run) {
                Ok(res) => {
                    if json {
                        print_json(&res);
                    } else {
                        format::print_mcp_action(&res);
                    }
                }
                Err(err) => {
                    eprintln!("Error: {err}");
                    process::exit(1);
                }
            },
            McpCommands::Enable {
                name,
                source,
                dry_run,
                json,
            } => match toggle_mcp_server(&source, &name, true, dry_run) {
                Ok(res) => {
                    if json {
                        print_json(&res);
                    } else {
                        format::print_mcp_action(&res);
                    }
                }
                Err(err) => {
                    eprintln!("Error: {err}");
                    process::exit(1);
                }
            },
            McpCommands::Sync {
                from,
                to,
                dry_run,
                json,
            } => match sync_mcp_servers(&from, &to, dry_run) {
                Ok(res) => {
                    if json {
                        print_json(&res);
                    } else {
                        format::print_mcp_sync(&res);
                    }
                }
                Err(err) => {
                    eprintln!("Error: {err}");
                    process::exit(1);
                }
            },
            McpCommands::Uninstall {
                name,
                source,
                dry_run,
                json,
            } => match uninstall_mcp_server(&source, &name, dry_run) {
                Ok(res) => {
                    if json {
                        print_json(&res);
                    } else {
                        println!("{}", res.message);
                    }
                }
                Err(err) => {
                    eprintln!("Error: {err}");
                    process::exit(1);
                }
            },
            McpCommands::Serve => {
                if let Err(err) = serve_stdio() {
                    eprintln!("cage mcp serve error: {err}");
                    process::exit(1);
                }
            }
            McpCommands::RegisterCage {
                agent,
                dry_run,
                status,
                json,
            } => {
                if status {
                    let st = get_cage_mcp_status();
                    if json {
                        print_json(&st);
                    } else {
                        format::print_gateway_clients_status(&st);
                    }
                } else {
                    match register_cage_mcp_multi(&agent, dry_run) {
                        Ok(results) => {
                            if json {
                                print_json(&results);
                            } else {
                                for r in &results {
                                    println!("{}", r.message);
                                }
                            }
                        }
                        Err(err) => {
                            eprintln!("Error: {err}");
                            process::exit(1);
                        }
                    }
                }
            }
            McpCommands::Probe {
                name,
                source,
                cwd: target_cwd,
                timeout,
                json,
            } => {
                let effective = target_cwd.or(cwd);
                let pin_path = default_pin_store_path();
                let dur = Duration::from_secs(timeout.max(1));
                let specs: Vec<_> = list_mcp_server_specs(effective.as_deref())
                    .into_iter()
                    .filter(|s| {
                        let name_ok = name.as_ref().map(|n| &s.name == n).unwrap_or(true);
                        let src_ok = source
                            .as_ref()
                            .map(|src| {
                                s.source_id.eq_ignore_ascii_case(src)
                                    || s.source.eq_ignore_ascii_case(src)
                            })
                            .unwrap_or(true);
                        let enabled_ok = name.is_some() || s.enabled;
                        name_ok && src_ok && enabled_ok
                    })
                    .collect();
                if (name.is_some() || source.is_some()) && specs.is_empty() {
                    eprintln!(
                        "No MCP server matched filter (name={:?}, source={:?}).",
                        name, source
                    );
                    process::exit(1);
                }
                let probes: Vec<_> = std::thread::scope(|sc| {
                    let handles: Vec<_> = specs
                        .iter()
                        .map(|sp| {
                            let pp = pin_path.as_deref();
                            sc.spawn(move || probe_mcp_server_with_timeout(sp, dur, pp))
                        })
                        .collect();
                    handles.into_iter().filter_map(|h| h.join().ok()).collect()
                });
                if json {
                    print_json(&probes);
                } else {
                    format::print_mcp_probe_results(&probes);
                }
            }
            McpCommands::Scan {
                cwd: target_cwd,
                timeout,
                json,
            } => {
                let effective = target_cwd.or(cwd);
                let pin_path = default_pin_store_path();
                let report = probe_all_mcp_servers_with_options(
                    effective.as_deref(),
                    Duration::from_secs(timeout.max(1)),
                    pin_path.as_deref(),
                );
                if json {
                    print_json(&report);
                } else {
                    format::print_mcp_security_report(&report);
                }
            }
            McpCommands::Pin {
                name,
                source,
                cwd: target_cwd,
                timeout,
                json,
            } => {
                let effective = target_cwd.or(cwd);
                let pin_path = default_pin_store_path();
                match pin_mcp_server_with_options(
                    &source,
                    &name,
                    effective.as_deref(),
                    Duration::from_secs(timeout.max(1)),
                    pin_path.as_deref(),
                ) {
                    Ok(rec) => {
                        if json {
                            print_json(&rec);
                        } else {
                            format::print_mcp_pin_record(&rec);
                        }
                    }
                    Err(err) => {
                        if json {
                            print_json(&err.to_error_json());
                        } else {
                            eprintln!("Error: {err}");
                        }
                        process::exit(1);
                    }
                }
            }
            McpCommands::Unpin {
                name,
                source,
                cwd: target_cwd,
                json,
            } => {
                let pin_path = default_pin_store_path();
                match unpin_mcp_server_with_options(
                    &source,
                    &name,
                    target_cwd.as_deref(),
                    pin_path.as_deref(),
                ) {
                    Ok(removed) => {
                        if json {
                            print_json(&serde_json::json!({
                                "source": source,
                                "name": name,
                                "removed": removed,
                            }));
                        } else if removed {
                            println!("Unpinned {source} · {name}");
                        } else {
                            println!("No pin found for {source} · {name}");
                        }
                    }
                    Err(err) => {
                        if json {
                            print_json(&err.to_error_json());
                        } else {
                            eprintln!("Error: {err}");
                        }
                        process::exit(1);
                    }
                }
            }
            McpCommands::Diff {
                name,
                source,
                timeout,
                json,
            } => {
                match diff_mcp_pin_with_options(
                    &name,
                    source.as_deref(),
                    cwd.as_deref(),
                    Duration::from_secs(timeout.max(1)),
                ) {
                    Ok(rep) => {
                        if json {
                            print_json(&rep);
                        } else {
                            println!(
                                "MCP Schema Pin Diff · {} ({}) · {:?}",
                                rep.server_name, rep.source_id, rep.pin_status
                            );
                            if !rep.added_tools.is_empty() {
                                println!("  + Added tools: {}", rep.added_tools.join(", "));
                            }
                            if !rep.removed_tools.is_empty() {
                                println!("  - Removed tools: {}", rep.removed_tools.join(", "));
                            }
                            for ct in &rep.changed_tools {
                                println!(
                                    "  ~ Changed tool `{}` · schema_changed={} · risks={}",
                                    ct.tool_name,
                                    ct.schema_changed,
                                    ct.new_risk_findings.len()
                                );
                            }
                            if rep.instructions_changed {
                                println!("  ~ Server instructions changed");
                            }
                        }
                    }
                    Err(err) => {
                        if json {
                            print_json(&err.to_error_json());
                        } else {
                            eprintln!("Error: {err}");
                        }
                        process::exit(1);
                    }
                }
            }
            McpCommands::Gateway {
                source,
                policy,
                status,
                refresh_catalog,
                timeout,
                json,
                action,
            } => {
                if let Some(GatewayCommands::Migrate {
                    agent,
                    rollback,
                    dry_run,
                    json: sub_json,
                }) = action
                {
                    let eff_json = sub_json || json;
                    match migrate_client_to_gateway(&agent, dry_run, rollback) {
                        Ok(res) => {
                            if eff_json {
                                print_json(&res);
                            } else {
                                println!("{}", res.message);
                                if !res.migrated_servers.is_empty() {
                                    println!("  Migrated: {}", res.migrated_servers.join(", "));
                                }
                                if !res.restored_servers.is_empty() {
                                    println!("  Restored: {}", res.restored_servers.join(", "));
                                }
                            }
                        }
                        Err(err) => {
                            eprintln!("Error: {err}");
                            process::exit(1);
                        }
                    }
                    return;
                }
                if let Some(GatewayCommands::Register {
                    agent,
                    dry_run,
                    status: reg_status,
                    json: sub_json,
                }) = action
                {
                    let eff_json = sub_json || json;
                    if reg_status {
                        let overview = get_mcp_gateway_clients_status();
                        if eff_json {
                            print_json(&overview);
                        } else {
                            format::print_gateway_clients_status(&overview);
                        }
                    } else {
                        match register_gateway_multi(&agent, dry_run) {
                            Ok(results) => {
                                if eff_json {
                                    print_json(&results);
                                } else {
                                    format::print_gateway_register_results(&results);
                                }
                            }
                            Err(err) => {
                                eprintln!("Error: {err}");
                                process::exit(1);
                            }
                        }
                    }
                    return;
                }
                if refresh_catalog {
                    match refresh_gateway_catalog(
                        source.as_deref(),
                        Duration::from_secs(timeout.max(1)),
                    ) {
                        Ok(st) => {
                            if json {
                                print_json(&st);
                            } else {
                                println!(
                                    "MCP Gateway catalog refreshed: {} servers ({} cached) · {} tools · ~{} → {} tokens (-{}%)",
                                    st.upstream_server_count,
                                    st.cached_server_count,
                                    st.total_upstream_tools,
                                    st.raw_upfront_tokens,
                                    st.gateway_meta_tokens,
                                    st.token_savings_pct
                                );
                            }
                        }
                        Err(err) => {
                            eprintln!("Error refreshing gateway catalog: {err}");
                            process::exit(1);
                        }
                    }
                    return;
                }
                if status {
                    let st = get_mcp_gateway_status(source.as_deref());
                    if json {
                        print_json(&st);
                    } else {
                        println!(
                            "Cage Lazy MCP Gateway: {} upstreams ({} cached) · {} tools · ~{} → {} tokens (-{}%)",
                            st.upstream_server_count,
                            st.cached_server_count,
                            st.total_upstream_tools,
                            st.raw_upfront_tokens,
                            st.gateway_meta_tokens,
                            st.token_savings_pct
                        );
                        for srv in &st.servers {
                            println!(
                                "  - {:18} {:10} {:10} {} tools (~{} tok){}",
                                srv.server_name,
                                srv.source_id,
                                srv.transport,
                                srv.tool_count,
                                srv.estimated_tokens,
                                if srv.builtin {
                                    " [built-in]"
                                } else if srv.cached {
                                    " [cached]"
                                } else {
                                    " [lazy]"
                                }
                            );
                        }
                    }
                    return;
                }
                let pol_lc = policy.trim().to_ascii_lowercase();
                if !matches!(pol_lc.as_str(), "block" | "warn") {
                    eprintln!(
                        "Error: unsupported MCP gateway policy `{policy}` (expected: block | warn)"
                    );
                    process::exit(1);
                }
                let pol = GatewaySecurityPolicy::parse(&pol_lc);
                if let Err(err) = serve_gateway_stdio(source.as_deref(), pol) {
                    eprintln!("cage mcp gateway error: {err}");
                    process::exit(1);
                }
            }
        },
        Commands::Agents { action } => match action {
            AgentCommands::List { json } => {
                let agents = discover_local_agents();
                if json {
                    print_json(&agents);
                } else {
                    for a in &agents {
                        println!(
                            "{:18} {:20} {:8} mcp={:<2} skills={:<2} {}",
                            a.id,
                            a.name,
                            if a.running { "running" } else { "idle" },
                            a.mcp_count,
                            a.skills_count,
                            a.app_or_bin_path.as_deref().or(a.config_dir.as_deref()).unwrap_or("-")
                        );
                    }
                }
            }
            AgentCommands::Uninstall {
                agent_id,
                remove_config,
                dry_run,
                json,
            } => match uninstall_agent(&agent_id, remove_config, dry_run) {
                Ok(res) => {
                    if json {
                        print_json(&res);
                    } else {
                        println!("{}", res.message);
                    }
                }
                Err(err) => {
                    eprintln!("Error: {err}");
                    process::exit(1);
                }
            },
        },
        Commands::Skills { action } => match action {
            SkillCommands::List { json } => {
                let items = discover_skills_and_rules();
                if json {
                    print_json(&items);
                } else {
                    for it in &items {
                        println!(
                            "{:5} {:28} {:18} {}{}",
                            it.kind,
                            it.name,
                            it.source,
                            if it.is_symlink { "[symlink] " } else { "" },
                            it.uninstall_target
                        );
                    }
                }
            }
            SkillCommands::Scan { json } => {
                let report = scan_skills_security();
                if json {
                    print_json(&report);
                } else {
                    println!(
                        "Skills Security Scan: skills={} · rules={} · critical={} · high={} · medium={}",
                        report.scanned_skills,
                        report.scanned_rules,
                        report.critical_count,
                        report.high_count,
                        report.medium_count
                    );
                    for f in &report.findings {
                        println!(
                            "  [{:?}] {} ({}) · {}: {}",
                            f.severity, f.skill_name, f.source, f.category, f.detail
                        );
                    }
                }
            }
            SkillCommands::Sync {
                name,
                targets,
                dry_run,
                json,
            } => {
                let target_list: Vec<String> = targets
                    .map(|t| {
                        t.split(',')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect()
                    })
                    .unwrap_or_default();
                match sync_skill_to_agents(&name, &target_list, dry_run) {
                    Ok(res) => {
                        if json {
                            print_json(&res);
                        } else {
                            println!("{}", res.message);
                            if !res.skipped_targets.is_empty() {
                                println!("  Skipped: {}", res.skipped_targets.join(", "));
                            }
                        }
                    }
                    Err(err) => {
                        if json {
                            print_json(&err.to_error_json());
                        } else {
                            eprintln!("Error: {err}");
                        }
                        process::exit(1);
                    }
                }
            }
            SkillCommands::Uninstall {
                path,
                dry_run,
                json,
            } => match uninstall_skill_or_rule(&path, dry_run) {
                Ok(res) => {
                    if json {
                        print_json(&res);
                    } else {
                        println!("{}", res.message);
                    }
                }
                Err(err) => {
                    eprintln!("Error: {err}");
                    process::exit(1);
                }
            },
        },
        Commands::Llm { action } => match action {
            LlmCommands::List { json } => {
                let cfg = load_config();
                if json {
                    let masked = cfg.llm_hub.masked_for_output();
                    print_json(&masked);
                } else if cfg.llm_hub.providers.is_empty() {
                    println!("No LLM providers configured. Run `cage llm discover` to import from local apps.");
                } else {
                    for p in &cfg.llm_hub.providers {
                        let enabled_models = p.models.iter().filter(|m| m.enabled).count();
                        println!(
                            "{} {:20} {:16} {:36} key={} ({} models)",
                            if p.enabled { "●" } else { "○" },
                            p.id,
                            p.protocol,
                            cage_core::llm::redact_url_credentials(&p.base_url),
                            mask_api_key(&p.api_key),
                            enabled_models
                        );
                    }
                    if let Some(ref d) = cfg.llm_hub.default_model {
                        println!("Default: {} / {}", d.provider_id, d.model_id);
                    }
                }
            }
            LlmCommands::Discover { json } => {
                let cfg = load_config();
                let sources = discover_local_sources(&cfg);
                if json {
                    print_json(&sources);
                } else {
                    for s in &sources {
                        if !s.found {
                            continue;
                        }
                        println!("== {} ({}) ==", s.name, s.path);
                        if let Some(ref err) = s.error {
                            println!("  [error] {err}");
                        }
                        for it in &s.items {
                            let tag = if let Some(ref sk) = it.skip_reason {
                                format!("skip: {sk}")
                            } else {
                                it.status.clone()
                            };
                            println!(
                                "  [{}] {:24} {:16} {} ({}, {} models)",
                                tag,
                                it.name,
                                it.protocol,
                                cage_core::guard::redact_secrets_in_text(&it.base_url),
                                it.key_hint,
                                it.models.len()
                            );
                        }
                    }
                }
            }
            LlmCommands::Import {
                source,
                dry_run,
                json,
            } => {
                let cfg = load_config();
                let sources = discover_local_sources(&cfg);
                if let Some(ref filter) = source {
                    let matched_source = sources
                        .iter()
                        .any(|s| s.id.eq_ignore_ascii_case(filter));
                    if !matched_source {
                        let valid: Vec<&str> = sources.iter().map(|s| s.id.as_str()).collect();
                        let err = cage_core::CageError::NotFound(format!(
                            "Unknown LLM import source `{filter}` (available: {})",
                            valid.join(", ")
                        ));
                        if json {
                            print_json(&err.to_error_json());
                        } else {
                            eprintln!("{err}");
                        }
                        process::exit(1);
                    }
                }
                let mut picks = Vec::new();
                let mut preview_names = Vec::new();
                for s in &sources {
                    if let Some(ref filter) = source {
                        if !s.id.eq_ignore_ascii_case(filter) {
                            continue;
                        }
                    }
                    for it in &s.items {
                        if it.skip_reason.is_none()
                            && it.off_reason.is_none()
                            && it.status == "new"
                        {
                            preview_names.push(it.name.clone());
                            picks.push(LocalImportPick {
                                source_id: s.id.clone(),
                                ref_id: it.ref_id.clone(),
                                mode: "add".into(),
                            });
                        }
                    }
                }
                if dry_run {
                    if json {
                        print_json(&serde_json::json!({
                            "dry_run": true,
                            "imported_count": 0,
                            "would_import_count": picks.len(),
                            "added_names": preview_names,
                            "picks": picks,
                        }));
                    } else if preview_names.is_empty() {
                        println!("Dry-run: no new LLM providers to import.");
                    } else {
                        println!(
                            "Dry-run: would import {} provider(s): {}",
                            preview_names.len(),
                            preview_names.join(", ")
                        );
                    }
                    return;
                }
                match import_local_sources(&picks) {
                    Ok(mut res) => {
                        res.config = res.config.masked_for_output();
                        if json {
                            print_json(&res);
                        } else {
                            println!(
                                "Imported {} provider(s) (skipped {}): {}",
                                res.imported_count,
                                res.skipped_count,
                                res.added_names.join(", ")
                            );
                        }
                    }
                    Err(err) => {
                        if json {
                            print_json(&err.to_error_json());
                        } else {
                            eprintln!("Error: {err}");
                        }
                        process::exit(1);
                    }
                }
            }
            LlmCommands::Test {
                provider_id,
                model,
                json,
            } => {
                let emit_llm_err = |err: cage_core::CageError| -> ! {
                    if json {
                        print_json(&err.to_error_json());
                    } else {
                        eprintln!("Error: {err}");
                    }
                    process::exit(1);
                };
                let cfg = load_config();
                let prov = if let Some(ref explicit_id) = provider_id {
                    match cfg.llm_hub.providers.iter().find(|p| p.id == *explicit_id) {
                        Some(p) => p,
                        None => emit_llm_err(cage_core::CageError::NotFound(format!(
                            "LLM provider '{explicit_id}' not found."
                        ))),
                    }
                } else {
                    let default_id = cfg
                        .llm_hub
                        .default_model
                        .as_ref()
                        .map(|m| m.provider_id.as_str());
                    match default_id
                        .and_then(|id| cfg.llm_hub.providers.iter().find(|p| p.id == id))
                        .or_else(|| cfg.llm_hub.providers.iter().find(|p| p.enabled))
                    {
                        Some(p) => p,
                        None => emit_llm_err(cage_core::CageError::NotFound(
                            "no matching LLM provider found.".into(),
                        )),
                    }
                };
                let effective_model = model.as_deref().or_else(|| {
                    cfg.llm_hub
                        .default_model
                        .as_ref()
                        .filter(|m| m.provider_id == prov.id && !m.model_id.trim().is_empty())
                        .map(|m| m.model_id.as_str())
                });
                let res = test_provider_model(prov, effective_model);
                if json {
                    print_json(&res);
                    if !res.ok {
                        process::exit(1);
                    }
                } else if res.ok {
                    println!(
                        "OK: {} / {} ({} ms) -> {}",
                        prov.name, res.model_id, res.latency_ms, res.reply_preview
                    );
                } else {
                    eprintln!(
                        "FAILED: {} ({}) — {}",
                        res.error.as_deref().unwrap_or("unknown"),
                        res.resolved_url,
                        res.diagnostic_hint
                    );
                    process::exit(1);
                }
            }
        },
        _ => unreachable!("routed to wrong command module"),
    }
}
