use crate::cli::{Commands, CostCommands, PricingCommands};
use crate::commands::print_json;
use crate::format;
use cage_core::config::{
    delete_model_pricing_override, load_config, upsert_model_pricing_override, ModelPricingOverride,
};
use cage_core::cost::{
    analyze_cache_waste, analyze_costs, default_cache_rates_for_pattern, export_cost_csv,
    export_cost_json,
};
use cage_core::quota::collect_subscription_quotas;
use cage_core::report::generate_weekly_report;
use std::process;

pub(crate) fn run(cmd: Commands, _cwd: Option<&std::path::Path>) {
    match cmd {
        Commands::Cost {
            days,
            all,
            by_project,
            quota,
            cache_audit,
            export,
            output,
            json,
            action,
        } => {
            if let Some(CostCommands::Pricing { action }) = action {
                match action {
                    PricingCommands::List { json: sub_json } => {
                        let eff_json = sub_json || json;
                        let cfg = load_config();
                        if eff_json {
                            print_json(&cfg.custom_model_pricing);
                        } else {
                            format::print_pricing_overrides(&cfg.custom_model_pricing);
                        }
                    }
                    PricingCommands::Set {
                        pattern,
                        input,
                        output,
                        cache_read,
                        cache_write,
                        json: sub_json,
                    } => {
                        let eff_json = sub_json || json;
                        let (default_cache_read, default_cache_write) =
                            default_cache_rates_for_pattern(&pattern, input);
                        let entry = ModelPricingOverride {
                            model_pattern: pattern,
                            input_per_m: input,
                            output_per_m: output,
                            cache_read_per_m: cache_read.unwrap_or(default_cache_read),
                            cache_write_per_m: cache_write.unwrap_or(default_cache_write),
                        };
                        match upsert_model_pricing_override(entry) {
                            Ok(updated) => {
                                refresh_budget_cache_snapshot(&updated);
                                if eff_json {
                                    print_json(&updated.custom_model_pricing);
                                } else {
                                    format::print_pricing_overrides(&updated.custom_model_pricing);
                                }
                            }
                            Err(err) => {
                                eprintln!("Error: {err}");
                                process::exit(1);
                            }
                        }
                    }
                    PricingCommands::Remove { pattern, json: sub_json } => {
                        let eff_json = sub_json || json;
                        match delete_model_pricing_override(&pattern) {
                            Ok(removed) => {
                                if removed {
                                    let refreshed_cfg = load_config();
                                    refresh_budget_cache_snapshot(&refreshed_cfg);
                                }
                                if eff_json {
                                    print_json(&serde_json::json!({
                                        "pattern": pattern,
                                        "removed": removed,
                                    }));
                                } else if removed {
                                    println!("Removed pricing override: {pattern}");
                                } else {
                                    println!("No pricing override matched: {pattern}");
                                }
                            }
                            Err(err) => {
                                eprintln!("Error: {err}");
                                process::exit(1);
                            }
                        }
                    }
                }
                return;
            }
            if cache_audit {
                let rpt = analyze_cache_waste(days);
                if json {
                    print_json(&rpt);
                } else {
                    println!(
                        "Prompt Cache Waste ({}d) | Total=${:.2} | Wasted=${:.2} | Hit={}%",
                        rpt.days_window,
                        rpt.total_cost_usd,
                        rpt.total_wasted_usd,
                        rpt.overall_cache_hit_pct
                    );
                    println!(
                        "  5m TTL expiry: ${:.2} ({} events) | Thrash: ${:.2} ({} events) | Uncompacted (>120k): ${:.2} ({} turns)",
                        rpt.ttl_expiry_waste_usd,
                        rpt.ttl_expiry_events,
                        rpt.cache_thrash_waste_usd,
                        rpt.thrash_events,
                        rpt.uncompacted_tail_waste_usd,
                        rpt.uncompacted_turns
                    );
                    for s in rpt.top_waste_sessions.iter().take(8) {
                        println!(
                            "  - {} [{}] wasted=${:.2} (hit={}%): {}",
                            s.project, s.source, s.wasted_usd, s.cache_hit_pct, s.recommendation
                        );
                    }
                }
                return;
            }

            if quota {
                let cfg = load_config();
                let quotas = collect_subscription_quotas(&cfg);
                if json {
                    print_json(&quotas);
                } else {
                    format::print_quotas(&quotas);
                }
                return;
            }

            let window = if all { None } else { Some(days) };
            let report = analyze_costs(window);

            if export.is_some() || output.is_some() {
                let fmt = export.unwrap_or_else(|| {
                    match output
                        .as_ref()
                        .and_then(|p| p.extension())
                        .and_then(|s| s.to_str())
                        .map(|s| s.to_ascii_lowercase())
                        .as_deref()
                    {
                        Some("csv") => "csv".to_string(),
                        _ => "json".to_string(),
                    }
                });
                let fmt_norm = fmt.trim().to_ascii_lowercase();
                let payload = match fmt_norm.as_str() {
                    "csv" => export_cost_csv(&report),
                    "json" => match export_cost_json(&report) {
                        Ok(s) => format!("{s}\n"),
                        Err(err) => {
                            eprintln!("Export error: {err}");
                            process::exit(1);
                        }
                    },
                    other => {
                        eprintln!("Unsupported export format: {other} (expected: csv | json)");
                        process::exit(1);
                    }
                };
                if let Some(out_path) = output {
                    let safe_out = match cage_core::system::validate_safe_cli_export_path(
                        &out_path,
                        &[fmt_norm.as_str()],
                    ) {
                        Ok(p) => p,
                        Err(err) => {
                            eprintln!("Error: {err}");
                            process::exit(1);
                        }
                    };
                    if let Err(err) = cage_core::system::write_private_export_file(
                        &safe_out,
                        payload.as_bytes(),
                    ) {
                        eprintln!("Error writing {}: {err}", safe_out.display());
                        process::exit(1);
                    }
                    if json {
                        print_json(&serde_json::json!({
                            "ok": true,
                            "format": fmt_norm,
                            "path": safe_out.display().to_string(),
                            "bytes": payload.len(),
                        }));
                    } else {
                        println!("Exported {} bytes to {}", payload.len(), safe_out.display());
                    }
                } else if json && fmt_norm == "csv" {
                    print_json(&serde_json::json!({
                        "format": fmt_norm,
                        "content": payload,
                    }));
                } else {
                    print!("{payload}");
                }
                return;
            }

            if json {
                print_json(&report);
            } else {
                format::print_cost(&report, by_project);
            }
        }
        Commands::Quota { json } => {
            let cfg = load_config();
            let quotas = collect_subscription_quotas(&cfg);
            if json {
                print_json(&quotas);
            } else {
                format::print_quotas(&quotas);
            }
        }
        Commands::Report {
            days,
            format,
            out,
            json,
        } => {
            let fmt_norm = format.trim().to_ascii_lowercase();
            if !matches!(fmt_norm.as_str(), "md" | "markdown" | "html" | "htm") {
                eprintln!("Error: unsupported report format `{format}` (expected: md | html)");
                process::exit(1);
            }
            match generate_weekly_report(days, &fmt_norm, out.as_deref()) {
                Ok(res) => {
                    if json {
                        print_json(&res);
                    } else if let Some(ref p) = res.written_path {
                        println!("Saved {} report to {p} ({})", res.format, res.summary);
                    } else {
                        println!("{}", res.content);
                    }
                }
                Err(err) => {
                    eprintln!("Error: {err}");
                    process::exit(1);
                }
            }
        }
        _ => unreachable!("routed to wrong command module"),
    }
}

fn refresh_budget_cache_snapshot(cfg: &cage_core::config::CageConfig) {
    let (t, _, d30, blk) = cage_core::cost::analyze_cost_windows(cfg);
    cage_core::guard::write_budget_cache_snapshot_full(
        t.total.cost_usd,
        if blk.active { blk.cost_usd } else { 0.0 },
        d30.total.cost_usd,
    );
}
