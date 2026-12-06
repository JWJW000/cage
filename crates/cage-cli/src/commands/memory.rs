use crate::cli::Commands;
use crate::commands::print_json;
use cage_core::memory::{
    export_project_graph_report, get_memory_overview, inspect_project_memory,
    inspect_project_memory_fresh, refresh_project_memory_cache,
};
use cage_core::memory_distill::{
    approve_memory_candidate_with_options, dismiss_memory_candidate,
    harvest_session_memory_candidates, lookup_cached_candidate_line, restore_memory_candidate,
};
use cage_core::memory_fix::{
    batch_apply_memory_fixes, load_undo_history_for_project, undo_memory_edit_checked, BatchFixItem,
};
use cage_core::memory_graph::{
    analyze_git_diff_impact_with_options, render_diff_impact_markdown, trace_code_impact,
};
use cage_core::memory_qa::query_project_memory;
use cage_core::memory_sync::{
    apply_canonical_rule_sync, get_memory_git_hook_status, install_memory_git_hook,
    preview_canonical_rule_sync, uninstall_memory_git_hook,
};
use std::process;

pub(crate) fn run(cmd: Commands, cwd: Option<&std::path::Path>) {
    let cwd = cwd.map(std::path::Path::to_path_buf);
    match cmd {
        Commands::Memory {
            path,
            ask,
            ai,
            impact,
            diff_impact,
            base,
            staged,
            fail_on,
            markdown,
            harvest,
            approve,
            dismiss,
            restore,
            target,
            no_sync,
            sync_rules,
            from,
            hook,
            refresh_cache,
            fresh,
            fix,
            dry_run,
            undo_list,
            undo,
            force,
            graph_report,
            write,
            json,
        } => {
            let emit_mem_err = |err: cage_core::CageError| -> ! {
                if json {
                    print_json(&err.to_error_json());
                } else {
                    eprintln!("Error: {err}");
                }
                process::exit(1);
            };
            let resolve_target = |p: &Option<String>| {
                p.clone().unwrap_or_else(|| {
                    cwd.as_ref()
                        .map(|d| d.display().to_string())
                        .unwrap_or_else(|| ".".into())
                })
            };
            if let Some(cid) = restore {
                if dry_run {
                    let msg = format!("演练预览：将恢复已忽略的候选记忆 {cid}");
                    if json {
                        print_json(&serde_json::json!({ "ok": true, "dry_run": true, "candidate_id": cid, "message": msg }));
                    } else {
                        println!("{msg}");
                    }
                    return;
                }
                match restore_memory_candidate(&cid) {
                    Ok(msg) => {
                        if json {
                            print_json(&serde_json::json!({ "ok": true, "candidate_id": cid, "message": msg }));
                        } else {
                            println!("{msg}");
                        }
                    }
                    Err(err) => emit_mem_err(err),
                }
                return;
            }
            if let Some(cid) = dismiss {
                if dry_run {
                    let msg = format!("演练预览：将忽略候选记忆 {cid}");
                    if json {
                        print_json(&serde_json::json!({ "ok": true, "dry_run": true, "candidate_id": cid, "message": msg }));
                    } else {
                        println!("{msg}");
                    }
                    return;
                }
                match dismiss_memory_candidate(&cid) {
                    Ok(msg) => {
                        if json {
                            print_json(&serde_json::json!({ "ok": true, "candidate_id": cid, "message": msg }));
                        } else {
                            println!("{msg}");
                        }
                    }
                    Err(err) => emit_mem_err(err),
                }
                return;
            }
            if let Some(cid) = approve {
                let proj = resolve_target(&path);
                let suggested_line = if let Some(cached) = lookup_cached_candidate_line(&cid) {
                    cached
                } else {
                    let harvested = match harvest_session_memory_candidates(&proj, false) {
                        Ok(r) => r,
                        Err(err) => emit_mem_err(err),
                    };
                    let Some(cand) = harvested.candidates.iter().find(|c| c.id == cid) else {
                        emit_mem_err(cage_core::CageError::NotFound(format!(
                            "Candidate ID not found in pending harvest list: {cid}"
                        )));
                    };
                    cand.suggested_line.clone()
                };
                match approve_memory_candidate_with_options(
                    &proj,
                    &cid,
                    &target,
                    &suggested_line,
                    !no_sync,
                    dry_run,
                ) {
                    Ok(res) => {
                        if json {
                            print_json(&res);
                        } else {
                            println!("{}", res.message);
                            if let Some(ref uid) = res.undo_id {
                                println!("  undo: cage memory --undo {uid}");
                            }
                        }
                    }
                    Err(err) => emit_mem_err(err),
                }
                return;
            }
            if diff_impact {
                let fail_rank = if let Some(ref thresh) = fail_on {
                    match thresh.trim().to_ascii_lowercase().as_str() {
                        "critical" => Some(3u8),
                        "high" => Some(2u8),
                        "medium" => Some(1u8),
                        other => {
                            eprintln!(
                                "Unsupported --fail-on threshold: {other} (expected: medium | high | critical)"
                            );
                            process::exit(1);
                        }
                    }
                } else {
                    None
                };
                let target_proj = resolve_target(&path);
                match analyze_git_diff_impact_with_options(&target_proj, base.as_deref(), staged) {
                    Ok(report) => {
                        if json {
                            print_json(&report);
                        } else if markdown {
                            println!("{}", render_diff_impact_markdown(&report));
                        } else {
                            println!(
                                "Diff: {} | Risk: {} | Changed: {} | GodNodes: {} | Blast radius: {} (direct={} transitive={})",
                                report.base_ref,
                                report.overall_risk_level,
                                report.changed_files.len(),
                                report.god_nodes_touched,
                                report.total_blast_radius,
                                report.direct_dependents.len(),
                                report.transitive_dependents.len()
                            );
                            println!("Summary: {}", report.risk_summary);
                            for c in &report.changed_files {
                                println!(
                                    "  [{}] {}{} ({} direct deps)",
                                    c.git_status,
                                    c.path,
                                    if c.is_god_node { " [GOD]" } else { "" },
                                    c.direct_dependents_count
                                );
                            }
                            for h in &report.stale_doc_hints {
                                println!("  [doc-hint] {}: {}", h.doc_path, h.reason);
                            }
                        }
                        if let Some(min_rank) = fail_rank {
                            let rank = match report.overall_risk_level.to_ascii_lowercase().as_str() {
                                "critical" => 3,
                                "high" => 2,
                                "medium" => 1,
                                _ => 0,
                            };
                            if rank >= min_rank {
                                process::exit(2);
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
            if harvest {
                let target_proj = resolve_target(&path);
                match harvest_session_memory_candidates(&target_proj, ai) {
                    Ok(res) => {
                        if json {
                            print_json(&res);
                        } else {
                            println!(
                                "mode={} | sessions={} | candidates={} | {}ms",
                                res.mode,
                                res.sessions_scanned,
                                res.candidates.len(),
                                res.latency_ms
                            );
                            if let Some(ref fb) = res.fallback_reason {
                                println!("Note: {fb}");
                            }
                            for (i, c) in res.candidates.iter().enumerate() {
                                println!(
                                    "[{}] ({} · {} · {}) {}",
                                    i + 1,
                                    c.id,
                                    c.category,
                                    c.source_agent,
                                    c.suggested_line
                                );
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
            if refresh_cache {
                let target = resolve_target(&path);
                match refresh_project_memory_cache(&target) {
                    Ok(detail) => {
                        if json {
                            print_json(&detail.summary);
                        } else {
                            println!(
                                "Refreshed {} · trust={}/100 · sources={} · facts={}",
                                detail.summary.name,
                                detail.summary.trust_score,
                                detail.summary.total_sources,
                                detail.summary.total_facts
                            );
                        }
                    }
                    Err(err) => {
                        eprintln!("Error: {err}");
                        process::exit(1);
                    }
                }
                return;
            }
            if let Some(target_sym) = impact {
                let target = resolve_target(&path);
                match trace_code_impact(&target, &target_sym) {
                    Ok(report) => {
                        if json {
                            print_json(&report);
                        } else {
                            println!(
                                "Target: {} | Risk: {} | Blast radius: {} (direct={} transitive={}) | GodNode={}",
                                report.query,
                                report.risk_level,
                                report.total_blast_radius,
                                report.direct_dependents.len(),
                                report.transitive_dependents.len(),
                                report.is_god_node
                            );
                            println!("Reason: {}", report.risk_reason);
                            if !report.matched_files.is_empty() {
                                println!("Matched: {}", report.matched_files.join(", "));
                            }
                            for n in &report.direct_dependents {
                                println!("  [hop 1] {} ({})", n.path, n.community_label);
                            }
                            for n in &report.transitive_dependents {
                                println!("  [hop {}] {} ({} via {})", n.hop, n.path, n.community_label, n.via);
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
            if sync_rules {
                let target = resolve_target(&path);
                if dry_run {
                    match preview_canonical_rule_sync(&target, from.as_deref()) {
                        Ok(plan) => {
                            if json {
                                print_json(&plan);
                            } else {
                                println!(
                                    "Canonical: {} (exists={}, {} lines)",
                                    plan.canonical_rel_path,
                                    plan.canonical_exists,
                                    plan.canonical_line_count
                                );
                                for t in &plan.targets {
                                    println!(
                                        "  {:8} {:32} status={:8} changed_lines={}",
                                        t.id, t.rel_path, t.status, t.changed_lines
                                    );
                                }
                            }
                        }
                        Err(err) => {
                            eprintln!("Error: {err}");
                            process::exit(1);
                        }
                    }
                } else {
                    match apply_canonical_rule_sync(&target, from.as_deref(), &[], false) {
                        Ok(res) => {
                            if json {
                                print_json(&res);
                            } else {
                                println!("{}", res.message);
                                if let Some(ref uid) = res.undo_id {
                                    println!("Undo ID: {uid}");
                                }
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
            if let Some(hook_action) = hook {
                let target = resolve_target(&path);
                match hook_action.as_str() {
                    "status" => match get_memory_git_hook_status(&target) {
                        Ok(st) => {
                            if json {
                                print_json(&st);
                            } else {
                                println!(
                                    "git_repo={} installed={} hook_path={} graph_report_tracked={}",
                                    st.is_git_repo,
                                    st.installed,
                                    st.hook_path,
                                    st.graph_report_tracked
                                );
                            }
                        }
                        Err(err) => {
                            eprintln!("Error: {err}");
                            process::exit(1);
                        }
                    },
                    "install" => match install_memory_git_hook(&target, dry_run) {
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
                    "uninstall" => {
                        if dry_run {
                            match get_memory_git_hook_status(&target) {
                                Ok(st) => {
                                    let msg = if st.installed {
                                        format!("演练预览：将从 {} 移除 Cage 记忆同步钩子", st.hook_path)
                                    } else {
                                        "演练预览：未检测到已安装的 post-commit 钩子".into()
                                    };
                                    if json {
                                        print_json(&serde_json::json!({
                                            "ok": true,
                                            "installed": st.installed,
                                            "dry_run": true,
                                            "hook_path": st.hook_path,
                                            "message": msg,
                                        }));
                                    } else {
                                        println!("{msg}");
                                    }
                                }
                                Err(err) => {
                                    eprintln!("Error: {err}");
                                    process::exit(1);
                                }
                            }
                        } else {
                            match uninstall_memory_git_hook(&target) {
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
                            }
                        }
                    }
                    other => {
                        eprintln!("Unsupported --hook action: {other} (expected: status | install | uninstall)");
                        process::exit(1);
                    }
                }
                return;
            }
            if graph_report {
                let target = path.unwrap_or_else(|| {
                    cwd.as_ref()
                        .map(|d| d.display().to_string())
                        .unwrap_or_else(|| ".".into())
                });
                let eff_write = write && !dry_run;
                match export_project_graph_report(&target, eff_write) {
                    Ok(res) => {
                        if json {
                            print_json(&res);
                        } else if eff_write {
                            println!("{}", res.message);
                        } else {
                            println!("{}", res.markdown);
                        }
                    }
                    Err(err) => {
                        eprintln!("Error: {err}");
                        process::exit(1);
                    }
                }
                return;
            }
            if let Some(q) = ask {
                let target = path.unwrap_or_else(|| {
                    cwd.as_ref()
                        .map(|d| d.display().to_string())
                        .unwrap_or_else(|| ".".into())
                });
                match query_project_memory(&target, &q, ai) {
                    Ok(res) => {
                        if json {
                            print_json(&res);
                        } else {
                            println!(
                                "mode={} | docs={} | chunks={} | hits={} | {}ms",
                                res.mode,
                                res.total_docs_scanned,
                                res.total_chunks_scanned,
                                res.hits.len(),
                                res.latency_ms
                            );
                            if let Some(ref ans) = res.answer_md {
                                println!("\n{ans}\n");
                            }
                            for (i, h) in res.hits.iter().enumerate() {
                                println!(
                                    "[{}] {} · {} (L{}-L{}, score={}) matched={:?}",
                                    i + 1,
                                    h.source_label,
                                    h.heading,
                                    h.line_start,
                                    h.line_end,
                                    h.score,
                                    h.matched_terms
                                );
                                for l in h.snippet.lines().take(5) {
                                    println!("    {l}");
                                }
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
            if undo_list {
                let target_proj = resolve_target(&path);
                let entries = load_undo_history_for_project(&target_proj);
                if json {
                    print_json(&entries);
                } else if entries.is_empty() {
                    println!("当前项目暂无记忆修改撤销记录。");
                } else {
                    for e in &entries {
                        println!(
                            "{} | {} | {} | undone={} | {} ({} files)",
                            e.id,
                            e.action_kind,
                            e.timestamp,
                            e.undone,
                            e.summary,
                            e.files.len()
                        );
                    }
                }
                return;
            }
            if let Some(uid) = undo {
                if dry_run {
                    match cage_core::memory_fix::preview_undo_memory_edit_checked(&uid, force) {
                        Ok(entry) => {
                            let msg = format!("演练预览：将撤销记忆变更 {uid} (force={force})");
                            if json {
                                print_json(&serde_json::json!({
                                    "ok": true,
                                    "dry_run": true,
                                    "undo_id": uid,
                                    "force": force,
                                    "files": entry.files.len(),
                                    "message": msg
                                }));
                            } else {
                                println!("{msg}");
                            }
                        }
                        Err(err) => emit_mem_err(err),
                    }
                    return;
                }
                match undo_memory_edit_checked(&uid, force) {
                    Ok(res) => {
                        if json {
                            print_json(&res);
                        } else {
                            println!("{}", res.message);
                        }
                    }
                    Err(err) => emit_mem_err(err),
                }
                return;
            }
            if fix {
                let target = path.unwrap_or_else(|| {
                    cwd.as_ref()
                        .map(|d| d.display().to_string())
                        .unwrap_or_else(|| ".".into())
                });
                if let Err(err) = cage_core::memory_fix::validate_writable_project_root(&target) {
                    emit_mem_err(err);
                }
                match inspect_project_memory_fresh(&target) {
                    Ok(detail) => {
                        let items: Vec<BatchFixItem> = detail
                            .facts
                            .iter()
                            .filter_map(|f| {
                                if f.dismissed || !f.editable {
                                    return None;
                                }
                                let ln = f.line_number?;
                                let sf = f.suggested_fix.as_ref()?;
                                if sf.confidence != "high" {
                                    return None;
                                }
                                Some(BatchFixItem {
                                    source_path: f.source_path.clone(),
                                    line_number: ln,
                                    new_line: sf.replacement_line.clone(),
                                    expected_old_line: f.raw_line.clone(),
                                    expected_file_sha256: f.file_sha256.clone(),
                                })
                            })
                            .collect();
                        if items.is_empty() {
                            let res = cage_core::memory_fix::MemoryMutationResult {
                                ok: true,
                                dry_run,
                                undo_id: None,
                                changed_files: Vec::new(),
                                diffs: Vec::new(),
                                message: "没有可自动修复的高置信度漂移项".into(),
                            };
                            if json {
                                print_json(&res);
                            } else {
                                println!("{}。", res.message);
                            }
                            return;
                        }
                        match batch_apply_memory_fixes(&detail.summary.path, &items, dry_run) {
                            Ok(res) => {
                                if json {
                                    print_json(&res);
                                } else {
                                    println!("{}", res.message);
                                    for d in &res.diffs {
                                        println!("  {}:{}", d.label, d.line_number);
                                        println!("    - {}", d.old_line);
                                        println!("    + {}", d.new_line);
                                    }
                                    if let Some(uid) = res.undo_id {
                                        println!("  undo: cage memory --undo {uid}");
                                    }
                                }
                            }
                            Err(err) => emit_mem_err(err),
                        }
                    }
                    Err(err) => emit_mem_err(err),
                }
                return;
            }
            match path {
                Some(p) => match if fresh {
                    inspect_project_memory_fresh(&p)
                } else {
                    inspect_project_memory(&p)
                } {
                    Ok(detail) => {
                        if json {
                            print_json(&detail);
                        } else {
                            println!(
                                "{} | score={} | sources={} | facts={} | hallucinations={} | conflicts={} | auto_fixable={}",
                                detail.summary.name,
                                detail.summary.trust_score,
                                detail.summary.total_sources,
                                detail.summary.total_facts,
                                detail.summary.hallucinated_count,
                                detail.summary.conflict_count,
                                detail.auto_fixable_count
                            );
                            for f in detail.facts.iter().filter(|f| !f.dismissed).take(15) {
                                let fix_hint = f
                                    .suggested_fix
                                    .as_ref()
                                    .map(|sf| format!(" [fix: {} -> {}]", sf.old_token, sf.new_token))
                                    .unwrap_or_default();
                                println!(
                                    "  [{}][{}] {} ({}){}",
                                    f.status, f.category, f.title, f.source_label, fix_hint
                                );
                            }
                        }
                    }
                    Err(err) => emit_mem_err(err),
                },
                None => {
                    let ov = get_memory_overview(&[]);
                    if json {
                        print_json(&ov);
                    } else {
                        for p in &ov.projects {
                            println!(
                                "{:28} score={:3} src={:2} facts={:2} hall={:2} conf={:2}",
                                p.name,
                                p.trust_score,
                                p.total_sources,
                                p.total_facts,
                                p.hallucinated_count,
                                p.conflict_count
                            );
                        }
                    }
                }
            }
        }
        _ => unreachable!("routed to wrong command module"),
    }
}
