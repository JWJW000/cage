use super::{
    normalize_rel_uri, parse_fail_on, severity_rank, CiCheckOptions, CiCheckReport,
    CiEngineSummary, CiFinding,
};
use crate::audit::Severity;
use crate::{CageError, Result};
use chrono::Utc;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

fn skipped_engine(engine: &str) -> (CiEngineSummary, Vec<CiFinding>) {
    (
        CiEngineSummary {
            engine: engine.into(),
            status: "skipped".into(),
            finding_count: 0,
            detail: "已跳过".into(),
        },
        Vec::new(),
    )
}

fn engine_status(findings: &[CiFinding], fail_rank: u8) -> &'static str {
    if findings
        .iter()
        .any(|f| severity_rank(f.severity) >= fail_rank)
    {
        "fail"
    } else if !findings.is_empty() {
        "warn"
    } else {
        "pass"
    }
}

fn run_secrets_engine(
    root_ref: &Path,
    rs: &str,
    staged: bool,
    br: Option<&str>,
    has_git_dir: bool,
    fail_rank: u8,
) -> (CiEngineSummary, Vec<CiFinding>) {
    match crate::git_gate::scan_git_diff_secrets(rs, staged, br) {
        Ok(rep) => {
            let findings: Vec<CiFinding> = rep
                .findings
                .into_iter()
                .map(|f| CiFinding {
                    rule_id: f.rule_id,
                    engine: "secrets".into(),
                    severity: f.severity,
                    file: Some(normalize_rel_uri(root_ref, &f.file)),
                    line: if f.line > 0 { Some(f.line) } else { None },
                    title: f.label,
                    detail: format!("检测到疑似敏感凭据或禁入文件 · {}", f.masked_preview),
                    remediation: "移除明文凭据并轮换已暴露密钥，或将本地凭据文件加入 .gitignore"
                        .into(),
                })
                .collect();
            let status = engine_status(&findings, fail_rank);
            let detail = format!(
                "扫描 {} 文件 · {} 项发现",
                rep.scanned_files,
                findings.len()
            );
            (
                CiEngineSummary {
                    engine: "secrets".into(),
                    status: status.into(),
                    finding_count: findings.len(),
                    detail,
                },
                findings,
            )
        }
        Err(err) => {
            let is_safety = matches!(err, CageError::SafetyBlocked(_));
            let must_fail = is_safety || staged || br.is_some() || has_git_dir;
            let safe_err = crate::guard::redact_secrets_in_text(&err.to_string());
            if must_fail {
                let sev = if is_safety {
                    Severity::Critical
                } else {
                    Severity::High
                };
                let rule_id = if is_safety {
                    "CAGE-CI-BLOCKED"
                } else {
                    "CAGE-CI-ENGINE-ERR"
                };
                let f = CiFinding {
                    rule_id: rule_id.into(),
                    engine: "secrets".into(),
                    severity: sev,
                    file: None,
                    line: None,
                    title: "密钥扫描引擎异常或命中安全拦截".into(),
                    detail: safe_err.clone(),
                    remediation: "检查 Git 基准分支是否存在并确认仓库内无非法符号链接或参数。"
                        .into(),
                };
                (
                    CiEngineSummary {
                        engine: "secrets".into(),
                        status: "fail".into(),
                        finding_count: 1,
                        detail: format!("Git Diff 扫描失败 · {safe_err}"),
                    },
                    vec![f],
                )
            } else {
                (
                    CiEngineSummary {
                        engine: "secrets".into(),
                        status: "warn".into(),
                        finding_count: 0,
                        detail: format!("未执行 Git Diff 扫描 · {safe_err}"),
                    },
                    Vec::new(),
                )
            }
        }
    }
}

fn run_trust_engine(
    root_ref: &Path,
    rs: &str,
    staged: bool,
    br: Option<&str>,
    has_git_dir: bool,
    fail_rank: u8,
) -> (CiEngineSummary, Vec<CiFinding>) {
    let trust_audit_res = if staged && br.is_none() && has_git_dir {
        crate::git_gate::audit_staged_repo_trust_report(root_ref)
    } else {
        crate::skills_guard::audit_repo_trust(rs)
    };
    match trust_audit_res {
        Ok(rep) => {
            let findings: Vec<CiFinding> = rep
                .findings
                .into_iter()
                .map(|f| CiFinding {
                    rule_id: f.id,
                    engine: "trust".into(),
                    severity: f.severity,
                    file: if f.file.trim().is_empty() {
                        None
                    } else {
                        Some(normalize_rel_uri(root_ref, &f.file))
                    },
                    line: None,
                    title: f.title,
                    detail: crate::guard::redact_secrets_in_text(&f.detail),
                    remediation: f.remediation,
                })
                .collect();
            let status = engine_status(&findings, fail_rank);
            (
                CiEngineSummary {
                    engine: "trust".into(),
                    status: status.into(),
                    finding_count: findings.len(),
                    detail: format!(
                        "信任分 {}/100 · 检查 {} 文件 · {} 项风险",
                        rep.score,
                        rep.checked_files,
                        findings.len()
                    ),
                },
                findings,
            )
        }
        Err(err) => {
            let sev = if matches!(err, CageError::SafetyBlocked(_)) {
                Severity::Critical
            } else {
                Severity::High
            };
            let safe_err = crate::guard::redact_secrets_in_text(&err.to_string());
            let f = CiFinding {
                rule_id: "CAGE-CI-ENGINE-ERR".into(),
                engine: "trust".into(),
                severity: sev,
                file: None,
                line: None,
                title: "仓库信任审计引擎异常".into(),
                detail: safe_err.clone(),
                remediation: "排查目标仓库目录权限及非法链接后重试。".into(),
            };
            (
                CiEngineSummary {
                    engine: "trust".into(),
                    status: "fail".into(),
                    finding_count: 1,
                    detail: format!("信任扫描失败 · {safe_err}"),
                },
                vec![f],
            )
        }
    }
}

fn run_policy_engine(
    root_ref: &Path,
    rs: &str,
    staged: bool,
    br: Option<&str>,
    has_git_dir: bool,
    fail_rank: u8,
) -> (CiEngineSummary, Vec<CiFinding>) {
    let policy_res = if staged && br.is_none() && has_git_dir {
        crate::git_gate::read_staged_policy_blob(root_ref)
            .and_then(|blob| crate::policy::inspect_repo_policy_bytes(rs, blob))
    } else {
        crate::policy::inspect_repo_policy(rs)
    };
    match policy_res {
        Ok(rep) => {
            let mut findings = Vec::new();
            if let Some(ref pe) = rep.parse_error {
                findings.push(CiFinding {
                    rule_id: "CAGE-POLICY-SYNTAX".into(),
                    engine: "policy".into(),
                    severity: Severity::Critical,
                    file: Some(".cage.toml".into()),
                    line: Some(1),
                    title: ".cage.toml 语法错误".into(),
                    detail: crate::guard::redact_secrets_in_text(pe),
                    remediation: "修复 .cage.toml TOML 语法后重新验证".into(),
                });
            }
            for hr in &rep.high_risk_relaxations {
                findings.push(CiFinding {
                    rule_id: "CAGE-POLICY-RELAX".into(),
                    engine: "policy".into(),
                    severity: Severity::High,
                    file: Some(".cage.toml".into()),
                    line: None,
                    title: "仓级策略包含高危放宽项".into(),
                    detail: crate::guard::redact_secrets_in_text(hr),
                    remediation: "移除高危 allowed_write_paths 或凭据/注入 pass_env".into(),
                });
            }
            if rep.trust_state != "trusted" {
                for rel in &rep.ignored_relaxations {
                    if rel.contains("env_policy = inherit") || rel.contains("MCP allow") {
                        findings.push(CiFinding {
                            rule_id: "CAGE-POLICY-UNTRUSTED-RELAX".into(),
                            engine: "policy".into(),
                            severity: Severity::Medium,
                            file: Some(".cage.toml".into()),
                            line: None,
                            title: "未信任仓级策略尝试放宽安全边界".into(),
                            detail: crate::guard::redact_secrets_in_text(rel),
                            remediation: "在 PR 中移除 env_policy = inherit / MCP allow 通配放行，或由维护者审计后显式信任".into(),
                        });
                    }
                }
            }
            if rep.trust_state == "tampered" {
                findings.push(CiFinding {
                    rule_id: "CAGE-POLICY-TAMPER".into(),
                    engine: "policy".into(),
                    severity: Severity::Medium,
                    file: Some(".cage.toml".into()),
                    line: None,
                    title: ".cage.toml 哈希已变更".into(),
                    detail: "策略文件内容与本地信任摘要不一致，放宽项已自动失效".into(),
                    remediation: "审核 .cage.toml 变更后按需执行 cage policy trust".into(),
                });
            }
            let status = engine_status(&findings, fail_rank);
            let detail = if !rep.exists {
                "未配置 .cage.toml".into()
            } else {
                format!(
                    "{} · 生效 {} 项收紧",
                    rep.trust_state,
                    rep.applied_tightenings.len()
                )
            };
            (
                CiEngineSummary {
                    engine: "policy".into(),
                    status: status.into(),
                    finding_count: findings.len(),
                    detail,
                },
                findings,
            )
        }
        Err(err) => {
            let is_safety = matches!(err, CageError::SafetyBlocked(_));
            let safe_err = crate::guard::redact_secrets_in_text(&err.to_string());
            let f = CiFinding {
                rule_id: if is_safety {
                    "CAGE-POLICY-BLOCKED"
                } else {
                    "CAGE-CI-ENGINE-ERR"
                }
                .into(),
                engine: "policy".into(),
                severity: if is_safety {
                    Severity::Critical
                } else {
                    Severity::High
                },
                file: Some(".cage.toml".into()),
                line: None,
                title: ".cage.toml 安全校验失败".into(),
                detail: safe_err.clone(),
                remediation: "确保 .cage.toml 为仓内普通文件且不超过 128 KB 安全上限。".into(),
            };
            (
                CiEngineSummary {
                    engine: "policy".into(),
                    status: "fail".into(),
                    finding_count: 1,
                    detail: format!("策略检查失败 · {safe_err}"),
                },
                vec![f],
            )
        }
    }
}

fn format_impact_result(
    root_ref: &Path,
    staged: bool,
    br: Option<&str>,
    fail_rank: u8,
    res: Result<crate::memory_graph::GitDiffImpactReport>,
) -> (CiEngineSummary, Vec<CiFinding>) {
    match res {
        Ok(rep) => {
            let mut findings = Vec::new();
            if rep.god_nodes_touched > 0 {
                let first_god = rep
                    .changed_files
                    .iter()
                    .find(|c| c.is_god_node)
                    .map(|c| normalize_rel_uri(root_ref, &c.path));
                findings.push(CiFinding {
                    rule_id: "CAGE-IMPACT-GODNODE".into(),
                    engine: "impact".into(),
                    severity: Severity::Medium,
                    file: first_god,
                    line: None,
                    title: format!("变更触及 {} 个高耦合核心枢纽文件", rep.god_nodes_touched),
                    detail: format!(
                        "影响半径 {} 文件 · {} 直接依赖 · {} 间接依赖",
                        rep.total_blast_radius,
                        rep.direct_dependents.len(),
                        rep.transitive_dependents.len()
                    ),
                    remediation: "重点回归核心依赖模块的集成测试与接口兼容性".into(),
                });
            }
            for hint in rep.stale_doc_hints.iter().take(5) {
                findings.push(CiFinding {
                    rule_id: "CAGE-IMPACT-STALE-DOC".into(),
                    engine: "impact".into(),
                    severity: Severity::Low,
                    file: Some(normalize_rel_uri(root_ref, &hint.doc_path)),
                    line: None,
                    title: "代码变更可能导致规范文档过时".into(),
                    detail: hint.reason.clone(),
                    remediation: "核查并同步更新受影响的架构或规范文档".into(),
                });
            }
            let status = engine_status(&findings, fail_rank);
            (
                CiEngineSummary {
                    engine: "impact".into(),
                    status: status.into(),
                    finding_count: findings.len(),
                    detail: format!(
                        "{} 变更 · 影响半径 {} · 枢纽 {}",
                        rep.changed_files.len(),
                        rep.total_blast_radius,
                        rep.god_nodes_touched
                    ),
                },
                findings,
            )
        }
        Err(err) => {
            let is_safety = matches!(err, CageError::SafetyBlocked(_));
            let safe_err = crate::guard::redact_secrets_in_text(&err.to_string());
            if is_safety || staged || br.is_some() {
                let sev = if is_safety {
                    Severity::Critical
                } else {
                    Severity::High
                };
                let rule_id = if is_safety {
                    "CAGE-CI-BLOCKED"
                } else {
                    "CAGE-CI-ENGINE-ERR"
                };
                (
                    CiEngineSummary {
                        engine: "impact".into(),
                        status: "fail".into(),
                        finding_count: 1,
                        detail: format!("影响面分析失败 · {safe_err}"),
                    },
                    vec![CiFinding {
                        rule_id: rule_id.into(),
                        engine: "impact".into(),
                        severity: sev,
                        file: None,
                        line: None,
                        title: "代码影响面分析引擎异常或命中安全拦截".into(),
                        detail: safe_err,
                        remediation: "检查 Git 基准分支参数与仓库状态。".into(),
                    }],
                )
            } else {
                (
                    CiEngineSummary {
                        engine: "impact".into(),
                        status: "pass".into(),
                        finding_count: 0,
                        detail: "无 Git 变更影响数据".into(),
                    },
                    Vec::new(),
                )
            }
        }
    }
}

fn run_memory_and_impact_engines(
    root_ref: &Path,
    rs: &str,
    staged: bool,
    br: Option<&str>,
    run_impact: bool,
    run_memory: bool,
    fail_rank: u8,
) -> ((CiEngineSummary, Vec<CiFinding>), (CiEngineSummary, Vec<CiFinding>)) {
    if !run_impact && !run_memory {
        return (skipped_engine("impact"), skipped_engine("memory"));
    }

    if run_impact && !run_memory {
        let imp = format_impact_result(
            root_ref,
            staged,
            br,
            fail_rank,
            crate::memory_graph::analyze_git_diff_impact_with_options(rs, br, staged),
        );
        return (imp, skipped_engine("memory"));
    }

    let (detail_res, diff_res) = std::thread::scope(|s2| {
        let h_det = s2.spawn(|| {
            if run_impact {
                let key = root_ref.display().to_string();
                crate::memory::invalidate_project_memory_cache(&key);
            }
            crate::memory::inspect_project_memory(rs)
        });
        let h_diff = s2.spawn(|| {
            if run_impact {
                Some(crate::memory_graph::collect_git_changed_files(
                    root_ref, br, staged,
                ))
            } else {
                None
            }
        });
        (h_det.join().ok(), h_diff.join().ok())
    });

    let mem_out = match &detail_res {
        None => panic_engine_result("memory"),
        Some(Ok(detail)) => {
            let mut findings = Vec::new();
            for fact in detail
                .facts
                .iter()
                .filter(|f| {
                    !f.dismissed && matches!(f.status.as_str(), "hallucinated" | "conflict")
                })
                .take(25)
            {
                let (rid, sev, title) = if fact.status == "conflict" {
                    (
                        "CAGE-MEM-CONFLICT",
                        Severity::Medium,
                        "项目记忆文档存在冲突规则",
                    )
                } else {
                    (
                        "CAGE-MEM-DRIFT",
                        Severity::Medium,
                        "项目记忆引用了不存在的路径或过时事实",
                    )
                };
                findings.push(CiFinding {
                    rule_id: rid.into(),
                    engine: "memory".into(),
                    severity: sev,
                    file: Some(normalize_rel_uri(root_ref, &fact.source_path)),
                    line: fact.line_number,
                    title: title.into(),
                    detail: crate::guard::redact_secrets_in_text(&fact.evidence),
                    remediation: fact
                        .suggested_fix
                        .as_ref()
                        .map(|sf| sf.label.clone())
                        .unwrap_or_else(|| "更新文档使其与真实仓库结构一致".into()),
                });
            }
            let status = engine_status(&findings, fail_rank);
            (
                CiEngineSummary {
                    engine: "memory".into(),
                    status: status.into(),
                    finding_count: findings.len(),
                    detail: format!(
                        "可信分 {}/100 · {} 漂移 · {} 冲突",
                        detail.summary.trust_score,
                        detail.summary.hallucinated_count,
                        detail.summary.conflict_count
                    ),
                },
                findings,
            )
        }
        Some(Err(CageError::SafetyBlocked(msg))) => {
            let safe_msg = crate::guard::redact_secrets_in_text(msg);
            let f = CiFinding {
                rule_id: "CAGE-CI-BLOCKED".into(),
                engine: "memory".into(),
                severity: Severity::Critical,
                file: None,
                line: None,
                title: "记忆核验触发安全拦截".into(),
                detail: safe_msg.clone(),
                remediation: "检查目标仓库符号链接与目录边界后重试。".into(),
            };
            (
                CiEngineSummary {
                    engine: "memory".into(),
                    status: "fail".into(),
                    finding_count: 1,
                    detail: format!("安全拦截 · {safe_msg}"),
                },
                vec![f],
            )
        }
        Some(Err(err)) => {
            let safe_msg = crate::guard::redact_secrets_in_text(&err.to_string());
            let f = CiFinding {
                rule_id: "CAGE-CI-ENGINE-ERR".into(),
                engine: "memory".into(),
                severity: Severity::High,
                file: None,
                line: None,
                title: "记忆核验引擎执行失败".into(),
                detail: safe_msg.clone(),
                remediation: "检查目标仓库记忆文档完整性与访问权限后重试。".into(),
            };
            (
                CiEngineSummary {
                    engine: "memory".into(),
                    status: "fail".into(),
                    finding_count: 1,
                    detail: format!("记忆核验失败 · {safe_msg}"),
                },
                vec![f],
            )
        }
    };

    let imp_out = if !run_impact {
        skipped_engine("impact")
    } else {
        match (&detail_res, diff_res) {
            (None, _) | (_, None) => panic_engine_result("impact"),
            (Some(Ok(detail)), Some(Some(Ok((label_ref, raw_changed))))) => format_impact_result(
                root_ref,
                staged,
                br,
                fail_rank,
                crate::memory_graph::analyze_git_diff_impact_with_detail(
                    detail,
                    label_ref,
                    raw_changed,
                    staged,
                ),
            ),
            (_, Some(Some(Err(e)))) => format_impact_result(root_ref, staged, br, fail_rank, Err(e)),
            (Some(Err(CageError::SafetyBlocked(msg))), _) => format_impact_result(
                root_ref,
                staged,
                br,
                fail_rank,
                Err(CageError::SafetyBlocked(msg.clone())),
            ),
            (Some(Err(e)), _) => format_impact_result(
                root_ref,
                staged,
                br,
                fail_rank,
                Err(CageError::Command(e.to_string())),
            ),
            (_, Some(None)) => panic_engine_result("impact"),
        }
    };

    (imp_out, mem_out)
}

fn panic_engine_result(engine: &str) -> (CiEngineSummary, Vec<CiFinding>) {
    let f = CiFinding {
        rule_id: "CAGE-CI-PANIC".into(),
        engine: engine.into(),
        severity: Severity::Critical,
        file: None,
        line: None,
        title: format!("{engine} 扫描引擎线程异常终止"),
        detail: "子线程 panic，已按 fail-closed 拦截".into(),
        remediation: "检查目标仓库异常文件并反馈日志。".into(),
    };
    (
        CiEngineSummary {
            engine: engine.into(),
            status: "fail".into(),
            finding_count: 1,
            detail: "线程异常".into(),
        },
        vec![f],
    )
}

/// Run Cage's 5 deterministic zero-LLM security & quality engines in parallel:
/// `secrets`, `trust`, `policy`, `impact`, and `memory`.
pub fn run_ci_check(opts: &CiCheckOptions) -> Result<CiCheckReport> {
    let t0 = Instant::now();
    let canon_input =
        fs::canonicalize(&opts.repo_path).unwrap_or_else(|_| PathBuf::from(&opts.repo_path));
    if !canon_input.is_dir() {
        return Err(CageError::NotFound(format!(
            "仓库目录不存在：{}",
            canon_input.display()
        )));
    }
    let git_top = crate::system::resolve_git_toplevel_checked(&canon_input)?;
    let has_git_dir = git_top.is_some()
        || canon_input.join(".git").symlink_metadata().is_ok()
        || crate::system::safe_git_cmd(&canon_input)
            .args(["rev-parse", "--git-dir"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
    let root = git_top.unwrap_or(canon_input);
    let root_str = root.display().to_string();
    let skip_set: HashSet<String> = opts
        .skip_checks
        .iter()
        .flat_map(|s| s.split(','))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let unknown_skips: Vec<&str> = skip_set
        .iter()
        .map(String::as_str)
        .filter(|s| !matches!(*s, "secrets" | "trust" | "policy" | "impact" | "memory"))
        .collect();
    if !unknown_skips.is_empty() {
        return Err(CageError::Command(format!(
            "未知的 --skip 检查项：{}（支持：secrets, trust, policy, impact, memory）",
            unknown_skips.join(", ")
        )));
    }
    let (fail_on_norm, fail_rank) = parse_fail_on(&opts.fail_on)?;
    let base_ref = opts
        .base_ref
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let staged = opts.staged;
    if staged && base_ref.is_some() {
        return Err(CageError::Command(
            "参数冲突：--staged 与 --base 不能同时使用".into(),
        ));
    }

    let run_secrets = !skip_set.contains("secrets");
    let run_trust = !skip_set.contains("trust");
    let run_policy = !skip_set.contains("policy");
    let run_impact = !skip_set.contains("impact");
    let run_memory = !skip_set.contains("memory");

    let (sec_res, trust_res, pol_res, imp_res, mem_res) = std::thread::scope(|s| {
        let root_ref = root.as_path();
        let rs = root_str.as_str();
        let br = base_ref.as_deref();

        let h_sec = s.spawn(move || {
            if !run_secrets {
                skipped_engine("secrets")
            } else {
                run_secrets_engine(root_ref, rs, staged, br, has_git_dir, fail_rank)
            }
        });
        let h_trust = s.spawn(move || {
            if !run_trust {
                skipped_engine("trust")
            } else {
                run_trust_engine(root_ref, rs, staged, br, has_git_dir, fail_rank)
            }
        });
        let h_pol = s.spawn(move || {
            if !run_policy {
                skipped_engine("policy")
            } else {
                run_policy_engine(root_ref, rs, staged, br, has_git_dir, fail_rank)
            }
        });
        let h_mem_imp = s.spawn(move || {
            run_memory_and_impact_engines(
                root_ref, rs, staged, br, run_impact, run_memory, fail_rank,
            )
        });

        let (imp_res, mem_res) = h_mem_imp
            .join()
            .unwrap_or_else(|_| (panic_engine_result("impact"), panic_engine_result("memory")));
        (
            h_sec
                .join()
                .unwrap_or_else(|_| panic_engine_result("secrets")),
            h_trust
                .join()
                .unwrap_or_else(|_| panic_engine_result("trust")),
            h_pol
                .join()
                .unwrap_or_else(|_| panic_engine_result("policy")),
            imp_res,
            mem_res,
        )
    });

    let engines = vec![sec_res.0, trust_res.0, pol_res.0, imp_res.0, mem_res.0];
    let mut findings = Vec::new();
    findings.extend(sec_res.1);
    findings.extend(trust_res.1);
    findings.extend(pol_res.1);
    findings.extend(imp_res.1);
    findings.extend(mem_res.1);
    findings.sort_by(|a, b| {
        severity_rank(b.severity)
            .cmp(&severity_rank(a.severity))
            .then(a.engine.cmp(&b.engine))
            .then(a.rule_id.cmp(&b.rule_id))
    });

    let critical_count = findings
        .iter()
        .filter(|f| f.severity == Severity::Critical)
        .count();
    let high_count = findings
        .iter()
        .filter(|f| f.severity == Severity::High)
        .count();
    let medium_count = findings
        .iter()
        .filter(|f| f.severity == Severity::Medium)
        .count();
    let low_count = findings
        .iter()
        .filter(|f| f.severity == Severity::Low)
        .count();
    let passed = !engines.iter().any(|e| e.status == "fail")
        && !findings
            .iter()
            .any(|f| severity_rank(f.severity) >= fail_rank);

    Ok(CiCheckReport {
        generated_at: Utc::now(),
        repo_path: root_str,
        base_ref,
        staged,
        fail_on: fail_on_norm,
        passed,
        latency_ms: t0.elapsed().as_millis() as u64,
        critical_count,
        high_count,
        medium_count,
        low_count,
        engines,
        findings,
    })
}
