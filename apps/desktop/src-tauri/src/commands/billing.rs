use super::{
    refresh_budget_cache_snapshot, resolve_default_export_path, spawn_blocking_ok,
    spawn_blocking_res,
};
use crate::license::{self, LicenseState};
use crate::tray::{
    build_cost_export_from_report, expand_tilde_path, parse_cost_window, CostExportResult,
};
use cage_core::config::{
    delete_model_pricing_override as core_delete_model_pricing_override, load_config,
    upsert_model_pricing_override as core_upsert_model_pricing_override, CageConfig,
    ModelPricingOverride,
};
use cage_core::cost::{
    analyze_cache_waste, analyze_costs, default_cache_rates_for_pattern, CacheWasteReport,
    CostReport,
};
use cage_core::quota::{collect_subscription_quotas_cached, SubscriptionQuota};
use cage_core::report::{generate_weekly_report, WeeklyReportResult};
use std::path::{Path, PathBuf};
use tauri::AppHandle;

#[tauri::command]
pub(crate) async fn get_cost(days: Option<u32>) -> Result<CostReport, String> {
    spawn_blocking_ok("账单分析异常", move || analyze_costs(days)).await
}

#[tauri::command]
pub(crate) async fn get_cache_waste_report(days: Option<u32>) -> Result<CacheWasteReport, String> {
    spawn_blocking_ok("缓存浪费取证异常", move || {
        analyze_cache_waste(days.unwrap_or(7))
    })
    .await
}

pub(crate) fn validate_safe_export_path(
    path: &Path,
    allowed_exts: &[&str],
) -> Result<PathBuf, String> {
    cage_core::system::validate_safe_export_path(path, allowed_exts).map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) async fn export_weekly_report(
    days: u32,
    format: String,
    out_path: Option<String>,
) -> Result<WeeklyReportResult, String> {
    spawn_blocking_res("生成周报线程异常", move || -> Result<WeeklyReportResult, String> {
        let trimmed_fmt = format.trim();
        let is_html = trimmed_fmt.eq_ignore_ascii_case("html")
            || trimmed_fmt.eq_ignore_ascii_case("htm");
        let (ext, allowed_exts): (&str, &[&str]) = if is_html {
            ("html", &["html", "htm"])
        } else {
            ("md", &["md", "markdown"])
        };
        let pb = resolve_default_export_path(out_path, "weekly-report", ext);
        let safe_pb = validate_safe_export_path(&pb, allowed_exts)?;
        generate_weekly_report(days, &format, Some(&safe_pb)).map_err(|e| e.to_string())
    })
    .await
}

#[tauri::command]
pub(crate) async fn get_license() -> Result<LicenseState, String> {
    spawn_blocking_ok("读取授权信息异常", license::load_license).await
}

#[tauri::command]
pub(crate) async fn activate_license_key(key: String) -> Result<LicenseState, String> {
    spawn_blocking_res("激活授权线程异常", move || license::activate_license(&key)).await
}

#[tauri::command]
pub(crate) async fn clear_license_key() -> Result<LicenseState, String> {
    spawn_blocking_res("清除授权线程异常", license::deactivate_license).await
}

#[tauri::command]
pub(crate) async fn get_subscription_quotas() -> Result<Vec<SubscriptionQuota>, String> {
    spawn_blocking_ok("读取订阅配额异常", || {
        let cfg = load_config();
        collect_subscription_quotas_cached(&cfg, false)
    })
    .await
}

#[derive(serde::Deserialize)]
pub(crate) struct ModelPricingOverrideInput {
    model_pattern: String,
    input_per_m: f64,
    output_per_m: f64,
    #[serde(default)]
    cache_read_per_m: Option<f64>,
    #[serde(default)]
    cache_write_per_m: Option<f64>,
}

#[tauri::command]
pub(crate) async fn upsert_model_pricing_override(
    app: AppHandle,
    override_entry: ModelPricingOverrideInput,
) -> Result<CageConfig, String> {
    let cfg = spawn_blocking_res(
        "保存自定义定价失败",
        move || -> cage_core::Result<CageConfig> {
            let (default_cache_read, default_cache_write) = default_cache_rates_for_pattern(
                &override_entry.model_pattern,
                override_entry.input_per_m,
            );
            let entry = ModelPricingOverride {
                model_pattern: override_entry.model_pattern,
                input_per_m: override_entry.input_per_m,
                output_per_m: override_entry.output_per_m,
                cache_read_per_m: override_entry.cache_read_per_m.unwrap_or(default_cache_read),
                cache_write_per_m: override_entry
                    .cache_write_per_m
                    .unwrap_or(default_cache_write),
            };
            let cfg = core_upsert_model_pricing_override(entry)?;
            cage_core::sessions::invalidate_sessions_cache();
            refresh_budget_cache_snapshot(&cfg);
            Ok(cfg.masked_for_output())
        },
    )
    .await?;
    crate::tray::request_tray_summary_refresh(app);
    Ok(cfg)
}

#[tauri::command]
pub(crate) async fn delete_model_pricing_override(
    app: AppHandle,
    model_pattern: String,
) -> Result<CageConfig, String> {
    let cfg = spawn_blocking_res(
        "删除自定义定价失败",
        move || -> cage_core::Result<CageConfig> {
            core_delete_model_pricing_override(&model_pattern)?;
            cage_core::sessions::invalidate_sessions_cache();
            let cfg = load_config();
            refresh_budget_cache_snapshot(&cfg);
            Ok(cfg.masked_for_output())
        },
    )
    .await?;
    crate::tray::request_tray_summary_refresh(app);
    Ok(cfg)
}

#[tauri::command]
pub(crate) async fn export_cost_report(
    window: String,
    format: String,
    output_path: Option<String>,
) -> Result<CostExportResult, String> {
    let days = parse_cost_window(&window)?;
    spawn_blocking_res(
        "导出账单报告异常",
        move || -> Result<CostExportResult, String> {
            let report = analyze_costs(days);
            let mut res = build_cost_export_from_report(&report, &window, &format)?;
            if let Some(raw_out) = output_path
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
            {
                let path = expand_tilde_path(&raw_out);
                let safe_path = validate_safe_export_path(&path, &[res.format.as_str()])?;
                cage_core::system::ensure_non_symlink_parent_dirs(&safe_path)
                    .map_err(|e| format!("创建导出目录失败: {e}"))?;
                cage_core::system::write_private_export_file(&safe_path, res.content.as_bytes())
                    .map_err(|e| format!("写入导出文件失败: {e}"))?;
                res.written_path = Some(safe_path.display().to_string());
            }
            Ok(res)
        },
    )
    .await
}

