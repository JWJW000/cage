use crate::license;
use crate::tray::{build_cost_export_from_report, expand_tilde_path, parse_cost_window, CostExportResult};
use cage_core::config::{delete_model_pricing_override as core_delete_model_pricing_override, load_config, upsert_model_pricing_override as core_upsert_model_pricing_override, CageConfig, ModelPricingOverride};
use cage_core::cost::{analyze_cache_waste, analyze_cost_windows, analyze_costs, default_cache_rates_for_pattern, CacheWasteReport, CostReport};
use cage_core::quota::{collect_subscription_quotas_cached, SubscriptionQuota};
use cage_core::report::{generate_weekly_report, WeeklyReportResult};
use crate::license::LicenseState;
use std::fs;
use std::path::{Path, PathBuf};
use tauri::AppHandle;

#[tauri::command]
pub(crate) async fn get_cost(days: Option<u32>) -> Result<CostReport, String> {
    tauri::async_runtime::spawn_blocking(move || analyze_costs(days))
        .await
        .map_err(|e| format!("账单分析异常: {e}"))
}


#[tauri::command]
pub(crate) async fn get_cache_waste_report(days: Option<u32>) -> Result<CacheWasteReport, String> {
    tauri::async_runtime::spawn_blocking(move || analyze_cache_waste(days.unwrap_or(7)))
        .await
        .map_err(|e| format!("缓存浪费取证异常: {e}"))
}


pub(crate) fn validate_safe_export_path(path: &Path, allowed_exts: &[&str]) -> Result<PathBuf, String> {
    cage_core::system::validate_safe_export_path(path, allowed_exts).map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn export_weekly_report(
    days: u32,
    format: String,
    out_path: Option<String>,
) -> Result<WeeklyReportResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let ext = if format.eq_ignore_ascii_case("html") {
            "html"
        } else {
            "md"
        };
        let default_name = format!(
            "~/Downloads/cage-weekly-report-{}.{ext}",
            chrono::Local::now().format("%Y%m%d-%H%M%S")
        );
        let raw_target = out_path
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or(default_name);
        let out_pb = expand_tilde_path(&raw_target);
        let safe_pb = validate_safe_export_path(&out_pb, &["md", "markdown", "html", "htm"])?;
        generate_weekly_report(days, &format, Some(&safe_pb))
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("生成周报线程异常: {e}"))?
}


#[tauri::command]
pub(crate) async fn get_license() -> Result<LicenseState, String> {
    tauri::async_runtime::spawn_blocking(license::load_license)
        .await
        .map_err(|e| format!("读取授权信息异常: {e}"))
}


#[tauri::command]
pub(crate) async fn activate_license_key(key: String) -> Result<LicenseState, String> {
    tauri::async_runtime::spawn_blocking(move || license::activate_license(&key))
        .await
        .map_err(|e| format!("激活授权线程异常: {e}"))?
}


#[tauri::command]
pub(crate) async fn clear_license_key() -> Result<LicenseState, String> {
    tauri::async_runtime::spawn_blocking(license::deactivate_license)
        .await
        .map_err(|e| format!("清除授权线程异常: {e}"))?
}


#[tauri::command]
pub(crate) async fn get_subscription_quotas() -> Result<Vec<SubscriptionQuota>, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let cfg = load_config();
        collect_subscription_quotas_cached(&cfg, false)
    })
    .await
    .map_err(|e| format!("读取订阅配额异常: {e}"))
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
    let cfg = tauri::async_runtime::spawn_blocking(move || {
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
        let (t, _, d30, blk) = analyze_cost_windows(&cfg);
        cage_core::guard::write_budget_cache_snapshot_full(
            t.total.cost_usd,
            if blk.active { blk.cost_usd } else { 0.0 },
            d30.total.cost_usd,
        );
        Ok(cfg.masked_for_output())
    })
    .await
    .map_err(|e| format!("保存自定义定价失败: {e}"))?
    .map_err(|e: cage_core::CageError| e.to_string())?;
    crate::tray::request_tray_summary_refresh(app);
    Ok(cfg)
}


#[tauri::command]
pub(crate) async fn delete_model_pricing_override(
    app: AppHandle,
    model_pattern: String,
) -> Result<CageConfig, String> {
    let cfg = tauri::async_runtime::spawn_blocking(move || -> Result<CageConfig, String> {
        core_delete_model_pricing_override(&model_pattern).map_err(|e| e.to_string())?;
        cage_core::sessions::invalidate_sessions_cache();
        let cfg = load_config();
        let (t, _, d30, blk) = analyze_cost_windows(&cfg);
        cage_core::guard::write_budget_cache_snapshot_full(
            t.total.cost_usd,
            if blk.active { blk.cost_usd } else { 0.0 },
            d30.total.cost_usd,
        );
        Ok(cfg.masked_for_output())
    })
    .await
    .map_err(|e| format!("删除自定义定价失败: {e}"))??;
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
    tauri::async_runtime::spawn_blocking(move || -> Result<CostExportResult, String> {
        let report = analyze_costs(days);
        let mut res = build_cost_export_from_report(&report, &window, &format)?;
        if let Some(raw_out) = output_path.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
            let path = expand_tilde_path(&raw_out);
            let safe_path = validate_safe_export_path(&path, &[res.format.as_str()])?;
            if let Some(parent) = safe_path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent).map_err(|e| format!("创建导出目录失败: {e}"))?;
                }
            }
            cage_core::system::write_private_export_file(&safe_path, res.content.as_bytes())
                .map_err(|e| format!("写入导出文件失败: {e}"))?;
            res.written_path = Some(safe_path.display().to_string());
        }
        Ok(res)
    })
    .await
    .map_err(|e| format!("导出账单报告异常: {e}"))?
}

