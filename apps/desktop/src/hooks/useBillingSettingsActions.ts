import { useCallback, useMemo, useRef, type Dispatch, type SetStateAction, type MutableRefObject } from "react";
import { invoke } from "@tauri-apps/api/core";
import { loadDemoData } from "../demoLoader";
import { IS_DEMO, IS_TAURI, downloadTextFile } from "../lib/demoDlp";
import type { ToastMsg } from "../lib/viewRegistry";
import { fmtBytes } from "../utils";
import type {
  AppUpdateInfo,
  AppUpdateInstallResult,
  CageConfig,
  CleanResult,
  CleanerReport,
  CostExportResult,
  CostReport,
  LicenseState,
  LlmFetchModelsResult,
  LlmProviderConfig,
  LlmTestResult,
  LocalImportPick,
  LocalImportResult,
  LocalImportSource,
  ModelPricingOverride,
  ModelPricingOverrideInput,
  StatusSnapshot,
  WeeklyReportResult,
} from "../types";

export interface BillingSettingsActionsDeps {
  status: StatusSnapshot | null;
  costWindow: string;
  allCostReport: CostReport | null;
  configSaveTimer: MutableRefObject<number | null>;
  configWriteSeqRef: MutableRefObject<number>;
  configSaveInFlightCountRef: MutableRefObject<number>;
  inFlightConfigSaveRef: MutableRefObject<Promise<void> | null>;
  pendingConfigDraftRef: MutableRefObject<CageConfig | null>;
  flushPendingConfigSave: () => Promise<void>;
  setStatus: Dispatch<SetStateAction<StatusSnapshot | null>>;
  setCostWindow: Dispatch<SetStateAction<string>>;
  setAllCostReport: Dispatch<SetStateAction<CostReport | null>>;
  setLoadingAllCost: Dispatch<SetStateAction<boolean>>;
  setLicense: Dispatch<SetStateAction<LicenseState | null>>;
  setUpdateInfo: Dispatch<SetStateAction<AppUpdateInfo | null>>;
  setCheckingUpdate: Dispatch<SetStateAction<boolean>>;
  setInstallingUpdate: Dispatch<SetStateAction<boolean>>;
  setCageCliPath: Dispatch<SetStateAction<string | null>>;
  setInstallingCli: Dispatch<SetStateAction<boolean>>;
  setRefreshing: Dispatch<SetStateAction<boolean>>;
  refresh: (silent?: boolean, force?: boolean) => Promise<void>;
  showToast: (text: string, tone?: ToastMsg["tone"], undoId?: string) => void;
}

export function useBillingSettingsActions(deps: BillingSettingsActionsDeps) {
  const {
    status,
    costWindow,
    allCostReport,
    configSaveTimer,
    configWriteSeqRef,
    configSaveInFlightCountRef,
    inFlightConfigSaveRef,
    pendingConfigDraftRef,
    flushPendingConfigSave,
    setStatus,
    setCostWindow,
    setAllCostReport,
    setLoadingAllCost,
    setLicense,
    setUpdateInfo,
    setCheckingUpdate,
    setInstallingUpdate,
    setCageCliPath,
    setInstallingCli,
    setRefreshing,
    refresh,
    showToast,
  } = deps;

  const allCostSeqRef = useRef(0);
  const inFlightRef = useRef<Set<string>>(new Set());

  const handleCheckUpdate = useCallback(
    async (silent = false) => {
      if (IS_DEMO) {
        const mod = await loadDemoData();
        setUpdateInfo(mod.DEMO_UPDATE_INFO);
        if (!silent) {
          showToast(`发现新版本 v${mod.DEMO_UPDATE_INFO.latest_version}`, "info");
        }
        return;
      }
      if (!IS_TAURI) return;
      if (!silent) setCheckingUpdate(true);
      try {
        const info = await invoke<AppUpdateInfo>("check_app_update");
        setUpdateInfo(info);
        if (!silent) {
          showToast(
            info.has_update
              ? `发现新版本 v${info.latest_version}，可在「设置与授权 → 软件更新」一键升级`
              : `当前已是最新版本 · v${info.current_version}`,
            info.has_update ? "info" : "ok"
          );
        }
      } catch (e) {
        if (!silent) showToast(`检查更新失败：${String(e)}`, "err");
      } finally {
        if (!silent) setCheckingUpdate(false);
      }
    },
    [showToast]
  );


  const handleInstallUpdate = useCallback(
    async (dryRun: boolean) => {
      if (IS_DEMO) {
        showToast(
          dryRun
            ? "预览：将下载并更新至 v0.7.0"
            : "已完成应用内更新",
          dryRun ? "info" : "ok"
        );
        if (!dryRun) {
          setUpdateInfo((prev) =>
            prev ? { ...prev, current_version: prev.latest_version, has_update: false } : prev
          );
        }
        return;
      }
      if (!IS_TAURI) return;
      const opKey = dryRun ? "install-update:dry" : "install-update:apply";
      if (inFlightRef.current.has(opKey)) return;
      inFlightRef.current.add(opKey);
      setInstallingUpdate(true);
      try {
        const res = await invoke<AppUpdateInstallResult>("install_app_update", { dryRun });
        showToast(res.message, dryRun ? "info" : "ok");
      } catch (e) {
        showToast(`更新失败：${String(e)}`, "err");
      } finally {
        inFlightRef.current.delete(opKey);
        setInstallingUpdate(false);
      }
    },
    [showToast]
  );


  const handleOpenExternalUrl = useCallback(
    async (url: string) => {
      if (IS_DEMO) {
        showToast(`将在浏览器打开 ${url}`, "info");
        return;
      }
      try {
        const msg = await invoke<string>("open_external_url", { url });
        showToast(msg, "info");
      } catch (e) {
        showToast(String(e), "err");
      }
    },
    [showToast]
  );

  const handleCopy = useCallback(
    async (text: string, label: string) => {
      try {
        await navigator.clipboard.writeText(text);
        showToast(`已复制${label}`);
      } catch {
        showToast("剪贴板不可用，请手动复制", "err");
      }
    },
    [showToast]
  );


  const activeCost = useMemo<CostReport | null>(() => {
    if (!status) return null;
    if (costWindow === "7") return status.cost_7d;
    if (costWindow === "all" && allCostReport) return allCostReport;
    return status.cost_30d;
  }, [status, costWindow, allCostReport]);


  const handleWindowChange = useCallback(
    async (win: string) => {
      const seq = ++allCostSeqRef.current;
      setCostWindow(win);
      if (win !== "all") {
        setLoadingAllCost(false);
        return;
      }
      if (IS_DEMO) {
        const mod = await loadDemoData();
        if (allCostSeqRef.current !== seq) return;
        setAllCostReport(mod.DEMO_COST_ALL);
        return;
      }
      if (IS_TAURI) {
        setLoadingAllCost(true);
        try {
          const allCost = await invoke<CostReport>("get_cost", { days: null });
          if (allCostSeqRef.current !== seq) return;
          setAllCostReport(allCost);
        } catch (e) {
          if (allCostSeqRef.current === seq) {
            showToast(`读取全部历史失败：${String(e)}`, "err");
          }
        } finally {
          if (allCostSeqRef.current === seq) {
            setLoadingAllCost(false);
          }
        }
      }
    },
    [showToast]
  );


  const handleExportCost = useCallback(
    async (format: "csv" | "json") => {
      if (!IS_TAURI || IS_DEMO) return;
      const win = costWindow === "all" ? "all" : `${costWindow}d`;
      const now = new Date();
      const pad = (n: number) => String(n).padStart(2, "0");
      const stamp = `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}-${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}`;
      const outputPath = `~/Downloads/cage-cost-${win}-${stamp}.${format}`;
      try {
        const res = await invoke<CostExportResult>("export_cost_report", {
          window: win,
          format,
          outputPath,
        });
        showToast(`已导出至 ${res.written_path ?? res.file_name}`);
      } catch (e) {
        showToast(`导出账单失败：${String(e)}`, "err");
      }
    },
    [costWindow, showToast]
  );

  const handleSaveConfig = useCallback(
    (next: CageConfig) => {
      const seq = ++configWriteSeqRef.current;
      pendingConfigDraftRef.current = next;
      setStatus((prev) => (prev ? { ...prev, config: next } : prev));
      if (configSaveTimer.current) window.clearTimeout(configSaveTimer.current);
      if (IS_DEMO) {
        configSaveTimer.current = window.setTimeout(() => {
          configSaveTimer.current = null;
          pendingConfigDraftRef.current = null;
          if (configWriteSeqRef.current === seq) {
            showToast("已更新偏好配置");
          }
        }, 350);
        return;
      }
      configSaveTimer.current = window.setTimeout(() => {
        configSaveTimer.current = null;
        pendingConfigDraftRef.current = null;
        configSaveInFlightCountRef.current += 1;
        let savePromise: Promise<void> | null = null;
        savePromise = (async () => {
          try {
            const saved = await invoke<CageConfig>("update_config", { config: next });
            if (configWriteSeqRef.current === seq) {
              setStatus((prev) => (prev ? { ...prev, config: saved } : prev));
              showToast("配置已保存");
            }
          } catch (e) {
            if (configWriteSeqRef.current === seq) {
              showToast(`保存配置失败：${String(e)}`, "err");
              try {
                const fresh = await invoke<CageConfig>("get_config");
                if (configWriteSeqRef.current === seq) {
                  setStatus((prev) => (prev ? { ...prev, config: fresh } : prev));
                }
              } catch {
                // ignore fallback load failure
              }
            }
          } finally {
            configSaveInFlightCountRef.current = Math.max(
              0,
              configSaveInFlightCountRef.current - 1
            );
            if (savePromise && inFlightConfigSaveRef.current === savePromise) {
              inFlightConfigSaveRef.current = null;
            }
          }
        })();
        inFlightConfigSaveRef.current = savePromise;
      }, 350);
    },
    [
      configSaveInFlightCountRef,
      configSaveTimer,
      configWriteSeqRef,
      inFlightConfigSaveRef,
      pendingConfigDraftRef,
      setStatus,
      showToast,
    ]
  );


  const handleRescanCaches = useCallback(async () => {
    if (IS_DEMO) {
      showToast("已重新扫描本地缓存", "info");
      return;
    }
    if (!IS_TAURI) return;
    setRefreshing(true);
    try {
      const report = await invoke<CleanerReport>("scan_dev_caches");
      setStatus((prev) => (prev ? { ...prev, cleaner: report } : prev));
      showToast(`缓存扫描完成 · ${report.items.length} 项 · ${fmtBytes(report.total_reclaimable_bytes)}`);
    } catch (e) {
      showToast(`扫描缓存失败：${String(e)}`, "err");
    } finally {
      setRefreshing(false);
    }
  }, [showToast]);

  const handleInstallCli = useCallback(async () => {
    if (IS_DEMO) {
      setCageCliPath("/usr/local/bin/cage");
      showToast("已将 cage CLI 链接至 /usr/local/bin/cage");
      return;
    }
    setInstallingCli(true);
    try {
      const msg = await invoke<string>("install_cage_cli_to_path");
      showToast(msg);
      const p = await invoke<string | null>("get_cage_cli_path");
      setCageCliPath(p);
    } catch (e) {
      showToast(`安装 CLI 失败：${String(e)}`, "err");
    } finally {
      setInstallingCli(false);
    }
  }, [showToast]);


  const handleCleanCaches = useCallback(
    async (ids: string[], dryRun: boolean) => {
      if (IS_DEMO) {
        showToast(
          dryRun ? `预览完成：选中 ${ids.length} 项缓存，均在安全白名单内` : `已完成清理，释放本地缓存空间`
        );
        return;
      }
      const opKey = dryRun ? "clean-caches:dry" : "clean-caches:apply";
      if (inFlightRef.current.has(opKey)) return;
      inFlightRef.current.add(opKey);
      try {
        const res = await invoke<CleanResult>("clean_dev_caches", { ids, dryRun });
        showToast(res.message);
        if (!dryRun) await refresh(true);
      } catch (e) {
        showToast(`缓存清理失败：${String(e)}`, "err");
      } finally {
        inFlightRef.current.delete(opKey);
      }
    },
    [refresh, showToast]
  );


  const handleUpsertModelPricing = useCallback(
    async (entry: ModelPricingOverrideInput): Promise<boolean> => {
      if (IS_DEMO) {
        const resolved: ModelPricingOverride = {
          model_pattern: entry.model_pattern,
          input_per_m: entry.input_per_m,
          output_per_m: entry.output_per_m,
          cache_read_per_m: entry.cache_read_per_m ?? +(entry.input_per_m * 0.1).toFixed(4),
          cache_write_per_m: entry.cache_write_per_m ?? +(entry.input_per_m * 1.25).toFixed(4),
        };
        setStatus((prev) => {
          if (!prev) return prev;
          const list = prev.config.custom_model_pricing ?? [];
          const idx = list.findIndex((x) => x.model_pattern === resolved.model_pattern);
          const nextList =
            idx >= 0 ? list.map((x, i) => (i === idx ? resolved : x)) : [...list, resolved];
          return {
            ...prev,
            config: {
              ...prev.config,
              custom_model_pricing: nextList,
            },
          };
        });
        showToast(`已保存定价规则 · ${entry.model_pattern}`);
        return true;
      }
      if (!IS_TAURI) return false;
      await flushPendingConfigSave();
      try {
        const cfg = await invoke<CageConfig>("upsert_model_pricing_override", {
          overrideEntry: entry,
        });
        setStatus((prev) => (prev ? { ...prev, config: cfg } : prev));
        showToast(`已保存定价规则 · ${entry.model_pattern}`);
        await refresh(true, true);
        return true;
      } catch (e) {
        showToast(`保存定价失败：${String(e)}`, "err");
        return false;
      }
    },
    [flushPendingConfigSave, refresh, showToast]
  );


  const handleDeleteModelPricing = useCallback(
    async (modelPattern: string) => {
      if (IS_DEMO) {
        setStatus((prev) =>
          prev
            ? {
                ...prev,
                config: {
                  ...prev.config,
                  custom_model_pricing: (prev.config.custom_model_pricing ?? []).filter(
                    (x) => x.model_pattern !== modelPattern
                  ),
                },
              }
            : prev
        );
        showToast(`已删除定价规则 · ${modelPattern}`);
        return;
      }
      if (!IS_TAURI) return;
      await flushPendingConfigSave();
      try {
        const cfg = await invoke<CageConfig>("delete_model_pricing_override", { modelPattern });
        setStatus((prev) => (prev ? { ...prev, config: cfg } : prev));
        showToast(`已删除定价规则 · ${modelPattern}`);
        await refresh(true, true);
      } catch (e) {
        showToast(`删除定价失败：${String(e)}`, "err");
      }
    },
    [flushPendingConfigSave, refresh, showToast]
  );


  const handleDiscoverLocalLlm = useCallback(async (): Promise<LocalImportSource[]> => {
    if (IS_DEMO) {
      const mod = await loadDemoData();
      return mod.DEMO_LOCAL_IMPORT_SOURCES;
    }
    if (!IS_TAURI) return [];
    try {
      return await invoke<LocalImportSource[]>("discover_local_llm_sources");
    } catch (e) {
      showToast(`扫描本机模型源失败：${String(e)}`, "err");
      return [];
    }
  }, [showToast]);


  const handleImportLocalLlm = useCallback(
    async (picks: LocalImportPick[]): Promise<LocalImportResult | null> => {
      if (IS_DEMO) {
        if (!status) return null;
        const mod = await loadDemoData();
        const added: LlmProviderConfig[] = [];
        for (const pk of picks) {
          const src = mod.DEMO_LOCAL_IMPORT_SOURCES.find((s) => s.id === pk.source_id);
          const it = src?.items.find((x) => x.ref_id === pk.ref_id);
          if (!it) continue;
          added.push({
            id: `${pk.source_id}-${it.ref_id}`,
            name: it.name,
            preset: it.preset,
            protocol: it.protocol,
            base_url: it.base_url,
            endpoint_override: "",
            api_key: "sk-demo-imported",
            enabled: true,
            use_proxy: false,
            timeout_secs: 60,
            custom_headers: [],
            models: it.models.map((id) => ({
              id,
              display_name: id,
              enabled: true,
              tags: [],
              context_k: 128,
              last_latency_ms: null,
            })),
            source_tag: `import:${pk.source_id}`,
            website: "",
          });
        }
        const nextCfg: CageConfig = {
          ...status.config,
          llm_hub: {
            ...status.config.llm_hub,
            providers: [...status.config.llm_hub.providers, ...added],
          },
        };
        setStatus((prev) => (prev ? { ...prev, config: nextCfg } : prev));
        showToast(`已导入 ${added.length} 个模型服务商`);
        return {
          imported_count: added.length,
          skipped_count: 0,
          added_names: added.map((a) => a.name),
          config: nextCfg,
        };
      }
      if (!IS_TAURI) return null;
      await flushPendingConfigSave();
      try {
        const res = await invoke<LocalImportResult>("import_local_llm_sources", { picks });
        setStatus((prev) => (prev ? { ...prev, config: res.config } : prev));
        showToast(
          res.imported_count > 0
            ? `已安全导入 ${res.imported_count} 个服务商：${res.added_names.join("、")}`
            : "所选服务商均已存在，未重复导入",
          res.imported_count > 0 ? "ok" : "info"
        );
        return res;
      } catch (e) {
        showToast(`导入失败：${String(e)}`, "err");
        return null;
      }
    },
    [flushPendingConfigSave, showToast, status]
  );


  const handleFetchLlmModels = useCallback(
    async (provider: LlmProviderConfig): Promise<LlmFetchModelsResult | null> => {
      if (IS_DEMO) {
        const demoModels = [
          { id: "deepseek-chat", display_name: "deepseek-chat", enabled: true, tags: ["fast"], context_k: 128, last_latency_ms: 310 },
          { id: "deepseek-reasoner", display_name: "deepseek-reasoner", enabled: true, tags: ["reasoning"], context_k: 128, last_latency_ms: 820 },
          { id: "deepseek-coder", display_name: "deepseek-coder", enabled: true, tags: ["fast"], context_k: 128, last_latency_ms: null },
        ];
        showToast(`已同步 ${demoModels.length} 个模型 · 142 ms`);
        return {
          ok: true,
          endpoint: `${provider.base_url.replace(/\/+$/, "")}/models`,
          latency_ms: 142,
          models: demoModels,
          message: "已同步 3 个模型",
        };
      }
      if (!IS_TAURI) return null;
      try {
        const res = await invoke<LlmFetchModelsResult>("fetch_llm_models", { provider });
        showToast(res.message, res.ok ? "ok" : "err");
        return res;
      } catch (e) {
        showToast(`拉取模型列表失败：${String(e)}`, "err");
        return null;
      }
    },
    [showToast]
  );


  const handleTestLlmProvider = useCallback(
    async (provider: LlmProviderConfig, modelId?: string): Promise<LlmTestResult | null> => {
      if (IS_DEMO) {
        const mid = modelId || provider.models[0]?.id || "deepseek-chat";
        showToast(`${provider.name} / ${mid} · 298 ms`);
        return {
          ok: true,
          http_status: 200,
          latency_ms: 298,
          resolved_url: `${provider.base_url}/chat/completions`,
          model_id: mid,
          reply_preview: "OK",
          diagnostic_hint: "HTTP 200 · 298 ms · 连通正常",
          error: null,
        };
      }
      if (!IS_TAURI) return null;
      try {
        const res = await invoke<LlmTestResult>("test_llm_provider", {
          provider,
          modelId: modelId ?? null,
        });
        showToast(
          res.ok
            ? `${provider.name} / ${res.model_id} · ${res.latency_ms} ms`
            : `测试失败：${res.diagnostic_hint || res.error || "未知错误"}`,
          res.ok ? "ok" : "err"
        );
        return res;
      } catch (e) {
        showToast(`测试失败：${String(e)}`, "err");
        return null;
      }
    },
    [showToast]
  );


  const handleActivateLicense = useCallback(
    async (key: string) => {
      if (IS_DEMO) {
        showToast("预览状态下无法激活授权码", "info");
        return false;
      }
      try {
        const res = await invoke<LicenseState>("activate_license_key", { key });
        setLicense(res);
        showToast(res.message);
        return Boolean(res.active);
      } catch (e) {
        showToast(`激活失败：${String(e)}`, "err");
        return false;
      }
    },
    [showToast]
  );


  const handleDeactivateLicense = useCallback(async () => {
    if (IS_DEMO) return;
    try {
      const res = await invoke<LicenseState>("clear_license_key");
      setLicense(res);
      showToast(res.message);
    } catch (e) {
      showToast(`解绑失败：${String(e)}`, "err");
    }
  }, [showToast]);


  const handleExportWeeklyReport = useCallback(
    async (format: "markdown" | "html") => {
      const days = costWindow === "7" ? 7 : costWindow === "all" ? 90 : 30;
      const ext = format === "html" ? "html" : "md";
      const mime = format === "html" ? "text/html;charset=utf-8" : "text/markdown;charset=utf-8";
      const stamp = new Date().toISOString().slice(0, 10);
      const filename = `cage-weekly-report-${days}d-${stamp}.${ext}`;
      if (IS_DEMO || !IS_TAURI) {
        const content =
          format === "html"
            ? `<!doctype html><html><head><meta charset="utf-8"><title>Cage 周报</title></head><body><h1>Cage 安全与 AI 成本周报 · 近 ${days} 天</h1><p>总消耗 ¥482.50 · 高危审计 1 · 记忆均分 92/100</p></body></html>`
            : `# Cage 安全与 AI 成本周报 · 近 ${days} 天\n\n- 总消耗：**¥482.50**\n- 安全态势：高危 1 · 护栏拦截 4\n`;
        downloadTextFile(filename, content, mime);
        showToast(`已导出 ${filename}`);
        return;
      }
      try {
        const res = await invoke<WeeklyReportResult>("export_weekly_report", {
          days,
          format,
          outPath: null,
        });
        showToast(`已保存至 ${res.written_path ?? `~/Downloads/${filename}`} · ${res.summary}`);
      } catch (e) {
        showToast(`导出周报失败：${String(e)}`, "err");
      }
    },
    [costWindow, showToast]
  );


  return {
    handleCheckUpdate,
    handleInstallUpdate,
    handleOpenExternalUrl,
    handleCopy,
    activeCost,
    handleWindowChange,
    handleExportCost,
    handleSaveConfig,
    handleRescanCaches,
    handleInstallCli,
    handleCleanCaches,
    handleUpsertModelPricing,
    handleDeleteModelPricing,
    handleDiscoverLocalLlm,
    handleImportLocalLlm,
    handleFetchLlmModels,
    handleTestLlmProvider,
    handleActivateLicense,
    handleDeactivateLicense,
    handleExportWeeklyReport,
  };
}
