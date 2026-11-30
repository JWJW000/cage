import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import {
  Activity,
  ArrowUpCircle,
  Blocks,
  Brain,
  Cpu,
  Moon,
  RefreshCw,
  RotateCcw,
  Search,
  Settings,
  Shield,
  Sun,
  Wallet,
  X,
} from "lucide-react";
import { CommandPalette, type PaletteAction } from "./components/CommandPalette";
import {
  buildDemoAgentUninstallPlan,
  DEMO_LICENSE,
  DEMO_LLM_PRESETS,
  DEMO_LOCAL_IMPORT_SOURCES,
  DEMO_MEMORY_DETAIL,
  DEMO_SNAPSHOT,
  DEMO_UPDATE_INFO,
} from "./demoData";
import type {
  AgentUninstallPlan,
  AgentUninstallResult,
  AppUpdateInfo,
  AppUpdateInstallResult,
  BatchFixItem,
  CageConfig,
  CleanResult,
  CleanerReport,
  CostReport,
  CrossFileSyncCandidate,
  CrossFileSyncItem,
  DetectedAgent,
  GuardRuleInfo,
  GuardVerdict,
  HookInstallResult,
  GraphReportExportResult,
  KillResult,
  LicenseState,
  LlmFetchModelsResult,
  LlmPresetDef,
  LlmProviderConfig,
  LlmTestResult,
  LocalImportPick,
  LocalImportResult,
  LocalImportSource,
  ManagedMcpServer,
  McpActionResult,
  McpSyncResult,
  McpUninstallResult,
  MemoryFactAnalysis,
  MemoryLineEditResult,
  MemoryMutationResult,
  MemoryQueryAnswer,
  MemoryRewriteDraft,
  ProjectMemoryDetail,
  SkillRuleItem,
  SkillUninstallResult,
  StatusSnapshot,
} from "./types";
import { fmtBytes, fmtMoney } from "./utils";
import { BillingView } from "./views/BillingView";
import { GuardCleanerView, type GuardTab } from "./views/GuardCleanerView";
import { McpSkillsView } from "./views/McpSkillsView";
import { MemoryView } from "./views/MemoryView";
import { OverviewView } from "./views/OverviewView";
import { RuntimeView } from "./views/RuntimeView";
import { SettingsView, type SettingsTab, type ThemeMode } from "./views/SettingsView";

type ViewId = "overview" | "memory" | "runtime" | "billing" | "mcp" | "guard" | "settings";

interface ToastMsg {
  text: string;
  tone: "ok" | "err" | "info";
  undoId?: string;
}

const VIEW_TITLES: Record<ViewId, string> = {
  overview: "总览",
  memory: "项目记忆",
  runtime: "运行时",
  billing: "AI 账单",
  mcp: "Agent 与 MCP",
  guard: "护栏与清理",
  settings: "设置与授权",
};

const IS_TAURI = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
const IS_DEMO =
  !IS_TAURI &&
  typeof window !== "undefined" &&
  new URLSearchParams(window.location.search).get("demo") === "1";

function loadSavedTheme(): ThemeMode {
  if (typeof window === "undefined") return "dark";
  const q = new URLSearchParams(window.location.search).get("theme");
  if (q === "light" || q === "dark" || q === "system") return q;
  const saved = window.localStorage.getItem("cage.theme");
  if (saved === "light" || saved === "dark" || saved === "system") return saved;
  return "dark";
}

function resolveEffectiveTheme(mode: ThemeMode): "dark" | "light" {
  if (mode === "dark" || mode === "light") return mode;
  if (typeof window !== "undefined" && window.matchMedia) {
    return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }
  return "dark";
}

export default function App() {
  const [view, setView] = useState<ViewId>("overview");
  const [theme, setTheme] = useState<ThemeMode>(loadSavedTheme);
  const [effectiveTheme, setEffectiveTheme] = useState<"dark" | "light">(() =>
    resolveEffectiveTheme(loadSavedTheme())
  );

  const [status, setStatus] = useState<StatusSnapshot | null>(() =>
    IS_DEMO ? DEMO_SNAPSHOT : null
  );
  const [license, setLicense] = useState<LicenseState | null>(() =>
    IS_DEMO ? DEMO_LICENSE : null
  );
  const [costWindow, setCostWindow] = useState<string>("30");
  const [allCostReport, setAllCostReport] = useState<CostReport | null>(null);
  const [guardVerdict, setGuardVerdict] = useState<GuardVerdict | null>(null);
  const [guardTab, setGuardTab] = useState<GuardTab>("guard");
  const [settingsTab, setSettingsTab] = useState<SettingsTab>("general");
  const [llmPresets, setLlmPresets] = useState<LlmPresetDef[]>(() =>
    IS_DEMO ? DEMO_LLM_PRESETS : []
  );

  // Project Memory state
  const [selectedProjectPath, setSelectedProjectPath] = useState<string>(() =>
    IS_DEMO ? DEMO_SNAPSHOT.memory_overview.projects[0]?.path ?? "" : ""
  );
  const [memoryDetail, setMemoryDetail] = useState<ProjectMemoryDetail | null>(() =>
    IS_DEMO ? DEMO_MEMORY_DETAIL : null
  );
  const [memoryLoading, setMemoryLoading] = useState(false);
  const [distilling, setDistilling] = useState(false);

  const [refreshing, setRefreshing] = useState(false);
  const [scrolled, setScrolled] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [toast, setToast] = useState<ToastMsg | null>(null);
  const [updateInfo, setUpdateInfo] = useState<AppUpdateInfo | null>(() =>
    IS_DEMO ? DEMO_UPDATE_INFO : null
  );
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [installingUpdate, setInstallingUpdate] = useState(false);

  const toastTimer = useRef<number | null>(null);
  const configSaveTimer = useRef<number | null>(null);
  const scrollContentRef = useRef<HTMLDivElement | null>(null);
  const refreshInFlightRef = useRef(false);
  const selectedProjectPathRef = useRef(selectedProjectPath);
  const costWindowRef = useRef(costWindow);
  const demoUndoSnapshotsRef = useRef<Record<string, ProjectMemoryDetail>>({});

  useEffect(() => {
    selectedProjectPathRef.current = selectedProjectPath;
  }, [selectedProjectPath]);

  useEffect(() => {
    costWindowRef.current = costWindow;
  }, [costWindow]);

  const showToast = useCallback(
    (text: string, tone: ToastMsg["tone"] = "ok", undoId?: string) => {
      setToast({ text, tone, undoId });
      if (toastTimer.current) window.clearTimeout(toastTimer.current);
      toastTimer.current = window.setTimeout(() => setToast(null), undoId ? 8500 : 4200);
    },
    []
  );

  // Theme application + OS media listener
  useEffect(() => {
    const apply = () => {
      const eff = resolveEffectiveTheme(theme);
      setEffectiveTheme(eff);
      document.documentElement.dataset.theme = eff;
    };
    apply();
    window.localStorage.setItem("cage.theme", theme);
    if (theme !== "system" || !window.matchMedia) return;
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const listener = () => apply();
    mq.addEventListener("change", listener);
    return () => mq.removeEventListener("change", listener);
  }, [theme]);

  const loadProjectMemory = useCallback(
    async (projectPath: string) => {
      if (!projectPath) return;
      if (IS_DEMO) {
        setMemoryDetail(DEMO_MEMORY_DETAIL);
        return;
      }
      if (!IS_TAURI) return;
      setMemoryLoading(true);
      try {
        const d = await invoke<ProjectMemoryDetail>("get_project_memory", { projectPath });
        setMemoryDetail(d);
      } catch (e) {
        showToast(`读取项目记忆失败：${String(e)}`, "err");
      } finally {
        setMemoryLoading(false);
      }
    },
    [showToast]
  );

  const refresh = useCallback(
    async (silent = false, forceRefresh = !silent) => {
      if (IS_DEMO) {
        if (!silent) showToast("演示数据已刷新", "info");
        return;
      }
      if (!IS_TAURI) return;
      if (refreshInFlightRef.current) return;
      refreshInFlightRef.current = true;
      if (!silent) setRefreshing(true);
      try {
        const [snap, lic] = await Promise.all([
          invoke<StatusSnapshot>("get_status", { forceRefresh }),
          invoke<LicenseState>("get_license"),
        ]);
        setStatus(snap);
        setLicense(lic);
        if (!selectedProjectPathRef.current && snap.memory_overview.projects.length > 0) {
          setSelectedProjectPath(snap.memory_overview.projects[0].path);
        }
        if (costWindowRef.current === "all") {
          const allCost = await invoke<CostReport>("get_cost", { days: null });
          setAllCostReport(allCost);
        }
      } catch (e) {
        if (!silent) showToast(`刷新失败：${String(e)}`, "err");
      } finally {
        refreshInFlightRef.current = false;
        if (!silent) setRefreshing(false);
      }
    },
    [showToast]
  );

  // Load built-in LLM presets once in Tauri runtime
  useEffect(() => {
    if (!IS_TAURI) return;
    invoke<LlmPresetDef[]>("get_llm_presets")
      .then((list) => setLlmPresets(list))
      .catch(() => {});
  }, []);

  // Initial load + visibility-aware 20s background polling (pauses when hidden to tray)
  useEffect(() => {
    if (IS_DEMO) return;
    refresh(false, false);
    const id = window.setInterval(() => {
      if (!document.hidden) {
        refresh(true, false);
      }
    }, 20_000);
    const onVisible = () => {
      if (!document.hidden) {
        refresh(true, false);
      }
    };
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      window.clearInterval(id);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [refresh]);

  const handleCheckUpdate = useCallback(
    async (silent = false) => {
      if (IS_DEMO) {
        setUpdateInfo(DEMO_UPDATE_INFO);
        if (!silent) {
          showToast(`发现新版本 v${DEMO_UPDATE_INFO.latest_version}（演示）`, "info");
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
              : `当前已是最新版本 (v${info.current_version})`,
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
            ? "演练预览：将下载 Cage-v0.4.1-macos-arm64.app.tar.gz、校验 SHA256 并备份旧版后原地更新"
            : "演示模式：已通过 SHA256 校验并完成应用内更新",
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
      setInstallingUpdate(true);
      try {
        const res = await invoke<AppUpdateInstallResult>("install_app_update", { dryRun });
        showToast(res.message, dryRun ? "info" : "ok");
      } catch (e) {
        showToast(`更新失败：${String(e)}`, "err");
      } finally {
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

  // Silent non-blocking update check 4 seconds after launch
  useEffect(() => {
    if (IS_DEMO || !IS_TAURI) return;
    const t = window.setTimeout(() => {
      handleCheckUpdate(true);
    }, 4000);
    return () => window.clearTimeout(t);
  }, [handleCheckUpdate]);

  // Load selected project memory whenever switching to MemoryView or picking a project
  useEffect(() => {
    if (view === "memory" && selectedProjectPath) {
      loadProjectMemory(selectedProjectPath);
    }
  }, [view, selectedProjectPath, loadProjectMemory]);

  // Global macOS keyboard shortcuts
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (!(e.metaKey || e.ctrlKey)) return;
      const key = e.key.toLowerCase();
      if (key === "k") {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      } else if (key === "r") {
        e.preventDefault();
        refresh(false);
      } else if (key === "1") {
        e.preventDefault();
        setView("overview");
      } else if (key === "2") {
        e.preventDefault();
        setView("memory");
      } else if (key === "3") {
        e.preventDefault();
        setView("runtime");
      } else if (key === "4") {
        e.preventDefault();
        setView("billing");
      } else if (key === "5") {
        e.preventDefault();
        setView("mcp");
      } else if (key === "6") {
        e.preventDefault();
        setView("guard");
      } else if (key === ",") {
        e.preventDefault();
        setView("settings");
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [refresh]);

  useEffect(() => {
    setScrolled(false);
  }, [view]);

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
      setCostWindow(win);
      if (win === "all" && !IS_DEMO && IS_TAURI) {
        try {
          const allCost = await invoke<CostReport>("get_cost", { days: null });
          setAllCostReport(allCost);
        } catch (e) {
          showToast(`读取全部历史失败：${String(e)}`, "err");
        }
      }
    },
    [showToast]
  );

  // Config updates: instant local UI update + 350ms debounced IPC write (prevents keystroke thrashing)
  const handleSaveConfig = useCallback(
    (next: CageConfig) => {
      setStatus((prev) => (prev ? { ...prev, config: next } : prev));
      if (configSaveTimer.current) window.clearTimeout(configSaveTimer.current);
      if (IS_DEMO) {
        configSaveTimer.current = window.setTimeout(() => {
          showToast("已更新偏好配置");
        }, 350);
        return;
      }
      configSaveTimer.current = window.setTimeout(async () => {
        try {
          const saved = await invoke<CageConfig>("update_config", { config: next });
          setStatus((prev) => (prev ? { ...prev, config: saved } : prev));
          showToast("配置已保存");
        } catch (e) {
          showToast(`保存配置失败：${String(e)}`, "err");
        }
      }, 350);
    },
    [showToast]
  );

  const handleRescanCaches = useCallback(async () => {
    if (IS_DEMO) {
      showToast("演示模式：已重新扫描本地缓存", "info");
      return;
    }
    if (!IS_TAURI) return;
    setRefreshing(true);
    try {
      const report = await invoke<CleanerReport>("scan_dev_caches");
      setStatus((prev) => (prev ? { ...prev, cleaner: report } : prev));
      showToast(`缓存扫描完成：发现 ${report.items.length} 项（${fmtBytes(report.total_reclaimable_bytes)}）`);
    } catch (e) {
      showToast(`扫描缓存失败：${String(e)}`, "err");
    } finally {
      setRefreshing(false);
    }
  }, [showToast]);

  // Project Memory actions
  const handlePinFact = useCallback(
    async (factId: string, pinned: boolean) => {
      setMemoryDetail((prev) =>
        prev
          ? {
              ...prev,
              facts: prev.facts.map((f) => (f.id === factId ? { ...f, pinned } : f)),
            }
          : prev
      );
      if (IS_DEMO) {
        showToast(pinned ? "已锁定为人工确认真相" : "已取消锁定");
        return;
      }
      try {
        const msg = await invoke<string>("pin_memory_fact", { factId, pinned });
        showToast(msg);
        if (selectedProjectPath) await loadProjectMemory(selectedProjectPath);
      } catch (e) {
        showToast(`操作失败：${String(e)}`, "err");
      }
    },
    [loadProjectMemory, selectedProjectPath, showToast]
  );

  const handleDismissFact = useCallback(
    async (factId: string, dismissed: boolean) => {
      setMemoryDetail((prev) =>
        prev
          ? {
              ...prev,
              facts: prev.facts.map((f) => (f.id === factId ? { ...f, dismissed } : f)),
            }
          : prev
      );
      if (IS_DEMO) {
        showToast("已忽略此条记忆告警");
        return;
      }
      try {
        const msg = await invoke<string>("dismiss_memory_fact", { factId, dismissed });
        showToast(msg);
        if (selectedProjectPath) await loadProjectMemory(selectedProjectPath);
      } catch (e) {
        showToast(`操作失败：${String(e)}`, "err");
      }
    },
    [loadProjectMemory, selectedProjectPath, showToast]
  );

  const handleDistillWithLlm = useCallback(async () => {
    if (!selectedProjectPath) return;
    if (IS_DEMO) {
      showToast("演示模式：已展示 AI 深度提炼后的关键记忆", "info");
      return;
    }
    setDistilling(true);
    try {
      const updated = await invoke<ProjectMemoryDetail>("distill_project_memory", {
        projectPath: selectedProjectPath,
      });
      setMemoryDetail(updated);
      showToast("AI 深度提炼与语义验真已完成，结果已缓存到本地");
    } catch (e) {
      showToast(`AI 提炼失败：${String(e)}`, "err");
    } finally {
      setDistilling(false);
    }
  }, [selectedProjectPath, showToast]);

  const recomputeDemoDetail = useCallback((d: ProjectMemoryDetail): ProjectMemoryDetail => {
    const active = d.facts.filter((f) => !f.dismissed);
    const verified = active.filter((f) => f.status === "verified").length;
    const stale = active.filter((f) => f.status === "stale").length;
    const hall = active.filter((f) => f.status === "hallucinated").length;
    const conf = d.conflicts.length;
    const pinned = active.filter((f) => f.pinned).length;
    const penalty = hall * 12 + conf * 10 + Math.min(24, stale * 3);
    const trust = Math.max(15, Math.min(100, 100 - penalty));
    const autoFixable = active.filter(
      (f) => f.editable && f.suggested_fix?.confidence === "high"
    ).length;
    return {
      ...d,
      auto_fixable_count: autoFixable,
      summary: {
        ...d.summary,
        total_facts: active.length,
        verified_count: verified,
        stale_count: stale,
        hallucinated_count: hall,
        conflict_count: conf,
        pinned_count: pinned,
        trust_score: trust,
      },
    };
  }, []);

  const handleRemoveMemoryLine = useCallback(
    async (sourcePath: string, lineNumber: number, dryRun: boolean) => {
      if (IS_DEMO) {
        if (dryRun) {
          showToast(`预览：将删除第 ${lineNumber} 行`, "info");
          return;
        }
        if (memoryDetail) {
          const uid = `undo-demo-${Date.now().toString(36)}`;
          demoUndoSnapshotsRef.current[uid] = memoryDetail;
          const shortName = sourcePath.split("/").pop() ?? sourcePath;
          const nextFacts = memoryDetail.facts.filter(
            (f) => !(f.source_path === sourcePath && f.line_number === lineNumber)
          );
          const next = recomputeDemoDetail({
            ...memoryDetail,
            facts: nextFacts,
            undo_history: [
              {
                id: uid,
                project_path: memoryDetail.summary.path,
                timestamp: new Date().toISOString(),
                action_kind: "delete",
                summary: `删除 ${shortName} 第 ${lineNumber} 行`,
                files: [{ target_path: sourcePath, backup_path: "", existed_before: true }],
                undone: false,
              },
              ...(memoryDetail.undo_history ?? []),
            ],
          });
          setMemoryDetail(next);
          showToast(`已删除第 ${lineNumber} 行`, "ok", uid);
        }
        return;
      }
      try {
        const res = await invoke<MemoryLineEditResult>("remove_memory_fact_line", {
          sourcePath,
          lineNumber,
          dryRun,
        });
        showToast(res.message, dryRun ? "info" : "ok", dryRun ? undefined : (res.undo_id ?? undefined));
        if (!dryRun && selectedProjectPath) {
          await loadProjectMemory(selectedProjectPath);
          await refresh(true);
        }
      } catch (e) {
        showToast(`删除行失败：${String(e)}`, "err");
      }
    },
    [loadProjectMemory, memoryDetail, recomputeDemoDetail, refresh, selectedProjectPath, showToast]
  );

  const handleFindCrossFileSync = useCallback(
    async (
      excludePath: string,
      oldToken: string,
      newToken: string
    ): Promise<CrossFileSyncCandidate[]> => {
      if (!selectedProjectPath || !oldToken || oldToken === newToken) return [];
      if (IS_DEMO) {
        if (oldToken.includes("legacy_dispatcher.py")) {
          return [
            {
              path: "/Users/dev/workPlace/crawlab/CLAUDE.md",
              label: "CLAUDE.md",
              line_number: 29,
              old_line: `- 调度入口参考 \`${oldToken}\` 与状态机约定。`,
              new_line: `- 调度入口参考 \`${newToken}\` 与状态机约定。`,
            },
          ];
        }
        if (oldToken.includes("npm run")) {
          return [
            {
              path: "/Users/dev/workPlace/crawlab/CLAUDE.md",
              label: "CLAUDE.md",
              line_number: 64,
              old_line: `- 前端验收执行 \`${oldToken}\`。`,
              new_line: `- 前端验收执行 \`${newToken}\`。`,
            },
          ];
        }
        return [];
      }
      if (!IS_TAURI) return [];
      try {
        return await invoke<CrossFileSyncCandidate[]>("find_memory_cross_file_sync", {
          projectPath: selectedProjectPath,
          excludePath,
          oldToken,
          newToken,
        });
      } catch {
        return [];
      }
    },
    [selectedProjectPath]
  );

  const handleReplaceMemoryLine = useCallback(
    async (
      sourcePath: string,
      lineNumber: number,
      newLine: string,
      syncItems: CrossFileSyncItem[]
    ): Promise<boolean> => {
      if (!selectedProjectPath) return false;
      if (IS_DEMO) {
        if (!memoryDetail) return false;
        const uid = `undo-demo-${Date.now().toString(36)}`;
        demoUndoSnapshotsRef.current[uid] = memoryDetail;
        const cleaned = newLine.replace(/^[-*>]\s*/, "").trim();
        const shortName = sourcePath.split("/").pop() ?? sourcePath;
        const nextFacts = memoryDetail.facts.map((f) => {
          if (f.source_path === sourcePath && f.line_number === lineNumber) {
            return {
              ...f,
              title: cleaned.slice(0, 48),
              detail: cleaned,
              status: "verified",
              evidence: "已按当前仓库事实修正并核验通过",
              suggested_fix: null,
              fix_prompt: null,
              referenced_paths: f.referenced_paths.map((pc) => ({ ...pc, exists: true })),
              context_lines: f.context_lines?.map((cl) =>
                cl.is_match ? { ...cl, text: newLine } : cl
              ),
            };
          }
          return f;
        });
        const touchedFiles = [sourcePath, ...syncItems.map((s) => s.path)];
        const summary =
          syncItems.length > 0
            ? `改写 ${shortName} 并同步 ${syncItems.length} 处引用`
            : `改写 ${shortName} 第 ${lineNumber} 行`;
        const next = recomputeDemoDetail({
          ...memoryDetail,
          facts: nextFacts,
          undo_history: [
            {
              id: uid,
              project_path: memoryDetail.summary.path,
              timestamp: new Date().toISOString(),
              action_kind: "replace",
              summary,
              files: touchedFiles.map((p) => ({
                target_path: p,
                backup_path: "",
                existed_before: true,
              })),
              undone: false,
            },
            ...(memoryDetail.undo_history ?? []),
          ],
        });
        setMemoryDetail(next);
        showToast(
          syncItems.length > 0
            ? `已更新 ${1 + syncItems.length} 处记忆`
            : `已更新 ${shortName} 第 ${lineNumber} 行`,
          "ok",
          uid
        );
        return true;
      }
      try {
        const res = await invoke<MemoryMutationResult>("replace_memory_fact_line", {
          projectPath: selectedProjectPath,
          sourcePath,
          lineNumber,
          newLine,
          syncItems,
          dryRun: false,
        });
        showToast(res.message, "ok", res.undo_id ?? undefined);
        await loadProjectMemory(selectedProjectPath);
        await refresh(true);
        return true;
      } catch (e) {
        showToast(`更新失败：${String(e)}`, "err");
        return false;
      }
    },
    [loadProjectMemory, memoryDetail, recomputeDemoDetail, refresh, selectedProjectPath, showToast]
  );

  const handleResolveMemoryConflict = useCallback(
    async (
      winnerFactId: string,
      loserFactId: string,
      customReplacement: string | null,
      dryRun: boolean
    ): Promise<MemoryMutationResult | null> => {
      if (!selectedProjectPath) return null;
      if (IS_DEMO) {
        if (!memoryDetail) return null;
        const winner = memoryDetail.facts.find((f) => f.id === winnerFactId);
        const loser = memoryDetail.facts.find((f) => f.id === loserFactId);
        if (!winner || !loser || !loser.line_number) {
          showToast("无法定位待修正文档行", "err");
          return null;
        }
        const oldLine =
          loser.suggested_fix?.original_line ??
          loser.context_lines?.find((c) => c.is_match)?.text ??
          `- ${loser.detail}`;
        const nextLine =
          customReplacement?.trim() ||
          (winner.detail.toLowerCase().includes("pnpm") && oldLine.includes("npm")
            ? oldLine.replace(/npm/g, "pnpm")
            : `- ${winner.detail}`);
        const diff = {
          path: loser.source_path,
          label: loser.source_label,
          line_number: loser.line_number,
          old_line: oldLine,
          new_line: nextLine,
        };
        if (dryRun) {
          return {
            ok: true,
            dry_run: true,
            undo_id: null,
            changed_files: [loser.source_path],
            diffs: [diff],
            message: `预览：将更新 ${loser.source_label}`,
          };
        }
        const uid = `undo-demo-${Date.now().toString(36)}`;
        demoUndoSnapshotsRef.current[uid] = memoryDetail;
        const cleaned = nextLine.replace(/^[-*>]\s*/, "").trim();
        const nextFacts = memoryDetail.facts.map((f) => {
          if (f.id === winnerFactId) {
            return { ...f, pinned: true, status: "verified", evidence: "已裁决为项目真相并锁定" };
          }
          if (f.id === loserFactId) {
            return {
              ...f,
              title: cleaned.slice(0, 48),
              detail: cleaned,
              status: "verified",
              evidence: `已按 ${winner.source_label} 裁决结果同步更新`,
              suggested_fix: null,
              fix_prompt: null,
              context_lines: f.context_lines?.map((cl) =>
                cl.is_match ? { ...cl, text: nextLine } : cl
              ),
            };
          }
          return f;
        });
        const nextConflicts = memoryDetail.conflicts.filter(
          (c) =>
            !(
              (c.left_fact_id === winnerFactId && c.right_fact_id === loserFactId) ||
              (c.right_fact_id === winnerFactId && c.left_fact_id === loserFactId)
            )
        );
        const next = recomputeDemoDetail({
          ...memoryDetail,
          facts: nextFacts,
          conflicts: nextConflicts,
          undo_history: [
            {
              id: uid,
              project_path: memoryDetail.summary.path,
              timestamp: new Date().toISOString(),
              action_kind: "conflict",
              summary: `以 ${winner.source_label} 为准更新 ${loser.source_label}`,
              files: [
                { target_path: loser.source_path, backup_path: "", existed_before: true },
              ],
              undone: false,
            },
            ...(memoryDetail.undo_history ?? []),
          ],
        });
        setMemoryDetail(next);
        showToast(`已裁决冲突并更新 ${loser.source_label}`, "ok", uid);
        return {
          ok: true,
          dry_run: false,
          undo_id: uid,
          changed_files: [loser.source_path],
          diffs: [diff],
          message: `已更新 ${loser.source_label}`,
        };
      }
      try {
        const res = await invoke<MemoryMutationResult>("resolve_memory_conflict_cmd", {
          projectPath: selectedProjectPath,
          winnerFactId,
          loserFactId,
          customReplacement,
          dryRun,
        });
        if (!dryRun) {
          showToast(res.message, "ok", res.undo_id ?? undefined);
          await loadProjectMemory(selectedProjectPath);
          await refresh(true);
        }
        return res;
      } catch (e) {
        showToast(`冲突裁决失败：${String(e)}`, "err");
        return null;
      }
    },
    [loadProjectMemory, memoryDetail, recomputeDemoDetail, refresh, selectedProjectPath, showToast]
  );

  const handleBatchFixMemory = useCallback(
    async (items: BatchFixItem[]): Promise<boolean> => {
      if (!selectedProjectPath || items.length === 0) return false;
      if (IS_DEMO) {
        if (!memoryDetail) return false;
        const uid = `undo-demo-${Date.now().toString(36)}`;
        demoUndoSnapshotsRef.current[uid] = memoryDetail;
        const map = new Map(items.map((it) => [`${it.source_path}:${it.line_number}`, it.new_line]));
        const nextFacts = memoryDetail.facts.map((f) => {
          const key = `${f.source_path}:${f.line_number ?? 0}`;
          const rep = map.get(key);
          if (!rep) return f;
          const cleaned = rep.replace(/^[-*>]\s*/, "").trim();
          return {
            ...f,
            title: cleaned.slice(0, 48),
            detail: cleaned,
            status: "verified",
            evidence: "已通过批量修复更新并核验通过",
            suggested_fix: null,
            fix_prompt: null,
            referenced_paths: f.referenced_paths.map((pc) => ({ ...pc, exists: true })),
            context_lines: f.context_lines?.map((cl) =>
              cl.is_match ? { ...cl, text: rep } : cl
            ),
          };
        });
        const next = recomputeDemoDetail({
          ...memoryDetail,
          facts: nextFacts,
          undo_history: [
            {
              id: uid,
              project_path: memoryDetail.summary.path,
              timestamp: new Date().toISOString(),
              action_kind: "batch",
              summary: `批量修复 ${items.length} 处记忆漂移`,
              files: Array.from(new Set(items.map((i) => i.source_path))).map((p) => ({
                target_path: p,
                backup_path: "",
                existed_before: true,
              })),
              undone: false,
            },
            ...(memoryDetail.undo_history ?? []),
          ],
        });
        setMemoryDetail(next);
        showToast(`已批量修复 ${items.length} 处记忆`, "ok", uid);
        return true;
      }
      try {
        const res = await invoke<MemoryMutationResult>("batch_fix_memory_facts", {
          projectPath: selectedProjectPath,
          items,
          dryRun: false,
        });
        showToast(res.message, "ok", res.undo_id ?? undefined);
        await loadProjectMemory(selectedProjectPath);
        await refresh(true);
        return true;
      } catch (e) {
        showToast(`批量修复失败：${String(e)}`, "err");
        return false;
      }
    },
    [loadProjectMemory, memoryDetail, recomputeDemoDetail, refresh, selectedProjectPath, showToast]
  );

  const handleAnalyzeMemoryFact = useCallback(
    async (factId: string): Promise<MemoryFactAnalysis | null> => {
      if (!selectedProjectPath) return null;
      if (IS_DEMO) {
        const f = memoryDetail?.facts.find((x) => x.id === factId);
        const orig =
          f?.suggested_fix?.original_line ??
          f?.context_lines?.find((c) => c.is_match)?.text ??
          `- ${f?.detail ?? ""}`;
        const isEn = !/[\u4e00-\u9fff]/.test(orig) && /[a-zA-Z]{6,}/.test(orig);
        if (factId === "fact-en-1") {
          return {
            fact_id: factId,
            original_line: orig,
            detected_lang: "en",
            zh_translation:
              "对应的 Web 端逻辑必须使用 TS/JS 编写在 `frontend/web/legacy_src/` 目录下，并与 Go gRPC Schema 保持一致。",
            verdict: "outdated",
            analysis:
              "这条英文规范包含两层要求：前端使用 TS/JS 编写、与 Go gRPC 协议对齐。经核验，仓库中已不存在 `frontend/web/legacy_src/`，实际前端代码位于 `frontend/` 目录。",
            recommended_action: "rewrite",
            recommended_direction:
              "保留 TS/JS 与 Go gRPC 同步约束，将路径修正为当前真实的 `frontend/src/`（或按实际目录调整）。",
            model_used: "DeepSeek / deepseek-reasoner",
            latency_ms: 528,
          };
        }
        return {
          fact_id: factId,
          original_line: orig,
          detected_lang: isEn ? "en" : "zh",
          zh_translation: isEn
            ? `中文释义：${f?.detail ?? orig}`
            : f?.detail ?? orig,
          verdict:
            f?.status === "hallucinated"
              ? "incorrect"
              : f?.status === "stale" || f?.status === "conflict"
              ? "outdated"
              : "accurate",
          analysis:
            f?.evidence ??
            "已结合当前仓库文件索引、技术栈与包管理器锚点完成交叉核验。",
          recommended_action:
            f?.status === "verified" ? "keep" : f?.editable ? "rewrite" : "promote",
          recommended_direction:
            f?.suggested_fix
              ? `建议将 \`${f.suggested_fix.old_token}\` 更新为 \`${f.suggested_fix.new_token}\`，并保留原句其他约束。`
              : "可输入具体修改意见让 AI 精准调整表述或路径。",
          model_used: "DeepSeek / deepseek-reasoner",
          latency_ms: 462,
        };
      }
      try {
        return await invoke<MemoryFactAnalysis>("analyze_memory_fact", {
          projectPath: selectedProjectPath,
          factId,
        });
      } catch (e) {
        showToast(`AI 解析失败：${String(e)}`, "err");
        return null;
      }
    },
    [memoryDetail, selectedProjectPath, showToast]
  );

  const handleDraftMemoryRewrite = useCallback(
    async (
      factId: string,
      userInstruction?: string | null,
      currentDraft?: string | null,
      previousAnalysis?: string | null
    ): Promise<MemoryRewriteDraft | null> => {
      if (!selectedProjectPath) return null;
      if (IS_DEMO) {
        const f = memoryDetail?.facts.find((x) => x.id === factId);
        const orig =
          f?.suggested_fix?.original_line ??
          f?.context_lines?.find((c) => c.is_match)?.text ??
          `- ${f?.detail ?? ""}`;
        const base = currentDraft?.trim() || orig;
        const instr = userInstruction?.trim() || "";
        const wantZh = /中文|翻译成中|改为中/.test(instr);
        const pathMatch = instr.match(/([A-Za-z0-9_.-]+\/[A-Za-z0-9_./-]+)/);

        let suggested = base;
        let zhPreview: string | null = null;
        let reason = "已结合仓库事实完成改写";

        if (factId === "fact-en-1") {
          const targetPath = pathMatch ? pathMatch[1] : "frontend/src/";
          const strictTs = /typescript|仅.*ts|只用.*ts/i.test(instr);
          if (wantZh) {
            suggested = `- 对应的 Web 端逻辑必须使用 ${strictTs ? "TypeScript" : "TS/JS"} 编写在 \`${targetPath}\` 下，并与 Go gRPC Schema 保持一致。`;
            zhPreview = suggested.replace(/^-\s*/, "");
            reason = `已按意见改为中文并将路径更新为 ${targetPath}`;
          } else {
            suggested = `- The matching Web-side logic must be written in ${strictTs ? "TypeScript" : "TS/JS"} under \`${targetPath}\` and stay aligned with Go gRPC schemas.`;
            zhPreview = `对应的 Web 端逻辑必须使用 ${strictTs ? "TypeScript" : "TS/JS"} 编写在 \`${targetPath}\` 目录下，并与 Go gRPC Schema 保持一致。`;
            reason = instr
              ? `已按你的意见保留英文并更新路径为 ${targetPath}${strictTs ? "（限定 TypeScript）" : ""}`
              : `已将失效路径更新为 ${targetPath} 并保留英文原文结构`;
          }
        } else if (f?.suggested_fix && !instr) {
          suggested = f.suggested_fix.replacement_line;
          zhPreview = suggested.replace(/^[-*]\s*/, "");
          reason = "已对照仓库真实文件索引与锁文件改写";
        } else {
          suggested = pathMatch
            ? base.replace(/`[^`]+\/[^`]+`/, `\`${pathMatch[1]}\``)
            : instr
            ? `${base.replace(/[。.]$/, "")}（${instr.slice(0, 32)}）。`
            : `${base.replace(/[。.]$/, "")}，并与当前仓库结构保持一致。`;
          zhPreview = suggested.replace(/^[-*]\s*/, "");
          reason = instr ? `已按意见「${instr.slice(0, 24)}」改写` : "已结合仓库事实改写";
        }

        return {
          fact_id: factId,
          original_line: orig,
          suggested_line: suggested,
          zh_preview: zhPreview,
          reason,
          model_used: "DeepSeek / deepseek-chat",
          latency_ms: 386,
        };
      }
      try {
        return await invoke<MemoryRewriteDraft>("draft_memory_rewrite", {
          projectPath: selectedProjectPath,
          factId,
          userInstruction: userInstruction ?? null,
          currentDraft: currentDraft ?? null,
          previousAnalysis: previousAnalysis ?? null,
        });
      } catch (e) {
        showToast(`AI 改写失败：${String(e)}`, "err");
        return null;
      }
    },
    [memoryDetail, selectedProjectPath, showToast]
  );

  const handlePromoteMemoryToDoc = useCallback(
    async (
      targetRelPath: string,
      contentLine: string,
      dismissFactId: string | null
    ): Promise<boolean> => {
      if (!selectedProjectPath) return false;
      if (IS_DEMO) {
        if (!memoryDetail) return false;
        const uid = `undo-demo-${Date.now().toString(36)}`;
        demoUndoSnapshotsRef.current[uid] = memoryDetail;
        const clean = contentLine.replace(/^[-*]\s*/, "").trim();
        const targetPath = `${memoryDetail.summary.path}/${targetRelPath}`;
        const promotedFact = {
          id: `fact-promoted-${Date.now().toString(36)}`,
          category: "decision",
          title: clean.slice(0, 48),
          detail: clean,
          source_id: "src-agents",
          source_kind: "instruction",
          source_label: targetRelPath,
          source_path: targetPath,
          line_number: 98,
          updated_at: new Date().toISOString(),
          status: "verified",
          evidence: `已沉淀至 ${targetRelPath}`,
          referenced_paths: [],
          context_lines: [
            { line_number: 97, text: "## 项目关键记忆", is_match: false },
            { line_number: 98, text: `- ${clean}`, is_match: true },
          ],
          pinned: false,
          dismissed: false,
          origin: "deterministic",
          fix_prompt: null,
          editable: true,
          suggested_fix: null,
        };
        const nextFacts = [
          promotedFact,
          ...memoryDetail.facts.map((f) =>
            dismissFactId && f.id === dismissFactId ? { ...f, dismissed: true } : f
          ),
        ];
        const next = recomputeDemoDetail({
          ...memoryDetail,
          facts: nextFacts,
          undo_history: [
            {
              id: uid,
              project_path: memoryDetail.summary.path,
              timestamp: new Date().toISOString(),
              action_kind: "promote",
              summary: `沉淀关键记忆至 ${targetRelPath}`,
              files: [{ target_path: targetPath, backup_path: "", existed_before: true }],
              undone: false,
            },
            ...(memoryDetail.undo_history ?? []),
          ],
        });
        setMemoryDetail(next);
        showToast(`已写入 ${targetRelPath}`, "ok", uid);
        return true;
      }
      try {
        const res = await invoke<MemoryMutationResult>("promote_memory_fact_to_doc", {
          projectPath: selectedProjectPath,
          targetRelPath,
          contentLine,
          dismissFactId,
          dryRun: false,
        });
        showToast(res.message, "ok", res.undo_id ?? undefined);
        await loadProjectMemory(selectedProjectPath);
        await refresh(true);
        return true;
      } catch (e) {
        showToast(`写入文档失败：${String(e)}`, "err");
        return false;
      }
    },
    [loadProjectMemory, memoryDetail, recomputeDemoDetail, refresh, selectedProjectPath, showToast]
  );

  const handleUndoMemoryMutation = useCallback(
    async (undoId: string): Promise<boolean> => {
      if (IS_DEMO) {
        const snap = demoUndoSnapshotsRef.current[undoId];
        if (snap) {
          const hist = (memoryDetail?.undo_history ?? snap.undo_history ?? []).map((h) =>
            h.id === undoId ? { ...h, undone: true } : h
          );
          setMemoryDetail({ ...snap, undo_history: hist });
          showToast("已撤销上次修改并恢复原文档");
          return true;
        }
        if (memoryDetail) {
          setMemoryDetail({
            ...memoryDetail,
            undo_history: (memoryDetail.undo_history ?? []).map((h) =>
              h.id === undoId ? { ...h, undone: true } : h
            ),
          });
          showToast("已撤销记录并恢复原文档");
          return true;
        }
        return false;
      }
      try {
        const res = await invoke<MemoryMutationResult>("undo_memory_mutation", { undoId });
        showToast(res.message);
        if (selectedProjectPath) {
          await loadProjectMemory(selectedProjectPath);
          await refresh(true);
        }
        return true;
      } catch (e) {
        showToast(`撤销失败：${String(e)}`, "err");
        return false;
      }
    },
    [loadProjectMemory, memoryDetail, refresh, selectedProjectPath, showToast]
  );

  const handleQueryProjectMemory = useCallback(
    async (query: string, useAi: boolean): Promise<MemoryQueryAnswer | null> => {
      if (!selectedProjectPath || !query.trim()) return null;
      if (IS_DEMO) {
        const demoHits = [
          {
            id: "hit-demo-1",
            source_label: "PROJECT_MEMORY.md",
            source_path: "/Users/dev/workPlace/crawlab/PROJECT_MEMORY.md",
            agent_label: "项目核心记忆",
            heading: "6.3 交付对账口径（2026-11-09 定稿）",
            line_start: 270,
            line_end: 273,
            snippet:
              "### 6.3 交付对账口径（2026-11-09 定稿，报表以此为准）\n- 有效需求清单 = 主清单 `source_candidates.csv` 868,956 − 客户已有 115,110 = **753,849**（即 75w）。\n- 已交付（命中有效清单的落盘 PDF）= 377,563（50.1%）；当前真值 404,208 / 753,849。\n- 客户已有清单：微信文件 `客户已有的doi.csv`。",
            matched_terms: ["客户需求清单", "有效需求", "75w"],
            score: 412,
            editable: true,
          },
          {
            id: "hit-demo-2",
            source_label: "PROJECT_MEMORY.md",
            source_path: "/Users/dev/workPlace/crawlab/PROJECT_MEMORY.md",
            agent_label: "项目核心记忆",
            heading: "2.2 NAS 直传与交付盘体系",
            line_start: 385,
            line_end: 391,
            snippet:
              "- **scripts/nas_tos_upload.py**：`customer12w` → 桶 `paper-sa-wisdata` 前缀 `SA追新/`\n- **scripts/build_flat_delivery.py** → `/volume2/data2/flat_delivery/{SA追新_12w, SA补量_75w, B_Journal_145w增量}`\n- USB 交付盘：`sdf` = 75w 盘（`75w_part_01..23`），`sde` = 12w 盘。",
            matched_terms: ["sa补量", "sa追新", "customer12w"],
            score: 368,
            editable: true,
          },
          {
            id: "hit-demo-3",
            source_label: "docs/客户需求清单PDF物理存储与交付归档规范_20261106.md",
            source_path:
              "/Users/dev/workPlace/crawlab/docs/客户需求清单PDF物理存储与交付归档规范_20261106.md",
            agent_label: "项目文档",
            heading: "一、 客户需求清单物理资产总表概况",
            line_start: 4,
            line_end: 21,
            snippet:
              "1. `Wisdata供应商采购清单_117526篇_20261105.csv`（117,526 篇）\n2. `SA额外寻源清单_2026年7至9月_11202篇_20261105.csv`（11,202 篇）\n合计汇总：128,728 篇（对应 SA 追新 12w / `customer12w`）。",
            matched_terms: ["客户需求清单", "sa"],
            score: 342,
            editable: true,
          },
        ];
        return {
          query,
          mode: useAi ? "ai" : "search",
          answer_md: useAi
            ? "1. **SA 补量（75w 批次）对应客户需求清单**：\n   - 有效需求清单 = 主清单 `source_candidates.csv`（868,956 篇） − 客户已有清单 `客户已有的doi.csv`（115,110 篇） = **753,849 篇**（清洗后文件为 `effective_75w_candidates.csv`） [PROJECT_MEMORY.md · L264, L271]。\n   - 交付平铺目录：`/volume2/data2/flat_delivery/SA补量_75w`，对应 USB 交付盘 `sdf`（23 分片）及验收单 `验收_40.4w_SA补量.xlsx` [PROJECT_MEMORY.md · L389-390]。\n\n2. **SA 追新（12w / `customer12w` 批次）对应客户需求清单**：\n   - 由两份采购清单合计 128,728 篇构成：`Wisdata供应商采购清单_117526篇_20261105.csv`（117,526 篇） + `SA额外寻源清单_2026年7至9月_11202篇_20261105.csv`（11,202 篇） [客户需求清单PDF物理存储与交付归档规范 · L5-20]。\n   - 直传路径：`customer12w` → 桶 `paper-sa-wisdata` 前缀 `SA追新/`，平铺目录 `/volume2/data2/flat_delivery/SA追新_12w`，USB 盘 `sde` [PROJECT_MEMORY.md · L387-390]。"
            : null,
          key_points: useAi
            ? [
                "SA 补量（75w）有效清单 = source_candidates.csv (868,956) − 客户已有的doi.csv (115,110) = 753,849 篇",
                "SA 补量交付落点：flat_delivery/SA补量_75w、USB 盘 sdf、验收单 验收_40.4w_SA补量.xlsx",
                "SA 追新（12w）= Wisdata 117,526 篇 + SA 额外寻源 11,202 篇（共 128,728 篇）",
                "SA 追新交付落点：TOS 桶 paper-sa-wisdata/SA追新/、USB 盘 sde、验收单 验收_10.5w_SA追新.xlsx",
              ]
            : [],
          hits: demoHits,
          total_docs_scanned: 44,
          total_chunks_scanned: 1054,
          model_used: useAi ? "DeepSeek / deepseek-reasoner" : null,
          latency_ms: useAi ? 1180 : 42,
        };
      }
      try {
        return await invoke<MemoryQueryAnswer>("query_project_memory", {
          projectPath: selectedProjectPath,
          query,
          useAi,
        });
      } catch (e) {
        showToast(`记忆检索失败：${String(e)}`, "err");
        return null;
      }
    },
    [selectedProjectPath, showToast]
  );

  const handleExportGraphReport = useCallback(
    async (writeToRepo: boolean): Promise<GraphReportExportResult | null> => {
      if (!selectedProjectPath) return null;
      if (IS_DEMO) {
        const md = "# Demo · 项目知识图谱报告\n\n- 可信度评分：96 / 100\n- 核心枢纽：`crates/cage-core/src/memory.rs`（被依赖 6）\n";
        if (!writeToRepo) {
          await navigator.clipboard?.writeText(md).catch(() => {});
          showToast("已复制图谱报告");
        } else {
          showToast("已写入 GRAPH_REPORT.md");
        }
        return { markdown: md, written_path: writeToRepo ? "GRAPH_REPORT.md" : null, message: "ok" };
      }
      try {
        const res = await invoke<GraphReportExportResult>("export_project_graph_report", {
          projectPath: selectedProjectPath,
          writeToRepo,
        });
        if (!writeToRepo) {
          await navigator.clipboard?.writeText(res.markdown).catch(() => {});
          showToast("已复制图谱报告");
        } else {
          showToast(res.message);
          loadProjectMemory(selectedProjectPath);
        }
        return res;
      } catch (e) {
        showToast(`导出图谱报告失败：${String(e)}`, "err");
        return null;
      }
    },
    [selectedProjectPath, showToast, loadProjectMemory]
  );

  const handleToggleAutostart = useCallback(
    async (enabled: boolean) => {
      if (IS_DEMO) {
        setStatus((prev) => (prev ? { ...prev, autostart_enabled: enabled } : prev));
        showToast(enabled ? "已开启开机自启（演示）" : "已关闭开机自启（演示）");
        return;
      }
      try {
        const msg = await invoke<string>("update_autostart", { enabled });
        setStatus((prev) => (prev ? { ...prev, autostart_enabled: enabled } : prev));
        showToast(msg);
      } catch (e) {
        showToast(`设置开机自启失败：${String(e)}`, "err");
      }
    },
    [showToast]
  );

  const handleTestNotify = useCallback(async () => {
    if (IS_DEMO) {
      showToast("演示模式：已触发模拟桌面通知", "info");
      return;
    }
    try {
      const msg = await invoke<string>("test_notification");
      showToast(msg);
    } catch (e) {
      showToast(`发送通知失败：${String(e)}`, "err");
    }
  }, [showToast]);

  // Runtime actions
  const handleKillPort = useCallback(
    async (port: number, dryRun: boolean, force: boolean) => {
      if (IS_DEMO) {
        showToast(dryRun ? `预览：将释放端口 :${port}` : `已释放端口 :${port}`);
        if (!dryRun) {
          setStatus((prev) =>
            prev
              ? {
                  ...prev,
                  ports: prev.ports.filter((p) => p.port !== port),
                  dev_port_count: Math.max(0, prev.dev_port_count - 1),
                }
              : prev
          );
        }
        return;
      }
      try {
        const res = await invoke<KillResult>("release_port", { port, dryRun, force });
        showToast(res.message);
        if (!dryRun) await refresh(true);
      } catch (e) {
        showToast(`释放端口失败：${String(e)}`, "err");
      }
    },
    [refresh, showToast]
  );

  const handleDockerAction = useCallback(
    async (id: string, action: "start" | "stop" | "restart") => {
      if (IS_DEMO) {
        showToast(`演示模式：已执行容器 ${action}`);
        return;
      }
      try {
        const msg = await invoke<string>("docker_action", { id, action });
        showToast(msg);
        await refresh(true);
      } catch (e) {
        showToast(`Docker 操作失败：${String(e)}`, "err");
      }
    },
    [refresh, showToast]
  );

  const handleDockerPrune = useCallback(async () => {
    if (IS_DEMO) {
      showToast("演示模式：已清理停止的容器");
      return;
    }
    try {
      const msg = await invoke<string>("docker_prune");
      showToast(msg);
      await refresh(true);
    } catch (e) {
      showToast(`清理容器失败：${String(e)}`, "err");
    }
  }, [refresh, showToast]);

  const handleKillPid = useCallback(
    async (pid: number) => {
      if (IS_DEMO) {
        showToast(`演示模式：已向 PID ${pid} 发送终止信号`);
        return;
      }
      try {
        const msg = await invoke<string>("kill_process_pid", { pid });
        showToast(msg);
        await refresh(true);
      } catch (e) {
        showToast(`终止进程失败：${String(e)}`, "err");
      }
    },
    [refresh, showToast]
  );

  const handleOpenUrl = useCallback(
    async (port: number) => {
      if (IS_DEMO) {
        showToast(`将打开 http://localhost:${port}`, "info");
        return;
      }
      try {
        const msg = await invoke<string>("open_local_url", { port });
        showToast(msg);
      } catch (e) {
        showToast(String(e), "err");
      }
    },
    [showToast]
  );

  const handleOpenFolder = useCallback(
    async (path: string) => {
      if (IS_DEMO) {
        showToast(`将在访达打开 ${path}`, "info");
        return;
      }
      try {
        const msg = await invoke<string>("open_folder", { path });
        showToast(msg);
      } catch (e) {
        showToast(String(e), "err");
      }
    },
    [showToast]
  );

  const handleOpenInApp = useCallback(
    async (bundleId: string, path: string) => {
      if (IS_DEMO) {
        showToast(`将在目标应用中打开 ${path}`, "info");
        return;
      }
      try {
        const msg = await invoke<string>("open_in_app", { bundleId, path });
        showToast(msg);
      } catch (e) {
        showToast(String(e), "err");
      }
    },
    [showToast]
  );

  // MCP actions
  const handleToggleMcp = useCallback(
    async (srv: ManagedMcpServer, dryRun: boolean) => {
      if (IS_DEMO) {
        setStatus((prev) => {
          if (!prev) return prev;
          const servers = prev.mcp_overview.servers.map((s) =>
            s.source_id === srv.source_id && s.name === srv.name
              ? { ...s, enabled: !s.enabled, health: !s.enabled ? "online" : "disabled" }
              : s
          );
          return {
            ...prev,
            mcp_overview: {
              ...prev.mcp_overview,
              servers,
              enabled_count: servers.filter((s) => s.enabled).length,
            },
          };
        });
        showToast(`${srv.enabled ? "已停用" : "已启用"} MCP 服务 ${srv.name}`);
        return;
      }
      try {
        const res = await invoke<McpActionResult>("set_mcp_enabled", {
          sourceId: srv.source_id,
          name: srv.name,
          enabled: !srv.enabled,
          dryRun,
        });
        showToast(res.message);
        if (!dryRun) await refresh(true);
      } catch (e) {
        showToast(`切换 MCP 状态失败：${String(e)}`, "err");
      }
    },
    [refresh, showToast]
  );

  const handleSyncMcp = useCallback(
    async (fromId: string, toId: string, dryRun: boolean) => {
      if (IS_DEMO) {
        showToast(
          dryRun
            ? `预览：将从 ${fromId} 增量同步 2 个 MCP 到 ${toId}`
            : `已将 ${fromId} 的 MCP 配置同步到 ${toId}`
        );
        return;
      }
      try {
        const res = await invoke<McpSyncResult>("sync_mcp", { fromId, toId, dryRun });
        showToast(res.message);
        if (!dryRun) await refresh(true);
      } catch (e) {
        showToast(`同步失败：${String(e)}`, "err");
      }
    },
    [refresh, showToast]
  );

  const handleOptimizeToolSearch = useCallback(
    async (dryRun: boolean) => {
      if (IS_DEMO) {
        setStatus((prev) =>
          prev
            ? {
                ...prev,
                mcp_overview: {
                  ...prev.mcp_overview,
                  tool_search_enabled: true,
                  effective_tokens: Math.round(prev.mcp_overview.total_raw_tokens * 0.15),
                },
              }
            : prev
        );
        showToast("已开启 Claude Code 按需加载（ENABLE_TOOL_SEARCH）");
        return;
      }
      try {
        const msg = await invoke<string>("optimize_tool_search", { dryRun });
        showToast(msg);
        if (!dryRun) await refresh(true);
      } catch (e) {
        showToast(`优化配置失败：${String(e)}`, "err");
      }
    },
    [refresh, showToast]
  );

  const handleUninstallMcp = useCallback(
    async (srv: ManagedMcpServer, dryRun: boolean): Promise<boolean> => {
      if (IS_DEMO) {
        if (dryRun) {
          showToast(
            `演练预览：将备份 ${srv.config_path} 并移除 ${srv.source} 中的 MCP「${srv.name}」`,
            "info"
          );
          return true;
        }
        setStatus((prev) => {
          if (!prev) return prev;
          const servers = prev.mcp_overview.servers.filter(
            (s) => !(s.source_id === srv.source_id && s.name === srv.name)
          );
          return {
            ...prev,
            mcp_overview: {
              ...prev.mcp_overview,
              servers,
              enabled_count: servers.filter((s) => s.enabled).length,
            },
          };
        });
        showToast(`已从 ${srv.source} 卸载 MCP「${srv.name}」（原配置已自动备份）`);
        return true;
      }
      try {
        const res = await invoke<McpUninstallResult>("uninstall_mcp", {
          sourceId: srv.source_id,
          name: srv.name,
          dryRun,
        });
        showToast(res.message, dryRun ? "info" : "ok");
        if (!dryRun) await refresh(true);
        return true;
      } catch (e) {
        showToast(`卸载 MCP 失败：${String(e)}`, "err");
        return false;
      }
    },
    [refresh, showToast]
  );

  const handleUninstallSkill = useCallback(
    async (item: SkillRuleItem, dryRun: boolean): Promise<boolean> => {
      const targetPath = item.uninstall_target || item.path;
      if (IS_DEMO) {
        if (dryRun) {
          showToast(
            item.is_symlink
              ? `演练预览：将仅解除软链 ${targetPath}（源目录保持不动）`
              : `演练预览：将「${item.name}」移入 ~/.config/cage/trash/skills/（可恢复）`,
            "info"
          );
          return true;
        }
        setStatus((prev) => {
          if (!prev) return prev;
          return {
            ...prev,
            mcp_overview: {
              ...prev.mcp_overview,
              skills: prev.mcp_overview.skills.filter((s) => s.path !== item.path),
            },
          };
        });
        showToast(
          item.is_symlink
            ? `已解除软链技能「${item.name}」（源目录未受影响）`
            : `已卸载「${item.name}」并安全移入 Cage 回收站`
        );
        return true;
      }
      try {
        const res = await invoke<SkillUninstallResult>("uninstall_skill", {
          path: targetPath,
          dryRun,
        });
        showToast(res.message, dryRun ? "info" : "ok");
        if (!dryRun) await refresh(true);
        return true;
      } catch (e) {
        showToast(`卸载失败：${String(e)}`, "err");
        return false;
      }
    },
    [refresh, showToast]
  );

  const handleLoadAgentUninstallPlan = useCallback(
    async (agent: DetectedAgent): Promise<AgentUninstallPlan | null> => {
      if (IS_DEMO) {
        return buildDemoAgentUninstallPlan(agent);
      }
      if (!IS_TAURI) return null;
      try {
        return await invoke<AgentUninstallPlan>("get_agent_uninstall_plan", {
          agentId: agent.id,
        });
      } catch (e) {
        showToast(`扫描卸载计划失败：${String(e)}`, "err");
        return null;
      }
    },
    [showToast]
  );

  const handleUninstallAgent = useCallback(
    async (agent: DetectedAgent, removeConfig: boolean, dryRun: boolean): Promise<boolean> => {
      if (IS_DEMO) {
        if (dryRun) {
          showToast(
            `演练预览：将为「${agent.name}」卸载程序${removeConfig ? "及专属配置目录" : "（保留配置目录）"}`,
            "info"
          );
          return true;
        }
        setStatus((prev) => {
          if (!prev) return prev;
          return {
            ...prev,
            detected_agents: prev.detected_agents.filter((a) => a.id !== agent.id),
          };
        });
        showToast(`已完成「${agent.name}」卸载（已移入 Cage 回收站可恢复）`);
        return true;
      }
      try {
        const res = await invoke<AgentUninstallResult>("uninstall_agent", {
          agentId: agent.id,
          removeConfig,
          dryRun,
        });
        showToast(res.message, dryRun ? "info" : "ok");
        if (!dryRun) await refresh(true);
        return true;
      } catch (e) {
        showToast(`卸载 Agent 失败：${String(e)}`, "err");
        return false;
      }
    },
    [refresh, showToast]
  );

  // Guard & Cleaner actions
  const handleCheckCommand = useCallback(
    async (command: string) => {
      if (IS_DEMO) {
        const danger = /(rm\s+-rf|curl.*\|\s*(sh|bash)|git\s+push.*--force|chmod\s+777)/i.test(command);
        setGuardVerdict({
          decision: danger ? "block" : "allow",
          rule_id: danger ? "CAGE-001" : null,
          reason: danger ? "命中高危破坏性命令护栏，已强制阻止执行。" : "未命中高危拦截规则，可安全放行。",
          matched_excerpt: danger ? command : null,
        });
        return;
      }
      try {
        const v = await invoke<GuardVerdict>("check_guard_command", { command });
        setGuardVerdict(v);
      } catch (e) {
        showToast(`模拟检测失败：${String(e)}`, "err");
      }
    },
    [showToast]
  );

  const handleInstallAgentHook = useCallback(
    async (agentId: string, dryRun: boolean) => {
      if (IS_DEMO) {
        setStatus((prev) =>
          prev
            ? {
                ...prev,
                guard_installed: true,
                agent_hooks: prev.agent_hooks.map((h) =>
                  h.agent_id === agentId ? { ...h, installed: true } : h
                ),
              }
            : prev
        );
        showToast(`已为 ${agentId} 接入主动护栏`);
        return;
      }
      try {
        const res = await invoke<HookInstallResult>("install_hook_for_agent", { agentId, dryRun });
        showToast(res.message);
        if (!dryRun) await refresh(true);
      } catch (e) {
        showToast(`接入护栏失败：${String(e)}`, "err");
      }
    },
    [refresh, showToast]
  );

  const handleUninstallAgentHook = useCallback(
    async (agentId: string, dryRun: boolean) => {
      if (IS_DEMO) {
        setStatus((prev) =>
          prev
            ? {
                ...prev,
                agent_hooks: prev.agent_hooks.map((h) =>
                  h.agent_id === agentId ? { ...h, installed: false } : h
                ),
              }
            : prev
        );
        showToast(`已从 ${agentId} 移除护栏钩子`);
        return;
      }
      try {
        const res = await invoke<HookInstallResult>("uninstall_hook_for_agent", { agentId, dryRun });
        showToast(res.message);
        if (!dryRun) await refresh(true);
      } catch (e) {
        showToast(`卸载护栏失败：${String(e)}`, "err");
      }
    },
    [refresh, showToast]
  );

  const handleSetRuleMode = useCallback(
    async (ruleId: string, mode: string) => {
      if (IS_DEMO) {
        setStatus((prev) =>
          prev
            ? {
                ...prev,
                guard_rules: prev.guard_rules.map((r) =>
                  r.id === ruleId ? { ...r, current_mode: mode } : r
                ),
              }
            : prev
        );
        showToast(`已更新规则 ${ruleId} 策略`);
        return;
      }
      try {
        const rules = await invoke<GuardRuleInfo[]>("update_guard_rule_mode", { ruleId, mode });
        setStatus((prev) => (prev ? { ...prev, guard_rules: rules } : prev));
        showToast(`已更新规则 ${ruleId} 为「${mode === "block" ? "拦截" : mode === "warn" ? "告警" : "关闭"}」`);
      } catch (e) {
        showToast(`更新规则失败：${String(e)}`, "err");
      }
    },
    [showToast]
  );

  const handleAddCustomRule = useCallback(
    async (name: string, pattern: string, decision: string, reason: string) => {
      if (IS_DEMO) {
        showToast(`演示模式：已添加自定义规则「${name}」`);
        return;
      }
      try {
        const rules = await invoke<GuardRuleInfo[]>("create_custom_guard_rule", {
          name,
          pattern,
          decision,
          reason,
        });
        setStatus((prev) => (prev ? { ...prev, guard_rules: rules } : prev));
        showToast(`已添加自定义规则「${name}」`);
      } catch (e) {
        showToast(`添加规则失败：${String(e)}`, "err");
      }
    },
    [showToast]
  );

  const handleDeleteCustomRule = useCallback(
    async (ruleId: string) => {
      if (IS_DEMO) {
        showToast(`演示模式：已删除规则 ${ruleId}`);
        return;
      }
      try {
        const rules = await invoke<GuardRuleInfo[]>("remove_custom_guard_rule", { ruleId });
        setStatus((prev) => (prev ? { ...prev, guard_rules: rules } : prev));
        showToast(`已删除自定义规则 ${ruleId}`);
      } catch (e) {
        showToast(`删除规则失败：${String(e)}`, "err");
      }
    },
    [showToast]
  );

  const handleCleanCaches = useCallback(
    async (ids: string[], dryRun: boolean) => {
      if (IS_DEMO) {
        showToast(
          dryRun ? `预览完成：选中 ${ids.length} 项缓存，均在安全白名单内` : `已完成清理，释放本地缓存空间`
        );
        return;
      }
      try {
        const res = await invoke<CleanResult>("clean_dev_caches", { ids, dryRun });
        showToast(res.message);
        if (!dryRun) await refresh(true);
      } catch (e) {
        showToast(`缓存清理失败：${String(e)}`, "err");
      }
    },
    [refresh, showToast]
  );

  const handleAutoFix = useCallback(
    async (id: string, target: string) => {
      if (IS_DEMO) {
        showToast(`演示模式：已一键修复 ${id}`);
        return;
      }
      try {
        let msg = "";
        if (id === "AUD-PERM-01" || id === "AUD-SSH-01") {
          msg = await invoke<string>("fix_audit_permissions", { target });
        } else if (id === "AUD-ENV-01") {
          msg = await invoke<string>("fix_audit_gitignore", { repoDir: target });
        } else if (id === "AUD-DOCKER-01") {
          msg = await invoke<string>("docker_prune");
        } else {
          showToast("该项需手动确认配置", "info");
          return;
        }
        showToast(msg);
        await refresh(true);
      } catch (e) {
        showToast(`修复失败：${String(e)}`, "err");
      }
    },
    [refresh, showToast]
  );

  const handleDiscoverLocalLlm = useCallback(async (): Promise<LocalImportSource[]> => {
    if (IS_DEMO) {
      return DEMO_LOCAL_IMPORT_SOURCES;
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
        const added: LlmProviderConfig[] = [];
        for (const pk of picks) {
          const src = DEMO_LOCAL_IMPORT_SOURCES.find((s) => s.id === pk.source_id);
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
        showToast(`已安全导入 ${added.length} 个本机模型服务商（演示）`);
        return {
          imported_count: added.length,
          skipped_count: 0,
          added_names: added.map((a) => a.name),
          config: nextCfg,
        };
      }
      if (!IS_TAURI) return null;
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
    [showToast, status]
  );

  const handleFetchLlmModels = useCallback(
    async (provider: LlmProviderConfig): Promise<LlmFetchModelsResult | null> => {
      if (IS_DEMO) {
        const demoModels = [
          { id: "deepseek-chat", display_name: "deepseek-chat", enabled: true, tags: ["fast"], context_k: 128, last_latency_ms: 310 },
          { id: "deepseek-reasoner", display_name: "deepseek-reasoner", enabled: true, tags: ["reasoning"], context_k: 128, last_latency_ms: 820 },
          { id: "deepseek-coder", display_name: "deepseek-coder", enabled: true, tags: ["fast"], context_k: 128, last_latency_ms: null },
        ];
        showToast(`已同步 ${demoModels.length} 个模型（演示 · 142 ms）`);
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
        showToast(`${provider.name} / ${mid} 连通正常（298 ms）`);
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
            ? `${provider.name} / ${res.model_id} 连通正常（${res.latency_ms} ms）`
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
        showToast("演示模式无法激活授权码", "info");
        return;
      }
      try {
        const res = await invoke<LicenseState>("activate_license_key", { key });
        setLicense(res);
        showToast(res.message);
      } catch (e) {
        showToast(`激活失败：${String(e)}`, "err");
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

  const paletteActions = useMemo<PaletteAction[]>(() => {
    const items: PaletteAction[] = [
      { id: "nav-overview", label: "前往总览", meta: "⌘1", run: () => setView("overview") },
      { id: "nav-memory", label: "前往项目记忆可视化与防幻觉验真", meta: "⌘2", run: () => setView("memory") },
      { id: "nav-runtime", label: "前往运行时", meta: "⌘3", run: () => setView("runtime") },
      { id: "nav-billing", label: "前往 AI 账单与 5h 速率分析", meta: "⌘4", run: () => setView("billing") },
      { id: "nav-mcp", label: "前往本机全量 Agent 与 MCP 中心", meta: "⌘5", run: () => setView("mcp") },
      { id: "nav-guard", label: "前往主动护栏与空间清理", meta: "⌘6", run: () => setView("guard") },
      { id: "nav-settings", label: "前往设置与授权", meta: "⌘,", run: () => setView("settings") },
      {
        id: "nav-llm-hub",
        label: "管理 LLM 模型服务与本机一键导入",
        meta: "LLM",
        run: () => {
          setSettingsTab("llm");
          setView("settings");
        },
      },
      {
        id: "toggle-theme",
        label: effectiveTheme === "dark" ? "切换至浅色陶瓷主题" : "切换至深色石墨主题",
        meta: "外观",
        run: () => setTheme(effectiveTheme === "dark" ? "light" : "dark"),
      },
      { id: "refresh-now", label: "立即刷新全部本地状态", meta: "⌘R", run: () => refresh(false) },
      {
        id: "check-update",
        label: updateInfo?.has_update
          ? `更新 Cage 至 v${updateInfo.latest_version}`
          : "检查 Cage 应用更新",
        meta: "更新",
        run: () => {
          setView("settings");
          handleCheckUpdate(false);
        },
      },
    ];

    if (status) {
      status.memory_overview.projects.slice(0, 5).forEach((p) => {
        items.push({
          id: `mem-proj-${p.id}`,
          label: `检查「${p.name}」项目记忆与幻觉漂移`,
          meta: `${p.trust_score}分`,
          run: () => {
            setSelectedProjectPath(p.path);
            setView("memory");
          },
        });
      });

      status.ports
        .filter((p) => p.is_dev)
        .slice(0, 5)
        .forEach((p) => {
          items.push({
            id: `open-port-${p.port}`,
            label: `在浏览器打开 :${p.port} (${p.framework})`,
            meta: p.git_repo ?? p.process_name,
            run: () => handleOpenUrl(p.port),
          });
        });

      if (status.cleaner.safe_reclaimable_bytes > 0) {
        items.push({
          id: "goto-cleaner",
          label: `清理本地缓存 · 可释放 ${fmtBytes(status.cleaner.safe_reclaimable_bytes)}`,
          meta: "空间清理",
          run: () => {
            setGuardTab("cleaner");
            setView("guard");
          },
        });
      }
    }

    return items;
  }, [effectiveTheme, handleCheckUpdate, handleOpenUrl, refresh, status, updateInfo]);

  const hasGuardAlert = Boolean(
    status &&
      (!status.guard_installed ||
        status.audit.findings.some((f) => f.severity === "critical" || f.severity === "high"))
  );
  const memoryDriftCount = status
    ? status.memory_overview.total_hallucinations + status.memory_overview.total_conflicts
    : 0;

  const isSplitPaneView =
    view === "memory" || view === "runtime" || view === "billing" || view === "mcp";

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="traffic-drag-zone" data-tauri-drag-region />

        <div className="brand-row" data-tauri-drag-region>
          <div className="brand-left">
            <div className="brand-icon">
              <Shield size={13} strokeWidth={2.4} />
            </div>
            <span className="brand-name">Cage</span>
          </div>
          {license?.active ? (
            <span className="tag emerald" style={{ fontSize: 10 }}>专业版</span>
          ) : (
            <span className="muted mono" style={{ fontSize: 10.5 }}>v{updateInfo?.current_version ?? "0.4.1"}</span>
          )}
        </div>

        <nav className="nav">
          <button
            className={`nav-item ${view === "overview" ? "active" : ""}`}
            onClick={() => setView("overview")}
          >
            <span className="nav-item-left">
              <Activity size={14} />
              <span>总览</span>
            </span>
            {status && <span className="nav-badge">{status.audit.score}分</span>}
          </button>

          <button
            className={`nav-item ${view === "memory" ? "active" : ""}`}
            onClick={() => setView("memory")}
          >
            <span className="nav-item-left">
              <Brain size={14} />
              <span>项目记忆</span>
            </span>
            {memoryDriftCount > 0 ? (
              <span className="nav-badge" style={{ color: "var(--coral)" }}>
                ⚠{memoryDriftCount}
              </span>
            ) : (
              status && <span className="nav-badge">{status.memory_overview.total_projects}</span>
            )}
          </button>

          <button
            className={`nav-item ${view === "runtime" ? "active" : ""}`}
            onClick={() => setView("runtime")}
          >
            <span className="nav-item-left">
              <Cpu size={14} />
              <span>运行时</span>
            </span>
            {status && <span className="nav-badge">{status.dev_port_count}p</span>}
          </button>

          <button
            className={`nav-item ${view === "billing" ? "active" : ""}`}
            onClick={() => setView("billing")}
          >
            <span className="nav-item-left">
              <Wallet size={14} />
              <span>AI 账单</span>
            </span>
            {status && (
              <span className="nav-badge">
                {fmtMoney(status.today_cost_usd, status.config)}
              </span>
            )}
          </button>

          <button
            className={`nav-item ${view === "mcp" ? "active" : ""}`}
            onClick={() => setView("mcp")}
          >
            <span className="nav-item-left">
              <Blocks size={14} />
              <span>Agent 与 MCP</span>
            </span>
            {status && <span className="nav-badge">{status.detected_agents.length}</span>}
          </button>

          <button
            className={`nav-item ${view === "guard" ? "active" : ""}`}
            onClick={() => setView("guard")}
          >
            <span className="nav-item-left">
              <Shield size={14} />
              <span>护栏与清理</span>
            </span>
            {hasGuardAlert ? (
              <span className="nav-dot" />
            ) : (
              status && <span className="nav-badge">{status.guard_events.length}</span>
            )}
          </button>

          <div className="nav-sep" />

          <button
            className={`nav-item ${view === "settings" ? "active" : ""}`}
            onClick={() => setView("settings")}
          >
            <span className="nav-item-left">
              <Settings size={14} />
              <span>设置与授权</span>
            </span>
          </button>
        </nav>

        <div className="sidebar-bottom">
          {updateInfo?.has_update && (
            <button
              className="btn sm"
              style={{
                width: "100%",
                justifyContent: "space-between",
                borderColor: "var(--accent-border)",
                background: "var(--accent-soft)",
                color: "var(--accent)",
              }}
              onClick={() => setView("settings")}
            >
              <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                <ArrowUpCircle size={12} />
                <span>发现新版 v{updateInfo.latest_version}</span>
              </span>
              <span style={{ fontSize: 10.5 }}>更新</span>
            </button>
          )}
          <button className="cmd-trigger" onClick={() => setPaletteOpen(true)}>
            <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              <Search size={12} />
              <span>快速命令</span>
            </span>
            <span className="kbd">⌘K</span>
          </button>
          <div className="sidebar-status-line">
            <span>本地离线 · 零遥测</span>
            {status && (
              <span className="mono">
                {status.system.cpu_percent.toFixed(0)}% / {status.system.memory_percent.toFixed(0)}%
              </span>
            )}
          </div>
        </div>
      </aside>

      <main className="main-area">
        <header className={`topbar ${scrolled ? "scrolled" : ""}`} data-tauri-drag-region>
          <h1 className="topbar-title" data-tauri-drag-region>
            {VIEW_TITLES[view]}
          </h1>
          <div className="topbar-right">
            <button
              className="icon-btn"
              title={effectiveTheme === "dark" ? "切换浅色陶瓷主题" : "切换深色石墨主题"}
              onClick={() => setTheme(effectiveTheme === "dark" ? "light" : "dark")}
            >
              {effectiveTheme === "dark" ? <Sun size={14} /> : <Moon size={14} />}
            </button>
            <button
              className="btn sm"
              disabled={refreshing}
              onClick={() => refresh(false)}
            >
              <RefreshCw size={12} className={refreshing ? "spin" : ""} />
              <span>{refreshing ? "刷新中" : "刷新"}</span>
            </button>
          </div>
        </header>

        <div
          className="workspace-body"
          onScrollCapture={(e) => {
            const t = e.target;
            if (
              t instanceof HTMLElement &&
              (t.classList.contains("scroll-content") || t.classList.contains("split-main"))
            ) {
              setScrolled(t.scrollTop > 4);
            }
          }}
        >
          <div
            ref={scrollContentRef}
            key={view}
            className={`scroll-content ${isSplitPaneView ? "split-host" : ""}`}
          >
            {!status ? (
              <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                <div className="bento-hero">
                  <div className="skeleton" style={{ height: 150 }} />
                  <div className="skeleton" style={{ height: 150 }} />
                </div>
                <div className="skeleton" style={{ height: 210 }} />
                <div className="skeleton" style={{ height: 46 }} />
              </div>
            ) : (
              <>
                {view === "overview" && (
                  <OverviewView
                    status={status}
                    onNavigate={setView}
                    onAutoFix={handleAutoFix}
                  />
                )}

                {view === "memory" && (
                  <MemoryView
                    status={status}
                    selectedProjectPath={selectedProjectPath}
                    detail={memoryDetail}
                    loading={memoryLoading}
                    distilling={distilling}
                    onSelectProject={setSelectedProjectPath}
                    onReloadProject={() => loadProjectMemory(selectedProjectPath)}
                    onDistillWithLlm={handleDistillWithLlm}
                    onOpenLlmSettings={() => {
                      setSettingsTab("llm");
                      setView("settings");
                    }}
                    onRemoveLine={handleRemoveMemoryLine}
                    onReplaceLine={handleReplaceMemoryLine}
                    onFindCrossFileSync={handleFindCrossFileSync}
                    onResolveConflict={handleResolveMemoryConflict}
                    onBatchFix={handleBatchFixMemory}
                    onAnalyzeFact={handleAnalyzeMemoryFact}
                    onDraftRewrite={handleDraftMemoryRewrite}
                    onPromoteToDoc={handlePromoteMemoryToDoc}
                    onUndoMutation={handleUndoMemoryMutation}
                    onQueryMemory={handleQueryProjectMemory}
                    onExportGraphReport={handleExportGraphReport}
                    onPinFact={handlePinFact}
                    onDismissFact={handleDismissFact}
                    onSaveConfig={handleSaveConfig}
                    onOpenPath={handleOpenFolder}
                    onCopy={handleCopy}
                  />
                )}

                {view === "runtime" && (
                  <RuntimeView
                    status={status}
                    onKillPort={handleKillPort}
                    onDockerAction={handleDockerAction}
                    onDockerPrune={handleDockerPrune}
                    onKillPid={handleKillPid}
                    onOpenUrl={handleOpenUrl}
                    onOpenFolder={handleOpenFolder}
                    onOpenInApp={handleOpenInApp}
                    onCopy={handleCopy}
                  />
                )}

                {view === "billing" && activeCost && (
                  <BillingView
                    status={status}
                    costWindow={costWindow}
                    activeCost={activeCost}
                    onWindowChange={handleWindowChange}
                    onUpdateConfig={handleSaveConfig}
                    onCopy={handleCopy}
                  />
                )}

                {view === "mcp" && (
                  <McpSkillsView
                    status={status}
                    onToggleMcp={handleToggleMcp}
                    onUninstallMcp={handleUninstallMcp}
                    onSyncMcp={handleSyncMcp}
                    onOptimizeToolSearch={handleOptimizeToolSearch}
                    onUninstallSkill={handleUninstallSkill}
                    onLoadAgentUninstallPlan={handleLoadAgentUninstallPlan}
                    onUninstallAgent={handleUninstallAgent}
                    onOpenPath={handleOpenFolder}
                  />
                )}

                {view === "guard" && (
                  <GuardCleanerView
                    status={status}
                    activeTab={guardTab}
                    onTabChange={(t) => {
                      setGuardTab(t);
                      setScrolled(false);
                      scrollContentRef.current?.scrollTo({ top: 0 });
                    }}
                    guardVerdict={guardVerdict}
                    onCheckCommand={handleCheckCommand}
                    onInstallAgentHook={handleInstallAgentHook}
                    onUninstallAgentHook={handleUninstallAgentHook}
                    onSetRuleMode={handleSetRuleMode}
                    onAddCustomRule={handleAddCustomRule}
                    onDeleteCustomRule={handleDeleteCustomRule}
                    onCleanCaches={handleCleanCaches}
                    onRescanCaches={handleRescanCaches}
                    onAutoFix={handleAutoFix}
                    onOpenPath={handleOpenFolder}
                    onCopy={handleCopy}
                  />
                )}

                {view === "settings" && (
                  <SettingsView
                    activeTab={settingsTab}
                    onTabChange={(t) => {
                      setSettingsTab(t);
                      setScrolled(false);
                      scrollContentRef.current?.scrollTo({ top: 0 });
                    }}
                    theme={theme}
                    onThemeChange={setTheme}
                    config={status.config}
                    llmPresets={llmPresets}
                    onSaveConfig={handleSaveConfig}
                    onDiscoverLocalLlm={handleDiscoverLocalLlm}
                    onImportLocalLlm={handleImportLocalLlm}
                    onFetchLlmModels={handleFetchLlmModels}
                    onTestLlmProvider={handleTestLlmProvider}
                    autostart={status.autostart_enabled}
                    onToggleAutostart={handleToggleAutostart}
                    onTestNotify={handleTestNotify}
                    updateInfo={updateInfo}
                    checkingUpdate={checkingUpdate}
                    installingUpdate={installingUpdate}
                    onCheckUpdate={() => handleCheckUpdate(false)}
                    onInstallUpdate={handleInstallUpdate}
                    onOpenExternalUrl={handleOpenExternalUrl}
                    license={license}
                    onActivateLicense={handleActivateLicense}
                    onDeactivateLicense={handleDeactivateLicense}
                  />
                )}
              </>
            )}
          </div>
        </div>
      </main>

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        actions={paletteActions}
        placeholder="搜索页面、项目记忆、端口或一键优化..."
        emptyText="未找到匹配命令"
      />

      {toast && (
        <div className="floating-toast">
          <span
            className={`dot ${
              toast.tone === "err" ? "coral" : toast.tone === "info" ? "accent" : "emerald"
            }`}
          />
          <span style={{ flex: 1 }}>{toast.text}</span>
          {toast.undoId && (
            <button
              className="btn sm"
              style={{ flexShrink: 0 }}
              onClick={() => {
                const uid = toast.undoId!;
                setToast(null);
                handleUndoMemoryMutation(uid);
              }}
            >
              <RotateCcw size={11} /> 撤销
            </button>
          )}
          <button className="icon-btn" onClick={() => setToast(null)}>
            <X size={12} />
          </button>
        </div>
      )}
    </div>
  );
}
