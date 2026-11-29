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
  DEMO_MEMORY_DETAIL,
  DEMO_SNAPSHOT,
  DEMO_UPDATE_INFO,
} from "./demoData";
import type {
  AgentUninstallPlan,
  AgentUninstallResult,
  AppUpdateInfo,
  AppUpdateInstallResult,
  CageConfig,
  CleanResult,
  CleanerReport,
  CostReport,
  DetectedAgent,
  GuardRuleInfo,
  GuardVerdict,
  HookInstallResult,
  KillResult,
  LicenseState,
  ManagedMcpServer,
  McpActionResult,
  McpSyncResult,
  McpUninstallResult,
  MemoryLineEditResult,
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
import { SettingsView, type ThemeMode } from "./views/SettingsView";

type ViewId = "overview" | "memory" | "runtime" | "billing" | "mcp" | "guard" | "settings";

interface ToastMsg {
  text: string;
  tone: "ok" | "err" | "info";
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

  useEffect(() => {
    selectedProjectPathRef.current = selectedProjectPath;
  }, [selectedProjectPath]);

  useEffect(() => {
    costWindowRef.current = costWindow;
  }, [costWindow]);

  const showToast = useCallback((text: string, tone: ToastMsg["tone"] = "ok") => {
    setToast({ text, tone });
    if (toastTimer.current) window.clearTimeout(toastTimer.current);
    toastTimer.current = window.setTimeout(() => setToast(null), 4200);
  }, []);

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
            ? "演练预览：将下载 Cage-v0.3.1-macos-arm64.app.tar.gz、校验 SHA256 并备份旧版后原地更新"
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

  const handleTestLlm = useCallback(async () => {
    if (IS_DEMO) {
      showToast("演示模式：LLM 接口连通性测试通过（142ms）");
      return;
    }
    try {
      const msg = await invoke<string>("test_llm_config");
      showToast(msg);
    } catch (e) {
      showToast(`连通性测试失败：${String(e)}`, "err");
    }
  }, [showToast]);

  const handleRemoveMemoryLine = useCallback(
    async (sourcePath: string, lineNumber: number, dryRun: boolean) => {
      if (IS_DEMO) {
        showToast(
          dryRun
            ? `演练预览：将备份原文档并删除第 ${lineNumber} 行幻觉描述`
            : `已安全删除第 ${lineNumber} 行并自动备份原文档`
        );
        return;
      }
      try {
        const res = await invoke<MemoryLineEditResult>("remove_memory_fact_line", {
          sourcePath,
          lineNumber,
          dryRun,
        });
        showToast(res.message);
        if (!dryRun && selectedProjectPath) {
          await loadProjectMemory(selectedProjectPath);
          await refresh(true);
        }
      } catch (e) {
        showToast(`删除行失败：${String(e)}`, "err");
      }
    },
    [loadProjectMemory, refresh, selectedProjectPath, showToast]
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
      { id: "nav-runtime", label: "前往运行时（端口 / Docker / AI 进程）", meta: "⌘3", run: () => setView("runtime") },
      { id: "nav-billing", label: "前往 AI 账单与 5h 速率分析", meta: "⌘4", run: () => setView("billing") },
      { id: "nav-mcp", label: "前往本机全量 Agent 与 MCP 中心", meta: "⌘5", run: () => setView("mcp") },
      { id: "nav-guard", label: "前往主动护栏与空间清理", meta: "⌘6", run: () => setView("guard") },
      { id: "nav-settings", label: "前往设置与授权", meta: "⌘,", run: () => setView("settings") },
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
          label: `前往清理本地 AI 与开发缓存（可安全释放 ${fmtBytes(status.cleaner.safe_reclaimable_bytes)}）`,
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
            <span className="muted mono" style={{ fontSize: 10.5 }}>v{updateInfo?.current_version ?? "0.3.1"}</span>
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
                    onTestLlm={handleTestLlm}
                    onRemoveLine={handleRemoveMemoryLine}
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
                    theme={theme}
                    onThemeChange={setTheme}
                    config={status.config}
                    onSaveConfig={handleSaveConfig}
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
          <button className="icon-btn" onClick={() => setToast(null)}>
            <X size={12} />
          </button>
        </div>
      )}
    </div>
  );
}
