import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import {
  Activity,
  Blocks,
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
import { DEMO_LICENSE, DEMO_SNAPSHOT } from "./demoData";
import type {
  CageConfig,
  CleanResult,
  CostReport,
  GuardRuleInfo,
  GuardVerdict,
  HookInstallResult,
  KillResult,
  LicenseState,
  ManagedMcpServer,
  McpActionResult,
  McpSyncResult,
  StatusSnapshot,
} from "./types";
import { fmtBytes, fmtMoney } from "./utils";
import { BillingView } from "./views/BillingView";
import { GuardCleanerView } from "./views/GuardCleanerView";
import { McpSkillsView } from "./views/McpSkillsView";
import { OverviewView } from "./views/OverviewView";
import { RuntimeView } from "./views/RuntimeView";
import { SettingsView, type ThemeMode } from "./views/SettingsView";

type ViewId = "overview" | "runtime" | "billing" | "mcp" | "guard" | "settings";

interface ToastMsg {
  text: string;
  tone: "ok" | "err" | "info";
}

const VIEW_TITLES: Record<ViewId, string> = {
  overview: "总览",
  runtime: "运行时",
  billing: "AI 账单",
  mcp: "MCP 与技能",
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

  const [refreshing, setRefreshing] = useState(false);
  const [scrolled, setScrolled] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [toast, setToast] = useState<ToastMsg | null>(null);
  const toastTimer = useRef<number | null>(null);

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

  const refresh = useCallback(
    async (silent = false) => {
      if (IS_DEMO) {
        if (!silent) showToast("演示数据已刷新", "info");
        return;
      }
      if (!IS_TAURI) return;
      if (!silent) setRefreshing(true);
      try {
        const [snap, lic] = await Promise.all([
          invoke<StatusSnapshot>("get_status"),
          invoke<LicenseState>("get_license"),
        ]);
        setStatus(snap);
        setLicense(lic);
        if (costWindow === "all") {
          const allCost = await invoke<CostReport>("get_cost", { days: null });
          setAllCostReport(allCost);
        }
      } catch (e) {
        if (!silent) showToast(`刷新失败：${String(e)}`, "err");
      } finally {
        if (!silent) setRefreshing(false);
      }
    },
    [costWindow, showToast]
  );

  // Initial load + 15s background polling
  useEffect(() => {
    if (IS_DEMO) return;
    refresh(false);
    const id = window.setInterval(() => refresh(true), 15_000);
    return () => window.clearInterval(id);
  }, [refresh]);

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
        setView("runtime");
      } else if (key === "3") {
        e.preventDefault();
        setView("billing");
      } else if (key === "4") {
        e.preventDefault();
        setView("mcp");
      } else if (key === "5") {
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

  // Reset topbar scroll hairline on view switch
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

  // Active CostReport for BillingView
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

  // Config updates
  const handleSaveConfig = useCallback(
    async (next: CageConfig) => {
      setStatus((prev) => (prev ? { ...prev, config: next } : prev));
      if (IS_DEMO) {
        showToast("已更新偏好配置");
        return;
      }
      try {
        const saved = await invoke<CageConfig>("update_config", { config: next });
        setStatus((prev) => (prev ? { ...prev, config: saved } : prev));
        showToast("配置已保存并同步至菜单栏");
      } catch (e) {
        showToast(`保存配置失败：${String(e)}`, "err");
      }
    },
    [showToast]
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
        const res = await invoke<KillResult>("release_port", {
          port,
          dryRun,
          force,
        });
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
          const enabledCount = servers.filter((s) => s.enabled).length;
          return {
            ...prev,
            mcp_overview: { ...prev.mcp_overview, servers, enabled_count: enabledCount },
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
        const res = await invoke<McpSyncResult>("sync_mcp", {
          fromId,
          toId,
          dryRun,
        });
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
                  effective_tokens: Math.round(prev.mcp_overview.total_raw_tokens * 0.12),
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

  // Guard & Cleaner actions
  const handleCheckCommand = useCallback(
    async (command: string) => {
      if (IS_DEMO) {
        const danger = /(rm\s+-rf|curl.*\|\s*(sh|bash)|git\s+push.*--force|chmod\s+777)/i.test(
          command
        );
        setGuardVerdict({
          decision: danger ? "block" : "allow",
          rule_id: danger ? "CAGE-001" : null,
          reason: danger
            ? "命中高危破坏性命令护栏，已强制阻止执行。"
            : "未命中高危拦截规则，可安全放行。",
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
        const res = await invoke<HookInstallResult>("install_hook_for_agent", {
          agentId,
          dryRun,
        });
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
        const res = await invoke<HookInstallResult>("uninstall_hook_for_agent", {
          agentId,
          dryRun,
        });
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
        const rules = await invoke<GuardRuleInfo[]>("update_guard_rule_mode", {
          ruleId,
          mode,
        });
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
          dryRun
            ? `预览完成：选中 ${ids.length} 项缓存，均在安全白名单内`
            : `已完成清理，释放本地缓存空间`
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

  // License actions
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

  // Command Palette actions
  const paletteActions = useMemo<PaletteAction[]>(() => {
    const items: PaletteAction[] = [
      { id: "nav-overview", label: "前往总览", meta: "⌘1", run: () => setView("overview") },
      { id: "nav-runtime", label: "前往运行时（端口 / Docker / AI 进程）", meta: "⌘2", run: () => setView("runtime") },
      { id: "nav-billing", label: "前往 AI 账单与 5h 速率分析", meta: "⌘3", run: () => setView("billing") },
      { id: "nav-mcp", label: "前往 MCP 上下文账本与技能中心", meta: "⌘4", run: () => setView("mcp") },
      { id: "nav-guard", label: "前往主动护栏与空间清理", meta: "⌘5", run: () => setView("guard") },
      { id: "nav-settings", label: "前往设置与授权", meta: "⌘,", run: () => setView("settings") },
      {
        id: "toggle-theme",
        label: effectiveTheme === "dark" ? "切换至浅色陶瓷主题" : "切换至深色石墨主题",
        meta: "外观",
        run: () => setTheme(effectiveTheme === "dark" ? "light" : "dark"),
      },
      {
        id: "refresh-now",
        label: "立即刷新全部本地状态",
        meta: "⌘R",
        run: () => refresh(false),
      },
    ];

    if (status) {
      status.ports
        .filter((p) => p.is_dev)
        .slice(0, 6)
        .forEach((p) => {
          items.push({
            id: `open-port-${p.port}`,
            label: `在浏览器打开 :${p.port} (${p.framework})`,
            meta: p.git_repo ?? p.process_name,
            run: () => handleOpenUrl(p.port),
          });
        });

      if (!status.mcp_overview.tool_search_enabled) {
        items.push({
          id: "opt-tool-search",
          label: "一键开启 Claude Code MCP 按需加载（省约 85% 上下文）",
          meta: "MCP 优化",
          run: () => handleOptimizeToolSearch(false),
        });
      }

      if (status.cleaner.safe_reclaimable_bytes > 0) {
        items.push({
          id: "goto-cleaner",
          label: `前往清理本地 AI 与开发缓存（可安全释放 ${fmtBytes(status.cleaner.safe_reclaimable_bytes)}）`,
          meta: "空间清理",
          run: () => setView("guard"),
        });
      }
    }

    return items;
  }, [effectiveTheme, handleOpenUrl, handleOptimizeToolSearch, refresh, status]);

  const hasGuardAlert = Boolean(
    status &&
      (!status.guard_installed ||
        status.audit.findings.some((f) => f.severity === "critical" || f.severity === "high"))
  );

  // RuntimeView & BillingView manage their own split scroll + pinned InspectorDrawer
  const isSplitPaneView = view === "runtime" || view === "billing";

  return (
    <div className="app-shell">
      {/* macOS Translucent Sidebar */}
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
            <span className="muted mono" style={{ fontSize: 10.5 }}>v0.2</span>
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
              <span>MCP 与技能</span>
            </span>
            {status && (
              <span className="nav-badge">{status.mcp_overview.enabled_count}</span>
            )}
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

      {/* Main Content Area */}
      <main className="main-area">
        <header
          className={`topbar ${scrolled ? "scrolled" : ""}`}
          data-tauri-drag-region
        >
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

        <div className="workspace-body">
          <div
            key={view}
            className="scroll-content"
            style={isSplitPaneView ? { overflow: "hidden" } : undefined}
            onScroll={(e) => {
              if (!isSplitPaneView) {
                setScrolled(e.currentTarget.scrollTop > 4);
              }
            }}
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
                    onSyncMcp={handleSyncMcp}
                    onOptimizeToolSearch={handleOptimizeToolSearch}
                    onOpenPath={handleOpenFolder}
                  />
                )}

                {view === "guard" && (
                  <GuardCleanerView
                    status={status}
                    guardVerdict={guardVerdict}
                    onCheckCommand={handleCheckCommand}
                    onInstallAgentHook={handleInstallAgentHook}
                    onUninstallAgentHook={handleUninstallAgentHook}
                    onSetRuleMode={handleSetRuleMode}
                    onAddCustomRule={handleAddCustomRule}
                    onDeleteCustomRule={handleDeleteCustomRule}
                    onCleanCaches={handleCleanCaches}
                    onRescanCaches={() => refresh(false)}
                    onAutoFix={handleAutoFix}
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

      {/* Command Palette (⌘K) */}
      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        actions={paletteActions}
        placeholder="搜索页面、端口、护栏或一键优化..."
        emptyText="未找到匹配命令"
      />

      {/* Floating Frosted Toast */}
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
