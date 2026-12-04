import { Suspense, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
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
import { ErrorBoundary } from "./components/ui/ErrorBoundary";
import { loadDemoData } from "./demoLoader";
import { useBillingSettingsActions } from "./hooks/useBillingSettingsActions";
import { useMemoryActions } from "./hooks/useMemoryActions";
import { useRuntimeActions } from "./hooks/useRuntimeActions";
import { useSecurityActions } from "./hooks/useSecurityActions";
import { IS_DEMO, IS_TAURI, isGlobalMemoryPath } from "./lib/demoDlp";
import {
  BillingView,
  GuardCleanerView,
  McpSkillsView,
  MemoryView,
  OverviewView,
  prefetchMainViews,
  RuntimeView,
  SettingsView,
  type ToastMsg,
  VIEW_TITLES,
  type ViewId,
} from "./lib/viewRegistry";
import type {
  AppUpdateInfo,
  ApprovalBridgeHealth,
  AttentionEvent,
  CacheWasteReport,
  CageMcpStatusOverview,
  CostReport,
  DashboardBundle,
  DoctorReport,
  GuardEvent,
  GuardVerdict,
  InstalledApp,
  LicenseState,
  LiveSessionsReport,
  LlmPresetDef,
  LoopAlert,
  McpGatewayStatus,
  McpSecurityReport,
  MemoryGitHookStatus,
  OrphanProcess,
  PendingApprovalRequest,
  ProjectMemoryDetail,
  SandboxEnvPolicy,
  SandboxProfile,
  SessionReplayReport,
  SessionSearchReport,
  SkillsSecurityReport,
  StatusSnapshot,
  SubscriptionQuota,
  ToolTraceReport,
  WorktreeRadarReport,
} from "./types";
import { fmtBytes, fmtMoney } from "./utils";
import type { GuardTab } from "./views/GuardCleanerView";
import type { McpSubTab } from "./views/McpSkillsView";
import type { MemorySubTab } from "./views/MemoryView";
import type { RuntimeTab } from "./views/RuntimeView";
import type { SettingsTab, ThemeMode } from "./views/SettingsView";

export function MainApp({
  theme,
  effectiveTheme,
  onThemeChange: setTheme,
}: {
  theme: ThemeMode;
  effectiveTheme: "dark" | "light";
  onThemeChange: (t: ThemeMode) => void;
}) {
  const [view, setView] = useState<ViewId>("overview");

  const [status, setStatus] = useState<StatusSnapshot | null>(null);
  const [license, setLicense] = useState<LicenseState | null>(null);
  const [quotas, setQuotas] = useState<SubscriptionQuota[]>([]);
  const [orphans, setOrphans] = useState<OrphanProcess[]>([]);
  const [attentionEvents, setAttentionEvents] = useState<AttentionEvent[]>([]);
  const [pendingApprovals, setPendingApprovals] = useState<PendingApprovalRequest[]>([]);
  const [availableTerminals, setAvailableTerminals] = useState<InstalledApp[]>([]);
  const [registeringGateway, setRegisteringGateway] = useState(false);
  const [liveSessions, setLiveSessions] = useState<LiveSessionsReport | null>(null);
  const [cacheWaste, setCacheWaste] = useState<CacheWasteReport | null>(null);
  const [skillsSecurity, setSkillsSecurity] = useState<SkillsSecurityReport | null>(null);
  const [scanningSkills, setScanningSkills] = useState(false);
  const [mcpSecurity, setMcpSecurity] = useState<McpSecurityReport | null>(null);
  const [probingMcp, setProbingMcp] = useState(false);
  const [pinningKey, setPinningKey] = useState<string | null>(null);
  const [costWindow, setCostWindow] = useState<string>("30");
  const [allCostReport, setAllCostReport] = useState<CostReport | null>(null);
  const [loadingAllCost, setLoadingAllCost] = useState(false);
  const [guardVerdict, setGuardVerdict] = useState<GuardVerdict | null>(null);
  const [guardTab, setGuardTab] = useState<GuardTab>("guard");
  const [mcpSubTab, setMcpSubTab] = useState<McpSubTab>("agents");
  const [runtimeSubTab, setRuntimeSubTab] = useState<RuntimeTab>("all");
  const [settingsTab, setSettingsTab] = useState<SettingsTab>("general");
  const [memoryRequestedSubTab, setMemoryRequestedSubTab] = useState<MemorySubTab | null>(null);
  const [worktreeRadar, setWorktreeRadar] = useState<WorktreeRadarReport | null>(null);
  const [loadingWorktrees, setLoadingWorktrees] = useState(false);
  const [sessionSearch, setSessionSearch] = useState<SessionSearchReport | null>(null);
  const [searchingSessions, setSearchingSessions] = useState(false);
  const [activeReplay, setActiveReplay] = useState<SessionReplayReport | null>(null);
  const [loadingReplay, setLoadingReplay] = useState(false);
  const [mcpGateway, setMcpGateway] = useState<McpGatewayStatus | null>(null);
  const [gatewayError, setGatewayError] = useState<string | null>(null);
  const [refreshingGateway, setRefreshingGateway] = useState(false);
  const [llmPresets, setLlmPresets] = useState<LlmPresetDef[]>([]);
  const [doctorReport, setDoctorReport] = useState<DoctorReport | null>(null);
  const [runningDoctor, setRunningDoctor] = useState(false);
  const [toolTrace, setToolTrace] = useState<ToolTraceReport | null>(null);
  const [loadingToolTrace, setLoadingToolTrace] = useState(false);
  const [approvalBridge, setApprovalBridge] = useState<ApprovalBridgeHealth | null>(null);
  const [loopAlerts, setLoopAlerts] = useState<LoopAlert[]>([]);

  // Project Memory state
  const [selectedProjectPath, setSelectedProjectPath] = useState<string>("");
  const [memoryDetail, setMemoryDetail] = useState<ProjectMemoryDetail | null>(null);
  const [memoryLoading, setMemoryLoading] = useState(false);
  const [distilling, setDistilling] = useState(false);

  const [refreshing, setRefreshing] = useState(false);
  const [scrolled, setScrolled] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [toast, setToast] = useState<ToastMsg | null>(null);
  const [updateInfo, setUpdateInfo] = useState<AppUpdateInfo | null>(null);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [installingUpdate, setInstallingUpdate] = useState(false);
  const [cageMcpStatus, setCageMcpStatus] = useState<CageMcpStatusOverview | null>(() =>
    IS_DEMO
      ? {
          cli_bin: "/usr/local/bin/cage",
          cli_found: true,
          targets: [
            {
              agent_id: "claude",
              label: "Claude Code",
              config_path: "~/.claude.json",
              config_exists: true,
              registered: true,
              enabled: true,
            },
            {
              agent_id: "codex",
              label: "Codex CLI",
              config_path: "~/.codex/config.toml",
              config_exists: true,
              registered: false,
              enabled: false,
            },
            {
              agent_id: "cursor",
              label: "Cursor",
              config_path: "~/.cursor/mcp.json",
              config_exists: true,
              registered: false,
              enabled: false,
            },
            {
              agent_id: "opencode",
              label: "OpenCode",
              config_path: "~/.config/opencode/opencode.json",
              config_exists: true,
              registered: false,
              enabled: false,
            },
            {
              agent_id: "gemini",
              label: "Gemini CLI",
              config_path: "~/.gemini/settings.json",
              config_exists: true,
              registered: false,
              enabled: false,
            },
          ],
        }
      : null
  );
  const [registeringCageMcp, setRegisteringCageMcp] = useState(false);
  const [cageCliPath, setCageCliPath] = useState<string | null>(() =>
    IS_DEMO ? "/usr/local/bin/cage" : null
  );
  const [installingCli, setInstallingCli] = useState(false);
  const [gitHookStatus, setGitHookStatus] = useState<MemoryGitHookStatus | null>(null);
  const [togglingGitHook, setTogglingGitHook] = useState(false);

  // Warm lazy-split view chunks during browser idle time so initial paint stays crisp
  useEffect(() => {
    const win = window as unknown as {
      requestIdleCallback?: (cb: () => void, opts?: { timeout: number }) => number;
      cancelIdleCallback?: (id: number) => void;
    };
    if (typeof win.requestIdleCallback === "function") {
      const id = win.requestIdleCallback(() => prefetchMainViews(), { timeout: 1500 });
      return () => win.cancelIdleCallback?.(id);
    }
    const t = window.setTimeout(() => prefetchMainViews(), 300);
    return () => window.clearTimeout(t);
  }, []);

  // Lazy-hydrate demo fixtures ONLY in `?demo=1` preview mode
  useEffect(() => {
    if (!IS_DEMO) return;
    let active = true;
    loadDemoData().then((mod) => {
      if (!active) return;
      const firstProj = mod.DEMO_SNAPSHOT.memory_overview.projects[0]?.path ?? "";
      setStatus(mod.DEMO_SNAPSHOT);
      setLicense(mod.DEMO_LICENSE);
      setQuotas(mod.DEMO_SUBSCRIPTION_QUOTAS);
      setOrphans(mod.DEMO_ORPHANS);
      setAttentionEvents(mod.DEMO_ATTENTION_EVENTS);
      setPendingApprovals(mod.DEMO_PENDING_APPROVALS);
      setAvailableTerminals(
        mod.DEMO_SNAPSHOT.installed_apps.filter((a) => a.kind === "terminal")
      );
      setLiveSessions(mod.DEMO_LIVE_SESSIONS);
      setCacheWaste(mod.DEMO_CACHE_WASTE);
      setSkillsSecurity(mod.DEMO_SKILLS_SECURITY);
      setMcpSecurity(mod.DEMO_MCP_SECURITY_REPORT);
      setWorktreeRadar(mod.DEMO_WORKTREE_RADAR);
      setSessionSearch(mod.DEMO_SESSION_SEARCH);
      setMcpGateway(mod.DEMO_MCP_GATEWAY_STATUS);
      setLlmPresets(mod.DEMO_LLM_PRESETS);
      setSelectedProjectPath(firstProj);
      setMemoryDetail(mod.DEMO_MEMORY_DETAIL);
      setUpdateInfo(mod.DEMO_UPDATE_INFO);
      setDoctorReport(mod.DEMO_DOCTOR_REPORT);
      setToolTrace(mod.DEMO_TOOL_TRACE);
      setLoopAlerts(mod.DEMO_TOOL_TRACE.loop_alerts);
      setApprovalBridge({ online: true, socket_path: "~/.config/cage/approval.sock", last_error: null });
      setGitHookStatus({
        project_path: firstProj,
        is_git_repo: true,
        hook_path: ".git/hooks/post-commit",
        installed: false,
        has_other_hooks: false,
        cli_bin: "/usr/local/bin/cage",
        graph_report_tracked: true,
      });
    });
    return () => {
      active = false;
    };
  }, []);

  const toastTimer = useRef<number | null>(null);
  const configSaveTimer = useRef<number | null>(null);
  const configWriteSeqRef = useRef(0);
  const scrollContentRef = useRef<HTMLDivElement | null>(null);
  const refreshInFlightRef = useRef(false);
  const doctorLoadedRef = useRef(false);
  const traceHoursRef = useRef(24);
  const selectedProjectPathRef = useRef(selectedProjectPath);
  const costWindowRef = useRef(costWindow);
  const viewRef = useRef<ViewId>(view);
  const notifyFilterRef = useRef<string | undefined>(undefined);

  useEffect(() => {
    return () => {
      if (toastTimer.current) window.clearTimeout(toastTimer.current);
      if (configSaveTimer.current) window.clearTimeout(configSaveTimer.current);
    };
  }, []);

  useEffect(() => {
    selectedProjectPathRef.current = selectedProjectPath;
  }, [selectedProjectPath]);

  useEffect(() => {
    costWindowRef.current = costWindow;
  }, [costWindow]);

  useEffect(() => {
    viewRef.current = view;
  }, [view]);

  useEffect(() => {
    notifyFilterRef.current = status?.config.notify_filter;
  }, [status?.config.notify_filter]);

  const showToast = useCallback(
    (text: string, tone: ToastMsg["tone"] = "ok", undoId?: string) => {
      setToast({ text, tone, undoId });
      if (toastTimer.current) window.clearTimeout(toastTimer.current);
      toastTimer.current = window.setTimeout(() => setToast(null), undoId ? 8500 : 4200);
    },
    []
  );

  const loadProjectMemory = useCallback(
    async (projectPath: string, forceRefresh = false) => {
      if (!projectPath) return;
      if (IS_DEMO) {
        const mod = await loadDemoData();
        setMemoryDetail(mod.DEMO_MEMORY_DETAIL);
        return;
      }
      if (!IS_TAURI) return;
      setMemoryLoading(true);
      try {
        const d = await invoke<ProjectMemoryDetail>("get_project_memory", {
          projectPath,
          forceRefresh,
        });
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
        const bundle = await invoke<DashboardBundle>("get_dashboard_bundle", { forceRefresh });
        setStatus(bundle.status);
        setLicense(bundle.license);
        setAttentionEvents(bundle.attention_events);
        setPendingApprovals(bundle.pending_approvals ?? []);
        setOrphans(bundle.orphans);
        setLiveSessions(bundle.live_sessions);
        setQuotas(bundle.quotas);
        setToolTrace(bundle.tool_trace);
        setLoopAlerts(bundle.tool_trace.loop_alerts ?? []);
        setDoctorReport(bundle.doctor);
        doctorLoadedRef.current = true;
        setApprovalBridge(bundle.approval_bridge);
        if (!selectedProjectPathRef.current && bundle.status.memory_overview.projects.length > 0) {
          setSelectedProjectPath(bundle.status.memory_overview.projects[0].path);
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

  // Load built-in LLM presets & terminals once in Tauri runtime (MCP gateway is loaded lazily on tab entry)

  const {
    handlePinFact,
    handleDismissFact,
    handleDistillWithLlm,
    handleRemoveMemoryLine,
    handleFindCrossFileSync,
    handleReplaceMemoryLine,
    handleResolveMemoryConflict,
    handleBatchFixMemory,
    handleAnalyzeMemoryFact,
    handleDraftMemoryRewrite,
    handlePromoteMemoryToDoc,
    handleUndoMemoryMutation,
    handleQueryProjectMemory,
    handleExportGraphReport,
    handleTraceImpact,
    handlePreviewRuleSync,
    handleApplyRuleSync,
    handleToggleGitHook,
    handleAnalyzeDiffImpact,
    handleOpenProjectMemory,
    handleHarvestCandidates,
    handleApproveCandidate,
    handleDismissCandidate,
  } = useMemoryActions({
    status,
    selectedProjectPath,
    memoryDetail,
    setSelectedProjectPath,
    setMemoryDetail,
    setDistilling,
    setGitHookStatus,
    setTogglingGitHook,
    setView,
    loadProjectMemory,
    refresh,
    showToast,
  });

  const {
    handleRegisterCageMcp,
    handleToggleMcp,
    handleSyncMcp,
    handleOptimizeToolSearch,
    handleProbeMcpServers,
    handlePinMcpServer,
    handleUnpinMcpServer,
    handleUninstallMcp,
    handleUninstallSkill,
    handleLoadAgentUninstallPlan,
    handleUninstallAgent,
    handleCheckCommand,
    handleInstallAgentHook,
    handleUninstallAgentHook,
    handleSetRuleMode,
    handleAddCustomRule,
    handleDeleteCustomRule,
    handleAutoFix,
    handleAuditRepoTrust,
    handleScrubLocalSettings,
    handleScanSkillsSecurity,
    handleSyncSkill,
    handleAuditRepoTrustPath,
    handleMigrateMcpGateway,
    handleDiffMcpPin,
    handleResetToolTraceLoop,
    handleCheckRepoPolicy,
    handleRegisterMcpGateway,
    handleScanStagedSecrets,
    handleRunPreCommitGate,
    handleGetPreCommitHookStatus,
    handleTogglePreCommitHook,
    handleRefreshMcpGateway,
    handleRunDoctor,
    handleRefreshToolTrace,
    handleAnalyzeContextDiet,
    handleApplyClaudeIgnoreDiet,
    handleInspectRepoPolicy,
    handleTrustRepoPolicy,
    handleInitRepoPolicy,
    handleWriteRepoPolicy,
    handleDisableMcpByName,
    handleRevokeRepoPolicy,
  } = useSecurityActions({
    status,
    mcpSecurity,
    selectedProjectPath,
    traceHoursRef,
    setStatus,
    setCageMcpStatus,
    setRegisteringCageMcp,
    setMcpSecurity,
    setProbingMcp,
    setPinningKey,
    setGuardVerdict,
    setSkillsSecurity,
    setScanningSkills,
    setMcpGateway,
    setGatewayError,
    setRefreshingGateway,
    setRegisteringGateway,
    setDoctorReport,
    setRunningDoctor,
    setToolTrace,
    setLoadingToolTrace,
    setLoopAlerts,
    setView,
    setMcpSubTab,
    refresh,
    showToast,
  });

  const {
    handleToggleAutostart,
    handleTestNotify,
    handleKillPort,
    handleDockerAction,
    handleDockerPrune,
    handleKillPid,
    handleCleanupOrphans,
    handleAckAttention,
    handleClearAttention,
    handleFocusAttention,
    handleOpenUrl,
    handleOpenFolder,
    handleOpenInApp,
    handleFocusSession,
    handleKillSession,
    handlePreviewSandbox,
    handleLaunchSandboxTerminal,
    handleResolveApproval,
    handleFocusApprovalTarget,
    handleGenerateSessionHandoff,
    handleSaveSessionHandoff,
    handleResumeSession,
    handleUpsertLaunchPreset,
    handleDeleteLaunchPreset,
    handleRefreshWorktrees,
    handlePruneWorktree,
    handleInspectWorktreeDiff,
    handleCommitWorktree,
    handleDiscardWorktreeChanges,
    handleCreateWorktree,
    handleSearchSessions,
    handleReplaySession,
    handleExportSession,
    handleJumpToSessionReplay,
    handleListCheckpoints,
    handleCreateCheckpoint,
    handleDiffCheckpoint,
    handleRestoreCheckpoint,
    handlePruneCheckpoints,
    handleQuickSnapshot,
  } = useRuntimeActions({
    status,
    orphans,
    liveSessions,
    pendingApprovals,
    worktreeRadar,
    selectedProjectPath,
    setStatus,
    setOrphans,
    setAttentionEvents,
    setPendingApprovals,
    setLiveSessions,
    setWorktreeRadar,
    setLoadingWorktrees,
    setSessionSearch,
    setSearchingSessions,
    setActiveReplay,
    setLoadingReplay,
    setView,
    setRuntimeSubTab,
    refresh,
    showToast,
  });

  const {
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
  } = useBillingSettingsActions({
    status,
    costWindow,
    allCostReport,
    configSaveTimer,
    configWriteSeqRef,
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
  });

  useEffect(() => {
    if (!IS_TAURI) return;
    invoke<LlmPresetDef[]>("get_llm_presets")
      .then((list) => setLlmPresets(list))
      .catch(() => {});
    invoke<InstalledApp[]>("get_available_terminals_cmd")
      .then((list) => setAvailableTerminals(list))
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

  // Real-time Tauri event listeners for attention alerts and DLP guard events
  useEffect(() => {
    if (IS_DEMO || !IS_TAURI) return;
    let unsubs: Array<() => void> = [];
    let cancelled = false;
    Promise.all([
      listen<AttentionEvent>("cage://attention", (ev) => {
        setAttentionEvents((prev) =>
          prev.some((x) => x.id === ev.payload.id) ? prev : [ev.payload, ...prev].slice(0, 20)
        );
        showToast(`${ev.payload.agent} · ${ev.payload.message}`, "info");
      }),
      listen<number>("cage://attention-changed", () => {
        invoke<AttentionEvent[]>("get_attention_events", { limit: 20 })
          .then((events) => setAttentionEvents(events))
          .catch(() => {});
      }),
      listen<GuardEvent>("cage://guard-event", (ev) => {
        setStatus((prev) =>
          prev
            ? {
                ...prev,
                guard_events: [ev.payload, ...prev.guard_events].slice(0, 50),
              }
            : prev
        );
      }),
      listen<PendingApprovalRequest>("cage://approval-request", (ev) => {
        setPendingApprovals((prev) =>
          prev.some((x) => x.request_id === ev.payload.request_id)
            ? prev
            : [ev.payload, ...prev]
        );
        if (notifyFilterRef.current !== "off") {
          showToast(`${ev.payload.agent} 请求审批 · ${ev.payload.tool_name}`, "info");
        }
      }),
      listen<{ request_id: string }>("cage://approval-resolved", (ev) => {
        setPendingApprovals((prev) =>
          prev.filter((x) => x.request_id !== ev.payload.request_id)
        );
      }),
      listen<LoopAlert>("cage://loop-alert", (ev) => {
        setLoopAlerts((prev) => {
          const key = `${ev.payload.kind}:${ev.payload.server}:${ev.payload.tool}`;
          return [ev.payload, ...prev.filter((x) => `${x.kind}:${x.server}:${x.tool}` !== key)].slice(
            0,
            10
          );
        });
        if (notifyFilterRef.current !== "off") {
          showToast(
            `死循环告警 · ${ev.payload.server}/${ev.payload.tool} 连续 ${ev.payload.repeat_count} 次`,
            "err"
          );
        }
      }),
      listen("cage://trace-updated", () => {
        if (viewRef.current === "guard") {
          invoke<ToolTraceReport>("get_tool_trace_cmd", {
            hours: traceHoursRef.current,
            limit: 40,
          })
            .then((rep) => {
              setToolTrace(rep);
              setLoopAlerts(rep.loop_alerts ?? []);
            })
            .catch(() => {});
        }
      }),
    ])
      .then((fns) => {
        if (cancelled) {
          fns.forEach((u) => u());
        } else {
          unsubs = fns;
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
      unsubs.forEach((u) => u());
    };
  }, [showToast]);


  useEffect(() => {
    if (IS_DEMO || !IS_TAURI) return;
    const t = window.setTimeout(() => {
      handleCheckUpdate(true);
    }, 4000);
    return () => window.clearTimeout(t);
  }, [handleCheckUpdate]);

  // Load selected project memory & git hook status whenever switching to MemoryView or picking a project
  useEffect(() => {
    if (view === "memory" && selectedProjectPath) {
      loadProjectMemory(selectedProjectPath);
      if (!IS_DEMO && IS_TAURI && !isGlobalMemoryPath(selectedProjectPath)) {
        invoke<MemoryGitHookStatus>("get_memory_git_hook_status", {
          projectPath: selectedProjectPath,
        })
          .then(setGitHookStatus)
          .catch(() => setGitHookStatus(null));
      } else if (isGlobalMemoryPath(selectedProjectPath)) {
        setGitHookStatus(null);
      }
    }
  }, [view, selectedProjectPath, loadProjectMemory]);

  // Poll live sessions across ALL views when visible (initial load comes from get_dashboard_bundle)
  useEffect(() => {
    if (IS_DEMO || !IS_TAURI) return;
    const pollSessions = () => {
      if (!document.hidden) {
        invoke<LiveSessionsReport>("get_live_sessions", { maxAgeMins: 90 })
          .then(setLiveSessions)
          .catch(() => {});
      }
    };
    const timer = window.setInterval(pollSessions, 10_000);
    return () => window.clearInterval(timer);
  }, []);

  // Load view-specific telemetry (doctor, tool trace, cache waste, Cage MCP, gateway, CLI path)
  useEffect(() => {
    if (IS_DEMO || !IS_TAURI) return;
    if (view === "overview" && !doctorLoadedRef.current) {
      invoke<DoctorReport>("run_doctor_cmd", { fix: false })
        .then((rep) => {
          doctorLoadedRef.current = true;
          setDoctorReport(rep);
        })
        .catch(() => {});
    }
    if (view === "guard") {
      invoke<ToolTraceReport>("get_tool_trace_cmd", {
        hours: traceHoursRef.current,
        limit: 40,
      })
        .then((rep) => {
          setToolTrace(rep);
          setLoopAlerts(rep.loop_alerts ?? []);
        })
        .catch(() => {});
    }
    if (view === "billing") {
      const days = costWindow === "7" ? 7 : costWindow === "all" ? 365 : 30;
      invoke<CacheWasteReport>("get_cache_waste_report", { days })
        .then(setCacheWaste)
        .catch(() => {});
    }
    if (view === "mcp" || view === "memory") {
      invoke<CageMcpStatusOverview>("get_cage_mcp_status")
        .then(setCageMcpStatus)
        .catch(() => {});
    }
    if (view === "mcp") {
      invoke<McpGatewayStatus>("get_mcp_gateway_status_cmd", { sourceFilter: null })
        .then((gw) => {
          setMcpGateway(gw);
          setGatewayError(null);
        })
        .catch((e) => setGatewayError(String(e)));
    }
    if (view === "settings") {
      invoke<string | null>("get_cage_cli_path")
        .then(setCageCliPath)
        .catch(() => {});
    }
  }, [view, costWindow]);

  // Listen for popover deep-link navigation events (supports "view" or "view:subTab")
  useEffect(() => {
    if (IS_DEMO || !IS_TAURI) return;
    let unsub: (() => void) | null = null;
    listen<string>("cage://navigate", (ev) => {
      const raw = String(ev.payload || "").trim();
      const [base, sub] = raw.split(":");
      const target = base as ViewId;
      if (["overview", "memory", "runtime", "billing", "mcp", "guard", "settings"].includes(target)) {
        if (target === "guard" && sub && ["guard", "trace", "audit", "cleaner"].includes(sub)) {
          setGuardTab(sub as GuardTab);
        } else if (target === "mcp" && sub && ["agents", "mcp", "gateway", "skills"].includes(sub)) {
          setMcpSubTab(sub as McpSubTab);
        } else if (
          target === "runtime" &&
          sub &&
          ["all", "ports", "docker", "ai", "worktrees", "checkpoints", "sessions"].includes(sub)
        ) {
          setRuntimeSubTab(sub as RuntimeTab);
        } else if (target === "settings" && sub && ["general", "billing", "llm"].includes(sub)) {
          setSettingsTab(sub as SettingsTab);
        } else if (target === "memory" && sub) {
          setMemoryRequestedSubTab(sub as MemorySubTab);
        }
        setView(target);
      }
    })
      .then((fn) => {
        unsub = fn;
      })
      .catch(() => {});
    return () => {
      unsub?.();
    };
  }, []);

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


  const paletteActions = useMemo<PaletteAction[]>(() => {
    const items: PaletteAction[] = [
      { id: "nav-overview", label: "前往总览", meta: "⌘1", keywords: "overview home sessions", run: () => setView("overview") },
      { id: "nav-memory", label: "前往项目记忆", meta: "⌘2", keywords: "memory graph diff harvest trust", run: () => setView("memory") },
      { id: "nav-runtime", label: "前往运行时", meta: "⌘3", keywords: "runtime ports docker orphans", run: () => setView("runtime") },
      { id: "nav-billing", label: "前往 AI 账单", meta: "⌘4", keywords: "billing cost quota cache waste report", run: () => setView("billing") },
      { id: "nav-mcp", label: "前往 Agent 与 MCP", meta: "⌘5", keywords: "agent mcp skills scan pin", run: () => setView("mcp") },
      { id: "nav-guard", label: "前往护栏与清理", meta: "⌘6", keywords: "guard sandbox seatbelt cleaner audit", run: () => setView("guard") },
      { id: "nav-settings", label: "前往设置", meta: "⌘,", keywords: "settings config budget pricing", run: () => setView("settings") },
      {
        id: "nav-audit",
        label: "前往安全体检",
        meta: "安全",
        keywords: "audit security env credentials",
        run: () => {
          setGuardTab("audit");
          setView("guard");
        },
      },
      {
        id: "nav-llm-hub",
        label: "管理 LLM 模型服务",
        meta: "LLM",
        keywords: "llm model provider import",
        run: () => {
          setSettingsTab("llm");
          setView("settings");
        },
      },
      {
        id: "act-probe-mcp",
        label: "立即探测全部 MCP 安全与 Token 税",
        meta: "MCP",
        keywords: "mcp probe scan pin security token",
        run: () => {
          setMcpSubTab("mcp");
          setView("mcp");
          handleProbeMcpServers();
        },
      },
      {
        id: "act-mcp-gateway",
        label: "打开 MCP 按需代理网关",
        meta: "网关",
        keywords: "mcp gateway lazy proxy token savings",
        run: () => {
          setMcpSubTab("gateway");
          setView("mcp");
        },
      },
      {
        id: "act-scan-skills",
        label: "扫描本地 Skills 供应链投毒风险",
        meta: "Skills",
        keywords: "skills scan security poisoning audit",
        run: () => {
          setMcpSubTab("skills");
          setView("mcp");
          handleScanSkillsSecurity();
        },
      },
      {
        id: "act-worktrees",
        label: "打开多 Worktree 冲突雷达",
        meta: "Worktree",
        keywords: "worktree git collision radar parallel",
        run: () => {
          setRuntimeSubTab("worktrees");
          setView("runtime");
        },
      },
      {
        id: "act-sessions",
        label: "检索与回放跨 Agent 历史会话",
        meta: "会话",
        keywords: "sessions transcript search replay export",
        run: () => {
          setRuntimeSubTab("sessions");
          setView("runtime");
        },
      },
      {
        id: "act-git-gate",
        label: "前往 Git 提交门禁与沙箱",
        meta: "门禁",
        keywords: "git pre-commit gate secrets sandbox",
        run: () => {
          setGuardTab("guard");
          setView("guard");
        },
      },
      {
        id: "act-doctor",
        label: "运行系统环境体检",
        meta: "体检",
        keywords: "doctor health setup hooks sandbox cli",
        run: () => {
          setView("overview");
          handleRunDoctor(false);
        },
      },
      {
        id: "act-tool-trace",
        label: "打开工具调用追踪与循环熔断",
        meta: "追踪",
        keywords: "trace loop breaker mcp tool latency",
        run: () => {
          setGuardTab("trace");
          setView("guard");
          handleRefreshToolTrace(24);
        },
      },
      {
        id: "act-checkpoints",
        label: "打开跨 Agent 影子快照与回滚",
        meta: "快照",
        keywords: "checkpoint snapshot rollback undo git",
        run: () => {
          setRuntimeSubTab("checkpoints");
          setView("runtime");
        },
      },
      {
        id: "act-context-diet",
        label: "分析工作区上下文瘦身与仓级策略",
        meta: "瘦身",
        keywords: "diet context token tax claudeignore policy cage.toml",
        run: () => {
          setMemoryRequestedSubTab("sources");
          setView("memory");
        },
      },
      {
        id: "act-weekly-md",
        label: "导出安全与成本周报 · Markdown",
        meta: "周报",
        keywords: "weekly report export markdown md",
        run: () => handleExportWeeklyReport("markdown"),
      },
      {
        id: "act-weekly-html",
        label: "导出安全与成本周报 · HTML",
        meta: "周报",
        keywords: "weekly report export html",
        run: () => handleExportWeeklyReport("html"),
      },
      {
        id: "toggle-theme",
        label: effectiveTheme === "dark" ? "切换至浅色主题" : "切换至深色主题",
        meta: "外观",
        keywords: "theme dark light",
        run: () => setTheme(effectiveTheme === "dark" ? "light" : "dark"),
      },
      { id: "refresh-now", label: "立即刷新全部本地状态", meta: "⌘R", keywords: "refresh reload", run: () => refresh(false) },
      {
        id: "check-update",
        label: updateInfo?.has_update
          ? `更新 Cage 至 v${updateInfo.latest_version}`
          : "检查 Cage 应用更新",
        meta: "更新",
        keywords: "update version release",
        run: () => {
          setView("settings");
          handleCheckUpdate(false);
        },
      },
    ];

    if (liveSessions?.sessions.length) {
      liveSessions.sessions.slice(0, 4).forEach((s) => {
        items.push({
          id: `focus-sess-${s.id}`,
          label: `聚焦会话 · ${s.agent_name} · ${s.project_name}`,
          meta: `${s.context_pct}%`,
          keywords: `session focus ${s.agent_name} ${s.project_name}`,
          run: () => handleFocusSession(s),
        });
      });
    }

    if (orphans.length > 0) {
      items.push({
        id: "clean-orphans-now",
        label: `清理孤儿进程 · ${orphans.length} 个`,
        meta: "运行时",
        keywords: "orphan cleanup kill process",
        run: () => handleCleanupOrphans(false),
      });
    }

    if (status) {
      status.memory_overview.projects.slice(0, 5).forEach((p) => {
        items.push({
          id: `mem-proj-${p.id}`,
          label: `打开「${p.name}」项目记忆`,
          meta: `${p.trust_score}分`,
          keywords: `memory project ${p.name}`,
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
            label: `打开 :${p.port} · ${p.framework}`,
            meta: p.git_repo ?? p.process_name,
            keywords: `port localhost ${p.port} ${p.framework}`,
            run: () => handleOpenUrl(p.port),
          });
        });

      if (status.cleaner.safe_reclaimable_bytes > 0) {
        items.push({
          id: "goto-cleaner",
          label: `清理本地缓存 · 可释放 ${fmtBytes(status.cleaner.safe_reclaimable_bytes)}`,
          meta: "空间清理",
          keywords: "clean cache disk space",
          run: () => {
            setGuardTab("cleaner");
            setView("guard");
          },
        });
      }

      (status.config.launch_presets ?? []).slice(0, 6).forEach((preset) => {
        items.push({
          id: `launch-preset-${preset.name}`,
          label: `启动沙箱预设 · ${preset.name}`,
          meta: `${preset.agent} · ${preset.sandbox_profile}`,
          keywords: `launch preset sandbox terminal ${preset.name} ${preset.agent} ${preset.sandbox_profile}`,
          run: () => {
            const ws =
              liveSessions?.sessions.find((s) => s.project_path && s.project_path !== "unknown")
                ?.project_path ??
              status.memory_overview.projects.find((p) => !p.is_global && p.path)?.path ??
              "~";
            const prof = (["workspace", "strict", "offline", "review"].includes(preset.sandbox_profile)
              ? preset.sandbox_profile
              : "strict") as SandboxProfile;
            const envPol: SandboxEnvPolicy = preset.env_policy === "inherit" ? "inherit" : "scrub";
            void handleLaunchSandboxTerminal(
              prof,
              ws,
              preset.agent || "claude",
              envPol,
              prof === "review" ? [] : (preset.allow_write ?? []),
              preset.terminal_id || status.config.preferred_terminal || "auto",
              preset.pass_env ?? []
            );
          },
        });
      });
    }

    return items;
  }, [
    effectiveTheme,
    handleCheckUpdate,
    handleCleanupOrphans,
    handleExportWeeklyReport,
    handleFocusSession,
    handleLaunchSandboxTerminal,
    handleOpenUrl,
    handleProbeMcpServers,
    handleRefreshToolTrace,
    handleRunDoctor,
    handleScanSkillsSecurity,
    liveSessions,
    orphans.length,
    refresh,
    status,
    updateInfo,
  ]);

  const hasGuardAlert = Boolean(
    status &&
      (!status.guard_installed ||
        status.audit.findings.some((f) => f.severity === "critical" || f.severity === "high") ||
        loopAlerts.length > 0 ||
        (toolTrace?.loop_alerts.length ?? 0) > 0)
  );
  const memoryDriftCount = status
    ? status.memory_overview.total_hallucinations + status.memory_overview.total_conflicts
    : 0;
  const overviewAttentionCount =
    pendingApprovals.length +
    (liveSessions ? liveSessions.waiting_count + liveSessions.stalled_count : 0);

  const isSplitPaneView =
    view === "overview" ||
    view === "memory" ||
    view === "runtime" ||
    view === "billing" ||
    view === "mcp";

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
            <span className="muted mono" style={{ fontSize: 10.5 }}>v{updateInfo?.current_version ?? "0.6.0"}</span>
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
            {overviewAttentionCount > 0 ? (
              <span className="nav-badge" style={{ color: "var(--amber)" }}>
                ⚠{overviewAttentionCount}
              </span>
            ) : (
              status && <span className="nav-badge">{status.audit.score}分</span>
            )}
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
            <span>系统负载</span>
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
              <ErrorBoundary label={VIEW_TITLES[view]}>
                <Suspense
                  fallback={
                    <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                      <div className="skeleton" style={{ height: 140 }} />
                      <div className="skeleton" style={{ height: 220 }} />
                    </div>
                  }
                >
                  {view === "overview" && (
                    <OverviewView
                      status={status}
                      attentionEvents={attentionEvents}
                      pendingApprovals={pendingApprovals}
                      approvalBridge={approvalBridge}
                      loopAlerts={loopAlerts}
                      liveSessions={liveSessions}
                      doctorReport={doctorReport}
                      runningDoctor={runningDoctor}
                      onRunDoctor={handleRunDoctor}
                      onQuickSnapshot={handleQuickSnapshot}
                      onNavigate={(targetView, subTab) => {
                        if (
                          targetView === "guard" &&
                          (subTab === "guard" || subTab === "trace" || subTab === "cleaner" || subTab === "audit")
                        ) {
                          setGuardTab(subTab);
                        } else if (
                          targetView === "runtime" &&
                          (subTab === "all" ||
                            subTab === "ports" ||
                            subTab === "docker" ||
                            subTab === "ai" ||
                            subTab === "worktrees" ||
                            subTab === "checkpoints" ||
                            subTab === "sessions")
                        ) {
                          setRuntimeSubTab(subTab);
                        } else if (
                          targetView === "memory" &&
                          (subTab === "qa" ||
                            subTab === "board" ||
                            subTab === "drift" ||
                            subTab === "graph" ||
                            subTab === "sources")
                        ) {
                          setMemoryRequestedSubTab(subTab);
                        } else if (
                          targetView === "mcp" &&
                          (subTab === "agents" || subTab === "mcp" || subTab === "gateway" || subTab === "skills")
                        ) {
                          setMcpSubTab(subTab);
                        } else if (
                          targetView === "settings" &&
                          (subTab === "general" || subTab === "billing" || subTab === "llm")
                        ) {
                          setSettingsTab(subTab);
                        }
                        setView(targetView);
                      }}
                      onAutoFix={handleAutoFix}
                      onAckAttention={handleAckAttention}
                      onFocusAttention={handleFocusAttention}
                      onClearAttention={handleClearAttention}
                      onResolveApproval={handleResolveApproval}
                      onFocusApprovalTarget={handleFocusApprovalTarget}
                      onFocusSession={handleFocusSession}
                      onKillSession={handleKillSession}
                      onOpenProjectMemory={handleOpenProjectMemory}
                      onGenerateHandoff={handleGenerateSessionHandoff}
                      onSaveHandoff={handleSaveSessionHandoff}
                      onResumeSession={handleResumeSession}
                      onCopy={handleCopy}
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
                      onReloadProject={() => loadProjectMemory(selectedProjectPath, true)}
                      onDistillWithLlm={handleDistillWithLlm}
                      onOpenLlmSettings={() => {
                        setSettingsTab("llm");
                        setView("settings");
                      }}
                      onOpenGeneralSettings={() => {
                        setSettingsTab("general");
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
                      cageMcpStatus={cageMcpStatus}
                      registeringCageMcp={registeringCageMcp}
                      onRegisterCageMcp={handleRegisterCageMcp}
                      onTraceImpact={handleTraceImpact}
                      onAnalyzeDiffImpact={handleAnalyzeDiffImpact}
                      onHarvestCandidates={handleHarvestCandidates}
                      onApproveCandidate={handleApproveCandidate}
                      onDismissCandidate={handleDismissCandidate}
                      onAuditRepoTrust={handleAuditRepoTrust}
                      onScrubLocalSettings={handleScrubLocalSettings}
                      onAnalyzeContextDiet={handleAnalyzeContextDiet}
                      onApplyClaudeIgnoreDiet={handleApplyClaudeIgnoreDiet}
                      onInspectRepoPolicy={handleInspectRepoPolicy}
                      onInitRepoPolicy={handleInitRepoPolicy}
                      onWriteRepoPolicy={handleWriteRepoPolicy}
                      onTrustRepoPolicy={handleTrustRepoPolicy}
                      onRevokeRepoPolicy={handleRevokeRepoPolicy}
                      onCheckRepoPolicy={handleCheckRepoPolicy}
                      onOpenMcpGateway={() => {
                        setMcpSubTab("gateway");
                        setView("mcp");
                      }}
                      onDisableMcpByName={handleDisableMcpByName}
                      requestedSubTab={memoryRequestedSubTab}
                      onSubTabConsumed={() => setMemoryRequestedSubTab(null)}
                      onPreviewRuleSync={handlePreviewRuleSync}
                      onApplyRuleSync={handleApplyRuleSync}
                      gitHookStatus={gitHookStatus}
                      togglingGitHook={togglingGitHook}
                      onToggleGitHook={handleToggleGitHook}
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
                      orphans={orphans}
                      activeTab={runtimeSubTab}
                      onTabChange={setRuntimeSubTab}
                      availableTerminals={availableTerminals}
                      worktreeRadar={worktreeRadar}
                      loadingWorktrees={loadingWorktrees}
                      onRefreshWorktrees={handleRefreshWorktrees}
                      onPruneWorktree={handlePruneWorktree}
                      onInspectWorktreeDiff={handleInspectWorktreeDiff}
                      onCommitWorktree={handleCommitWorktree}
                      onDiscardWorktreeChanges={handleDiscardWorktreeChanges}
                      onCreateWorktree={handleCreateWorktree}
                      onAuditRepoTrust={handleAuditRepoTrustPath}
                      onListCheckpoints={handleListCheckpoints}
                      onCreateCheckpoint={handleCreateCheckpoint}
                      onDiffCheckpoint={handleDiffCheckpoint}
                      onRestoreCheckpoint={handleRestoreCheckpoint}
                      onPruneCheckpoints={handlePruneCheckpoints}
                      sessionSearch={sessionSearch}
                      searchingSessions={searchingSessions}
                      onSearchSessions={handleSearchSessions}
                      activeReplay={activeReplay}
                      loadingReplay={loadingReplay}
                      onReplaySession={handleReplaySession}
                      onCloseReplay={() => setActiveReplay(null)}
                      onExportSession={handleExportSession}
                      onGenerateHandoff={handleGenerateSessionHandoff}
                      onSaveHandoff={handleSaveSessionHandoff}
                      onResumeSession={handleResumeSession}
                      onKillPort={handleKillPort}
                      onDockerAction={handleDockerAction}
                      onDockerPrune={handleDockerPrune}
                      onKillPid={handleKillPid}
                      onCleanupOrphans={handleCleanupOrphans}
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
                      loadingAllCost={loadingAllCost}
                      quotas={quotas}
                      cacheWaste={cacheWaste}
                      onWindowChange={handleWindowChange}
                      onUpdateConfig={handleSaveConfig}
                      onExportCost={IS_TAURI && !IS_DEMO ? handleExportCost : undefined}
                      onExportWeeklyReport={handleExportWeeklyReport}
                      onOpenProjectMemory={handleOpenProjectMemory}
                      onReplaySession={handleJumpToSessionReplay}
                      onCopy={handleCopy}
                    />
                  )}

                  {view === "mcp" && (
                    <McpSkillsView
                      status={status}
                      activeSubTab={mcpSubTab}
                      onSubTabChange={setMcpSubTab}
                      onToggleMcp={handleToggleMcp}
                      onUninstallMcp={handleUninstallMcp}
                      onSyncMcp={handleSyncMcp}
                      onOptimizeToolSearch={handleOptimizeToolSearch}
                      onUninstallSkill={handleUninstallSkill}
                      onLoadAgentUninstallPlan={handleLoadAgentUninstallPlan}
                      onUninstallAgent={handleUninstallAgent}
                      cageMcpStatus={cageMcpStatus}
                      registeringCageMcp={registeringCageMcp}
                      onRegisterCageMcp={handleRegisterCageMcp}
                      mcpSecurity={mcpSecurity}
                      probingMcp={probingMcp}
                      pinningKey={pinningKey}
                      onProbeMcpServers={handleProbeMcpServers}
                      onPinMcpServer={handlePinMcpServer}
                      onUnpinMcpServer={handleUnpinMcpServer}
                      mcpGateway={mcpGateway}
                      gatewayError={gatewayError}
                      refreshingGateway={refreshingGateway}
                      registeringGateway={registeringGateway}
                      onRefreshGateway={handleRefreshMcpGateway}
                      onRegisterMcpGateway={handleRegisterMcpGateway}
                      onMigrateGateway={handleMigrateMcpGateway}
                      onDiffMcpPin={handleDiffMcpPin}
                      skillsSecurity={skillsSecurity}
                      scanningSkills={scanningSkills}
                      onScanSkillsSecurity={handleScanSkillsSecurity}
                      onSyncSkill={handleSyncSkill}
                      onOpenPath={handleOpenFolder}
                      onCopy={handleCopy}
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
                      availableTerminals={availableTerminals}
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
                      onPreviewSandbox={handlePreviewSandbox}
                      onLaunchSandboxTerminal={handleLaunchSandboxTerminal}
                      onAuditRepoTrust={handleAuditRepoTrustPath}
                      onUpsertLaunchPreset={handleUpsertLaunchPreset}
                      onDeleteLaunchPreset={handleDeleteLaunchPreset}
                      onRunPreCommitGate={handleRunPreCommitGate}
                      onScanStagedSecrets={handleScanStagedSecrets}
                      onGetPreCommitHookStatus={handleGetPreCommitHookStatus}
                      onTogglePreCommitHook={handleTogglePreCommitHook}
                      toolTrace={toolTrace}
                      loadingToolTrace={loadingToolTrace}
                      onRefreshToolTrace={handleRefreshToolTrace}
                      onResetToolTraceLoop={handleResetToolTraceLoop}
                      onSaveConfig={handleSaveConfig}
                      onOpenMcpGateway={() => {
                        setMcpSubTab("gateway");
                        setView("mcp");
                      }}
                      onDisableMcpByName={handleDisableMcpByName}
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
                      onUpsertModelPricing={handleUpsertModelPricing}
                      onDeleteModelPricing={handleDeleteModelPricing}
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
                      cageCliPath={cageCliPath}
                      installingCli={installingCli}
                      onInstallCli={handleInstallCli}
                      availableTerminals={availableTerminals}
                    />
                  )}
                </Suspense>
              </ErrorBoundary>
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

export default MainApp;
