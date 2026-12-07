import { Suspense, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { RotateCcw, X } from "lucide-react";
import { AppSidebar, AppTopbar } from "./components/AppChrome";
import { CommandPalette, type PaletteAction } from "./components/CommandPalette";
import { ErrorBoundary } from "./components/ui/ErrorBoundary";
import { loadDemoData } from "./demoLoader";
import { useBillingSettingsActions } from "./hooks/useBillingSettingsActions";
import { useConfigSaver } from "./hooks/useConfigSaver";
import { useMainAppSubscriptions } from "./hooks/useMainAppSubscriptions";
import { useMemoryActions } from "./hooks/useMemoryActions";
import { useRuntimeActions } from "./hooks/useRuntimeActions";
import { useSecurityActions } from "./hooks/useSecurityActions";
import { buildCommandPaletteItems } from "./lib/commandPaletteItems";
import { IS_DEMO, IS_TAURI } from "./lib/demoDlp";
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
  SessionReplayReport,
  SessionSearchReport,
  SkillsSecurityReport,
  StatusSnapshot,
  SubscriptionQuota,
  ToolTraceReport,
  WorktreeRadarReport,
} from "./types";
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
  const [pinningKeys, setPinningKeys] = useState<Set<string>>(() => new Set());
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
  const [activeReplayRef, setActiveReplayRef] = useState<string | null>(null);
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

  const [selectedProjectPath, setSelectedProjectPath] = useState<string>("");
  const [memoryDetail, setMemoryDetail] = useState<ProjectMemoryDetail | null>(null);
  const [memoryLoading, setMemoryLoading] = useState(false);
  const [distilling, setDistilling] = useState(false);

  const [refreshing, setRefreshing] = useState(false);
  const [rescanningCaches, setRescanningCaches] = useState(false);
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
    }).catch(() => {});
    return () => {
      active = false;
    };
  }, []);

  const toastTimer = useRef<number | null>(null);
  const approvalEventEpochRef = useRef(0);
  const attentionEventEpochRef = useRef(0);
  const guardEventEpochRef = useRef(0);
  const loopAlertEpochRef = useRef(0);
  const memoryLoadSeqRef = useRef(0);
  const memoryLoadingSeqRef = useRef(0);
  const traceSeqRef = useRef(0);
  const gatewayRefreshSeqRef = useRef(0);
  const scrollContentRef = useRef<HTMLDivElement | null>(null);
  const refreshInFlightRef = useRef(false);
  const queuedRefreshRef = useRef<{ silent: boolean; forceRefresh: boolean } | null>(null);
  const doctorLoadedRef = useRef(false);
  const traceHoursRef = useRef(24);
  const selectedProjectPathRef = useRef(selectedProjectPath);
  const costWindowRef = useRef(costWindow);
  const viewRef = useRef<ViewId>(view);
  const notifyFilterRef = useRef<string | undefined>(undefined);

  useEffect(() => {
    return () => {
      if (toastTimer.current) window.clearTimeout(toastTimer.current);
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
    (text: string, tone: ToastMsg["tone"] = "ok", undoId?: string, forceUndo?: boolean) => {
      setToast({ text, tone, undoId, forceUndo });
      if (toastTimer.current) window.clearTimeout(toastTimer.current);
      toastTimer.current = window.setTimeout(() => setToast(null), undoId ? 8500 : 4200);
    },
    []
  );

  const {
    handleSaveConfig,
    runSerializedConfigMutation,
    snapshotConfigWriteSeq,
    hasPendingConfigSave,
  } = useConfigSaver({ currentConfig: status?.config ?? null, setStatus, showToast });

  const loadProjectMemory = useCallback(
    async (projectPath: string, forceRefresh = false) => {
      if (!projectPath) return;
      const seq = ++memoryLoadSeqRef.current;
      const loadSeq = ++memoryLoadingSeqRef.current;
      if (IS_DEMO) {
        const mod = await loadDemoData();
        if (memoryLoadSeqRef.current !== seq) return;
        setMemoryDetail(mod.DEMO_MEMORY_DETAIL);
        return;
      }
      if (!IS_TAURI) return;
      setMemoryDetail((prev) => (prev && prev.summary.path === projectPath ? prev : null));
      setMemoryLoading(true);
      try {
        const d = await invoke<ProjectMemoryDetail>("get_project_memory", {
          projectPath,
          forceRefresh,
        });
        if (memoryLoadSeqRef.current !== seq) return;
        setMemoryDetail(d);
      } catch (e) {
        if (memoryLoadSeqRef.current === seq) {
          setMemoryDetail((prev) => (prev && prev.summary.path === projectPath ? prev : null));
          showToast(`读取项目记忆失败：${String(e)}`, "err");
        }
      } finally {
        if (memoryLoadingSeqRef.current === loadSeq) {
          setMemoryLoading(false);
        }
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
      if (refreshInFlightRef.current) {
        const prev = queuedRefreshRef.current;
        queuedRefreshRef.current = {
          silent: prev ? prev.silent && silent : silent,
          forceRefresh: prev ? prev.forceRefresh || forceRefresh : forceRefresh,
        };
        return;
      }
      refreshInFlightRef.current = true;
      if (!silent) setRefreshing(true);
      const seqBefore = snapshotConfigWriteSeq();
      const traceSeqBefore = traceSeqRef.current;
      const approvalEpochBefore = approvalEventEpochRef.current;
      const attentionEpochBefore = attentionEventEpochRef.current;
      const guardEpochBefore = guardEventEpochRef.current;
      const loopEpochBefore = loopAlertEpochRef.current;
      try {
        const bundle = await invoke<DashboardBundle>("get_dashboard_bundle", { forceRefresh });
        setStatus((prev) => {
          if (!prev) return bundle.status;
          const keepConfig = hasPendingConfigSave(seqBefore);
          const keepGuardEvents = guardEventEpochRef.current !== guardEpochBefore;
          if (!keepConfig && !keepGuardEvents) return bundle.status;
          return {
            ...bundle.status,
            config: keepConfig ? prev.config : bundle.status.config,
            guard_rules: keepConfig ? prev.guard_rules : bundle.status.guard_rules,
            guard_events: keepGuardEvents ? prev.guard_events : bundle.status.guard_events,
          };
        });
        setLicense(bundle.license);
        if (attentionEventEpochRef.current === attentionEpochBefore) {
          setAttentionEvents(bundle.attention_events);
        }
        if (approvalEventEpochRef.current === approvalEpochBefore) {
          setPendingApprovals(bundle.pending_approvals ?? []);
        }
        setOrphans(bundle.orphans);
        setLiveSessions(bundle.live_sessions);
        setQuotas(bundle.quotas);
        if (traceSeqRef.current === traceSeqBefore) {
          if (loopAlertEpochRef.current === loopEpochBefore) {
            setLoopAlerts(bundle.tool_trace.loop_alerts ?? []);
          }
          if (traceHoursRef.current === 24) {
            setToolTrace(bundle.tool_trace);
          }
        }
        if (traceHoursRef.current !== 24 && viewRef.current === "guard") {
          const customHours = traceHoursRef.current;
          const tSeq = ++traceSeqRef.current;
          invoke<ToolTraceReport>("get_tool_trace_cmd", { hours: customHours, limit: 40 })
            .then((rep) => {
              if (traceSeqRef.current === tSeq && traceHoursRef.current === customHours) {
                setToolTrace(rep);
                setLoopAlerts(rep.loop_alerts ?? []);
              }
            })
            .catch(() => {});
        }
        setDoctorReport(bundle.doctor);
        doctorLoadedRef.current = true;
        setApprovalBridge(bundle.approval_bridge);
        if (!selectedProjectPathRef.current && bundle.status.memory_overview.projects.length > 0) {
          setSelectedProjectPath(bundle.status.memory_overview.projects[0].path);
        }
        if (costWindowRef.current === "all") {
          const allCost = await invoke<CostReport>("get_cost", { days: null });
          if (costWindowRef.current === "all") {
            setAllCostReport(allCost);
          }
        }
      } catch (e) {
        if (!silent) showToast(`刷新失败：${String(e)}`, "err");
      } finally {
        refreshInFlightRef.current = false;
        if (!silent) setRefreshing(false);
        const queued = queuedRefreshRef.current;
        if (queued) {
          queuedRefreshRef.current = null;
          void refresh(queued.silent, queued.forceRefresh);
        }
      }
    },
    [showToast]
  );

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
    selectedProjectPathRef,
    memoryLoadSeqRef,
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
    traceSeqRef,
    gatewayRefreshSeqRef,
    runSerializedConfigMutation,
    setStatus,
    setCageMcpStatus,
    setRegisteringCageMcp,
    setMcpSecurity,
    setProbingMcp,
    setPinningKeys,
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
    handleCloseReplay,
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
    approvalEventEpochRef,
    runSerializedConfigMutation,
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
    setActiveReplayRef,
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
    runSerializedConfigMutation,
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
    setRescanningCaches,
    refresh,
    showToast,
  });

  useMainAppSubscriptions({
    view,
    costWindow,
    selectedProjectPath,
    viewRef,
    traceHoursRef,
    traceSeqRef,
    gatewayRefreshSeqRef,
    approvalEventEpochRef,
    attentionEventEpochRef,
    guardEventEpochRef,
    loopAlertEpochRef,
    notifyFilterRef,
    doctorLoadedRef,
    refresh,
    loadProjectMemory,
    handleCheckUpdate,
    showToast,
    setView,
    setGuardTab,
    setMcpSubTab,
    setRuntimeSubTab,
    setSettingsTab,
    setMemoryRequestedSubTab,
    setPaletteOpen,
    setScrolled,
    setLlmPresets,
    setAvailableTerminals,
    setAttentionEvents,
    setStatus,
    setPendingApprovals,
    setLoopAlerts,
    setToolTrace,
    setGitHookStatus,
    setLiveSessions,
    setDoctorReport,
    setCacheWaste,
    setCageMcpStatus,
    setMcpGateway,
    setGatewayError,
    setCageCliPath,
  });

  const paletteActions = useMemo<PaletteAction[]>(
    () =>
      buildCommandPaletteItems({
        status,
        liveSessions,
        orphansCount: orphans.length,
        updateInfo,
        effectiveTheme,
        setView,
        setGuardTab,
        setSettingsTab,
        setMcpSubTab,
        setRuntimeSubTab,
        setMemoryRequestedSubTab,
        setSelectedProjectPath,
        setTheme,
        refresh,
        handleProbeMcpServers,
        handleScanSkillsSecurity,
        handleRunDoctor,
        handleRefreshToolTrace,
        handleExportWeeklyReport,
        handleCheckUpdate,
        handleFocusSession,
        handleOpenUrl,
        handleLaunchSandboxTerminal,
      }),
    [
      effectiveTheme,
      handleCheckUpdate,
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
      setTheme,
      status,
      updateInfo,
    ]
  );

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
      <AppSidebar
        view={view}
        onSelectView={setView}
        status={status}
        license={license}
        updateInfo={updateInfo}
        currentVersion={updateInfo?.current_version ?? "0.7.0"}
        overviewAttentionCount={overviewAttentionCount}
        memoryDriftCount={memoryDriftCount}
        hasGuardAlert={hasGuardAlert}
        onOpenPalette={() => setPaletteOpen(true)}
        onOpenUpdates={() => {
          setSettingsTab("general");
          setView("settings");
        }}
      />

      <main className="main-area">
        <AppTopbar
          view={view}
          scrolled={scrolled}
          effectiveTheme={effectiveTheme}
          refreshing={refreshing || rescanningCaches}
          onThemeChange={setTheme}
          onRefresh={() => refresh(false)}
        />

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
                      activeReplayRef={activeReplayRef}
                      loadingReplay={loadingReplay}
                      onReplaySession={handleReplaySession}
                      onCloseReplay={handleCloseReplay}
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
                      pinningKeys={pinningKeys}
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
        <div className="floating-toast" role="status" aria-live="polite">
          <span
            className={`dot ${
              toast.tone === "err" ? "coral" : toast.tone === "info" ? "accent" : "emerald"
            }`}
          />
          <span style={{ flex: 1 }}>{toast.text}</span>
          {toast.undoId && (
            <button
              className={`btn sm ${toast.forceUndo ? "danger" : ""}`}
              style={{ flexShrink: 0 }}
              onClick={() => {
                const uid = toast.undoId!;
                const force = Boolean(toast.forceUndo);
                setToast(null);
                void handleUndoMemoryMutation(uid, force);
              }}
            >
              <RotateCcw size={11} /> {toast.forceUndo ? "强制恢复" : "撤销"}
            </button>
          )}
          <button type="button" className="icon-btn" aria-label="关闭提示" onClick={() => setToast(null)}>
            <X size={12} />
          </button>
        </div>
      )}
    </div>
  );
}

export default MainApp;
