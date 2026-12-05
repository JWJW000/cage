import { useCallback, useRef, type Dispatch, type SetStateAction } from "react";
import { invoke } from "@tauri-apps/api/core";
import { loadDemoData } from "../demoLoader";
import { IS_DEMO, IS_TAURI, isGlobalMemoryPath, findOpenAiGenericSecret } from "../lib/demoDlp";
import type { ToastMsg, ViewId } from "../lib/viewRegistry";
import type { RuntimeTab } from "../views/RuntimeView";
import type {
  AttentionEvent,
  CageConfig,
  CheckpointCreateResult,
  CheckpointDiffResult,
  CheckpointItem,
  CheckpointPruneResult,
  CheckpointRestoreResult,
  KillResult,
  LaunchPreset,
  LiveAgentSession,
  LiveSessionsReport,
  OrphanCleanupResult,
  OrphanProcess,
  PendingApprovalRequest,
  SandboxEnvPolicy,
  SandboxProfile,
  SandboxProfilePreview,
  SessionExportResult,
  SessionHandoffReport,
  SessionReplayReport,
  SessionSearchReport,
  StatusSnapshot,
  TerminalLaunchResult,
  WorktreeCommitResult,
  WorktreeCreateResult,
  WorktreeDiffReport,
  WorktreeDiscardResult,
  WorktreePruneResult,
  WorktreeRadarReport,
} from "../types";

export interface RuntimeActionsDeps {
  status: StatusSnapshot | null;
  orphans: OrphanProcess[];
  liveSessions: LiveSessionsReport | null;
  pendingApprovals: PendingApprovalRequest[];
  worktreeRadar: WorktreeRadarReport | null;
  selectedProjectPath: string;
  cancelPendingConfigSave: () => void;
  setStatus: Dispatch<SetStateAction<StatusSnapshot | null>>;
  setOrphans: Dispatch<SetStateAction<OrphanProcess[]>>;
  setAttentionEvents: Dispatch<SetStateAction<AttentionEvent[]>>;
  setPendingApprovals: Dispatch<SetStateAction<PendingApprovalRequest[]>>;
  setLiveSessions: Dispatch<SetStateAction<LiveSessionsReport | null>>;
  setWorktreeRadar: Dispatch<SetStateAction<WorktreeRadarReport | null>>;
  setLoadingWorktrees: Dispatch<SetStateAction<boolean>>;
  setSessionSearch: Dispatch<SetStateAction<SessionSearchReport | null>>;
  setSearchingSessions: Dispatch<SetStateAction<boolean>>;
  setActiveReplay: Dispatch<SetStateAction<SessionReplayReport | null>>;
  setLoadingReplay: Dispatch<SetStateAction<boolean>>;
  setView: Dispatch<SetStateAction<ViewId>>;
  setRuntimeSubTab: Dispatch<SetStateAction<RuntimeTab>>;
  refresh: (silent?: boolean, force?: boolean) => Promise<void>;
  showToast: (text: string, tone?: ToastMsg["tone"], undoId?: string) => void;
}

export function useRuntimeActions(deps: RuntimeActionsDeps) {
  const {
    status,
    orphans,
    liveSessions,
    pendingApprovals,
    worktreeRadar,
    selectedProjectPath,
    cancelPendingConfigSave,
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
  } = deps;

  const demoDiscardedDiffFilesRef = useRef<Record<string, Set<string>>>({});
  const demoCheckpointsRef = useRef<CheckpointItem[] | null>(null);
  const inFlightOpsRef = useRef<Set<string>>(new Set());
  const worktreeSeqRef = useRef(0);
  const sessionSearchSeqRef = useRef(0);
  const replaySeqRef = useRef(0);

  const handleToggleAutostart = useCallback(
    async (enabled: boolean) => {
      if (IS_DEMO) {
        setStatus((prev) => (prev ? { ...prev, autostart_enabled: enabled } : prev));
        showToast(enabled ? "已开启开机自启" : "已关闭开机自启");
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
      showToast("已触发模拟桌面通知", "info");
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
      const opKey = dryRun ? `kill-port-dry:${port}` : `kill-port:${port}`;
      if (inFlightOpsRef.current.has(opKey)) return;
      inFlightOpsRef.current.add(opKey);
      try {
        const res = await invoke<KillResult>("release_port", { port, dryRun, force });
        showToast(res.message);
        if (!dryRun) await refresh(true);
      } catch (e) {
        showToast(`释放端口失败：${String(e)}`, "err");
      } finally {
        inFlightOpsRef.current.delete(opKey);
      }
    },
    [refresh, showToast]
  );


  const handleDockerAction = useCallback(
    async (id: string, action: "start" | "stop" | "restart") => {
      if (IS_DEMO) {
        showToast(`已执行容器 ${action}`);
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
      showToast("已清理停止的容器");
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
        setOrphans((prev) => prev.filter((o) => o.pid !== pid));
        setStatus((prev) =>
          prev
            ? {
                ...prev,
                audit: {
                  ...prev.audit,
                  ai_processes: prev.audit.ai_processes.filter((p) => p.pid !== pid),
                },
              }
            : prev
        );
        showToast(`已向 PID ${pid} 发送终止信号`);
        return;
      }
      const opKey = `kill-pid:${pid}`;
      if (inFlightOpsRef.current.has(opKey)) return;
      inFlightOpsRef.current.add(opKey);
      try {
        const msg = await invoke<string>("kill_process_pid", { pid });
        showToast(msg);
        await refresh(true);
      } catch (e) {
        showToast(`终止进程失败：${String(e)}`, "err");
      } finally {
        inFlightOpsRef.current.delete(opKey);
      }
    },
    [refresh, showToast]
  );


  const handleCleanupOrphans = useCallback(
    async (dryRun: boolean, pids?: number[]) => {
      if (IS_DEMO) {
        const targets = pids ? orphans.filter((o) => pids.includes(o.pid)) : orphans;
        if (dryRun) {
          showToast(`预览：将清理 ${targets.length} 个孤儿进程`, "info");
          return;
        }
        const killedSet = new Set(targets.map((t) => t.pid));
        setOrphans((prev) => prev.filter((o) => !killedSet.has(o.pid)));
        setStatus((prev) =>
          prev
            ? {
                ...prev,
                audit: {
                  ...prev.audit,
                  ai_processes: prev.audit.ai_processes.filter(
                    (p) => !(p.is_orphan && (pids ? killedSet.has(p.pid) : true))
                  ),
                },
              }
            : prev
        );
        showToast(`已清理 ${targets.length} 个孤儿进程`);
        return;
      }
      const opKey = dryRun ? "cleanup-orphans:dry" : "cleanup-orphans:apply";
      if (inFlightOpsRef.current.has(opKey)) return;
      inFlightOpsRef.current.add(opKey);
      try {
        const res = await invoke<OrphanCleanupResult>("cleanup_orphan_processes", {
          pids: pids ?? null,
          dryRun,
        });
        showToast(res.message, dryRun ? "info" : "ok");
        if (!dryRun) await refresh(true);
      } catch (e) {
        showToast(`清理孤儿进程失败：${String(e)}`, "err");
      } finally {
        inFlightOpsRef.current.delete(opKey);
      }
    },
    [orphans, refresh, showToast]
  );


  const handleAckAttention = useCallback(
    async (id: string) => {
      if (IS_DEMO) {
        setAttentionEvents((prev) =>
          prev.map((ev) => (ev.id === id ? { ...ev, acknowledged: true } : ev))
        );
        showToast("已确认提醒");
        return;
      }
      try {
        await invoke<boolean>("acknowledge_attention_event", { id });
        await refresh(true);
      } catch (e) {
        showToast(`确认提醒失败：${String(e)}`, "err");
      }
    },
    [refresh, showToast]
  );


  const handleClearAttention = useCallback(
    async (acknowledgedOnly = false) => {
      if (IS_DEMO) {
        setAttentionEvents((prev) =>
          acknowledgedOnly ? prev.filter((e) => !e.acknowledged) : []
        );
        showToast("已清空提醒");
        return;
      }
      try {
        await invoke<number>("clear_attention_events", { acknowledgedOnly });
        await refresh(true);
      } catch (e) {
        showToast(`清空提醒失败：${String(e)}`, "err");
      }
    },
    [refresh, showToast]
  );


  const handleFocusAttention = useCallback(
    async (ev: AttentionEvent) => {
      if (IS_DEMO) {
        setAttentionEvents((prev) =>
          prev.map((x) => (x.id === ev.id ? { ...x, acknowledged: true } : x))
        );
        showToast(`已聚焦 ${ev.agent} · ${ev.project}`);
        return;
      }
      try {
        const msg = await invoke<string>("focus_attention_target", {
          cwd: ev.cwd ?? null,
          agent: ev.agent,
          eventId: ev.id,
        });
        showToast(msg);
        await refresh(true);
      } catch (e) {
        showToast(`聚焦窗口失败：${String(e)}`, "err");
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

  const handleFocusSession = useCallback(
    async (s: LiveAgentSession) => {
      if (IS_DEMO) {
        showToast(`已聚焦 ${s.agent_name} · ${s.project_name}`);
        return;
      }
      try {
        const msg = await invoke<string>("focus_live_session_cmd", {
          agentName: s.agent_name,
          projectPath: s.project_path,
        });
        showToast(msg);
      } catch (e) {
        showToast(`聚焦会话失败：${String(e)}`, "err");
      }
    },
    [showToast]
  );


  const handleKillSession = useCallback(
    async (pid: number) => {
      if (IS_DEMO) {
        setLiveSessions((prev) =>
          prev
            ? {
                ...prev,
                sessions: prev.sessions.filter((s) => s.pid !== pid),
                stalled_count: Math.max(0, prev.stalled_count - 1),
                total_count: Math.max(0, prev.total_count - 1),
              }
            : prev
        );
        showToast(`已终止会话进程 PID ${pid}`);
        return;
      }
      const opKey = `kill-session:${pid}`;
      if (inFlightOpsRef.current.has(opKey)) return;
      inFlightOpsRef.current.add(opKey);
      try {
        const msg = await invoke<string>("terminate_live_session_cmd", { pid, force: false });
        showToast(msg);
        invoke<LiveSessionsReport>("get_live_sessions", { maxAgeMins: 90 })
          .then(setLiveSessions)
          .catch(() => {});
      } catch (e) {
        showToast(`终止会话失败：${String(e)}`, "err");
      } finally {
        inFlightOpsRef.current.delete(opKey);
      }
    },
    [showToast]
  );


  const handlePreviewSandbox = useCallback(
    async (
      profile: SandboxProfile,
      workspace?: string,
      envPolicy?: SandboxEnvPolicy,
      allowWrite?: string[],
      passEnv?: string[]
    ): Promise<SandboxProfilePreview | null> => {
      if (IS_DEMO) {
        const mod = await loadDemoData();
        const base = mod.DEMO_SANDBOX_PREVIEW[profile] ?? mod.DEMO_SANDBOX_PREVIEW.strict;
        const resolvedEnvPolicy =
          envPolicy ?? (profile === "workspace" ? "inherit" : "scrub");
        const passSet = new Set((passEnv ?? []).map((k) => k.trim()).filter(Boolean));
        return {
          ...base,
          workspace: workspace || base.workspace,
          env_policy: resolvedEnvPolicy,
          stripped_env_keys:
            resolvedEnvPolicy === "inherit"
              ? []
              : (base.stripped_env_keys ?? []).filter((k) => !passSet.has(k)),
        };
      }
      const targetWs =
        workspace && workspace !== "/" && !isGlobalMemoryPath(workspace)
          ? workspace
          : selectedProjectPath && !isGlobalMemoryPath(selectedProjectPath) && selectedProjectPath !== "/"
          ? selectedProjectPath
          : null;
      try {
        return await invoke<SandboxProfilePreview>("preview_sandbox_profile_cmd", {
          profile,
          workspace: targetWs,
          envPolicy: envPolicy ?? null,
          allowWrite: allowWrite ?? null,
          passEnv: passEnv ?? null,
        });
      } catch (e) {
        showToast(`生成沙箱策略失败：${String(e)}`, "err");
        return null;
      }
    },
    [selectedProjectPath, showToast]
  );


  const handleLaunchSandboxTerminal = useCallback(
    async (
      profile: SandboxProfile,
      workspace: string,
      agent: string,
      envPolicy?: SandboxEnvPolicy,
      allowWrite?: string[],
      terminal?: string,
      passEnv?: string[],
      checkpoint?: boolean
    ) => {
      if (IS_DEMO) {
        showToast(
          checkpoint
            ? `已创建启动前快照并启动隔离沙箱 · ${profile} · ${agent}`
            : `已在终端启动隔离沙箱 · ${profile} · ${agent}`
        );
        return;
      }
      if (!IS_TAURI) return;
      try {
        const msg = await invoke<string>("launch_sandbox_terminal", {
          profile,
          workspace,
          agent,
          envPolicy: envPolicy ?? null,
          allowWrite: allowWrite ?? null,
          terminal: terminal ?? null,
          passEnv: passEnv ?? null,
          checkpoint: checkpoint ?? null,
        });
        showToast(msg);
      } catch (e) {
        showToast(`启动隔离沙箱失败：${String(e)}`, "err");
      }
    },
    [showToast]
  );


  const handleResolveApproval = useCallback(
    async (requestId: string, allow: boolean, reason?: string) => {
      const target = pendingApprovals.find((p) => p.request_id === requestId);
      const agentLabel = target?.agent ?? "Agent";
      if (IS_DEMO) {
        setPendingApprovals((prev) => prev.filter((p) => p.request_id !== requestId));
        showToast(allow ? `已放行 · ${agentLabel}` : `已拒绝 · ${agentLabel}`);
        return;
      }
      if (!IS_TAURI) return;
      const opKey = `resolve-approval:${requestId}`;
      if (inFlightOpsRef.current.has(opKey)) return;
      inFlightOpsRef.current.add(opKey);
      try {
        const resolved = await invoke<boolean>("resolve_approval_request_cmd", {
          requestId,
          allow,
          reason: reason ?? null,
        });
        setPendingApprovals((prev) => prev.filter((p) => p.request_id !== requestId));
        if (resolved) {
          showToast(allow ? `已放行 · ${agentLabel}` : `已拒绝 · ${agentLabel}`);
        } else {
          showToast("该审批请求已过期或已处理", "info");
        }
      } catch (e) {
        showToast(`审批处理失败：${String(e)}`, "err");
      } finally {
        inFlightOpsRef.current.delete(opKey);
      }
    },
    [pendingApprovals, showToast]
  );


  const handleFocusApprovalTarget = useCallback(
    async (req: PendingApprovalRequest) => {
      if (IS_DEMO) {
        showToast(`已聚焦 ${req.agent} · ${req.project}`);
        return;
      }
      if (!IS_TAURI) return;
      try {
        const msg = await invoke<string>("focus_live_session_cmd", {
          agentName: req.agent,
          projectPath: req.cwd ?? "",
        });
        showToast(msg);
      } catch (e) {
        showToast(`聚焦失败：${String(e)}`, "err");
      }
    },
    [showToast]
  );


  const handleGenerateSessionHandoff = useCallback(
    async (sessionRef: string, targetAgent: string): Promise<SessionHandoffReport | null> => {
      if (IS_DEMO) {
        const mod = await loadDemoData();
        return {
          ...mod.DEMO_SESSION_HANDOFF,
          session_id: sessionRef || mod.DEMO_SESSION_HANDOFF.session_id,
          target_agent: targetAgent,
        };
      }
      if (!IS_TAURI) return null;
      try {
        return await invoke<SessionHandoffReport>("generate_session_handoff_cmd", {
          sessionRef,
          targetAgent,
          maxChars: 6000,
        });
      } catch (e) {
        showToast(`生成交接摘要失败：${String(e)}`, "err");
        return null;
      }
    },
    [showToast]
  );


  const handleSaveSessionHandoff = useCallback(
    async (sessionRef: string, targetAgent: string): Promise<SessionHandoffReport | null> => {
      if (IS_DEMO) {
        const mod = await loadDemoData();
        const outPath = `~/Downloads/cage-handoff-demo.md`;
        showToast(`已写入 ${outPath}`);
        return {
          ...mod.DEMO_SESSION_HANDOFF,
          session_id: sessionRef,
          target_agent: targetAgent,
          written_path: outPath,
        };
      }
      if (!IS_TAURI) return null;
      try {
        const res = await invoke<SessionHandoffReport>("save_session_handoff_cmd", {
          sessionRef,
          targetAgent,
          outPath: null,
        });
        showToast(`已写入 ${res.written_path ?? "Downloads"}`);
        return res;
      } catch (e) {
        showToast(`保存交接文件失败：${String(e)}`, "err");
        return null;
      }
    },
    [showToast]
  );


  const handleResumeSession = useCallback(
    async (sessionRef: string, terminal?: string) => {
      if (IS_DEMO) {
        showToast(`已在终端继续 ${sessionRef}`);
        return;
      }
      if (!IS_TAURI) return;
      try {
        const res = await invoke<TerminalLaunchResult>("resume_session_in_terminal_cmd", {
          sessionRef,
          terminal: terminal ?? null,
        });
        showToast(`已在终端继续 ${res.terminal_name || sessionRef}`);
      } catch (e) {
        showToast(`继续会话失败：${String(e)}`, "err");
      }
    },
    [showToast]
  );


  const handleUpsertLaunchPreset = useCallback(
    async (preset: LaunchPreset): Promise<boolean> => {
      const cleanName = preset.name.trim();
      if (!cleanName) {
        showToast("预设名称不能为空", "err");
        return false;
      }
      const secretPatterns = [
        /(?:^|[^A-Za-z0-9])sk-(?:ant|proj|svcacct|or-v\d+)-[A-Za-z0-9_-]{6,}\b/i,
        /(?:^|[^A-Za-z0-9])(?:gh[pous]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{16,}|glpat-[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{16,})\b/i,
        /(?:^|[^A-Za-z0-9])(?:AIza[0-9A-Za-z_-]{20,}|xox[bpas]-[0-9A-Za-z-]{10,}|(?:sk|rk)_live_[0-9A-Za-z]{16,}|(?:AKIA|ASIA)[0-9A-Z]{12,})\b/i,
        /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----|(?:^|[^A-Za-z0-9])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/, // cage-allow-secret
        /\bBearer\s+[A-Za-z0-9._~+/=-]{16,}/i,
        /\b(?:api[_-]?keys?|access[_-]?tokens?|auth[_-]?tokens?|secret[_-]?keys?|client[_-]?secrets?|private[_-]?keys?|bearer[_-]?tokens?|secret|token|password)\s*[:=]\s*\S{8,}/i,
        /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps):\/\/[^:\s/@"']+:[^@\s"']{4,}@/i,
        /\b(?:PGPASSWORD|MYSQL_PWD|DB_PASSWORD)\s*=\s*["']?[^\s"';,}{)\]&()\\$]{6,}["']?/i,
      ];
      if (
        secretPatterns.some(
          (re) => re.test(cleanName) || re.test(preset.prompt_prefix)
        ) ||
        findOpenAiGenericSecret(cleanName) !== null ||
        findOpenAiGenericSecret(preset.prompt_prefix) !== null
      ) {
        showToast("预设不能包含敏感密钥", "err");
        return false;
      }
      if (IS_DEMO) {
        setStatus((prev) => {
          if (!prev) return prev;
          const existing = prev.config.launch_presets ?? [];
          const next = existing.some(
            (p) => p.name.toLowerCase() === cleanName.toLowerCase()
          )
            ? existing.map((p) =>
                p.name.toLowerCase() === cleanName.toLowerCase()
                  ? { ...preset, name: cleanName }
                  : p
              )
            : [...existing, { ...preset, name: cleanName }];
          return {
            ...prev,
            config: { ...prev.config, launch_presets: next },
          };
        });
        showToast(`已保存预设 · ${cleanName}`);
        return true;
      }
      if (!IS_TAURI) return false;
      cancelPendingConfigSave();
      try {
        const nextCfg = await invoke<CageConfig>("upsert_launch_preset_cmd", { preset });
        setStatus((prev) => (prev ? { ...prev, config: nextCfg } : prev));
        showToast(`已保存预设 · ${cleanName}`);
        return true;
      } catch (e) {
        showToast(`保存预设失败：${String(e)}`, "err");
        return false;
      }
    },
    [cancelPendingConfigSave, showToast]
  );


  const handleDeleteLaunchPreset = useCallback(
    async (name: string) => {
      if (IS_DEMO) {
        setStatus((prev) => {
          if (!prev) return prev;
          return {
            ...prev,
            config: {
              ...prev.config,
              launch_presets: (prev.config.launch_presets ?? []).filter(
                (p) => p.name.toLowerCase() !== name.toLowerCase()
              ),
            },
          };
        });
        showToast(`已删除预设 · ${name}`);
        return;
      }
      if (!IS_TAURI) return;
      cancelPendingConfigSave();
      try {
        const nextCfg = await invoke<CageConfig>("delete_launch_preset_cmd", { name });
        setStatus((prev) => (prev ? { ...prev, config: nextCfg } : prev));
        showToast(`已删除预设 · ${name}`);
      } catch (e) {
        showToast(`删除预设失败：${String(e)}`, "err");
      }
    },
    [cancelPendingConfigSave, showToast]
  );


  const handleRefreshWorktrees = useCallback(
    async (includeBloat: boolean) => {
      const seq = ++worktreeSeqRef.current;
      if (IS_DEMO) {
        const mod = await loadDemoData();
        if (worktreeSeqRef.current !== seq) return;
        setWorktreeRadar(mod.DEMO_WORKTREE_RADAR);
        showToast(includeBloat ? "Worktree 缓存诊断已完成" : "Worktree 冲突雷达已刷新");
        return;
      }
      if (!IS_TAURI) return;
      setLoadingWorktrees(true);
      try {
        const rep = await invoke<WorktreeRadarReport>("scan_worktrees_radar_cmd", { includeBloat });
        if (worktreeSeqRef.current !== seq) return;
        setWorktreeRadar(rep);
        showToast(
          rep.collision_count > 0
            ? `扫描完成 · 发现 ${rep.collision_count} 处文件冲突`
            : `扫描完成 · ${rep.total_worktrees} 个 Worktree 无冲突`
        );
      } catch (e) {
        if (worktreeSeqRef.current === seq) {
          showToast(`Worktree 扫描失败：${String(e)}`, "err");
        }
      } finally {
        if (worktreeSeqRef.current === seq) {
          setLoadingWorktrees(false);
        }
      }
    },
    [showToast]
  );


  const handlePruneWorktree = useCallback(
    async (worktreePath: string, dryRun: boolean): Promise<boolean> => {
      if (IS_DEMO) {
        if (dryRun) {
          showToast(`演练：可安全移除 ${worktreePath}`, "info");
          return false;
        }
        setWorktreeRadar((prev) =>
          prev
            ? {
                ...prev,
                total_worktrees: Math.max(0, prev.total_worktrees - 1),
                prunable_count: Math.max(0, prev.prunable_count - 1),
                repos: prev.repos.map((r) => ({
                  ...r,
                  worktrees: r.worktrees.filter((w) => w.path !== worktreePath),
                })),
              }
            : prev
        );
        showToast(`已移除已合并的 Worktree · ${worktreePath.split("/").pop() ?? worktreePath}`);
        return true;
      }
      if (!IS_TAURI) return false;
      try {
        const res = await invoke<WorktreePruneResult>("prune_worktree_cmd", {
          worktreePath,
          force: false,
          dryRun,
        });
        showToast(res.message, dryRun ? "info" : "ok");
        if (!dryRun && res.ok) {
          await handleRefreshWorktrees(false);
          return true;
        }
        return false;
      } catch (e) {
        showToast(`清理 Worktree 失败：${String(e)}`, "err");
        return false;
      }
    },
    [handleRefreshWorktrees, showToast]
  );


  const handleInspectWorktreeDiff = useCallback(
    async (worktreePath: string, baseRef?: string): Promise<WorktreeDiffReport | null> => {
      if (IS_DEMO) {
        const mod = await loadDemoData();
        const demoDiff = mod.DEMO_WORKTREE_DIFF;
        const wt = worktreeRadar?.repos
          .flatMap((r) => r.worktrees)
          .find((w) => w.path === worktreePath);
        const discarded = demoDiscardedDiffFilesRef.current[worktreePath];
        const remainingFiles = discarded
          ? demoDiff.files.filter((f) => !discarded.has(f.path))
          : demoDiff.files;
        const remainingPaths = new Set(remainingFiles.map((f) => f.path));
        return {
          ...demoDiff,
          worktree_path: worktreePath,
          branch: wt?.branch || demoDiff.branch,
          total_files: remainingFiles.length,
          total_additions: remainingFiles.reduce((acc, f) => acc + f.additions, 0),
          total_deletions: remainingFiles.reduce((acc, f) => acc + f.deletions, 0),
          files: remainingFiles,
          secret_scan: {
            ...demoDiff.secret_scan,
            repo_path: worktreePath,
            scanned_files: remainingFiles.length,
            findings: demoDiff.secret_scan.findings.filter((item) =>
              remainingPaths.has(item.file)
            ),
          },
          diff_impact: remainingFiles.length > 0 ? demoDiff.diff_impact : null,
        };
      }
      if (!IS_TAURI) return null;
      try {
        return await invoke<WorktreeDiffReport>("inspect_worktree_diff_cmd", {
          worktreePath,
          baseRef: baseRef ?? null,
          includeUntracked: true,
        });
      } catch (e) {
        showToast(`读取变更失败：${String(e)}`, "err");
        return null;
      }
    },
    [showToast, worktreeRadar]
  );


  const handleCommitWorktree = useCallback(
    async (
      worktreePath: string,
      message: string,
      stageAll: boolean
    ): Promise<WorktreeCommitResult | null> => {
      if (IS_DEMO) {
        const mod = await loadDemoData();
        const wt = worktreeRadar?.repos
          .flatMap((r) => r.worktrees)
          .find((w) => w.path === worktreePath);
        const branch = wt?.branch || "feat/oauth";
        showToast(`已提交 ${branch}`);
        return {
          ok: true,
          worktree_path: worktreePath,
          branch,
          commit_sha: "demo9a2f",
          gate_report: mod.DEMO_PRE_COMMIT_GATE,
          message: `已提交 ${branch}`,
        };
      }
      if (!IS_TAURI) return null;
      try {
        const res = await invoke<WorktreeCommitResult>("commit_worktree_cmd", {
          worktreePath,
          message,
          stageAll,
          bypassGate: false,
        });
        if (res.ok) {
          showToast(`已提交 ${res.branch}`);
          await handleRefreshWorktrees(false);
        } else {
          showToast(res.message, "err");
        }
        return res;
      } catch (e) {
        showToast(`提交变更失败：${String(e)}`, "err");
        return null;
      }
    },
    [handleRefreshWorktrees, showToast, worktreeRadar]
  );


  const handleDiscardWorktreeChanges = useCallback(
    async (worktreePath: string, files: string[]): Promise<WorktreeDiscardResult | null> => {
      if (IS_DEMO) {
        const mod = await loadDemoData();
        const existingSet = new Set(demoDiscardedDiffFilesRef.current[worktreePath] ?? []);
        const targetFiles =
          files.length > 0
            ? files.filter((f) => !existingSet.has(f))
            : mod.DEMO_WORKTREE_DIFF.files
                .map((f) => f.path)
                .filter((p) => !existingSet.has(p));
        targetFiles.forEach((f) => existingSet.add(f));
        demoDiscardedDiffFilesRef.current[worktreePath] = existingSet;
        const count = targetFiles.length;
        showToast(`已丢弃 ${count} 个文件变更`);
        return {
          ok: true,
          worktree_path: worktreePath,
          dry_run: false,
          discarded_files: targetFiles,
          message: `已丢弃 ${count} 个文件变更`,
        };
      }
      if (!IS_TAURI) return null;
      try {
        const res = await invoke<WorktreeDiscardResult>("discard_worktree_changes_cmd", {
          worktreePath,
          files,
          dryRun: false,
        });
        showToast(`已丢弃 ${res.discarded_files.length} 个文件变更`);
        await handleRefreshWorktrees(false);
        return res;
      } catch (e) {
        showToast(`丢弃变更失败：${String(e)}`, "err");
        return null;
      }
    },
    [handleRefreshWorktrees, showToast]
  );


  const handleCreateWorktree = useCallback(
    async (opts: {
      repoPath: string;
      branch: string;
      baseRef?: string;
      copyEnv: boolean;
      allocatePort: boolean;
      agent?: string;
      profile?: SandboxProfile;
      terminal?: string;
    }): Promise<WorktreeCreateResult | null> => {
      const branch = opts.branch.trim();
      if (IS_DEMO) {
        const isValidBranch =
          branch.length > 0 &&
          branch.length <= 120 &&
          /^[A-Za-z0-9][A-Za-z0-9._/-]*$/.test(branch) &&
          !branch.includes("..") &&
          !branch.includes("//") &&
          !branch.includes("@{") &&
          !branch.endsWith(".lock") &&
          !branch.endsWith("/") &&
          !branch.endsWith(".");
        if (!isValidBranch) {
          showToast("分支名称格式无效", "err");
          return null;
        }
        const mod = await loadDemoData();
        showToast(`已创建工作区 ${branch}`);
        return {
          ok: true,
          repo_path: opts.repoPath,
          worktree_path: `${opts.repoPath}/.worktrees/${branch.replace(/\//g, "-")}`,
          branch,
          copied_env_files: opts.copyEnv ? [".env"] : [],
          linked_deps: [],
          allocated_port: opts.allocatePort ? 3001 : null,
          repo_trust: mod.DEMO_REPO_TRUST,
          launched_terminal: opts.agent ? "Ghostty" : null,
          message: `已创建工作区 ${branch}`,
        };
      }
      if (!IS_TAURI) return null;
      try {
        const res = await invoke<WorktreeCreateResult>("create_agent_worktree_cmd", {
          repoPath: opts.repoPath,
          branch,
          baseRef: opts.baseRef ?? null,
          copyEnv: opts.copyEnv,
          allocatePort: opts.allocatePort,
          agent: opts.agent ?? null,
          profile: opts.profile ?? null,
          terminal: opts.terminal ?? null,
        });
        if (res.ok) {
          showToast(`已创建工作区 ${res.branch}`);
          await handleRefreshWorktrees(false);
        } else {
          showToast(res.message || "创建工作区失败", "err");
        }
        return res;
      } catch (e) {
        showToast(`创建工作区失败：${String(e)}`, "err");
        return null;
      }
    },
    [handleRefreshWorktrees, showToast]
  );


  const handleSearchSessions = useCallback(
    async (query: string, agent?: string, days?: number) => {
      const seq = ++sessionSearchSeqRef.current;
      if (IS_DEMO) {
        const mod = await loadDemoData();
        if (sessionSearchSeqRef.current !== seq) return;
        const q = query.trim().toLowerCase();
        const filtered = mod.DEMO_SESSION_SEARCH.hits.filter((h) => {
          if (agent && h.agent_id !== agent) return false;
          if (!q) return true;
          return (
            h.project.toLowerCase().includes(q) ||
            h.snippet.toLowerCase().includes(q) ||
            h.agent_name.toLowerCase().includes(q)
          );
        });
        setSessionSearch({
          ...mod.DEMO_SESSION_SEARCH,
          query,
          total_hits: filtered.length,
          hits: filtered,
        });
        return;
      }
      if (!IS_TAURI) return;
      setSearchingSessions(true);
      try {
        const rep = await invoke<SessionSearchReport>("search_session_transcripts_cmd", {
          query,
          agent: agent ?? null,
          project: null,
          days: days ?? null,
          limit: 40,
        });
        if (sessionSearchSeqRef.current !== seq) return;
        setSessionSearch(rep);
      } catch (e) {
        if (sessionSearchSeqRef.current === seq) {
          showToast(`检索历史会话失败：${String(e)}`, "err");
        }
      } finally {
        if (sessionSearchSeqRef.current === seq) {
          setSearchingSessions(false);
        }
      }
    },
    [showToast]
  );


  const handleReplaySession = useCallback(
    async (sessionRef: string, redact = true, anonymizePaths = false) => {
      if (!sessionRef) return;
      const seq = ++replaySeqRef.current;
      if (IS_DEMO) {
        const mod = await loadDemoData();
        if (replaySeqRef.current !== seq) return;
        setActiveReplay({
          ...mod.DEMO_SESSION_REPLAY,
          session_id: sessionRef.includes("/") ? mod.DEMO_SESSION_REPLAY.session_id : sessionRef,
          redacted: redact,
        });
        return;
      }
      if (!IS_TAURI) return;
      setLoadingReplay(true);
      try {
        const rep = await invoke<SessionReplayReport>("replay_session_transcript_cmd", {
          sessionRef,
          redact,
          anonymizePaths,
          limit: 150,
        });
        if (replaySeqRef.current !== seq) return;
        setActiveReplay(rep);
      } catch (e) {
        if (replaySeqRef.current === seq) {
          showToast(`加载会话回放失败：${String(e)}`, "err");
        }
      } finally {
        if (replaySeqRef.current === seq) {
          setLoadingReplay(false);
        }
      }
    },
    [showToast]
  );


  const handleExportSession = useCallback(
    async (
      sessionRef: string,
      format: "markdown" | "html",
      redact: boolean,
      anonymizePaths: boolean
    ) => {
      const ext = format === "html" ? "html" : "md";
      const mime = format === "html" ? "text/html;charset=utf-8" : "text/markdown;charset=utf-8";
      const stamp = new Date().toISOString().slice(0, 10);
      const filename = `cage-session-${stamp}.${ext}`;
      if (IS_DEMO || !IS_TAURI) {
        const content =
          format === "html"
            ? `<!doctype html><html><head><meta charset="utf-8"><title>Cage 会话导出</title></head><body><h1>会话回放导出</h1><p>脱敏：${redact ? "是" : "否"}</p></body></html>`
            : `# Cage 会话回放导出\n\n- 脱敏：${redact ? "是" : "否"}\n- 路径匿名：${anonymizePaths ? "是" : "否"}\n`;
        const blob = new Blob([content], { type: mime });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
        showToast(`已导出 ${filename}`);
        return;
      }
      try {
        const res = await invoke<SessionExportResult>("export_session_transcript_cmd", {
          sessionRef,
          format,
          redact,
          anonymizePaths,
          outPath: null,
        });
        showToast(`已导出至 ${res.written_path ?? filename}`);
      } catch (e) {
        showToast(`导出会话失败：${String(e)}`, "err");
      }
    },
    [showToast]
  );


  const handleJumpToSessionReplay = useCallback(
    (sessionId: string) => {
      setRuntimeSubTab("sessions");
      setView("runtime");
      handleReplaySession(sessionId, true, false);
    },
    [handleReplaySession]
  );


  const handleListCheckpoints = useCallback(
    async (repoPath: string): Promise<CheckpointItem[]> => {
      if (!repoPath) return [];
      if (IS_DEMO) {
        if (!demoCheckpointsRef.current) {
          const mod = await loadDemoData();
          demoCheckpointsRef.current = [...mod.DEMO_CHECKPOINTS];
        }
        return demoCheckpointsRef.current;
      }
      if (!IS_TAURI) return [];
      try {
        return await invoke<CheckpointItem[]>("list_checkpoints_cmd", { repoPath });
      } catch (e) {
        showToast(`读取影子快照失败：${String(e)}`, "err");
        return [];
      }
    },
    [showToast]
  );


  const handleCreateCheckpoint = useCallback(
    async (repoPath: string, label?: string): Promise<CheckpointItem | null> => {
      if (!repoPath) return null;
      if (IS_DEMO) {
        const mod = await loadDemoData();
        if (!demoCheckpointsRef.current) {
          demoCheckpointsRef.current = [...mod.DEMO_CHECKPOINTS];
        }
        const item: CheckpointItem = {
          id: `demo-${Date.now().toString(36)}`,
          ref_name: `refs/cage/checkpoints/demo-${Date.now().toString(36)}`,
          commit_sha: "demo1234567890abcdef1234567890abcdef1234",
          tree_sha: "abcd1234567890abcdef1234567890abcdef1234",
          label: label || "手动快照",
          agent: "manual",
          branch: "main",
          head_sha: "43665ac",
          changed_files: 2,
          created_at: new Date().toISOString(),
        };
        demoCheckpointsRef.current = [item, ...demoCheckpointsRef.current];
        showToast(`已创建影子快照 · ${item.label}`);
        return item;
      }
      if (!IS_TAURI) return null;
      try {
        const res = await invoke<CheckpointCreateResult>("create_checkpoint_cmd", {
          repoPath,
          label: label ?? null,
          agent: "desktop",
        });
        showToast(res.message);
        return res.checkpoint;
      } catch (e) {
        showToast(`创建影子快照失败：${String(e)}`, "err");
        return null;
      }
    },
    [showToast]
  );


  const handleDiffCheckpoint = useCallback(
    async (repoPath: string, checkpointId: string): Promise<CheckpointDiffResult | null> => {
      if (!repoPath || !checkpointId) return null;
      if (IS_DEMO) {
        const mod = await loadDemoData();
        return { ...mod.DEMO_CHECKPOINT_DIFF, repo_path: repoPath, checkpoint_id: checkpointId };
      }
      if (!IS_TAURI) return null;
      try {
        return await invoke<CheckpointDiffResult>("diff_checkpoint_cmd", {
          repoPath,
          checkpointId,
        });
      } catch (e) {
        showToast(`比对快照失败：${String(e)}`, "err");
        return null;
      }
    },
    [showToast]
  );


  const handleRestoreCheckpoint = useCallback(
    async (
      repoPath: string,
      checkpointId: string,
      files: string[],
      dryRun: boolean
    ): Promise<CheckpointRestoreResult | null> => {
      if (!repoPath || !checkpointId) return null;
      if (IS_DEMO) {
        const res: CheckpointRestoreResult = {
          ok: true,
          dry_run: dryRun,
          repo_path: repoPath,
          checkpoint_id: checkpointId,
          safety_checkpoint_id: "pre-restore-demo",
          restored_files: files.length > 0 ? files : ["crates/crawler/src/scheduler.rs"],
          removed_files: [],
          message: "已回滚并自动保存恢复前快照",
        };
        showToast(res.message);
        return res;
      }
      if (!IS_TAURI) return null;
      try {
        const res = await invoke<CheckpointRestoreResult>("restore_checkpoint_cmd", {
          repoPath,
          checkpointId,
          files,
          dryRun,
        });
        showToast(res.message);
        return res;
      } catch (e) {
        showToast(`回滚快照失败：${String(e)}`, "err");
        return null;
      }
    },
    [showToast]
  );


  const handlePruneCheckpoints = useCallback(
    async (repoPath: string, keep: number): Promise<CheckpointPruneResult | null> => {
      if (!repoPath) return null;
      if (IS_DEMO) {
        const list = demoCheckpointsRef.current ?? [];
        const removed = list.slice(keep).map((x) => x.id);
        demoCheckpointsRef.current = list.slice(0, keep);
        const res: CheckpointPruneResult = {
          ok: true,
          dry_run: false,
          repo_path: repoPath,
          kept_count: demoCheckpointsRef.current.length,
          removed_ids: removed,
          message: `已清理 ${removed.length} 个旧快照`,
        };
        showToast(res.message);
        return res;
      }
      if (!IS_TAURI) return null;
      const opKey = `prune-checkpoints:${repoPath}`;
      if (inFlightOpsRef.current.has(opKey)) return null;
      inFlightOpsRef.current.add(opKey);
      try {
        const res = await invoke<CheckpointPruneResult>("prune_checkpoints_cmd", {
          repoPath,
          keep,
          dryRun: false,
        });
        showToast(res.message);
        return res;
      } catch (e) {
        showToast(`清理快照失败：${String(e)}`, "err");
        return null;
      } finally {
        inFlightOpsRef.current.delete(opKey);
      }
    },
    [showToast]
  );


  const handleQuickSnapshot = useCallback(async () => {
    const repo =
      liveSessions?.sessions.find((s) => s.project_path && s.project_path !== "unknown")
        ?.project_path ??
      status?.memory_overview.projects.find((p) => !p.is_global && p.path)?.path ??
      "";
    if (!repo) {
      setRuntimeSubTab("checkpoints");
      setView("runtime");
      return;
    }
    await handleCreateCheckpoint(repo, "循环告警自动快照");
  }, [handleCreateCheckpoint, liveSessions?.sessions, status?.memory_overview.projects]);


  return {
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
  };
}
