import { useCallback, useRef } from "react";
import { invoke } from "@tauri-apps/api/core";
import { loadDemoData } from "../../demoLoader";
import { containsDemoSecret, IS_DEMO, IS_TAURI, isGlobalMemoryPath } from "../../lib/demoDlp";
import type {
  AttentionEvent,
  CageConfig,
  KillResult,
  LaunchPreset,
  LiveAgentSession,
  LiveSessionsReport,
  OrphanCleanupResult,
  PendingApprovalRequest,
  SandboxEnvPolicy,
  SandboxProfile,
  SandboxProfilePreview,
  SessionHandoffReport,
  TerminalLaunchResult,
} from "../../types";
import type { RuntimeActionsDeps } from "../useRuntimeActions";

export function useProcessApprovalActions(deps: RuntimeActionsDeps) {
  const {
    orphans,
    pendingApprovals,
    selectedProjectPath,
    runSerializedConfigMutation,
    setStatus,
    setOrphans,
    setAttentionEvents,
    setPendingApprovals,
    setLiveSessions,
    refresh,
    showToast,
  } = deps;

  const inFlightOpsRef = useRef<Set<string>>(new Set());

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
      const opKey = `kill-port:${port}`;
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
      const opKey = `docker:${id}:${action}`;
      if (inFlightOpsRef.current.has(opKey)) return;
      inFlightOpsRef.current.add(opKey);
      try {
        const msg = await invoke<string>("docker_action", { id, action });
        showToast(msg);
        await refresh(true);
      } catch (e) {
        showToast(`Docker 操作失败：${String(e)}`, "err");
      } finally {
        inFlightOpsRef.current.delete(opKey);
      }
    },
    [refresh, showToast]
  );

  const handleDockerPrune = useCallback(async () => {
    if (IS_DEMO) {
      showToast("已清理停止的容器");
      return;
    }
    const opKey = "docker-prune";
    if (inFlightOpsRef.current.has(opKey)) return;
    inFlightOpsRef.current.add(opKey);
    try {
      const msg = await invoke<string>("docker_prune");
      showToast(msg);
      await refresh(true);
    } catch (e) {
      showToast(`清理容器失败：${String(e)}`, "err");
    } finally {
      inFlightOpsRef.current.delete(opKey);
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
      const opKey = "cleanup-orphans";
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
      const opKey = `ack-attn:${id}`;
      if (inFlightOpsRef.current.has(opKey)) return;
      inFlightOpsRef.current.add(opKey);
      try {
        await invoke<boolean>("acknowledge_attention_event", { id });
        await refresh(true);
      } catch (e) {
        showToast(`确认提醒失败：${String(e)}`, "err");
      } finally {
        inFlightOpsRef.current.delete(opKey);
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
      const opKey = "clear-attn";
      if (inFlightOpsRef.current.has(opKey)) return;
      inFlightOpsRef.current.add(opKey);
      try {
        await invoke<number>("clear_attention_events", { acknowledgedOnly });
        await refresh(true);
      } catch (e) {
        showToast(`清空提醒失败：${String(e)}`, "err");
      } finally {
        inFlightOpsRef.current.delete(opKey);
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
      const opKey = `focus-attn:${ev.id}`;
      if (inFlightOpsRef.current.has(opKey)) return;
      inFlightOpsRef.current.add(opKey);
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
      } finally {
        inFlightOpsRef.current.delete(opKey);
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
    async (pid: number, expectedStartTime?: number | null) => {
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
        const msg = await invoke<string>("terminate_live_session_cmd", {
          pid,
          force: false,
          expectedStartTime: expectedStartTime ?? null,
        });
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
        deps.approvalEventEpochRef.current += 1;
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
      if (containsDemoSecret(cleanName) || containsDemoSecret(preset.prompt_prefix)) {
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
      const opKey = `upsert-preset:${cleanName.toLowerCase()}`;
      if (inFlightOpsRef.current.has(opKey)) return false;
      inFlightOpsRef.current.add(opKey);
      try {
        await runSerializedConfigMutation(
          () => invoke<CageConfig>("upsert_launch_preset_cmd", { preset }),
          (nextCfg, isLatest) => {
            if (isLatest) {
              setStatus((prev) => (prev ? { ...prev, config: nextCfg } : prev));
            }
          }
        );
        showToast(`已保存预设 · ${cleanName}`);
        return true;
      } catch (e) {
        showToast(`保存预设失败：${String(e)}`, "err");
        return false;
      } finally {
        inFlightOpsRef.current.delete(opKey);
      }
    },
    [runSerializedConfigMutation, showToast]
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
      const opKey = `delete-preset:${name.trim().toLowerCase()}`;
      if (inFlightOpsRef.current.has(opKey)) return;
      inFlightOpsRef.current.add(opKey);
      try {
        await runSerializedConfigMutation(
          () => invoke<CageConfig>("delete_launch_preset_cmd", { name }),
          (nextCfg, isLatest) => {
            if (isLatest) {
              setStatus((prev) => (prev ? { ...prev, config: nextCfg } : prev));
            }
          }
        );
        showToast(`已删除预设 · ${name}`);
      } catch (e) {
        showToast(`删除预设失败：${String(e)}`, "err");
      } finally {
        inFlightOpsRef.current.delete(opKey);
      }
    },
    [runSerializedConfigMutation, showToast]
  );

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
  };
}
