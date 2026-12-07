import { useCallback, useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWindow } from "@tauri-apps/api/window";
import {
  AlertTriangle,
  Moon,
  RefreshCw,
  Shield,
  Sun,
} from "lucide-react";
import { Sparkline } from "../components/charts/Sparkline";
import { loadDemoData } from "../demoLoader";
import { clickableRowProps } from "../lib/a11y";
import type {
  AttentionEvent,
  LaunchPreset,
  LiveSessionsReport,
  LoopAlert,
  OrphanCleanupResult,
  PendingApprovalRequest,
  SubscriptionQuota,
  TrayPopoverState,
} from "../types";
import {
  canonicalAgentKey,
  fmtMoney,
  normalizeSandboxEnvPolicy,
  normalizeSandboxProfile,
} from "../utils";
import { PopoverApprovalsCard } from "./popover/PopoverApprovalsCard";
import { PopoverRuntimeSections } from "./popover/PopoverRuntimeSections";

interface Props {
  isDemo: boolean;
  isTauri: boolean;
  effectiveTheme: "dark" | "light";
  onToggleTheme: () => void;
}

function fmtCountdownMinutes(mins: number): string {
  const h = Math.floor(Math.max(0, mins) / 60);
  const m = Math.max(0, mins) % 60;
  return h > 0 ? `${h}h${m}m` : `${m}m`;
}

function fmtCountdownSecs(secs: number): string {
  const h = Math.floor(Math.max(0, secs) / 3600);
  const m = Math.floor((Math.max(0, secs) % 3600) / 60);
  if (h >= 24) {
    const d = Math.floor(h / 24);
    const rh = h % 24;
    return `${d}d${rh}h`;
  }
  return h > 0 ? `${h}h${m}m` : `${m}m`;
}

export function MenuBarPopover({
  isDemo,
  isTauri,
  effectiveTheme,
  onToggleTheme,
}: Props) {
  const [state, setState] = useState<TrayPopoverState | null>(null);
  const [quotas, setQuotas] = useState<SubscriptionQuota[]>([]);
  const [liveSessions, setLiveSessions] = useState<LiveSessionsReport | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [cleaningOrphans, setCleaningOrphans] = useState(false);
  const [confirmOrphans, setConfirmOrphans] = useState(false);
  const [resolvingIds, setResolvingIds] = useState<Record<string, boolean>>({});
  const [launchingPreset, setLaunchingPreset] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());

  const mountedRef = useRef(true);
  const loadSeqRef = useRef(0);
  const manualRefreshSeqRef = useRef(0);
  const approvalEventEpochRef = useRef(0);
  const attentionEventEpochRef = useRef(0);
  const loopAlertEventEpochRef = useRef(0);
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const rawPendingCount = state?.pending_approvals?.length ?? 0;
  useEffect(() => {
    if (rawPendingCount === 0) return;
    setNowMs(Date.now());
    const id = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, [rawPendingCount]);

  useEffect(() => {
    if (!isDemo) return;
    let active = true;
    loadDemoData()
      .then((mod) => {
        if (!active) return;
        setState(mod.DEMO_TRAY_POPOVER_STATE);
        setQuotas(mod.DEMO_SUBSCRIPTION_QUOTAS);
        setLiveSessions(mod.DEMO_LIVE_SESSIONS);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [isDemo]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.isComposing || e.keyCode === 229) return;
      if (e.key === "Escape") {
        if (confirmOrphans) {
          setConfirmOrphans(false);
          return;
        }
        if (isTauri) {
          void getCurrentWindow().hide().catch(() => {
            window.blur();
          });
        } else {
          window.blur();
        }
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [confirmOrphans, isTauri]);

  const noticeTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (noticeTimerRef.current) window.clearTimeout(noticeTimerRef.current);
    };
  }, []);

  const flashNotice = useCallback((msg: string) => {
    setNotice(msg);
    if (noticeTimerRef.current) window.clearTimeout(noticeTimerRef.current);
    noticeTimerRef.current = window.setTimeout(() => {
      noticeTimerRef.current = null;
      setNotice((prev) => (prev === msg ? null : prev));
    }, 3200);
  }, []);

  const loadPopover = useCallback(
    async (quiet = true) => {
      if (isDemo) {
        if (!quiet) flashNotice("已刷新状态");
        return;
      }
      if (!isTauri) return;
      const seq = ++loadSeqRef.current;
      const approvalEpochBefore = approvalEventEpochRef.current;
      const attentionEpochBefore = attentionEventEpochRef.current;
      const loopAlertEpochBefore = loopAlertEventEpochRef.current;
      const manualSeq = quiet ? 0 : ++manualRefreshSeqRef.current;
      if (!quiet) setRefreshing(true);
      try {
        const pop = await invoke<TrayPopoverState>("get_tray_popover_state");
        if (!mountedRef.current || loadSeqRef.current !== seq) return;
        setState((prev) => {
          if (!prev) return pop;
          const keepApprovals = approvalEventEpochRef.current !== approvalEpochBefore;
          const keepAttention = attentionEventEpochRef.current !== attentionEpochBefore;
          const keepLoopAlerts = loopAlertEventEpochRef.current !== loopAlertEpochBefore;
          if (!keepApprovals && !keepAttention && !keepLoopAlerts) return pop;
          return {
            ...pop,
            pending_approvals: keepApprovals ? prev.pending_approvals : pop.pending_approvals,
            attention_events: keepAttention ? prev.attention_events : pop.attention_events,
            unacknowledged_attention_count: keepAttention
              ? prev.unacknowledged_attention_count
              : pop.unacknowledged_attention_count,
            loop_alerts: keepLoopAlerts ? prev.loop_alerts : pop.loop_alerts,
          };
        });
        if (pop.quotas) {
          setQuotas(pop.quotas);
        } else {
          const q = await invoke<SubscriptionQuota[]>("get_subscription_quotas").catch(() => []);
          if (!mountedRef.current || loadSeqRef.current !== seq) return;
          setQuotas(q);
        }
        setLiveSessions(pop.live_sessions ?? null);
      } catch (e) {
        if (mountedRef.current && loadSeqRef.current === seq && !quiet) {
          flashNotice(`刷新失败 · ${String(e)}`);
        }
      } finally {
        if (mountedRef.current && !quiet && manualRefreshSeqRef.current === manualSeq) {
          setRefreshing(false);
        }
      }
    },
    [flashNotice, isDemo, isTauri]
  );

  useEffect(() => {
    if (isDemo || !isTauri) return;
    loadPopover(true);
    let unsubs: Array<() => void> = [];
    let cancelled = false;
    Promise.allSettled([
      listen("cage://popover-opened", () => loadPopover(true)),
      listen<AttentionEvent>("cage://attention", (ev) => {
        attentionEventEpochRef.current += 1;
        setState((prev) => {
          if (!prev) return prev;
          const exists = prev.attention_events.some((x) => x.id === ev.payload.id);
          const nextEvents = exists
            ? prev.attention_events
            : [ev.payload, ...prev.attention_events].slice(0, 20);
          return {
            ...prev,
            attention_events: nextEvents,
            unacknowledged_attention_count: nextEvents.filter((x) => !x.acknowledged).length,
          };
        });
      }),
      listen<number>("cage://attention-changed", () => {
        if (document.visibilityState === "visible") loadPopover(true);
      }),
      listen("cage://guard-event", () => {
        if (document.visibilityState === "visible") loadPopover(true);
      }),
      listen<PendingApprovalRequest>("cage://approval-request", (ev) => {
        approvalEventEpochRef.current += 1;
        setState((prev) => {
          if (!prev) return prev;
          const existing = prev.pending_approvals ?? [];
          if (existing.some((x) => x.request_id === ev.payload.request_id)) return prev;
          return {
            ...prev,
            pending_approvals: [ev.payload, ...existing],
          };
        });
      }),
      listen<{ request_id: string }>("cage://approval-resolved", (ev) => {
        approvalEventEpochRef.current += 1;
        setState((prev) => {
          if (!prev) return prev;
          return {
            ...prev,
            pending_approvals: (prev.pending_approvals ?? []).filter(
              (x) => x.request_id !== ev.payload.request_id
            ),
          };
        });
      }),
      listen<LoopAlert>("cage://loop-alert", (ev) => {
        loopAlertEventEpochRef.current += 1;
        setState((prev) => {
          if (!prev) return prev;
          const existing = prev.loop_alerts ?? [];
          const key = `${ev.payload.kind}:${ev.payload.server}:${ev.payload.tool}`;
          const filtered = existing.filter((x) => `${x.kind}:${x.server}:${x.tool}` !== key);
          return {
            ...prev,
            loop_alerts: [ev.payload, ...filtered].slice(0, 5),
          };
        });
      }),
      listen<number>("cage://trace-updated", (ev) => {
        if (ev.payload === 0) {
          loopAlertEventEpochRef.current += 1;
          setState((prev) => (prev ? { ...prev, loop_alerts: [] } : prev));
        } else if (document.visibilityState === "visible") {
          loadPopover(true);
        }
      }),
    ]).then((results) => {
      const fns = results
        .filter((r): r is PromiseFulfilledResult<() => void> => r.status === "fulfilled")
        .map((r) => r.value);
      if (cancelled) {
        fns.forEach((u) => u());
      } else {
        unsubs = fns;
      }
    });
    const timer = window.setInterval(() => {
      if (document.visibilityState === "visible") loadPopover(true);
    }, 8000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
      unsubs.forEach((u) => u());
    };
  }, [isDemo, isTauri, loadPopover]);

  const handleResolveApproval = async (req: PendingApprovalRequest, allow: boolean) => {
    if (resolvingIds[req.request_id]) return;
    setResolvingIds((prev) => ({ ...prev, [req.request_id]: true }));
    if (isDemo) {
      setState((prev) =>
        prev
          ? {
              ...prev,
              pending_approvals: (prev.pending_approvals ?? []).filter(
                (x) => x.request_id !== req.request_id
              ),
            }
          : prev
      );
      setResolvingIds((prev) => {
        const next = { ...prev };
        delete next[req.request_id];
        return next;
      });
      flashNotice(allow ? `已放行 · ${req.agent}` : `已拒绝 · ${req.agent}`);
      return;
    }
    try {
      const resolved = await invoke<boolean>("resolve_approval_request_cmd", {
        requestId: req.request_id,
        allow,
        reason: null,
      });
      approvalEventEpochRef.current += 1;
      setState((prev) =>
        prev
          ? {
              ...prev,
              pending_approvals: (prev.pending_approvals ?? []).filter(
                (x) => x.request_id !== req.request_id
              ),
            }
          : prev
      );
      flashNotice(
        resolved
          ? allow
            ? `已放行 · ${req.agent}`
            : `已拒绝 · ${req.agent}`
          : "该审批请求已过期或已处理"
      );
      await loadPopover(true);
    } catch (e) {
      flashNotice(`审批处理失败 · ${String(e)}`);
    } finally {
      setResolvingIds((prev) => {
        const next = { ...prev };
        delete next[req.request_id];
        return next;
      });
    }
  };

  const handleOpenMainWindow = async (view?: string) => {
    if (isDemo) {
      flashNotice("主窗口已准备就绪");
      return;
    }
    if (!isTauri) return;
    try {
      await invoke("open_main_window", { view: view ?? null });
    } catch (e) {
      flashNotice(`打开主窗口失败 · ${String(e)}`);
    }
  };

  const handleFocusLiveSession = async (agentName: string, projectPath: string) => {
    if (isDemo) {
      flashNotice(`已聚焦 ${agentName}`);
      return;
    }
    try {
      const msg = await invoke<string>("focus_live_session_cmd", {
        agentName,
        projectPath,
      });
      flashNotice(msg);
    } catch (e) {
      flashNotice(`聚焦失败 · ${String(e)}`);
    }
  };

  const handleFocusAttention = async (ev: AttentionEvent) => {
    if (isDemo) {
      setState((prev) => {
        if (!prev) return prev;
        const events = prev.attention_events.map((x) =>
          x.id === ev.id ? { ...x, acknowledged: true } : x
        );
        return {
          ...prev,
          attention_events: events,
          unacknowledged_attention_count: events.filter((x) => !x.acknowledged).length,
        };
      });
      flashNotice(`已聚焦 ${ev.agent} · ${ev.project}`);
      return;
    }
    try {
      const msg = await invoke<string>("focus_attention_target", {
        cwd: ev.cwd ?? null,
        agent: ev.agent,
        eventId: ev.id,
      });
      flashNotice(msg);
      await loadPopover(true);
    } catch (e) {
      flashNotice(`聚焦失败 · ${String(e)}`);
    }
  };

  const handleAckAttention = async (id: string) => {
    if (isDemo) {
      setState((prev) => {
        if (!prev) return prev;
        const events = prev.attention_events.map((x) =>
          x.id === id ? { ...x, acknowledged: true } : x
        );
        return {
          ...prev,
          attention_events: events,
          unacknowledged_attention_count: events.filter((x) => !x.acknowledged).length,
        };
      });
      return;
    }
    try {
      await invoke<boolean>("acknowledge_attention_event", { id });
      attentionEventEpochRef.current += 1;
      await loadPopover(true);
    } catch (e) {
      flashNotice(`确认失败 · ${String(e)}`);
    }
  };

  const handleClearAttention = async () => {
    if (isDemo) {
      setState((prev) =>
        prev
          ? {
              ...prev,
              attention_events: [],
              unacknowledged_attention_count: 0,
            }
          : prev
      );
      flashNotice("已清空提醒");
      return;
    }
    try {
      await invoke<number>("clear_attention_events", { acknowledgedOnly: false });
      attentionEventEpochRef.current += 1;
      await loadPopover(true);
    } catch (e) {
      flashNotice(`清空失败 · ${String(e)}`);
    }
  };

  const handleOpenPort = async (port: number) => {
    if (isDemo) {
      flashNotice(`已打开 :${port}`);
      return;
    }
    try {
      await invoke<string>("open_local_url", { port });
    } catch (e) {
      flashNotice(`打开端口失败 · ${String(e)}`);
    }
  };

  const handleCleanupOrphans = async () => {
    if (cleaningOrphans) return;
    if (isDemo) {
      setState((prev) =>
        prev
          ? {
              ...prev,
              orphans: [],
              orphan_count: 0,
              orphan_memory_kb: 0,
            }
          : prev
      );
      flashNotice("已清理孤儿进程");
      return;
    }
    setCleaningOrphans(true);
    try {
      const res = await invoke<OrphanCleanupResult>("cleanup_orphan_processes", {
        pids: null,
        dryRun: false,
      });
      flashNotice(res.message);
      await loadPopover(true);
    } catch (e) {
      flashNotice(`清理失败 · ${String(e)}`);
    } finally {
      setCleaningOrphans(false);
    }
  };

  const handleLaunchPreset = async (preset: LaunchPreset) => {
    if (launchingPreset) return;
    if (isDemo) {
      flashNotice(`已按「${preset.name}」启动沙箱终端`);
      return;
    }
    if (!isTauri) return;
    const ws =
      liveSessions?.sessions.find((s) => s.project_path && s.project_path !== "unknown")
        ?.project_path ??
      state?.dev_ports.find((p) => p.cwd && p.cwd !== "/")?.cwd ??
      "~";
    const prof = normalizeSandboxProfile(preset.sandbox_profile);
    const envPol = normalizeSandboxEnvPolicy(preset.env_policy);
    const shouldCheckpoint =
      (cfg?.auto_checkpoint_mode ?? "risky") !== "off" && prof !== "review";
    setLaunchingPreset(preset.name);
    try {
      const msg = await invoke<string>("launch_sandbox_terminal", {
        profile: prof,
        workspace: ws,
        agent: preset.agent || "claude",
        envPolicy: envPol,
        allowWrite: prof === "review" ? [] : (preset.allow_write ?? []),
        terminal: preset.terminal_id || cfg?.preferred_terminal || "auto",
        passEnv: preset.pass_env ?? [],
        checkpoint: shouldCheckpoint,
      });
      if (mountedRef.current) flashNotice(msg);
    } catch (e) {
      if (mountedRef.current) flashNotice(`启动预设失败 · ${String(e)}`);
    } finally {
      if (mountedRef.current) setLaunchingPreset(null);
    }
  };

  const cfg = state?.config;
  const block5h = state?.active_block_5h;
  const loopAlerts = state?.loop_alerts ?? [];
  const launchPresets = cfg?.launch_presets ?? [];
  const pendingApprovals = (state?.pending_approvals ?? []).filter(
    (req) => new Date(req.expires_at).getTime() + 5000 > nowMs
  );
  const activeApprovalKeys = new Set(
    pendingApprovals.map(
      (req) => `${canonicalAgentKey(req.agent)}::${req.project.trim().toLowerCase()}`
    )
  );
  const pendingEvents = (state?.attention_events ?? []).filter(
    (e) =>
      !e.acknowledged &&
      !(
        e.event_type === "approval_wait" &&
        activeApprovalKeys.has(`${canonicalAgentKey(e.agent)}::${e.project.trim().toLowerCase()}`)
      )
  );
  const pendingApprovalKeys = new Set([
    ...activeApprovalKeys,
    ...pendingEvents
      .filter((e) => e.event_type === "approval_wait")
      .map((e) => `${canonicalAgentKey(e.agent)}::${e.project.trim().toLowerCase()}`),
  ]);
  const popoverLiveSessions = (liveSessions?.sessions ?? []).filter(
    (s) =>
      !(
        s.state === "waiting_approval" &&
        pendingApprovalKeys.has(
          `${canonicalAgentKey(s.agent_id || s.agent_name)}::${s.project_name.trim().toLowerCase()}`
        )
      )
  );
  const topQuotas = quotas.slice(0, 2);

  if (!state) {
    return (
      <div className="popover-shell">
        <header className="popover-header">
          <div className="popover-brand">
            <div className="brand-icon" style={{ width: 20, height: 20, borderRadius: 5 }}>
              <Shield size={11} strokeWidth={2.4} />
            </div>
            <span className="brand-name" style={{ fontSize: 13 }}>
              Cage
            </span>
          </div>
        </header>
        <div className="skeleton" style={{ height: 74 }} />
        <div className="skeleton" style={{ height: 92 }} />
        <div className="skeleton" style={{ height: 64 }} />
      </div>
    );
  }

  return (
    <div className="popover-shell">
      <header className="popover-header">
        <div className="popover-brand">
          <div className="brand-icon" style={{ width: 20, height: 20, borderRadius: 5 }}>
            <Shield size={11} strokeWidth={2.4} />
          </div>
          <span className="brand-name" style={{ fontSize: 13 }}>
            Cage
          </span>
        </div>

        <div className="popover-actions">
          <button
            type="button"
            className="icon-btn"
            style={{ width: 24, height: 24 }}
            title="切换主题"
            onClick={onToggleTheme}
          >
            {effectiveTheme === "dark" ? <Sun size={12} /> : <Moon size={12} />}
          </button>
          <button
            type="button"
            className="icon-btn"
            style={{ width: 24, height: 24 }}
            title="刷新"
            disabled={refreshing}
            onClick={() => loadPopover(false)}
          >
            <RefreshCw size={12} className={refreshing ? "spin" : ""} />
          </button>
          <button
            type="button"
            className="btn primary sm"
            style={{ height: 24, padding: "0 8px", fontSize: 11 }}
            onClick={() => handleOpenMainWindow()}
          >
            打开主窗口
          </button>
        </div>
      </header>

      {notice && (
        <div className="popover-notice">
          <span className="dot accent" />
          <span className="truncate">{notice}</span>
        </div>
      )}

      {loopAlerts.length > 0 && (
        <section
          className="popover-card"
          style={{
            borderColor: "var(--coral-border)",
            background: "var(--coral-soft)",
            cursor: "pointer",
            padding: "7px 10px",
          }}
          onClick={() => handleOpenMainWindow("guard:trace")}
          {...clickableRowProps(() => handleOpenMainWindow("guard:trace"), "查看死循环告警")}
        >
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
            <span style={{ display: "inline-flex", alignItems: "center", gap: 5, fontSize: 11.5, fontWeight: 600, minWidth: 0 }}>
              <AlertTriangle size={12} style={{ color: "var(--coral)", flexShrink: 0 }} />
              <span className="truncate">
                死循环告警 · {loopAlerts[0].server}/{loopAlerts[0].tool}
              </span>
            </span>
            <span className="tag coral mono" style={{ fontSize: 10, padding: "0 5px", flexShrink: 0 }}>
              {loopAlerts[0].repeat_count} 次
            </span>
          </div>
        </section>
      )}

      <section className="popover-card">
        <div
          className="popover-spend-top"
          style={{ cursor: "pointer" }}
          title="打开账单与额度"
          onClick={() => handleOpenMainWindow("billing")}
          {...clickableRowProps(() => handleOpenMainWindow("billing"), "打开账单与额度")}
        >
          <div style={{ minWidth: 0 }}>
            <div className="muted" style={{ fontSize: 11 }}>
              今日消耗
            </div>
            <div className="mono" style={{ fontSize: 19, fontWeight: 700, lineHeight: 1.2 }}>
              {state ? fmtMoney(state.today_cost_usd, cfg) : "—"}
            </div>
          </div>
          {block5h && (
            <div style={{ display: "flex", alignItems: "center", gap: 8, flexShrink: 0 }}>
              <Sparkline
                values={block5h.sparkline}
                width={54}
                height={20}
                color={
                  (cfg?.block_limit_usd ?? 0) > 0 && block5h.status === "exceeds"
                    ? "var(--coral)"
                    : "var(--accent)"
                }
              />
              <div style={{ textAlign: "right" }}>
                <div className="mono" style={{ fontSize: 12, fontWeight: 600 }}>
                  5h · {fmtMoney(block5h.cost_usd, cfg)}
                </div>
                <div className="muted mono" style={{ fontSize: 10.5 }}>
                  {block5h.active
                    ? `${fmtCountdownMinutes(block5h.reset_in_minutes)} 后重置`
                    : "窗口空闲"}
                </div>
              </div>
            </div>
          )}
        </div>

        {topQuotas.length > 0 && (
          <div className="popover-quotas">
            <div className="popover-section-label">
              <span>订阅额度</span>
            </div>
            <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
              {topQuotas.map((q) => (
                <div
                  key={`${q.provider}-${q.window_label}`}
                  className="popover-quota-row"
                >
                  <span className="truncate" style={{ fontSize: 11, fontWeight: 500 }}>
                    {q.provider} · {q.window_label}
                  </span>
                  <span className="mono muted" style={{ fontSize: 10.5, flexShrink: 0 }}>
                    {Math.round(q.used_pct)}% · {fmtCountdownSecs(q.reset_in_secs)} 重置
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}
      </section>

      <PopoverApprovalsCard
        pendingApprovals={pendingApprovals}
        pendingEvents={pendingEvents}
        nowMs={nowMs}
        resolvingIds={resolvingIds}
        onResolveApproval={handleResolveApproval}
        onFocusLiveSession={handleFocusLiveSession}
        onFocusAttention={handleFocusAttention}
        onAckAttention={handleAckAttention}
        onClearAttention={handleClearAttention}
      />

      <PopoverRuntimeSections
        state={state}
        liveSessions={liveSessions}
        popoverLiveSessions={popoverLiveSessions}
        launchPresets={launchPresets}
        launchingPreset={launchingPreset}
        confirmOrphans={confirmOrphans}
        cleaningOrphans={cleaningOrphans}
        onSetConfirmOrphans={setConfirmOrphans}
        onOpenMainWindow={handleOpenMainWindow}
        onFocusLiveSession={handleFocusLiveSession}
        onOpenPort={handleOpenPort}
        onLaunchPreset={handleLaunchPreset}
        onCleanupOrphans={handleCleanupOrphans}
      />
    </div>
  );
}
