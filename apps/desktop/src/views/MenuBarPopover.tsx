import { useCallback, useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import {
  Activity,
  AlertTriangle,
  Bell,
  Check,
  ExternalLink,
  Moon,
  RefreshCw,
  Shield,
  Sun,
  Terminal,
  Trash2,
} from "lucide-react";
import { Sparkline } from "../components/charts/Sparkline";
import { loadDemoData } from "../demoLoader";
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
import { fmtBytes, fmtMoney } from "../utils";
import { ApprovalCountdown } from "../components/ui/ApprovalCountdown";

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
  const [expandedApprovalId, setExpandedApprovalId] = useState<string | null>(null);
  const [launchingPreset, setLaunchingPreset] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());

  const mountedRef = useRef(true);
  const loadSeqRef = useRef(0);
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
    loadDemoData().then((mod) => {
      if (!active) return;
      setState(mod.DEMO_TRAY_POPOVER_STATE);
      setQuotas(mod.DEMO_SUBSCRIPTION_QUOTAS);
      setLiveSessions(mod.DEMO_LIVE_SESSIONS);
    });
    return () => {
      active = false;
    };
  }, [isDemo]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        if (confirmOrphans) {
          setConfirmOrphans(false);
          return;
        }
        window.blur();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [confirmOrphans]);

  const flashNotice = useCallback((msg: string) => {
    setNotice(msg);
    window.setTimeout(() => {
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
      if (!quiet) setRefreshing(true);
      try {
        const pop = await invoke<TrayPopoverState>("get_tray_popover_state");
        if (!mountedRef.current || loadSeqRef.current !== seq) return;
        setState(pop);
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
        if (mountedRef.current && loadSeqRef.current === seq && !quiet) {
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
    Promise.all([
      listen("cage://popover-opened", () => loadPopover(true)),
      listen<AttentionEvent>("cage://attention", (ev) => {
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
    ])
      .then((fns) => {
        if (cancelled) {
          fns.forEach((u) => u());
        } else {
          unsubs = fns;
        }
      })
      .catch(() => {});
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
    setLaunchingPreset(preset.name);
    try {
      const msg = await invoke<string>("launch_sandbox_terminal", {
        profile: preset.sandbox_profile || "strict",
        workspace: ws,
        agent: preset.agent || "claude",
        envPolicy: preset.env_policy || "scrub",
        allowWrite: preset.allow_write ?? [],
        terminal: preset.terminal_id || cfg?.preferred_terminal || "auto",
        passEnv: preset.pass_env ?? [],
      });
      flashNotice(msg);
    } catch (e) {
      flashNotice(`启动预设失败 · ${String(e)}`);
    } finally {
      setLaunchingPreset(null);
    }
  };

  const cfg = state?.config;
  const block5h = state?.active_block_5h;
  const loopAlerts = state?.loop_alerts ?? [];
  const launchPresets = cfg?.launch_presets ?? [];
  const pendingApprovals = (state?.pending_approvals ?? []).filter(
    (req) => new Date(req.expires_at).getTime() + 5000 > nowMs
  );
  const activeApprovalProjects = new Set(
    pendingApprovals.map((req) => req.project.toLowerCase())
  );
  const pendingEvents = (state?.attention_events ?? []).filter(
    (e) =>
      !e.acknowledged &&
      !(
        e.event_type === "approval_wait" &&
        activeApprovalProjects.has(e.project.toLowerCase())
      )
  );
  const pendingApprovalProjects = new Set([
    ...activeApprovalProjects,
    ...pendingEvents
      .filter((e) => e.event_type === "approval_wait")
      .map((e) => e.project.toLowerCase()),
  ]);
  const popoverLiveSessions = (liveSessions?.sessions ?? []).filter(
    (s) =>
      !(
        s.state === "waiting_approval" &&
        pendingApprovalProjects.has(s.project_name.toLowerCase())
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

      {/* Real-Time Loop Alert Strip */}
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

      {/* Spend & 5h Quota Card */}
      <section className="popover-card">
        <div
          className="popover-spend-top"
          style={{ cursor: "pointer" }}
          title="打开账单与额度"
          onClick={() => handleOpenMainWindow("billing")}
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
                color={block5h.status === "exceeds" ? "var(--coral)" : "var(--accent)"}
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

      {/* Attention Alerts & Interactive Approvals */}
      <section className="popover-card">
        <div className="popover-section-head">
          <span className="popover-section-title">
            <Bell
              size={11}
              style={{
                color:
                  pendingApprovals.length > 0 || pendingEvents.length > 0
                    ? "var(--amber)"
                    : "var(--ink-tertiary)",
              }}
            />
            <span>待处理 · {pendingEvents.length + pendingApprovals.length}</span>
          </span>
          {pendingEvents.length > 0 && (
            <button
              type="button"
              className="btn ghost sm"
              style={{ height: 20, padding: "0 6px", fontSize: 10.5 }}
              onClick={handleClearAttention}
            >
              清空
            </button>
          )}
        </div>

        {pendingApprovals.length === 0 && pendingEvents.length === 0 ? (
          <div className="muted" style={{ fontSize: 11.5, padding: "4px 0" }}>
            暂无待审批或完成提醒
          </div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: 6, minWidth: 0 }}>
            {pendingApprovals.slice(0, 3).map((req) => {
              const expired = new Date(req.expires_at).getTime() <= Date.now();
              const busy = Boolean(resolvingIds[req.request_id]);
              return (
                <div key={req.request_id} className="popover-approval-card">
                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 6,
                      minWidth: 0,
                    }}
                  >
                    <div style={{ display: "flex", alignItems: "center", gap: 5, minWidth: 0, flex: 1 }}>
                      <span className={`tag ${expired ? "muted" : "amber"}`} style={{ fontSize: 10, padding: "0 5px", flexShrink: 0 }}>
                        {expired ? "已超时" : "实时审批"}
                      </span>
                      <span className="truncate" style={{ fontSize: 11.5, fontWeight: 600 }}>
                        {req.agent} · {req.project}
                      </span>
                    </div>
                    <ApprovalCountdown expiresAt={req.expires_at} />
                  </div>
                  <div
                    className={`muted mono ${expandedApprovalId === req.request_id ? "" : "truncate"}`}
                    style={{
                      fontSize: 10.5,
                      cursor: "pointer",
                      whiteSpace: expandedApprovalId === req.request_id ? "pre-wrap" : undefined,
                      wordBreak: expandedApprovalId === req.request_id ? "break-all" : undefined,
                    }}
                    title="点击展开或收起完整命令"
                    onClick={() =>
                      setExpandedApprovalId((prev) =>
                        prev === req.request_id ? null : req.request_id
                      )
                    }
                  >
                    {req.tool_name} · {req.summary}
                  </div>
                  <div style={{ display: "flex", alignItems: "center", gap: 5, flexWrap: "wrap" }}>
                    <button
                      type="button"
                      className="btn success sm"
                      style={{ height: 22, padding: "0 8px", fontSize: 10.5 }}
                      disabled={expired || busy}
                      onClick={() => handleResolveApproval(req, true)}
                    >
                      {busy ? "处理中" : "放行"}
                    </button>
                    <button
                      type="button"
                      className="btn danger sm"
                      style={{ height: 22, padding: "0 8px", fontSize: 10.5 }}
                      disabled={expired || busy}
                      onClick={() => handleResolveApproval(req, false)}
                    >
                      拒绝
                    </button>
                    <button
                      type="button"
                      className="btn ghost sm"
                      style={{ height: 22, padding: "0 7px", fontSize: 10.5 }}
                      onClick={() => handleFocusLiveSession(req.agent, req.cwd ?? "")}
                    >
                      聚焦
                    </button>
                  </div>
                </div>
              );
            })}
            {pendingEvents.slice(0, 3).map((ev) => (
              <div key={ev.id} className="popover-row">
                <div style={{ minWidth: 0, flex: 1 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 5 }}>
                    <span
                      className={`tag ${ev.event_type === "approval_wait" ? "amber" : "emerald"}`}
                      style={{ fontSize: 10, padding: "0 5px" }}
                    >
                      {ev.event_type === "approval_wait" ? "审批" : "完成"}
                    </span>
                    <span className="truncate" style={{ fontSize: 11.5, fontWeight: 500 }}>
                      {ev.agent} · {ev.project}
                    </span>
                  </div>
                  <div className="muted truncate" style={{ fontSize: 10.5, marginTop: 2 }}>
                    {ev.message}
                  </div>
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: 4, flexShrink: 0 }}>
                  <button
                    type="button"
                    className="btn sm"
                    style={{ height: 22, padding: "0 6px", fontSize: 10.5 }}
                    onClick={() => handleFocusAttention(ev)}
                  >
                    聚焦
                  </button>
                  <button
                    type="button"
                    className="icon-btn"
                    style={{ width: 22, height: 22 }}
                    title="确认已读"
                    onClick={() => handleAckAttention(ev.id)}
                  >
                    <Check size={11} />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Live Agent Sessions */}
      {liveSessions && popoverLiveSessions.length > 0 && (
        <section className="popover-card">
          <div className="popover-section-head">
            <span
              className="popover-section-title"
              style={{ cursor: "pointer" }}
              onClick={() => handleOpenMainWindow("overview")}
            >
              <Activity size={11} style={{ color: "var(--accent)" }} />
              <span>实时会话 · {liveSessions.total_count}</span>
            </span>
            <span className="muted mono" style={{ fontSize: 10 }}>
              {liveSessions.working_count} 活跃 · {liveSessions.stalled_count} 卡住
            </span>
          </div>
          <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
            {popoverLiveSessions.slice(0, 3).map((s) => {
              const stTone =
                s.state === "waiting_approval"
                  ? "amber"
                  : s.state === "working"
                  ? "emerald"
                  : s.state === "stalled"
                  ? "coral"
                  : "muted";
              const stLabel =
                s.state === "waiting_approval"
                  ? "审批"
                  : s.state === "working"
                  ? "活跃"
                  : s.state === "stalled"
                  ? "卡住"
                  : "空闲";
              return (
                <button
                  key={s.id}
                  type="button"
                  className="popover-row"
                  style={{ width: "100%", border: "none", textAlign: "left", cursor: "pointer", color: "inherit" }}
                  title="点击聚焦终端或编辑器窗口"
                  onClick={() => handleFocusLiveSession(s.agent_name, s.project_path)}
                >
                  <div style={{ minWidth: 0, flex: 1 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 5 }}>
                      <span className={`tag ${stTone}`} style={{ fontSize: 10, padding: "0 5px" }}>
                        {stLabel}
                      </span>
                      <span className="truncate" style={{ fontSize: 11.5, fontWeight: 500 }}>
                        {s.agent_name} · {s.project_name}
                      </span>
                    </div>
                    <div className="muted mono truncate" style={{ fontSize: 10, marginTop: 2 }}>
                      {s.last_tool ? `${s.last_tool} · ` : ""}上下文 {s.context_pct}%
                    </div>
                  </div>
                </button>
              );
            })}
          </div>
        </section>
      )}

      {/* Dev Ports */}
      <section className="popover-card">
        <div className="popover-section-head">
          <span
            className="popover-section-title"
            style={{ cursor: "pointer" }}
            onClick={() => handleOpenMainWindow("runtime")}
          >
            开发端口 · {state?.dev_port_count ?? 0}
          </span>
        </div>
        {!state || state.dev_ports.length === 0 ? (
          <div className="muted" style={{ fontSize: 11.5 }}>
            暂无活跃开发端口
          </div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
            {state.dev_ports.slice(0, 4).map((p) => (
              <button
                key={`${p.port}-${p.pid}`}
                type="button"
                className="popover-port-btn"
                onClick={() => handleOpenPort(p.port)}
              >
                <span style={{ display: "flex", alignItems: "center", gap: 6, minWidth: 0 }}>
                  <span className="dot emerald" />
                  <span className="mono" style={{ fontWeight: 700, color: "var(--accent)" }}>
                    :{p.port}
                  </span>
                  <span className="truncate" style={{ fontSize: 11.5 }}>
                    {p.framework}
                  </span>
                </span>
                <span style={{ display: "flex", alignItems: "center", gap: 5, flexShrink: 0 }}>
                  <span className="muted truncate" style={{ fontSize: 10.5, maxWidth: 88 }}>
                    {p.git_repo ?? p.process_name}
                  </span>
                  <ExternalLink size={11} className="muted" />
                </span>
              </button>
            ))}
          </div>
        )}
      </section>

      {/* Quick-Launch Presets */}
      {launchPresets.length > 0 && (
        <section className="popover-card">
          <div className="popover-section-head">
            <span
              className="popover-section-title"
              style={{ cursor: "pointer" }}
              onClick={() => handleOpenMainWindow("guard")}
            >
              <Terminal size={11} style={{ color: "var(--accent)" }} />
              <span>沙箱快捷启动 · {launchPresets.length}</span>
            </span>
          </div>
          <div style={{ display: "flex", gap: 5, flexWrap: "wrap" }}>
            {launchPresets.slice(0, 4).map((p) => (
              <button
                key={p.name}
                type="button"
                className="btn sm"
                style={{ height: 24, padding: "0 8px", fontSize: 11 }}
                disabled={launchingPreset === p.name}
                title={`${p.agent} · ${p.sandbox_profile}`}
                onClick={() => handleLaunchPreset(p)}
              >
                <Terminal size={10} />
                <span>{launchingPreset === p.name ? "启动中" : p.name}</span>
              </button>
            ))}
          </div>
        </section>
      )}

      {/* Orphans Footer */}
      <section className="popover-card popover-footer-card">
        <div style={{ minWidth: 0 }}>
          <div style={{ fontSize: 11.5, fontWeight: 600 }}>
            孤儿进程 · {state?.orphan_count ?? 0}
          </div>
          <div className="muted mono" style={{ fontSize: 10.5 }}>
            {state && state.orphan_count > 0
              ? `占用 ${fmtBytes(state.orphan_memory_kb * 1024)}`
              : "运行环境干净"}
          </div>
        </div>
        {confirmOrphans ? (
          <div style={{ display: "flex", alignItems: "center", gap: 5, flexShrink: 0 }}>
            <button
              type="button"
              className="btn ghost sm"
              style={{ height: 24, padding: "0 7px", fontSize: 11 }}
              onClick={() => setConfirmOrphans(false)}
            >
              取消
            </button>
            <button
              type="button"
              className="btn danger sm"
              style={{ height: 24, padding: "0 9px", fontSize: 11 }}
              disabled={cleaningOrphans}
              onClick={() => {
                setConfirmOrphans(false);
                handleCleanupOrphans();
              }}
            >
              确认清理
            </button>
          </div>
        ) : (
          <button
            type="button"
            className="btn danger sm"
            style={{ height: 24, padding: "0 9px", fontSize: 11, flexShrink: 0 }}
            disabled={cleaningOrphans || !state || state.orphan_count === 0}
            onClick={() => setConfirmOrphans(true)}
          >
            <Trash2 size={11} />
            <span>{cleaningOrphans ? "清理中" : "清理孤儿"}</span>
          </button>
        )}
      </section>
    </div>
  );
}
