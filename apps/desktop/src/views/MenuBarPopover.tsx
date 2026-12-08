import { useCallback, useEffect, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { Check, ExternalLink, Plus, RefreshCw, Terminal, X, Zap } from "lucide-react";
import { api, isTauriRuntime } from "../api";
import { ApprovalCountdown } from "../components/ui/ApprovalCountdown";
import type { TrayPopoverState } from "../types";

export function MenuBarPopover() {
  const [state, setState] = useState<TrayPopoverState | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  const load = useCallback(async () => {
    setRefreshing(true);
    try {
      const next = await api.getTrayPopoverState();
      setState(next);
    } finally {
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    load();
    if (!isTauriRuntime()) return;
    const unsubs = [
      listen("cage://popover-opened", () => load()),
      listen("cage://approval-request", () => load()),
      listen("cage://approval-resolved", () => load()),
      listen("cage://attention-changed", () => load()),
    ];
    return () => {
      unsubs.forEach((p) => p.then((fn) => fn()).catch(() => {}));
    };
  }, [load]);

  const worktrees = (state?.worktrees.repos ?? []).flatMap((r) =>
    r.worktrees
      .filter((w) => !w.is_main || w.active_sessions.length > 0 || w.dirty_count > 0)
      .map((w) => ({ repoName: r.repo_name, wt: w }))
  );

  const pendingApprovals = state?.pending_approvals ?? [];
  const unackedAttention = (state?.attention_events ?? []).filter((e) => !e.acknowledged);

  return (
    <div className="popover-shell">
      <div className="popover-head">
        <div className="row-inline-actions">
          <span className="wb-brand">Cage</span>
          {state && (
            <span className="muted mono text-xs">
              运行中 · {state.summary.active_sessions}
              {state.summary.collision_count > 0 ? ` · 冲突 · ${state.summary.collision_count}` : ""}
            </span>
          )}
        </div>
        <button
          type="button"
          className="icon-btn"
          onClick={load}
          aria-label="刷新"
        >
          <RefreshCw size={13} className={refreshing ? "spin" : ""} />
        </button>
      </div>

      <div className="popover-scroll">
        {pendingApprovals.length > 0 && (
          <div className="popover-section">
            <div className="group-caption">待审批 · {pendingApprovals.length}</div>
            <div className="inset-group">
              {pendingApprovals.map((req) => (
                <div key={req.request_id} className="popover-approval">
                  <div className="row-inline-actions" style={{ justifyContent: "space-between" }}>
                    <span style={{ fontWeight: 600 }}>{req.agent}</span>
                    <ApprovalCountdown expiresAt={req.expires_at} compact />
                  </div>
                  <div className="muted mono text-xs truncate" title={req.summary}>
                    {req.tool_name} · {req.summary}
                  </div>
                  <div className="row-inline-actions" style={{ justifyContent: "flex-end", marginTop: 6 }}>
                    <button
                      type="button"
                      className="btn sm danger"
                      onClick={async () => {
                        await api.resolveApprovalRequest(req.request_id, false, "托盘拒绝");
                        await load();
                      }}
                    >
                      <X size={11} />
                      拒绝
                    </button>
                    <button
                      type="button"
                      className="btn sm success"
                      onClick={async () => {
                        await api.resolveApprovalRequest(req.request_id, true, null);
                        await load();
                      }}
                    >
                      <Check size={11} />
                      放行
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {unackedAttention.length > 0 && (
          <div className="popover-section">
            <div className="group-caption">待处理 · {unackedAttention.length}</div>
            <div className="inset-group">
              {unackedAttention.slice(0, 3).map((ev) => (
                <div key={ev.id} className="list-row">
                  <div className="col-stack" style={{ minWidth: 0, flex: 1 }}>
                    <span style={{ fontWeight: 500 }}>{ev.agent} · {ev.project}</span>
                    <span className="muted text-xs truncate">{ev.message}</span>
                  </div>
                  <button
                    type="button"
                    className="btn sm"
                    onClick={async () => {
                      await api.focusAttentionTarget(ev.cwd, ev.agent, ev.id);
                      await load();
                    }}
                  >
                    聚焦
                  </button>
                </div>
              ))}
            </div>
          </div>
        )}

        <div className="popover-section">
          <div className="group-caption">并行工作区 · {worktrees.length}</div>
          {worktrees.length === 0 ? (
            <div className="card muted" style={{ textAlign: "center", padding: "18px 12px" }}>
              暂无活跃并行工作区
            </div>
          ) : (
            <div className="inset-group">
              {worktrees.slice(0, 8).map(({ repoName, wt }) => {
                const sess = wt.active_sessions[0];
                const dot =
                  sess?.state === "waiting_approval"
                    ? "amber pulse"
                    : sess?.state === "working"
                    ? "emerald pulse"
                    : wt.colliding_files.length > 0
                    ? "coral"
                    : "muted";
                return (
                  <div key={wt.path} className="list-row">
                    <div className="col-stack" style={{ minWidth: 0, flex: 1 }}>
                      <div className="row-inline-actions">
                        <span className={`dot ${dot}`} />
                        <span className="mono truncate" style={{ fontWeight: 500 }}>
                          {wt.branch}
                        </span>
                        {wt.colliding_files.length > 0 && (
                          <Zap size={11} className="text-coral" />
                        )}
                      </div>
                      <div className="muted mono text-xs truncate">
                        {repoName}
                        {sess ? ` · ${sess.agent_name}` : ""}
                        {wt.active_ports[0] ? ` · :${wt.active_ports[0].port}` : ""}
                      </div>
                    </div>
                    <button
                      type="button"
                      className="icon-btn"
                      title="打开终端"
                      onClick={() => api.openWorktreeTerminal(wt.path)}
                    >
                      <Terminal size={13} />
                    </button>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>

      <div className="popover-foot">
        <button
          type="button"
          className="btn sm primary"
          onClick={() => api.openMainWindow("dispatch")}
        >
          <Plus size={12} />
          新建任务
        </button>
        <button
          type="button"
          className="btn sm"
          onClick={() => api.openMainWindow(null)}
        >
          <ExternalLink size={12} />
          打开工作台
        </button>
      </div>
    </div>
  );
}
