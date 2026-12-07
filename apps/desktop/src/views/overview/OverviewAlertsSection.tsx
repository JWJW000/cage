import { useEffect, useMemo, useState } from "react";
import { AlertTriangle, Bell, Check, ShieldAlert } from "lucide-react";
import { ApprovalCountdown } from "../../components/ui/ApprovalCountdown";
import { canonicalAgentKey } from "../../utils";
import type {
  ApprovalBridgeHealth,
  AttentionEvent,
  LiveSessionsReport,
  LoopAlert,
  PendingApprovalRequest,
  StatusSnapshot,
} from "../../types";

interface Props {
  status: StatusSnapshot;
  attentionEvents: AttentionEvent[];
  pendingApprovals: PendingApprovalRequest[];
  approvalBridge: ApprovalBridgeHealth | null;
  loopAlerts: LoopAlert[];
  liveSessions: LiveSessionsReport | null;
  runningDoctor: boolean;
  onRunDoctor?: (fix: boolean) => Promise<void> | void;
  onQuickSnapshot?: () => Promise<void> | void;
  onNavigate: (view: "memory" | "runtime" | "billing" | "mcp" | "guard" | "settings", subTab?: string) => void;
  onAckAttention?: (id: string) => void;
  onFocusAttention?: (ev: AttentionEvent) => void;
  onClearAttention?: (acknowledgedOnly?: boolean) => void;
  onResolveApproval?: (requestId: string, allow: boolean, reason?: string) => Promise<void> | void;
  onFocusApprovalTarget?: (req: PendingApprovalRequest) => void;
}

export function OverviewAlertsSection({
  status,
  attentionEvents,
  pendingApprovals,
  approvalBridge,
  loopAlerts,
  liveSessions,
  runningDoctor,
  onRunDoctor,
  onQuickSnapshot,
  onNavigate,
  onAckAttention,
  onFocusAttention,
  onClearAttention,
  onResolveApproval,
  onFocusApprovalTarget,
}: Props) {
  const [resolvingIds, setResolvingIds] = useState<Record<string, boolean>>({});
  const [expandedApprovalId, setExpandedApprovalId] = useState<string | null>(null);
  const [denyReasons, setDenyReasons] = useState<Record<string, string>>({});
  const [creatingSnapshot, setCreatingSnapshot] = useState(false);

  const handleResolveClick = async (requestId: string, allow: boolean, reason?: string) => {
    if (!onResolveApproval || resolvingIds[requestId]) return;
    setResolvingIds((prev) => ({ ...prev, [requestId]: true }));
    try {
      const trimmed = reason?.trim();
      await onResolveApproval(requestId, allow, trimmed ? trimmed : undefined);
      setDenyReasons((prev) => {
        if (!(requestId in prev)) return prev;
        const next = { ...prev };
        delete next[requestId];
        return next;
      });
      setExpandedApprovalId((prev) => (prev === requestId ? null : prev));
    } finally {
      setResolvingIds((prev) => {
        const next = { ...prev };
        delete next[requestId];
        return next;
      });
    }
  };

  const [nowMs, setNowMs] = useState<number>(() => Date.now());

  useEffect(() => {
    if (pendingApprovals.length === 0) return;
    setNowMs(Date.now());
    const id = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, [pendingApprovals.length]);

  const activePendingApprovals = useMemo(() => {
    return pendingApprovals.filter(
      (req) => new Date(req.expires_at).getTime() + 5000 > nowMs
    );
  }, [pendingApprovals, nowMs]);

  const pendingAttention = attentionEvents.filter((e) => !e.acknowledged);
  const coveredApprovals = new Set(
    (liveSessions?.sessions ?? [])
      .filter((s) => s.state === "waiting_approval")
      .map((s) => `${canonicalAgentKey(s.agent_id || s.agent_name)}::${s.project_name.trim().toLowerCase()}`)
  );
  const standaloneAttention = pendingAttention.filter((ev) => {
    if (ev.event_type !== "approval_wait") return true;
    const proj = ev.project.trim().toLowerCase();
    if (!proj) return true;
    const key = `${canonicalAgentKey(ev.agent)}::${proj}`;
    return !coveredApprovals.has(key);
  });

  return (
    <>
      {loopAlerts.length > 0 && (
        <section
          className="card"
          style={{
            borderColor: "var(--coral-border)",
            background: "var(--coral-soft)",
            display: "flex",
            flexDirection: "column",
            gap: 8,
            padding: "11px 14px",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
            <div style={{ display: "flex", alignItems: "center", gap: 7, fontWeight: 600, fontSize: 12.5 }}>
              <AlertTriangle size={13} style={{ color: "var(--coral)" }} />
              <span>死循环熔断告警 · {loopAlerts.length}</span>
            </div>
            <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
              <button
                type="button"
                className="btn sm"
                onClick={() => onNavigate("guard", "trace")}
              >
                查看追踪
              </button>
              <button
                type="button"
                className="btn ghost sm"
                onClick={() => onNavigate("runtime", "checkpoints")}
              >
                影子快照
              </button>
              {onQuickSnapshot && (
                <button
                  type="button"
                  className="btn primary sm"
                  disabled={creatingSnapshot}
                  onClick={async () => {
                    if (creatingSnapshot) return;
                    setCreatingSnapshot(true);
                    try {
                      await onQuickSnapshot();
                    } finally {
                      setCreatingSnapshot(false);
                    }
                  }}
                >
                  {creatingSnapshot ? "快照中..." : "立即快照"}
                </button>
              )}
            </div>
          </div>
          <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
            {loopAlerts.slice(0, 2).map((al, idx) => (
              <div
                key={`${al.server}-${al.tool}-${idx}`}
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 8,
                  padding: "6px 9px",
                  borderRadius: 8,
                  background: "var(--bg-surface)",
                  border: "1px solid var(--border-subtle)",
                  flexWrap: "wrap",
                }}
              >
                <div style={{ display: "flex", alignItems: "center", gap: 7, minWidth: 0, flex: 1 }}>
                  <span className={`tag ${al.severity === "critical" || al.severity === "high" ? "coral" : "amber"}`}>
                    {al.kind === "ping_pong_cycle" ? "交替死循环" : "重复失败"}
                  </span>
                  <strong className="mono" style={{ fontSize: 12 }}>
                    {al.server} / {al.tool}
                  </strong>
                  <span className="secondary truncate" style={{ fontSize: 11.5 }} title={al.detail}>
                    {al.detail}
                  </span>
                </div>
                <span className="muted mono" style={{ fontSize: 11, flexShrink: 0 }}>
                  连续 {al.repeat_count} 次
                </span>
              </div>
            ))}
          </div>
        </section>
      )}

      {approvalBridge && !approvalBridge.online && status.config.interactive_approval !== false && (
        <section
          className="card"
          style={{
            borderColor: "var(--amber-border)",
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 10,
            padding: "9px 14px",
            flexWrap: "wrap",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 8, minWidth: 0, flex: 1 }}>
            <span className="dot amber" />
            <strong style={{ fontSize: 12.5 }}>实时审批通道离线</strong>
            {approvalBridge.last_error && (
              <span className="muted truncate" style={{ fontSize: 11.5 }} title={approvalBridge.last_error}>
                {approvalBridge.last_error}
              </span>
            )}
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 6, flexShrink: 0 }}>
            {onRunDoctor && (
              <button
                type="button"
                className="btn sm"
                disabled={runningDoctor}
                onClick={() => onRunDoctor(true)}
              >
                一键修复
              </button>
            )}
            <button
              type="button"
              className="btn ghost sm"
              onClick={() => onNavigate("settings", "general")}
            >
              前往设置
            </button>
          </div>
        </section>
      )}

      {activePendingApprovals.length > 0 && (
        <section
          className="card"
          style={{
            borderColor: "var(--amber-border)",
            background: "var(--amber-soft)",
            display: "flex",
            flexDirection: "column",
            gap: 8,
            padding: "11px 14px",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
            <div style={{ display: "flex", alignItems: "center", gap: 7, fontWeight: 600, fontSize: 12.5 }}>
              <ShieldAlert size={13} style={{ color: "var(--amber)" }} />
              <span>实时审批 · {activePendingApprovals.length}</span>
            </div>
          </div>
          <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            {activePendingApprovals.map((req) => {
              const expired = new Date(req.expires_at).getTime() <= nowMs;
              const busy = Boolean(resolvingIds[req.request_id]);
              const isExpanded = expandedApprovalId === req.request_id;
              const reasonDraft = denyReasons[req.request_id] ?? "";
              return (
                <div
                  key={req.request_id}
                  style={{
                    display: "flex",
                    flexDirection: "column",
                    gap: 7,
                    padding: "7px 9px",
                    borderRadius: 8,
                    background: "var(--bg-surface)",
                    border: "1px solid var(--border-subtle)",
                  }}
                >
                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 10,
                      flexWrap: "wrap",
                    }}
                  >
                    <div
                      style={{ display: "flex", alignItems: "center", gap: 8, minWidth: 0, flex: 1, cursor: "pointer" }}
                      title="点击展开完整命令与拒绝说明"
                      onClick={() => setExpandedApprovalId(isExpanded ? null : req.request_id)}
                    >
                      <span className={`tag ${expired ? "muted" : "amber"}`} style={{ flexShrink: 0 }}>
                        {expired ? "已超时" : "实时审批"}
                      </span>
                      <strong className="truncate" style={{ fontSize: 12 }}>
                        {req.agent} · {req.project}
                      </strong>
                      <span className="secondary mono truncate" style={{ fontSize: 11.5 }}>
                        {req.tool_name} · {req.summary}
                      </span>
                    </div>
                    <div style={{ display: "flex", alignItems: "center", gap: 6, flexShrink: 0 }}>
                      <ApprovalCountdown expiresAt={req.expires_at} />
                      <button
                        type="button"
                        className="btn ghost sm"
                        onClick={() => setExpandedApprovalId(isExpanded ? null : req.request_id)}
                      >
                        {isExpanded ? "收起" : "详情"}
                      </button>
                      {onResolveApproval && (
                        <>
                          <button
                            type="button"
                            className="btn success sm"
                            disabled={expired || busy}
                            onClick={() => handleResolveClick(req.request_id, true)}
                          >
                            {busy ? "处理中" : "放行"}
                          </button>
                          <button
                            type="button"
                            className="btn danger sm"
                            disabled={expired || busy}
                            onClick={() => handleResolveClick(req.request_id, false, reasonDraft)}
                          >
                            拒绝
                          </button>
                        </>
                      )}
                      {onFocusApprovalTarget && (
                        <button
                          type="button"
                          className="btn ghost sm"
                          onClick={() => onFocusApprovalTarget(req)}
                        >
                          聚焦
                        </button>
                      )}
                    </div>
                  </div>
                  {isExpanded && (
                    <div
                      style={{
                        display: "flex",
                        flexDirection: "column",
                        gap: 6,
                        paddingTop: 6,
                        borderTop: "1px solid var(--hairline)",
                      }}
                    >
                      <div className="kv-code mono" style={{ fontSize: 11, whiteSpace: "pre-wrap", wordBreak: "break-all" }}>
                        {req.summary}
                      </div>
                      {req.cwd && (
                        <div className="muted mono truncate" style={{ fontSize: 11 }}>
                          {req.cwd}
                        </div>
                      )}
                      {onResolveApproval && !expired && (
                        <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                          <input
                            className="mac-input"
                            style={{ flex: 1, fontSize: 11.5 }}
                            placeholder="填写拒绝原因，回车直接拒绝"
                            value={reasonDraft}
                            onChange={(e) =>
                              setDenyReasons((prev) => ({
                                ...prev,
                                [req.request_id]: e.target.value,
                              }))
                            }
                            onKeyDown={(e) => {
                              if (e.nativeEvent.isComposing || e.keyCode === 229) return;
                              if (e.key === "Enter" && !busy) {
                                e.preventDefault();
                                handleResolveClick(req.request_id, false, reasonDraft);
                              }
                            }}
                          />
                          <button
                            type="button"
                            className="btn danger sm"
                            disabled={busy}
                            onClick={() => handleResolveClick(req.request_id, false, reasonDraft)}
                          >
                            带原因拒绝
                          </button>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </section>
      )}

      {standaloneAttention.length > 0 && (
        <section
          className="card"
          style={{
            borderColor: "var(--amber-border)",
            background: "var(--amber-soft)",
            display: "flex",
            flexDirection: "column",
            gap: 8,
            padding: "11px 14px",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
            <div style={{ display: "flex", alignItems: "center", gap: 7, fontWeight: 600, fontSize: 12.5 }}>
              <Bell size={13} style={{ color: "var(--amber)" }} />
              <span>Agent 待处理提醒 · {standaloneAttention.length}</span>
            </div>
            {onClearAttention && (
              <button className="btn ghost sm" onClick={() => onClearAttention(false)}>
                清空全部
              </button>
            )}
          </div>
          <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            {standaloneAttention.slice(0, 3).map((ev) => (
              <div
                key={ev.id}
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 10,
                  padding: "6px 8px",
                  borderRadius: 8,
                  background: "var(--bg-surface)",
                  border: "1px solid var(--border-subtle)",
                }}
              >
                <div style={{ display: "flex", alignItems: "center", gap: 8, minWidth: 0, flex: 1 }}>
                  <span className={`tag ${ev.event_type === "approval_wait" ? "amber" : "emerald"}`}>
                    {ev.event_type === "approval_wait" ? "审批等待" : "任务完成"}
                  </span>
                  <strong className="truncate" style={{ fontSize: 12 }}>{ev.agent}</strong>
                  <span className="muted mono truncate" style={{ fontSize: 11.5 }}>{ev.project}</span>
                  <span className="secondary truncate" style={{ fontSize: 12 }}>{ev.message}</span>
                </div>
                <div style={{ display: "flex", gap: 6, flexShrink: 0 }}>
                  {onFocusAttention && (
                    <button className="btn sm" onClick={() => onFocusAttention(ev)}>
                      聚焦
                    </button>
                  )}
                  {onAckAttention && (
                    <button className="btn ghost sm" onClick={() => onAckAttention(ev.id)}>
                      <Check size={11} /> 确认
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        </section>
      )}
    </>
  );
}
