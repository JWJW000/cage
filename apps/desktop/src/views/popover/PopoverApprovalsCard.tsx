import { useState } from "react";
import { Bell, Check } from "lucide-react";
import { ApprovalCountdown } from "../../components/ui/ApprovalCountdown";
import { clickableRowProps } from "../../lib/a11y";
import type { AttentionEvent, PendingApprovalRequest } from "../../types";

interface Props {
  pendingApprovals: PendingApprovalRequest[];
  pendingEvents: AttentionEvent[];
  nowMs: number;
  resolvingIds: Record<string, boolean>;
  onResolveApproval: (req: PendingApprovalRequest, allow: boolean) => void;
  onFocusLiveSession: (agentName: string, projectPath: string) => void;
  onFocusAttention: (ev: AttentionEvent) => void;
  onAckAttention: (id: string) => void;
  onClearAttention: () => void;
}

export function PopoverApprovalsCard({
  pendingApprovals,
  pendingEvents,
  nowMs,
  resolvingIds,
  onResolveApproval,
  onFocusLiveSession,
  onFocusAttention,
  onAckAttention,
  onClearAttention,
}: Props) {
  const [expandedApprovalId, setExpandedApprovalId] = useState<string | null>(null);

  return (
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
            onClick={onClearAttention}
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
            const expired = new Date(req.expires_at).getTime() <= nowMs;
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
                    <span
                      className={`tag ${expired ? "muted" : "amber"}`}
                      style={{ fontSize: 10, padding: "0 5px", flexShrink: 0 }}
                    >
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
                  aria-expanded={expandedApprovalId === req.request_id}
                  onClick={() =>
                    setExpandedApprovalId((prev) =>
                      prev === req.request_id ? null : req.request_id
                    )
                  }
                  {...clickableRowProps(() =>
                    setExpandedApprovalId((prev) =>
                      prev === req.request_id ? null : req.request_id
                    )
                  )}
                >
                  {req.tool_name} · {req.summary}
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: 5, flexWrap: "wrap" }}>
                  <button
                    type="button"
                    className="btn success sm"
                    style={{ height: 22, padding: "0 8px", fontSize: 10.5 }}
                    disabled={expired || busy}
                    onClick={() => onResolveApproval(req, true)}
                  >
                    {busy ? "处理中" : "放行"}
                  </button>
                  <button
                    type="button"
                    className="btn danger sm"
                    style={{ height: 22, padding: "0 8px", fontSize: 10.5 }}
                    disabled={expired || busy}
                    onClick={() => onResolveApproval(req, false)}
                  >
                    拒绝
                  </button>
                  <button
                    type="button"
                    className="btn ghost sm"
                    style={{ height: 22, padding: "0 7px", fontSize: 10.5 }}
                    onClick={() => onFocusLiveSession(req.agent, req.cwd ?? "")}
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
                  onClick={() => onFocusAttention(ev)}
                >
                  聚焦
                </button>
                <button
                  type="button"
                  className="icon-btn"
                  style={{ width: 22, height: 22 }}
                  title="确认已读"
                  onClick={() => onAckAttention(ev.id)}
                >
                  <Check size={11} />
                </button>
              </div>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
