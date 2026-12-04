import { useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Bell,
  Check,
  Copy,
  ExternalLink,
  ShieldAlert,
  ShieldCheck,
  Square,
  Wrench,
} from "lucide-react";
import { InlineMeter } from "../components/charts/InlineMeter";
import { RingGauge } from "../components/charts/RingGauge";
import { SmoothAreaChart } from "../components/charts/SmoothAreaChart";
import { Sparkline } from "../components/charts/Sparkline";
import { InspectorDrawer } from "../components/ui/InspectorDrawer";
import { ApprovalCountdown } from "../components/ui/ApprovalCountdown";
import { MacPopUpButton } from "../components/ui/MacPopUpButton";
import type {
  ApprovalBridgeHealth,
  AttentionEvent,
  DoctorReport,
  LiveAgentSession,
  LiveSessionsReport,
  LoopAlert,
  PendingApprovalRequest,
  SessionHandoffReport,
  StatusSnapshot,
} from "../types";
import {
  fmtBytes,
  fmtMoney,
  fmtTokens,
  isAutoFixableAudit,
  sevLabel,
  sevTone,
} from "../utils";

const HANDOFF_TARGET_OPTIONS = [
  { value: "codex", label: "Codex CLI" },
  { value: "claude", label: "Claude Code" },
  { value: "opencode", label: "OpenCode" },
  { value: "gemini", label: "Gemini CLI" },
  { value: "generic", label: "通用 Markdown" },
];

type NavTarget = {
  view: "memory" | "runtime" | "billing" | "mcp" | "guard" | "settings";
  subTab?: string;
  label: string;
};

function doctorCheckNavTarget(checkId: string): NavTarget | null {
  switch (checkId) {
    case "DOC-CLI":
    case "DOC-CONFIG":
    case "DOC-APPROVAL":
      return { view: "settings", subTab: "general", label: "前往设置" };
    case "DOC-HOOKS":
    case "DOC-SANDBOX":
      return { view: "guard", subTab: "guard", label: "前往护栏" };
    case "DOC-TRACE":
      return { view: "guard", subTab: "trace", label: "查看追踪" };
    case "DOC-GATEWAY":
      return { view: "mcp", subTab: "gateway", label: "按需网关" };
    case "DOC-MCP-PINS":
      return { view: "mcp", subTab: "mcp", label: "MCP 体检" };
    case "DOC-POLICY":
      return { view: "memory", subTab: "sources", label: "仓级策略" };
    default:
      return null;
  }
}

interface Props {
  status: StatusSnapshot;
  attentionEvents?: AttentionEvent[];
  pendingApprovals?: PendingApprovalRequest[];
  approvalBridge?: ApprovalBridgeHealth | null;
  loopAlerts?: LoopAlert[];
  liveSessions?: LiveSessionsReport | null;
  doctorReport?: DoctorReport | null;
  runningDoctor?: boolean;
  onRunDoctor?: (fix: boolean) => Promise<void> | void;
  onQuickSnapshot?: () => void;
  onNavigate: (view: "memory" | "runtime" | "billing" | "mcp" | "guard" | "settings", subTab?: string) => void;
  onAutoFix: (id: string, target: string) => void;
  onAckAttention?: (id: string) => void;
  onFocusAttention?: (ev: AttentionEvent) => void;
  onClearAttention?: (acknowledgedOnly?: boolean) => void;
  onResolveApproval?: (requestId: string, allow: boolean, reason?: string) => Promise<void> | void;
  onFocusApprovalTarget?: (req: PendingApprovalRequest) => void;
  onFocusSession?: (s: LiveAgentSession) => void;
  onKillSession?: (pid: number) => void;
  onOpenProjectMemory?: (projectPath: string) => void;
  onGenerateHandoff?: (sessionRef: string, targetAgent: string) => Promise<SessionHandoffReport | null>;
  onSaveHandoff?: (sessionRef: string, targetAgent: string) => Promise<SessionHandoffReport | null>;
  onResumeSession?: (sessionRef: string, terminal?: string) => Promise<void>;
  onCopy?: (text: string, label: string) => void;
}

function fmtIdle(secs: number): string {
  if (secs < 60) return `${secs}s`;
  const m = Math.floor(secs / 60);
  if (m < 60) return `${m}m`;
  return `${Math.floor(m / 60)}h${m % 60}m`;
}

export function OverviewView({
  status,
  attentionEvents = [],
  pendingApprovals = [],
  approvalBridge = null,
  loopAlerts = [],
  liveSessions = null,
  doctorReport = null,
  runningDoctor = false,
  onRunDoctor,
  onQuickSnapshot,
  onNavigate,
  onAutoFix,
  onAckAttention,
  onFocusAttention,
  onClearAttention,
  onResolveApproval,
  onFocusApprovalTarget,
  onFocusSession,
  onKillSession,
  onOpenProjectMemory,
  onGenerateHandoff,
  onSaveHandoff,
  onResumeSession,
  onCopy,
}: Props) {
  const [confirmKillPid, setConfirmKillPid] = useState<number | null>(null);
  const [sessionsExpanded, setSessionsExpanded] = useState(false);
  const [resolvingIds, setResolvingIds] = useState<Record<string, boolean>>({});
  const [expandedApprovalId, setExpandedApprovalId] = useState<string | null>(null);
  const [denyReasons, setDenyReasons] = useState<Record<string, string>>({});
  const [doctorExpanded, setDoctorExpanded] = useState(false);
  const [activeHandoff, setActiveHandoff] = useState<SessionHandoffReport | null>(null);
  const [handoffTarget, setHandoffTarget] = useState("codex");
  const [loadingHandoff, setLoadingHandoff] = useState(false);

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

  const activePendingApprovals = useMemo(() => {
    const now = Date.now();
    return pendingApprovals.filter(
      (req) => new Date(req.expires_at).getTime() + 5000 > now
    );
  }, [pendingApprovals]);

  const openHandoffDrawer = async (sessionRef: string, preferredTarget = handoffTarget) => {
    if (!onGenerateHandoff) return;
    setLoadingHandoff(true);
    try {
      const rep = await onGenerateHandoff(sessionRef, preferredTarget);
      if (rep) {
        setActiveHandoff(rep);
        setHandoffTarget(rep.target_agent);
      }
    } finally {
      setLoadingHandoff(false);
    }
  };
  const score = status.audit.score;
  const healthColor =
    score >= 85 ? "var(--emerald)" : score >= 70 ? "var(--amber)" : "var(--coral)";
  const glowClass =
    score >= 85 ? "glow-emerald" : score >= 70 ? "glow-amber" : "glow-coral";

  const budgetUsd = Math.max(1, status.config.monthly_budget_usd);
  const budgetRatio = status.cost_30d.total.cost_usd / budgetUsd;
  const budgetPct = Math.min(999, Math.round(budgetRatio * 100));
  const budgetColor =
    budgetRatio >= 0.85
      ? "var(--coral)"
      : budgetRatio >= 0.6
      ? "var(--amber)"
      : "var(--emerald)";

  const fixableFinding = status.audit.findings.find((f) => isAutoFixableAudit(f.id));

  const pendingAttention = attentionEvents.filter((e) => !e.acknowledged);
  const coveredApprovals = new Set(
    (liveSessions?.sessions ?? [])
      .filter((s) => s.state === "waiting_approval")
      .map((s) => `${s.agent_id.toLowerCase()}::${s.project_name.toLowerCase()}`)
  );
  // Deduplicate approval alerts already shown inline on matching Live Sessions
  const standaloneAttention = pendingAttention.filter((ev) => {
    if (ev.event_type !== "approval_wait") return true;
    const proj = ev.project.trim().toLowerCase();
    if (!proj) return true;
    const key = `${ev.agent.toLowerCase()}::${proj}`;
    return ![...coveredApprovals].some(
      (k) => k === key || k.endsWith(`::${proj}`)
    );
  });
  const memRatio = status.system.memory_percent / 100;

  return (
    <div className="split-pane">
      <div className="split-main" style={{ gap: 14 }}>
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
                    onClick={onQuickSnapshot}
                  >
                    立即快照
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
                const expired = new Date(req.expires_at).getTime() <= Date.now();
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
      {/* Live Coding-Agent Session Command Center */}
      {liveSessions && liveSessions.sessions.length > 0 && (
        <section className="card" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
            <div style={{ display: "flex", alignItems: "center", gap: 7, fontWeight: 600, fontSize: 13 }}>
              <Activity size={14} style={{ color: "var(--accent)" }} />
              <span>实时会话指挥台 · {liveSessions.total_count}</span>
            </div>
            <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
              {liveSessions.waiting_count > 0 && (
                <span className="tag amber">审批等待 · {liveSessions.waiting_count}</span>
              )}
              {liveSessions.working_count > 0 && (
                <span className="tag emerald">运行中 · {liveSessions.working_count}</span>
              )}
              {liveSessions.stalled_count > 0 && (
                <span className="tag coral">疑似卡住 · {liveSessions.stalled_count}</span>
              )}
              {liveSessions.sessions.length > 2 && (
                <button
                  className="btn ghost sm"
                  onClick={() => setSessionsExpanded((v) => !v)}
                >
                  {sessionsExpanded ? "收起" : `展开全部 · ${liveSessions.sessions.length}`}
                </button>
              )}
            </div>
          </div>

          <div className="inset-group" style={{ boxShadow: "none" }}>
            {(sessionsExpanded ? liveSessions.sessions : liveSessions.sessions.slice(0, 2)).map((s) => {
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
                  ? "审批等待"
                  : s.state === "working"
                  ? "运行中"
                  : s.state === "stalled"
                  ? "疑似卡住"
                  : "空闲";
              const sessCost = s.session_cost_usd ?? 0;
              const cachePct = s.cache_hit_pct ?? 0;
              const telemetryLine = `${s.model ?? "—"} · ${s.turns} 轮 · 上下文 ${fmtTokens(s.context_tokens)}${cachePct > 0 ? ` · 缓存命中 ${cachePct}%` : ""} · 距上次 ${fmtIdle(s.idle_secs)}`;
              return (
                <div key={s.id} className="list-row" style={{ gap: 10 }}>
                  <div style={{ minWidth: 0, flex: 1 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 7, flexWrap: "wrap" }}>
                      <span className={`tag ${stTone}`}>{stLabel}</span>
                      <strong style={{ fontSize: 12.5 }}>{s.agent_name}</strong>
                      <span className="mono truncate" style={{ fontSize: 12 }}>
                        {s.project_name}
                      </span>
                      {s.git_branch && (
                        <span className="tag muted mono">{s.git_branch}</span>
                      )}
                      {s.last_tool && (
                        <span className="muted mono" style={{ fontSize: 11 }}>
                          {s.last_tool}
                        </span>
                      )}
                      {sessCost >= 0.01 && (
                        <span className="muted mono" style={{ fontSize: 11 }}>
                          {fmtMoney(sessCost, status.config)}
                        </span>
                      )}
                    </div>
                    <div className="muted mono truncate" style={{ fontSize: 11, marginTop: 3 }}>
                      {s.attention_message ? `${s.attention_message} · ${telemetryLine}` : telemetryLine}
                    </div>
                  </div>
                  <div style={{ display: "flex", alignItems: "center", gap: 6, flexShrink: 0, flexWrap: "wrap" }}>
                    {onGenerateHandoff && (
                      <button
                        type="button"
                        className="btn ghost sm"
                        disabled={loadingHandoff}
                        title="生成跨 Agent 会话交接摘要"
                        onClick={() => openHandoffDrawer(s.id)}
                      >
                        交接
                      </button>
                    )}
                    {onResumeSession && (
                      <button
                        type="button"
                        className="btn ghost sm"
                        title="在新终端继续此会话"
                        onClick={() => onResumeSession(s.id)}
                      >
                        继续
                      </button>
                    )}
                    {onFocusSession && (
                      <button
                        className="btn ghost sm"
                        title="聚焦终端或编辑器窗口"
                        onClick={() => onFocusSession(s)}
                      >
                        <ExternalLink size={11} /> 聚焦
                      </button>
                    )}
                    {onOpenProjectMemory && s.project_path && s.project_path !== "unknown" && (
                      <button
                        className="btn ghost sm"
                        title="查看该项目记忆与图谱"
                        onClick={() => onOpenProjectMemory(s.project_path)}
                      >
                        记忆
                      </button>
                    )}
                    {s.context_pct >= 80 && onCopy && (
                      <button
                        className="btn ghost sm"
                        title="复制压缩上下文指令"
                        onClick={() => onCopy("/compact", "/compact")}
                      >
                        <Copy size={11} /> /compact
                      </button>
                    )}
                    {s.pid && onKillSession && (
                      confirmKillPid === s.pid ? (
                        <>
                          <button
                            className="btn ghost sm"
                            onClick={() => setConfirmKillPid(null)}
                          >
                            取消
                          </button>
                          <button
                            className="btn danger sm"
                            onClick={() => {
                              onKillSession(s.pid!);
                              setConfirmKillPid(null);
                            }}
                          >
                            确认终止
                          </button>
                        </>
                      ) : (
                        <button
                          className="btn ghost sm"
                          title={`终止进程 PID ${s.pid}`}
                          onClick={() => setConfirmKillPid(s.pid)}
                        >
                          <Square size={10} /> 终止
                        </button>
                      )
                    )}
                    <div style={{ width: 82, flexShrink: 0, display: "flex", flexDirection: "column", gap: 3 }}>
                      <div style={{ display: "flex", justifyContent: "space-between", fontSize: 10.5 }}>
                        <span className="muted">上下文</span>
                        <span className="mono" style={{ fontWeight: 600 }}>
                          {s.context_pct}%
                        </span>
                      </div>
                      <InlineMeter ratio={s.context_pct / 100} width={82} />
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        </section>
      )}

      {/* Asymmetric Bento Hero HUD */}
      <section className="bento-hero">
        {/* Hero A: System Health & Guardrail Core */}
        <div className={`card card-hero ${glowClass}`}>
          <div style={{ display: "flex", alignItems: "center", gap: 20 }}>
            <RingGauge
              ratio={score / 100}
              size={108}
              strokeWidth={8}
              color={healthColor}
              centerPrimary={`${score} 分`}
              centerSecondary={`${status.audit.grade} 级健康`}
            />
            <div style={{ flex: 1, minWidth: 0, display: "flex", flexDirection: "column", gap: 7 }}>
              <div
                style={{
                  fontFamily: "var(--font-display)",
                  fontSize: 16,
                  fontWeight: 600,
                  letterSpacing: "-0.01em",
                }}
              >
                {score >= 85
                  ? "本地开发运行时状态良好"
                  : score >= 70
                  ? "发现少量待处理的配置风险"
                  : "存在高危安全隐患，建议立即处理"}
              </div>

              <div style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 12.5 }}>
                <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                  <span
                    className={`dot ${status.guard_installed ? "emerald pulse" : "amber"}`}
                  />
                  <span className="secondary">
                    {status.guard_installed
                      ? `主动护栏已开启 · 拦截 ${status.guard_events.length} 次`
                      : "主动护栏未开启"}
                  </span>
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                  <span
                    className={`dot ${status.audit.findings.length === 0 ? "emerald" : "amber"}`}
                  />
                  <span className="secondary">
                    {status.audit.findings.length === 0
                      ? "凭据权限与 MCP 审计全部通过"
                      : `${status.audit.findings.length} 项安全审计发现待确认`}
                  </span>
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                  <span
                    className={`dot ${
                      status.memory_overview.total_hallucinations + status.memory_overview.total_conflicts > 0
                        ? "coral"
                        : "emerald"
                    }`}
                  />
                  <span className="secondary">
                    {status.detected_agents.length} 个 Agent · {status.memory_overview.total_projects} 个项目记忆
                    {status.memory_overview.total_hallucinations + status.memory_overview.total_conflicts > 0
                      ? ` · ${status.memory_overview.total_hallucinations + status.memory_overview.total_conflicts} 处漂移`
                      : " · 无漂移"}
                  </span>
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                  <span className="dot accent" />
                  <span className="secondary">
                    CPU {status.system.cpu_percent.toFixed(0)}% · 内存{" "}
                    {status.system.memory_percent.toFixed(0)}% · 可清理缓存{" "}
                    {fmtBytes(status.cleaner.safe_reclaimable_bytes)}
                  </span>
                </div>
              </div>

              <div style={{ display: "flex", gap: 8, marginTop: 4, flexWrap: "wrap" }}>
                {fixableFinding ? (
                  <button
                    className="btn primary"
                    onClick={() => onAutoFix(fixableFinding.id, fixableFinding.target)}
                  >
                    <Wrench size={12} /> 一键修复首要隐患
                  </button>
                ) : !status.guard_installed ? (
                  <button className="btn primary" onClick={() => onNavigate("guard")}>
                    <ShieldCheck size={13} /> 开启主动护栏
                  </button>
                ) : (
                  <button className="btn" onClick={() => onNavigate("guard")}>
                    查看护栏与空间清理
                  </button>
                )}
                <button className="btn ghost" onClick={() => onNavigate("memory")}>
                  查看项目记忆图谱
                </button>
              </div>
            </div>
          </div>
        </div>

        {/* Hero B: AI Spend, Budget Ring & 5h Rolling Burn */}
        <div
          className="card card-hero"
          style={{ display: "flex", flexDirection: "column", justifyContent: "space-between", gap: 12 }}
        >
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12 }}>
            <div>
              <div className="muted" style={{ fontSize: 12 }}>
                近 30 天 AI 累计消耗
              </div>
              <div
                className="mono"
                style={{
                  fontFamily: "var(--font-display)",
                  fontSize: 28,
                  fontWeight: 700,
                  letterSpacing: "-0.025em",
                  marginTop: 2,
                }}
              >
                {fmtMoney(status.cost_30d.total.cost_usd, status.config)}
              </div>
              <div className="secondary mono" style={{ fontSize: 12, marginTop: 3 }}>
                今日 {fmtMoney(status.today_cost_usd, status.config)} ·{" "}
                <span style={{ color: "var(--emerald)" }}>
                  缓存省 {fmtMoney(status.cost_30d.total.cache_savings_usd, status.config)}
                </span>
              </div>
            </div>

            <RingGauge
              ratio={Math.min(1, budgetRatio)}
              size={64}
              strokeWidth={6}
              color={budgetColor}
              centerPrimary={`${budgetPct}%`}
            />
          </div>

          <div
            style={{
              paddingTop: 10,
              borderTop: "1px solid var(--hairline)",
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 8,
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 9, minWidth: 0, flex: 1 }}>
              <Sparkline
                values={status.active_block_5h.sparkline}
                width={58}
                height={22}
                color={
                  status.active_block_5h.status === "exceeds"
                    ? "var(--coral)"
                    : "var(--accent)"
                }
              />
              <div style={{ fontSize: 11.5, minWidth: 0 }}>
                <div className="secondary truncate">
                  5h 窗口{" "}
                  <span className="mono" style={{ color: "var(--ink-primary)", fontWeight: 600 }}>
                    {fmtMoney(status.active_block_5h.cost_usd, status.config)}
                  </span>
                </div>
                <div className="muted mono truncate">
                  {status.active_block_5h.active
                    ? `${fmtMoney(status.active_block_5h.usd_per_hour, status.config)}/时 · ${Math.floor(status.active_block_5h.reset_in_minutes / 60)}h${status.active_block_5h.reset_in_minutes % 60}m 重置`
                    : "当前无活跃 5h 窗口"}
                </div>
              </div>
            </div>
            <button
              className="btn ghost sm"
              style={{ flexShrink: 0, whiteSpace: "nowrap" }}
              onClick={() => onNavigate("billing")}
            >
              账单 <ArrowRight size={12} />
            </button>
          </div>
        </div>
      </section>

      {/* Middle Row: Smooth Area Trend + Actionable Findings */}
      <section className="bento-two">
        <div className="card" style={{ minWidth: 0 }}>
          <div className="section-head">
            <span className="section-label">近 14 日 AI 消耗趋势</span>
            <button className="btn ghost sm" onClick={() => onNavigate("billing")}>
              会话与模型明细 <ArrowRight size={12} />
            </button>
          </div>
          <SmoothAreaChart
            rows={status.cost_30d.by_day.slice(-14)}
            formatMoney={(u) => fmtMoney(u, status.config)}
            height={156}
          />
        </div>

        <div className="card" style={{ display: "flex", flexDirection: "column", minWidth: 0 }}>
          <div className="section-head">
            <span className="section-label">待处理安全审计</span>
            <button className="btn ghost sm" onClick={() => onNavigate("guard", "audit")}>
              全部 {status.audit.findings.length} 项 <ArrowRight size={12} />
            </button>
          </div>

          {status.audit.findings.length === 0 ? (
            <div
              style={{
                flex: 1,
                display: "flex",
                flexDirection: "column",
                alignItems: "center",
                justifyContent: "center",
                gap: 6,
                padding: 20,
              }}
            >
              <span className="dot emerald pulse" />
              <div style={{ fontWeight: 500 }}>各项检查全部通过</div>
            </div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column" }}>
              {status.audit.findings.slice(0, 4).map((f, idx) => {
                const canFix = isAutoFixableAudit(f.id);
                return (
                  <div
                    key={`${f.id}-${idx}`}
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 10,
                      padding: "10px 2px",
                      borderTop: idx > 0 ? "1px solid var(--hairline)" : "none",
                    }}
                  >
                    <div style={{ minWidth: 0, flex: 1 }}>
                      <div style={{ display: "flex", alignItems: "center", gap: 7 }}>
                        <span className={`tag ${sevTone(f.severity)}`}>{sevLabel(f.severity)}</span>
                        <span className="truncate" style={{ fontWeight: 500 }}>
                          {f.title}
                        </span>
                      </div>
                      <div className="muted mono truncate" style={{ fontSize: 11, marginTop: 3 }}>
                        {f.target}
                      </div>
                    </div>
                    {canFix && (
                      <button
                        className="btn success sm"
                        style={{ flexShrink: 0 }}
                        onClick={() => onAutoFix(f.id, f.target)}
                      >
                        修复
                      </button>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </section>

      {/* Unified Setup Doctor & Quick Workspace Actions */}
      {(doctorReport || onRunDoctor) && (
        <section className="card" style={{ display: "flex", flexDirection: "column", gap: 8, padding: "11px 14px" }}>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
              <ShieldCheck size={14} style={{ color: "var(--emerald)" }} />
              <span style={{ fontWeight: 600, fontSize: 13 }}>环境体检</span>
              {doctorReport && (
                <>
                  <span
                    className={`tag ${
                      doctorReport.fail_count > 0
                        ? "coral"
                        : doctorReport.warn_count > 0
                        ? "amber"
                        : "emerald"
                    }`}
                  >
                    {doctorReport.score} 分 · {doctorReport.healthy_count}/{doctorReport.checks.length} 正常
                  </span>
                  {doctorReport.warn_count > 0 && (
                    <span className="muted mono" style={{ fontSize: 11 }}>
                      {doctorReport.warn_count} 项提示
                    </span>
                  )}
                </>
              )}
            </div>
            <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
              <button
                type="button"
                className="btn ghost sm"
                onClick={() => onNavigate("runtime", "checkpoints")}
              >
                影子快照
              </button>
              <button
                type="button"
                className="btn ghost sm"
                onClick={() => onNavigate("guard", "trace")}
              >
                工具追踪
              </button>
              {doctorReport && doctorReport.checks.some((c) => c.fixable) && onRunDoctor && (
                <button
                  type="button"
                  className="btn primary sm"
                  disabled={runningDoctor}
                  onClick={() => onRunDoctor(true)}
                >
                  <Wrench size={11} /> {runningDoctor ? "修复中" : "一键修复"}
                </button>
              )}
              {onRunDoctor && (
                <button
                  type="button"
                  className="btn sm"
                  disabled={runningDoctor}
                  onClick={() => onRunDoctor(false)}
                >
                  {runningDoctor ? "体检中" : "重新体检"}
                </button>
              )}
              {doctorReport && doctorReport.checks.length > 0 && (
                <button
                  type="button"
                  className="btn ghost sm"
                  onClick={() => setDoctorExpanded((v) => !v)}
                >
                  {doctorExpanded ? "收起" : "明细"}
                </button>
              )}
            </div>
          </div>
          {doctorReport && (doctorExpanded || doctorReport.warn_count > 0 || doctorReport.fail_count > 0) && (
            <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
              {(doctorExpanded
                ? doctorReport.checks
                : doctorReport.checks.filter((c) => c.status !== "ok").slice(0, 3)
              ).map((chk) => {
                const target = doctorCheckNavTarget(chk.id);
                return (
                  <div
                    key={chk.id}
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 8,
                      padding: "5px 8px",
                      borderRadius: 7,
                      background: "var(--bg-well)",
                      fontSize: 11.5,
                    }}
                  >
                    <div style={{ display: "flex", alignItems: "center", gap: 7, minWidth: 0, flex: 1 }}>
                      <span
                        className={`dot ${
                          chk.status === "ok"
                            ? "emerald"
                            : chk.status === "warn"
                            ? "amber"
                            : "coral"
                        }`}
                      />
                      <strong style={{ flexShrink: 0 }}>{chk.title}</strong>
                      <span className="muted truncate" title={chk.detail}>{chk.detail}</span>
                    </div>
                    <div style={{ display: "flex", alignItems: "center", gap: 5, flexShrink: 0 }}>
                      {chk.fix_applied && <span className="tag emerald">已修复</span>}
                      {target && (
                        <button
                          type="button"
                          className="btn ghost sm"
                          style={{ height: 22, padding: "0 7px", fontSize: 11 }}
                          onClick={() => onNavigate(target.view, target.subTab)}
                        >
                          {target.label}
                        </button>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </section>
      )}

      {/* Bottom Live Runtime Pulse Bar */}
      <div className="pulse-bar" onClick={() => onNavigate("runtime")}>
        <div
          style={{
            display: "flex",
            alignItems: "center",
            gap: 14,
            flexWrap: "wrap",
            fontSize: 12,
            minWidth: 0,
          }}
        >
          <span style={{ fontWeight: 600, whiteSpace: "nowrap" }}>运行时脉冲</span>
          <span className="secondary" style={{ display: "inline-flex", alignItems: "center", gap: 5, whiteSpace: "nowrap" }}>
            <span className="dot emerald" />
            端口 <strong className="mono">{status.dev_port_count}</strong> · {fmtBytes(status.total_dev_memory_bytes)}
          </span>
          <span className="secondary" style={{ display: "inline-flex", alignItems: "center", gap: 5, whiteSpace: "nowrap" }}>
            内存 <InlineMeter ratio={memRatio} width={40} />{" "}
            <span className="mono">{status.system.memory_percent.toFixed(0)}%</span>
          </span>
          <span className="secondary" style={{ whiteSpace: "nowrap" }}>
            Docker{" "}
            {status.audit.docker.available
              ? `${status.audit.docker.running_containers} 运行 / ${status.audit.docker.stopped_containers} 停`
              : "未运行"}
          </span>
          <span className="secondary" style={{ whiteSpace: "nowrap" }}>
            MCP <strong className="mono">{status.mcp_overview.enabled_count}</strong> ·{" "}
            <span className="mono">
              {(status.mcp_overview.effective_tokens / 1000).toFixed(1)}K
            </span>{" "}
            tok
          </span>
        </div>
        <ArrowRight size={14} className="muted" style={{ flexShrink: 0 }} />
      </div>
      </div>

      {activeHandoff && (
        <InspectorDrawer
          title={`会话交接 · ${activeHandoff.project_name}`}
          onClose={() => setActiveHandoff(null)}
        >
          <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
            <span className="tag emerald">已脱敏 · {activeHandoff.char_count} 字符</span>
            <span className="tag indigo">{activeHandoff.source_agent}</span>
            {activeHandoff.branch && (
              <span className="tag muted mono">{activeHandoff.branch}</span>
            )}
          </div>

          <div className="kv-block">
            <span className="kv-label">目标 Agent</span>
            <MacPopUpButton
              value={handoffTarget}
              options={HANDOFF_TARGET_OPTIONS}
              onChange={(next) => {
                setHandoffTarget(next);
                openHandoffDrawer(activeHandoff.session_id, next);
              }}
            />
          </div>

          <div className="kv-block">
            <span className="kv-label">交接提示词预览</span>
            <pre
              className="kv-code"
              style={{ maxHeight: 320, overflow: "auto", margin: 0, whiteSpace: "pre-wrap" }}
            >
              {activeHandoff.prompt_markdown}
            </pre>
          </div>

          <div style={{ display: "flex", gap: 6, flexWrap: "wrap", paddingTop: 4 }}>
            {onCopy && (
              <button
                type="button"
                className="btn primary sm"
                onClick={() => onCopy(activeHandoff.prompt_markdown, "交接摘要")}
              >
                <Copy size={12} /> 复制提示词
              </button>
            )}
            {onSaveHandoff && (
              <button
                type="button"
                className="btn sm"
                onClick={() => onSaveHandoff(activeHandoff.session_id, handoffTarget)}
              >
                保存交接文件
              </button>
            )}
            {onResumeSession && (
              <button
                type="button"
                className="btn sm"
                onClick={() => onResumeSession(activeHandoff.session_id)}
              >
                在新终端继续
              </button>
            )}
          </div>
        </InspectorDrawer>
      )}
    </div>
  );
}
