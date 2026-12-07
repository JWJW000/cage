import { useCallback, useMemo, useRef, useState } from "react";
import { ArrowRight, ShieldCheck, Wrench } from "lucide-react";
import { InlineMeter } from "../components/charts/InlineMeter";
import { RingGauge } from "../components/charts/RingGauge";
import { SmoothAreaChart } from "../components/charts/SmoothAreaChart";
import { Sparkline } from "../components/charts/Sparkline";
import { clickableRowProps } from "../lib/a11y";
import { OverviewAlertsSection } from "./overview/OverviewAlertsSection";
import { OverviewDoctorCard } from "./overview/OverviewDoctorCard";
import {
  OverviewHandoffDrawer,
  OverviewLiveSessionsCard,
} from "./overview/OverviewLiveSessionsCard";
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
  isAutoFixableAudit,
  sevLabel,
  sevTone,
} from "../utils";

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
  onQuickSnapshot?: () => Promise<void> | void;
  onNavigate: (view: "memory" | "runtime" | "billing" | "mcp" | "guard" | "settings", subTab?: string) => void;
  onAutoFix: (id: string, target: string) => Promise<void> | void;
  onAckAttention?: (id: string) => void;
  onFocusAttention?: (ev: AttentionEvent) => void;
  onClearAttention?: (acknowledgedOnly?: boolean) => void;
  onResolveApproval?: (requestId: string, allow: boolean, reason?: string) => Promise<void> | void;
  onFocusApprovalTarget?: (req: PendingApprovalRequest) => void;
  onFocusSession?: (s: LiveAgentSession) => void;
  onKillSession?: (pid: number, expectedStartTime?: number | null) => void;
  onOpenProjectMemory?: (projectPath: string) => void;
  onGenerateHandoff?: (sessionRef: string, targetAgent: string) => Promise<SessionHandoffReport | null>;
  onSaveHandoff?: (sessionRef: string, targetAgent: string) => Promise<SessionHandoffReport | null>;
  onResumeSession?: (sessionRef: string, terminal?: string) => Promise<void>;
  onCopy?: (text: string, label: string) => void;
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
  const [activeHandoff, setActiveHandoff] = useState<SessionHandoffReport | null>(null);
  const [handoffTarget, setHandoffTarget] = useState("codex");
  const [loadingHandoff, setLoadingHandoff] = useState(false);
  const [fixingKey, setFixingKey] = useState<string | null>(null);
  const handoffSeqRef = useRef(0);

  const runAutoFix = useCallback(
    async (id: string, target: string) => {
      const key = `${id}:${target}`;
      if (fixingKey === key) return;
      setFixingKey(key);
      try {
        await Promise.resolve(onAutoFix(id, target));
      } finally {
        setFixingKey((prev) => (prev === key ? null : prev));
      }
    },
    [fixingKey, onAutoFix]
  );

  const recent14Days = useMemo(
    () => status.cost_30d.by_day.slice(-14),
    [status.cost_30d.by_day]
  );
  const formatChartMoney = useCallback(
    (u: number) => fmtMoney(u, status.config),
    [status.config]
  );

  const openHandoffDrawer = async (sessionRef: string, preferredTarget = handoffTarget) => {
    if (!onGenerateHandoff) return;
    const seq = ++handoffSeqRef.current;
    setLoadingHandoff(true);
    try {
      const rep = await onGenerateHandoff(sessionRef, preferredTarget);
      if (handoffSeqRef.current !== seq) return;
      if (rep) {
        setActiveHandoff(rep);
        setHandoffTarget(rep.target_agent);
      }
    } finally {
      if (handoffSeqRef.current === seq) setLoadingHandoff(false);
    }
  };

  const score = status.audit.score;
  const healthColor =
    score >= 85 ? "var(--emerald)" : score >= 70 ? "var(--amber)" : "var(--coral)";
  const glowClass =
    score >= 85 ? "glow-emerald" : score >= 70 ? "glow-amber" : "glow-coral";

  const hasMonthlyBudget = status.config.monthly_budget_usd > 0;
  const budgetUsd = hasMonthlyBudget ? status.config.monthly_budget_usd : 0;
  const budgetRatio = hasMonthlyBudget ? status.cost_30d.total.cost_usd / budgetUsd : 0;
  const budgetPct = hasMonthlyBudget ? Math.min(999, Math.round(budgetRatio * 100)) : 0;
  const budgetColor = !hasMonthlyBudget
    ? "var(--emerald)"
    : budgetRatio >= 0.85
    ? "var(--coral)"
    : budgetRatio >= 0.6
    ? "var(--amber)"
    : "var(--emerald)";

  const fixableFinding = status.audit.findings.find((f) => isAutoFixableAudit(f.id));
  const memRatio = status.system.memory_percent / 100;

  return (
    <div className="split-pane">
      <div className="split-main" style={{ gap: 14 }}>
        <OverviewAlertsSection
          status={status}
          attentionEvents={attentionEvents}
          pendingApprovals={pendingApprovals}
          approvalBridge={approvalBridge}
          loopAlerts={loopAlerts}
          liveSessions={liveSessions}
          runningDoctor={runningDoctor}
          onRunDoctor={onRunDoctor}
          onQuickSnapshot={onQuickSnapshot}
          onNavigate={onNavigate}
          onAckAttention={onAckAttention}
          onFocusAttention={onFocusAttention}
          onClearAttention={onClearAttention}
          onResolveApproval={onResolveApproval}
          onFocusApprovalTarget={onFocusApprovalTarget}
        />

        {liveSessions && liveSessions.sessions.length > 0 && (
          <OverviewLiveSessionsCard
            config={status.config}
            liveSessions={liveSessions}
            loadingHandoff={loadingHandoff}
            onOpenHandoff={onGenerateHandoff ? openHandoffDrawer : undefined}
            onResumeSession={onResumeSession}
            onFocusSession={onFocusSession}
            onKillSession={onKillSession}
            onOpenProjectMemory={onOpenProjectMemory}
            onCopy={onCopy}
          />
        )}

        <section className="bento-hero">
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
                      disabled={fixingKey === `${fixableFinding.id}:${fixableFinding.target}`}
                      onClick={() => void runAutoFix(fixableFinding.id, fixableFinding.target)}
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
                ratio={hasMonthlyBudget ? Math.min(1, budgetRatio) : 0}
                size={64}
                strokeWidth={6}
                color={budgetColor}
                centerPrimary={hasMonthlyBudget ? `${budgetPct}%` : "未设"}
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
                    status.config.block_limit_usd > 0 && status.active_block_5h.status === "exceeds"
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

        <section className="bento-two">
          <div className="card" style={{ minWidth: 0 }}>
            <div className="section-head">
              <span className="section-label">近 14 日 AI 消耗趋势</span>
              <button className="btn ghost sm" onClick={() => onNavigate("billing")}>
                会话与模型明细 <ArrowRight size={12} />
              </button>
            </div>
            <SmoothAreaChart
              rows={recent14Days}
              formatMoney={formatChartMoney}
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
                          disabled={fixingKey === `${f.id}:${f.target}`}
                          onClick={() => void runAutoFix(f.id, f.target)}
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

        {(doctorReport || onRunDoctor) && (
          <OverviewDoctorCard
            doctorReport={doctorReport}
            runningDoctor={runningDoctor}
            onRunDoctor={onRunDoctor}
            onNavigate={onNavigate}
          />
        )}

        <div
          className="pulse-bar"
          onClick={() => onNavigate("runtime")}
          {...clickableRowProps(() => onNavigate("runtime"), "查看运行时详情")}
        >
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
        <OverviewHandoffDrawer
          activeHandoff={activeHandoff}
          handoffTarget={handoffTarget}
          loadingHandoff={loadingHandoff}
          onChangeTarget={(next) => {
            setHandoffTarget(next);
            openHandoffDrawer(activeHandoff.session_id, next);
          }}
          onClose={() => {
            handoffSeqRef.current += 1;
            setActiveHandoff(null);
            setLoadingHandoff(false);
          }}
          onCopy={onCopy}
          onSaveHandoff={onSaveHandoff}
          onResumeSession={onResumeSession}
        />
      )}
    </div>
  );
}
