import { ArrowRight, Bell, Check, ShieldCheck, Wrench } from "lucide-react";
import { InlineMeter } from "../components/charts/InlineMeter";
import { RingGauge } from "../components/charts/RingGauge";
import { SmoothAreaChart } from "../components/charts/SmoothAreaChart";
import { Sparkline } from "../components/charts/Sparkline";
import type { AttentionEvent, StatusSnapshot } from "../types";
import { fmtBytes, fmtMoney, sevLabel, sevTone } from "../utils";

interface Props {
  status: StatusSnapshot;
  attentionEvents?: AttentionEvent[];
  onNavigate: (view: "memory" | "runtime" | "billing" | "mcp" | "guard" | "settings") => void;
  onAutoFix: (id: string, target: string) => void;
  onAckAttention?: (id: string) => void;
  onFocusAttention?: (ev: AttentionEvent) => void;
  onClearAttention?: (acknowledgedOnly?: boolean) => void;
}

export function OverviewView({
  status,
  attentionEvents = [],
  onNavigate,
  onAutoFix,
  onAckAttention,
  onFocusAttention,
  onClearAttention,
}: Props) {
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

  const fixableFinding = status.audit.findings.find(
    (f) =>
      f.id === "AUD-PERM-01" ||
      f.id === "AUD-SSH-01" ||
      f.id === "AUD-ENV-01" ||
      f.id === "AUD-KEY-01" ||
      f.id === "AUD-DOCKER-01"
  );

  const pendingAttention = attentionEvents.filter((e) => !e.acknowledged);
  const memRatio = status.system.memory_percent / 100;

  return (
    <>
      {pendingAttention.length > 0 && (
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
              <span>Agent 待处理提醒 · {pendingAttention.length}</span>
            </div>
            {onClearAttention && (
              <button className="btn ghost sm" onClick={() => onClearAttention(false)}>
                清空全部
              </button>
            )}
          </div>
          <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            {pendingAttention.slice(0, 3).map((ev) => (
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
            <button className="btn ghost sm" onClick={() => onNavigate("guard")}>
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
              <div className="muted" style={{ fontSize: 12 }}>
                凭据权限、MCP 与代码库均处于健康状态
              </div>
            </div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column" }}>
              {status.audit.findings.slice(0, 4).map((f, idx) => {
                const canFix =
                  f.id === "AUD-PERM-01" ||
                  f.id === "AUD-SSH-01" ||
                  f.id === "AUD-ENV-01" ||
                  f.id === "AUD-KEY-01" ||
                  f.id === "AUD-DOCKER-01";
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
    </>
  );
}
