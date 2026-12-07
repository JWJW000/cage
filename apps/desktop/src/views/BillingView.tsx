import { useCallback, useMemo, useState } from "react";
import { ChevronRight, Copy, Download, Flame } from "lucide-react";
import { RingGauge } from "../components/charts/RingGauge";
import { SegmentedBar } from "../components/charts/SegmentedBar";
import { SmoothAreaChart } from "../components/charts/SmoothAreaChart";
import { Sparkline } from "../components/charts/Sparkline";
import { InspectorDrawer } from "../components/ui/InspectorDrawer";
import { SegmentedControl } from "../components/ui/SegmentedControl";
import { clickableRowProps } from "../lib/a11y";
import { downloadTextFile } from "../lib/demoDlp";
import type {
  CacheWasteReport,
  CageConfig,
  CostReport,
  SessionCostRow,
  StatusSnapshot,
  SubscriptionQuota,
} from "../types";
import { fmtMoney, fmtTokens, sessionDiagnosisLabel } from "../utils";

interface Props {
  status: StatusSnapshot;
  costWindow: string;
  activeCost: CostReport;
  loadingAllCost?: boolean;
  quotas: SubscriptionQuota[];
  cacheWaste?: CacheWasteReport | null;
  onWindowChange: (win: string) => void;
  onUpdateConfig: (next: CageConfig) => void;
  onExportCost?: (format: "csv" | "json") => void;
  onExportWeeklyReport?: (format: "markdown" | "html") => void;
  onOpenProjectMemory?: (projectPath: string) => void;
  onReplaySession?: (sessionId: string) => void;
  onCopy: (text: string, label: string) => void;
}

function canonicalReplayRefForCostSession(source: string, sessionId: string): string | null {
  const id = sessionId.trim();
  if (!id) return null;
  if (/^(claude|codex|opencode):/i.test(id)) return id;
  const src = source.trim().toLowerCase();
  if (src.includes("claude")) return `claude:${id}`;
  if (src.includes("codex")) return `codex:${id}`;
  if (src.includes("opencode")) return `opencode:${id}`;
  return null;
}

function burnRateLabel(status: string): string {
  switch (status) {
    case "on_track":
      return "正常";
    case "elevated":
    case "warning":
      return "偏快";
    case "exceeds":
    case "critical":
      return "超速";
    case "idle":
      return "空闲";
    default:
      return status;
  }
}

function fmtQuotaCountdown(secs: number): string {
  const s = Math.max(0, Math.floor(secs));
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d}d ${h}h 后重置`;
  if (h > 0) return `${h}h ${m}m 后重置`;
  return `${m}m 后重置`;
}

export function BillingView({
  status,
  costWindow,
  activeCost,
  loadingAllCost = false,
  quotas,
  cacheWaste = null,
  onWindowChange,
  onUpdateConfig,
  onExportCost,
  onExportWeeklyReport,
  onOpenProjectMemory,
  onReplaySession,
  onCopy,
}: Props) {
  const [groupTab, setGroupTab] = useState<"agent" | "project" | "model">("agent");
  const [selectedSessionId, setSelectedSessionId] = useState<string | null>(null);
  const [sessionAgentFilter, setSessionAgentFilter] = useState<string>("all");
  const bySource = activeCost.by_source ?? [];

  const sessionSources = useMemo(() => {
    const set = new Set<string>();
    bySource.forEach((s) => {
      if (s.source) set.add(s.source);
    });
    activeCost.top_sessions.forEach((s) => {
      if (s.source) set.add(s.source);
    });
    return Array.from(set).sort();
  }, [activeCost.top_sessions, bySource]);

  const effectiveAgentFilter =
    sessionAgentFilter === "all" || sessionSources.includes(sessionAgentFilter)
      ? sessionAgentFilter
      : "all";

  const filteredSessions = useMemo(() => {
    return effectiveAgentFilter === "all"
      ? activeCost.top_sessions
      : activeCost.top_sessions.filter((s) => s.source === effectiveAgentFilter);
  }, [activeCost.top_sessions, effectiveAgentFilter]);

  const selectedSession = useMemo<SessionCostRow | null>(
    () =>
      selectedSessionId
        ? activeCost.top_sessions.find((s) => s.session_id === selectedSessionId) ?? null
        : null,
    [activeCost.top_sessions, selectedSessionId]
  );

  const cfg = status.config;
  const formatChartMoney = useCallback((u: number) => fmtMoney(u, cfg), [cfg]);
  const totalCostUsd = Math.max(0.0001, activeCost.total.cost_usd);
  const maxSourceUsd = useMemo(
    () => Math.max(0.0001, ...bySource.map((x) => x.usage.cost_usd)),
    [bySource]
  );
  const maxProjectUsd = useMemo(
    () => Math.max(0.0001, ...activeCost.by_project.map((x) => x.usage.cost_usd)),
    [activeCost.by_project]
  );
  const hasMonthlyBudget = cfg.monthly_budget_usd > 0;
  const budgetUsd = hasMonthlyBudget ? cfg.monthly_budget_usd : 0;
  const budgetRatio = hasMonthlyBudget ? status.cost_30d.total.cost_usd / budgetUsd : 0;
  const budgetPct = hasMonthlyBudget ? Math.min(999, Math.round(budgetRatio * 100)) : 0;
  const budgetColor = !hasMonthlyBudget
    ? "var(--emerald)"
    : budgetRatio >= 0.85
    ? "var(--coral)"
    : budgetRatio >= 0.6
    ? "var(--amber)"
    : "var(--emerald)";
  const block5hTagTone =
    cfg.block_limit_usd > 0 && status.active_block_5h.status === "exceeds"
      ? "coral"
      : cfg.block_limit_usd > 0 && status.active_block_5h.status === "warning"
      ? "amber"
      : "emerald";

  const effFx = cfg.fx_rate * cfg.group_multiplier;
  const discountFold = (effFx / 7.25) * 10;

  const windowLabel = costWindow === "all" ? "all" : `${costWindow}d`;

  const handleExportCsv = () => {
    if (onExportCost) {
      onExportCost("csv");
      return;
    }
    const header = "date,turns,input_tokens,output_tokens,cache_read_tokens,cache_write_tokens,cost_usd,cache_savings_usd";
    const rows = activeCost.by_day.map((d) => {
      const u = d.usage;
      return `${d.date ?? ""},${Number(u.turns || 0)},${Number(u.input_tokens || 0)},${Number(u.output_tokens || 0)},${Number(u.cache_read_tokens || 0)},${Number(u.cache_write_tokens || 0)},${Number(u.cost_usd || 0).toFixed(6)},${Number(u.cache_savings_usd || 0).toFixed(6)}`;
    });
    const stamp = new Date().toISOString().slice(0, 10);
    downloadTextFile(
      `cage-billing-${windowLabel}-${stamp}.csv`,
      `${header}\n${rows.join("\n")}\n`,
      "text/csv;charset=utf-8"
    );
  };

  const handleExportJson = () => {
    if (onExportCost) {
      onExportCost("json");
      return;
    }
    const stamp = new Date().toISOString().slice(0, 10);
    downloadTextFile(
      `cage-billing-${windowLabel}-${stamp}.json`,
      `${JSON.stringify(activeCost, null, 2)}\n`,
      "application/json;charset=utf-8"
    );
  };

  return (
    <div className="split-pane">
      <div className="split-main">
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
          <SegmentedControl
            value={costWindow}
            onChange={onWindowChange}
            options={[
              { value: "7", label: "近 7 天" },
              { value: "30", label: "近 30 天" },
              { value: "all", label: loadingAllCost ? "全部历史..." : "全部历史" },
            ]}
          />
          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <SegmentedControl
              value={cfg.currency === "USD" ? "USD" : "CNY"}
              onChange={(cur) => onUpdateConfig({ ...cfg, currency: cur })}
              options={[
                { value: "CNY", label: "¥ 人民币" },
                { value: "USD", label: "$ 美元" },
              ]}
            />
            <button
              className="btn ghost sm"
              title="导出当前窗口每日明细 CSV"
              onClick={handleExportCsv}
            >
              <Download size={12} /> CSV
            </button>
            <button
              className="btn ghost sm"
              title="导出当前窗口完整账单 JSON"
              onClick={handleExportJson}
            >
              <Download size={12} /> JSON
            </button>
            {onExportWeeklyReport && (
              <>
                <button
                  className="btn ghost sm"
                  title="导出安全与成本周报 Markdown"
                  onClick={() => onExportWeeklyReport("markdown")}
                >
                  <Download size={12} /> 周报 MD
                </button>
                <button
                  className="btn ghost sm"
                  title="导出安全与成本周报 HTML"
                  onClick={() => onExportWeeklyReport("html")}
                >
                  <Download size={12} /> 周报 HTML
                </button>
              </>
            )}
            <span className="muted mono" style={{ fontSize: 11.5 }}>
              {bySource.length > 0 ? `${bySource.length} Agent · ` : ""}
              {activeCost.files_scanned} 日志 · {activeCost.total.turns} 轮
            </span>
          </div>
        </div>

        <section
          className="bento-billing"
          style={selectedSession ? { gridTemplateColumns: "1fr" } : undefined}
        >
          <div className="card" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
            <div style={{ display: "flex", flexDirection: "column", alignItems: "center", gap: 8 }}>
              <RingGauge
                ratio={hasMonthlyBudget ? Math.min(1, budgetRatio) : 0}
                size={112}
                strokeWidth={8}
                color={budgetColor}
                centerPrimary={fmtMoney(status.cost_30d.total.cost_usd, cfg)}
                centerSecondary={hasMonthlyBudget ? `月预算 ${budgetPct}%` : "未设上限"}
              />
              <div className="muted mono" style={{ fontSize: 11.5 }}>
                {hasMonthlyBudget
                  ? `预算上限 ${fmtMoney(budgetUsd, cfg)}`
                  : "月预算未设上限"}{" "}
                · 今日 {fmtMoney(status.today_cost_usd, cfg)}
              </div>
            </div>

            <div style={{ borderTop: "1px solid var(--hairline)", paddingTop: 12, display: "flex", flexDirection: "column", gap: 6 }}>
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
                <span style={{ fontSize: 12, fontWeight: 600 }}>5 小时滚动窗口</span>
                <span className={`tag ${block5hTagTone}`}>
                  {status.active_block_5h.active ? "活跃中" : "空闲"}
                </span>
              </div>
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
                <div>
                  <div className="mono" style={{ fontSize: 16, fontWeight: 700 }}>
                    {fmtMoney(status.active_block_5h.cost_usd, cfg)}
                  </div>
                  <div className="muted mono" style={{ fontSize: 11 }}>
                    {status.active_block_5h.active
                      ? `速率 ${fmtMoney(status.active_block_5h.usd_per_hour, cfg)}/时 · 预计 ${fmtMoney(status.active_block_5h.projected_usd, cfg)}`
                      : "等待新对话开始"}
                  </div>
                </div>
                <Sparkline values={status.active_block_5h.sparkline} width={76} height={24} />
              </div>
            </div>

            {(cfg.currency === "CNY" ||
              (cfg.disable_cache_discount && activeCost.total.no_cache_penalty_usd > 0)) && (
              <div
                style={{
                  borderTop: "1px solid var(--hairline)",
                  paddingTop: 10,
                  fontSize: 11.5,
                  color: "var(--ink-secondary)",
                }}
              >
                {cfg.currency === "CNY" && (
                  <>
                    等效汇率{" "}
                    <strong className="mono">¥{effFx.toFixed(2)} / $1</strong>
                    <span className="muted"> · {discountFold.toFixed(1)} 折</span>
                  </>
                )}
                {cfg.disable_cache_discount && activeCost.total.no_cache_penalty_usd > 0 && (
                  <div style={{ color: "var(--coral)", marginTop: cfg.currency === "CNY" ? 4 : 0 }}>
                    无缓存折扣惩罚：多花 {fmtMoney(activeCost.total.no_cache_penalty_usd, cfg)}
                  </div>
                )}
              </div>
            )}
          </div>

          <div className="card" style={{ minWidth: 0 }}>
            <div className="section-head" style={{ flexWrap: "wrap" }}>
              <span className="section-label">每日消耗与缓存节省趋势</span>
              <span className="tag emerald">
                Prompt Cache 已省 {fmtMoney(activeCost.total.cache_savings_usd, cfg)}
              </span>
            </div>
            <SmoothAreaChart
              rows={activeCost.by_day}
              formatMoney={formatChartMoney}
              height={196}
            />
          </div>
        </section>

        {quotas.length > 0 && (
          <section className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            <div className="section-head" style={{ marginBottom: 0 }}>
              <span className="section-label">订阅额度 · {quotas.length}</span>
            </div>
            <div className="skills-grid">
              {quotas.map((q) => {
                const used = Math.max(0, Math.min(100, q.used_pct));
                const rem = Math.max(0, Math.min(100, q.remaining_pct));
                const tone = used >= 85 ? "coral" : used >= 65 ? "amber" : "emerald";
                const barColor =
                  used >= 85 ? "var(--coral)" : used >= 65 ? "var(--amber)" : "var(--emerald)";
                return (
                  <div
                    key={`${q.provider}-${q.window_label}`}
                    style={{
                      padding: "10px 12px",
                      borderRadius: 9,
                      background: "var(--bg-well)",
                      border: "1px solid var(--border-subtle)",
                      display: "flex",
                      flexDirection: "column",
                      gap: 7,
                    }}
                  >
                    <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
                      <div style={{ display: "flex", alignItems: "center", gap: 6, minWidth: 0 }}>
                        <strong className="truncate" style={{ fontSize: 12.5 }}>{q.provider}</strong>
                        <span className="tag muted">{q.plan}</span>
                      </div>
                      <span className={`tag ${tone}`}>{burnRateLabel(q.burn_rate_status)}</span>
                    </div>
                    <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", fontSize: 11.5 }}>
                      <span className="secondary">{q.window_label}</span>
                      <span className="mono">
                        已用 {used.toFixed(0)}% · 剩余 {rem.toFixed(0)}%
                      </span>
                    </div>
                    <div style={{ height: 5, borderRadius: 999, background: "var(--bar-track)", overflow: "hidden" }}>
                      <div style={{ width: `${Math.max(3, used)}%`, height: "100%", borderRadius: 999, background: barColor }} />
                    </div>
                    <div className="muted mono" style={{ fontSize: 11 }}>
                      {fmtQuotaCountdown(q.reset_in_secs)}
                    </div>
                  </div>
                );
              })}
            </div>
          </section>
        )}

        {cacheWaste && (
          <section className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            <div className="section-head" style={{ marginBottom: 0 }}>
              <span className="section-label" style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                <Flame size={13} style={{ color: "var(--amber)" }} />
                <span>缓存浪费取证 · 近 {cacheWaste.days_window} 天</span>
              </span>
              <span className="muted mono" style={{ fontSize: 11.5 }}>
                命中率 {cacheWaste.overall_cache_hit_pct}% · 可省约 {fmtMoney(cacheWaste.total_wasted_usd, cfg)}
              </span>
            </div>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(3, minmax(0, 1fr))", gap: 10 }}>
              <div style={{ padding: "10px 12px", borderRadius: 9, background: "var(--bg-well)", border: "1px solid var(--border-subtle)" }}>
                <div className="muted" style={{ fontSize: 11 }}>5 分钟缓存过期</div>
                <div className="mono" style={{ fontSize: 15, fontWeight: 600, marginTop: 3 }}>
                  {fmtMoney(cacheWaste.ttl_expiry_waste_usd, cfg)}
                </div>
                <div className="muted mono" style={{ fontSize: 10.5, marginTop: 2 }}>
                  {cacheWaste.ttl_expiry_events} 次重算
                </div>
              </div>
              <div style={{ padding: "10px 12px", borderRadius: 9, background: "var(--bg-well)", border: "1px solid var(--border-subtle)" }}>
                <div className="muted" style={{ fontSize: 11 }}>前缀缓存抖动</div>
                <div className="mono" style={{ fontSize: 15, fontWeight: 600, marginTop: 3 }}>
                  {fmtMoney(cacheWaste.cache_thrash_waste_usd, cfg)}
                </div>
                <div className="muted mono" style={{ fontSize: 10.5, marginTop: 2 }}>
                  {cacheWaste.thrash_events} 次失效
                </div>
              </div>
              <div style={{ padding: "10px 12px", borderRadius: 9, background: "var(--bg-well)", border: "1px solid var(--border-subtle)" }}>
                <div className="muted" style={{ fontSize: 11 }}>超长上下文未压缩</div>
                <div className="mono" style={{ fontSize: 15, fontWeight: 600, marginTop: 3 }}>
                  {fmtMoney(cacheWaste.uncompacted_tail_waste_usd, cfg)}
                </div>
                <div className="muted mono" style={{ fontSize: 10.5, marginTop: 2 }}>
                  {cacheWaste.uncompacted_turns} 轮超过 120K
                </div>
              </div>
            </div>
            {cacheWaste.top_waste_sessions.length > 0 && (
              <div className="inset-group" style={{ boxShadow: "none" }}>
                {cacheWaste.top_waste_sessions.slice(0, 3).map((ws) => {
                  const replayRef = onReplaySession
                    ? canonicalReplayRefForCostSession(ws.source, ws.session_id)
                    : null;
                  return (
                    <div
                      key={`${ws.source}-${ws.session_id}`}
                      className={`list-row ${replayRef ? "clickable" : ""}`}
                      style={{ gap: 10 }}
                      onClick={replayRef ? () => onReplaySession?.(replayRef) : undefined}
                      {...(replayRef ? clickableRowProps(() => onReplaySession?.(replayRef)) : {})}
                    >
                      <div style={{ minWidth: 0, flex: 1 }}>
                        <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                          <span className="tag amber">{ws.source}</span>
                          <span className="mono truncate" style={{ fontSize: 12, fontWeight: 500 }}>
                            {ws.project}
                          </span>
                          <span className="muted mono" style={{ fontSize: 11 }}>
                            命中 {ws.cache_hit_pct}%
                          </span>
                        </div>
                        <div className="secondary truncate" style={{ fontSize: 11.5, marginTop: 3 }}>
                          {ws.recommendation}
                        </div>
                      </div>
                      <div
                        style={{ display: "flex", alignItems: "center", gap: 6, flexShrink: 0 }}
                        onClick={(e) => e.stopPropagation()}
                      >
                        <button
                          type="button"
                          className="btn ghost sm"
                          onClick={() => onCopy("/compact", "压缩指令")}
                        >
                          <Copy size={11} /> /compact
                        </button>
                        <span className="mono" style={{ fontWeight: 600, color: "var(--coral)" }}>
                          -{fmtMoney(ws.wasted_usd, cfg)}
                        </span>
                        {replayRef && (
                          <button
                            type="button"
                            className="icon-btn"
                            title="回放该会话记录"
                            onClick={() => onReplaySession?.(replayRef)}
                          >
                            <ChevronRight size={13} />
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

        <section
          className="bento-two"
          style={selectedSession ? { gridTemplateColumns: "1fr" } : undefined}
        >
          <div className="card" style={{ minWidth: 0 }}>
            <div className="section-head">
              <span className="section-label">消耗分布</span>
              <SegmentedControl
                value={groupTab}
                onChange={setGroupTab}
                options={[
                  { value: "agent", label: "按 Agent" },
                  { value: "project", label: "按项目" },
                  { value: "model", label: "按模型" },
                ]}
              />
            </div>

            {groupTab === "agent" ? (
              <div style={{ display: "flex", flexDirection: "column", gap: 11 }}>
                {bySource.map((s) => {
                  const pct = Math.max(3, (s.usage.cost_usd / maxSourceUsd) * 100);
                  const share = Math.round((s.usage.cost_usd / totalCostUsd) * 100);
                    const activeFilter = effectiveAgentFilter === s.source;
                    return (
                    <button
                      key={s.source}
                      type="button"
                      onClick={() => setSessionAgentFilter(activeFilter ? "all" : s.source)}
                      title="点击按此 Agent 筛选右侧高耗能会话"
                      style={{
                        display: "flex",
                        flexDirection: "column",
                        gap: 5,
                        background: activeFilter ? "var(--row-selected)" : "transparent",
                        border: "none",
                        borderRadius: 7,
                        padding: "4px 6px",
                        cursor: "pointer",
                        textAlign: "left",
                        color: "inherit",
                      }}
                    >
                      <div style={{ display: "flex", justifyContent: "space-between", gap: 10, fontSize: 12.5 }}>
                        <span className="truncate" style={{ fontWeight: 500, minWidth: 0 }}>
                          {s.source}
                        </span>
                        <span className="mono" style={{ flexShrink: 0 }}>
                          <strong>{fmtMoney(s.usage.cost_usd, cfg)}</strong>{" "}
                          <span className="muted">
                            · {share}% · {s.sessions} 会话 · {s.usage.turns} 轮
                          </span>
                        </span>
                      </div>
                      <div style={{ height: 5, borderRadius: 999, background: "var(--bar-track)", overflow: "hidden" }}>
                        <div style={{ width: `${pct}%`, height: "100%", borderRadius: 999, background: "var(--indigo)" }} />
                      </div>
                    </button>
                  );
                })}
                {bySource.length === 0 && <div className="muted">暂无 Agent 消耗记录</div>}
              </div>
            ) : groupTab === "project" ? (
              <div style={{ display: "flex", flexDirection: "column", gap: 11 }}>
                {activeCost.by_project.map((p) => {
                  const pct = Math.max(3, (p.usage.cost_usd / maxProjectUsd) * 100);
                  const share = Math.round((p.usage.cost_usd / totalCostUsd) * 100);
                  return (
                    <button
                      key={p.project}
                      type="button"
                      onClick={() => onOpenProjectMemory?.(p.project)}
                      title="点击查看该项目记忆与图谱"
                      style={{
                        display: "flex",
                        flexDirection: "column",
                        gap: 5,
                        background: "transparent",
                        border: "none",
                        borderRadius: 7,
                        padding: "4px 6px",
                        cursor: onOpenProjectMemory ? "pointer" : "default",
                        textAlign: "left",
                        color: "inherit",
                      }}
                    >
                      <div style={{ display: "flex", justifyContent: "space-between", gap: 10, fontSize: 12.5 }}>
                        <span className="mono truncate" style={{ fontWeight: 500, minWidth: 0 }}>{p.project}</span>
                        <span className="mono" style={{ flexShrink: 0 }}>
                          <strong>{fmtMoney(p.usage.cost_usd, cfg)}</strong>{" "}
                          <span className="muted">· {share}% · {p.usage.turns} 轮</span>
                        </span>
                      </div>
                      <div style={{ height: 5, borderRadius: 999, background: "var(--bar-track)", overflow: "hidden" }}>
                        <div style={{ width: `${pct}%`, height: "100%", borderRadius: 999, background: "var(--accent)" }} />
                      </div>
                    </button>
                  );
                })}
                {activeCost.by_project.length === 0 && <div className="muted">暂无项目记录</div>}
              </div>
            ) : (
              <div className="inset-group" style={{ boxShadow: "none" }}>
                {activeCost.by_model.map((m) => {
                  const denom = m.usage.input_tokens + m.usage.cache_read_tokens + m.usage.cache_write_tokens;
                  const hit = denom > 0 ? Math.round((m.usage.cache_read_tokens / denom) * 100) : 0;
                  return (
                    <div className="list-row" key={`${m.source}-${m.model}`}>
                      <div style={{ minWidth: 0, flex: 1 }}>
                        <div style={{ display: "flex", alignItems: "center", gap: 6, minWidth: 0 }}>
                          <span className="mono truncate" style={{ fontWeight: 500 }}>
                            {m.model}
                          </span>
                          {m.estimated_pricing && (
                            <span className="tag muted" style={{ fontSize: 10, flexShrink: 0 }} title="按默认估算费率计算">
                              估算
                            </span>
                          )}
                        </div>
                        <div className="muted" style={{ fontSize: 11 }}>
                          {m.source} · {m.usage.turns} 轮 · 缓存命中 {hit}%
                        </div>
                      </div>
                      <span className="mono" style={{ fontWeight: 600, flexShrink: 0 }}>
                        {fmtMoney(m.usage.cost_usd, cfg)}
                      </span>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          <div className="card" style={{ minWidth: 0 }}>
            <div className="section-head" style={{ flexWrap: "wrap", gap: 8 }}>
              <span className="section-label">
                高耗能会话 · {filteredSessions.length}
              </span>
              {sessionSources.length > 1 && (
                <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
                  <button
                    className={`btn sm ${effectiveAgentFilter === "all" ? "primary" : "ghost"}`}
                    onClick={() => setSessionAgentFilter("all")}
                  >
                    全部
                  </button>
                  {sessionSources.map((src) => (
                    <button
                      key={src}
                      className={`btn sm ${effectiveAgentFilter === src ? "primary" : "ghost"}`}
                      onClick={() => setSessionAgentFilter(src)}
                    >
                      {src}
                    </button>
                  ))}
                </div>
              )}
            </div>

            {filteredSessions.length === 0 ? (
              <div className="muted" style={{ padding: "20px 0", textAlign: "center" }}>
                当前时间窗口无单会话明细
              </div>
            ) : (
              <div className="inset-group" style={{ boxShadow: "none" }}>
                {filteredSessions.map((s) => {
                  const diag = sessionDiagnosisLabel(s.diagnosis_code);
                  const isSel = selectedSession?.session_id === s.session_id;
                  return (
                    <div
                      key={s.session_id}
                      className={`list-row clickable ${isSel ? "selected" : ""}`}
                      style={{ flexDirection: "column", alignItems: "stretch", gap: 6, padding: "10px 12px" }}
                      onClick={() => setSelectedSessionId(s.session_id)}
                      {...clickableRowProps(() => setSelectedSessionId(s.session_id))}
                    >
                      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                        <div style={{ display: "flex", alignItems: "center", gap: 7, minWidth: 0 }}>
                          <strong className="mono truncate">{s.project}</strong>
                          <span className="muted mono truncate" style={{ fontSize: 11 }}>
                            {s.model}
                          </span>
                        </div>
                        <div style={{ display: "flex", alignItems: "center", gap: 6, flexShrink: 0 }}>
                          <span className="mono" style={{ fontWeight: 600 }}>
                            {fmtMoney(s.cost_usd, cfg)}
                          </span>
                          <ChevronRight size={13} className="muted" />
                        </div>
                      </div>

                      <SegmentedBar
                        height={6}
                        segments={[
                          { id: "in", label: "输入", value: s.input_tokens, color: "var(--accent)" },
                          { id: "cw", label: "缓存写", value: s.cache_write_tokens, color: "var(--indigo)" },
                          { id: "cr", label: "缓存读", value: s.cache_read_tokens, color: "var(--emerald)" },
                          { id: "out", label: "输出", value: s.output_tokens, color: "var(--amber)" },
                        ]}
                      />

                      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap", fontSize: 11 }}>
                        <span className={`tag ${diag.tone}`}>{diag.text}</span>
                        <span className="muted mono">
                          {s.turns} 轮 · 末轮上下文 {fmtTokens(s.latest_context_tokens)}
                        </span>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </section>
      </div>

      {selectedSession && (
        <InspectorDrawer
          title={`会话诊断 · ${selectedSession.project}`}
          onClose={() => setSelectedSessionId(null)}
        >
          <div className="kv-block">
            <span className="kv-label">诊断结论</span>
            <div>
              <span className={`tag ${sessionDiagnosisLabel(selectedSession.diagnosis_code).tone}`}>
                {sessionDiagnosisLabel(selectedSession.diagnosis_code).text}
              </span>
            </div>
            <p className="secondary" style={{ fontSize: 12, marginTop: 4 }}>
              当前单轮上下文约 {fmtTokens(selectedSession.latest_context_tokens)} Tokens，每继续发一条消息仅缓存读取就需额外花费{" "}
              <strong className="mono">{fmtMoney(selectedSession.per_turn_extra_usd, cfg)}</strong>。
            </p>
          </div>

          <div className="kv-block">
            <span className="kv-label">Token 构成</span>
            <div className="kv-code">
              输入: {fmtTokens(selectedSession.input_tokens)}
              {"\n"}缓存写: {fmtTokens(selectedSession.cache_write_tokens)}
              {"\n"}缓存读: {fmtTokens(selectedSession.cache_read_tokens)} · 命中 {selectedSession.cache_hit_pct}%
              {"\n"}输出: {fmtTokens(selectedSession.output_tokens)}
            </div>
          </div>

          <div className="kv-block">
            <span className="kv-label">快捷操作</span>
            <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
              {(() => {
                const replayRef = onReplaySession
                  ? canonicalReplayRefForCostSession(
                      selectedSession.source,
                      selectedSession.session_id
                    )
                  : null;
                return replayRef ? (
                  <button
                    className="btn sm primary"
                    onClick={() => onReplaySession?.(replayRef)}
                  >
                    回放对话
                  </button>
                ) : null;
              })()}
              <button className="btn sm" onClick={() => onCopy("/compact", "压缩指令")}>
                <Copy size={12} /> 复制 /compact
              </button>
              <button className="btn sm" onClick={() => onCopy("/clear", "重置指令")}>
                <Copy size={12} /> 复制 /clear
              </button>
            </div>
          </div>
        </InspectorDrawer>
      )}
    </div>
  );
}
