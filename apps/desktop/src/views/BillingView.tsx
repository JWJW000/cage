import { useState } from "react";
import { ChevronRight, Copy } from "lucide-react";
import { RingGauge } from "../components/charts/RingGauge";
import { SegmentedBar } from "../components/charts/SegmentedBar";
import { SmoothAreaChart } from "../components/charts/SmoothAreaChart";
import { Sparkline } from "../components/charts/Sparkline";
import { InspectorDrawer } from "../components/ui/InspectorDrawer";
import { SegmentedControl } from "../components/ui/SegmentedControl";
import type { CageConfig, CostReport, SessionCostRow, StatusSnapshot } from "../types";
import { fmtMoney, fmtTokens, sessionDiagnosisLabel } from "../utils";

interface Props {
  status: StatusSnapshot;
  costWindow: string; // "7" | "30" | "all"
  activeCost: CostReport;
  onWindowChange: (win: string) => void;
  onUpdateConfig: (next: CageConfig) => void;
  onCopy: (text: string, label: string) => void;
}

export function BillingView({
  status,
  costWindow,
  activeCost,
  onWindowChange,
  onUpdateConfig,
  onCopy,
}: Props) {
  const [groupTab, setGroupTab] = useState<"agent" | "project" | "model">("agent");
  const [selectedSession, setSelectedSession] = useState<SessionCostRow | null>(null);
  const bySource = activeCost.by_source ?? [];

  const cfg = status.config;
  const budgetUsd = Math.max(1, cfg.monthly_budget_usd);
  const budgetRatio = status.cost_30d.total.cost_usd / budgetUsd;
  const budgetPct = Math.min(999, Math.round(budgetRatio * 100));
  const budgetColor =
    budgetRatio >= 0.85
      ? "var(--coral)"
      : budgetRatio >= 0.6
      ? "var(--amber)"
      : "var(--emerald)";

  const effFx = cfg.fx_rate * cfg.group_multiplier;
  const discountFold = (effFx / 7.25) * 10;

  return (
    <div className="split-pane">
      <div className="split-main">
        {/* Header Bar */}
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
          <SegmentedControl
            value={costWindow}
            onChange={onWindowChange}
            options={[
              { value: "7", label: "近 7 天" },
              { value: "30", label: "近 30 天" },
              { value: "all", label: "全部历史" },
            ]}
          />
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <SegmentedControl
              value={cfg.currency === "USD" ? "USD" : "CNY"}
              onChange={(cur) => onUpdateConfig({ ...cfg, currency: cur })}
              options={[
                { value: "CNY", label: "¥ 人民币" },
                { value: "USD", label: "$ 美元" },
              ]}
            />
            <span className="muted mono" style={{ fontSize: 11.5 }}>
              {bySource.length > 0 ? `${bySource.length} 个 Agent · ` : ""}
              {activeCost.files_scanned} 份日志 · {activeCost.total.turns} 轮
            </span>
          </div>
        </div>

        {/* Billing Hero: Left Budget Ring + 5h Burn | Right Smooth Area Chart */}
        <section
          className="bento-billing"
          style={selectedSession ? { gridTemplateColumns: "1fr" } : undefined}
        >
          <div className="card" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
            <div style={{ display: "flex", flexDirection: "column", alignItems: "center", gap: 8 }}>
              <RingGauge
                ratio={Math.min(1, budgetRatio)}
                size={112}
                strokeWidth={8}
                color={budgetColor}
                centerPrimary={fmtMoney(status.cost_30d.total.cost_usd, cfg)}
                centerSecondary={`月预算 ${budgetPct}%`}
              />
              <div className="muted mono" style={{ fontSize: 11.5 }}>
                预算上限 {fmtMoney(budgetUsd, cfg)} · 今日 {fmtMoney(status.today_cost_usd, cfg)}
              </div>
            </div>

            <div style={{ borderTop: "1px solid var(--hairline)", paddingTop: 12, display: "flex", flexDirection: "column", gap: 6 }}>
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
                <span style={{ fontSize: 12, fontWeight: 600 }}>5 小时滚动窗口</span>
                <span className={`tag ${status.active_block_5h.status === "exceeds" ? "coral" : status.active_block_5h.status === "warning" ? "amber" : "emerald"}`}>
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

            {cfg.currency === "CNY" && (
              <div
                style={{
                  borderTop: "1px solid var(--hairline)",
                  paddingTop: 10,
                  fontSize: 11.5,
                  color: "var(--ink-secondary)",
                }}
              >
                等效汇率{" "}
                <strong className="mono">¥{effFx.toFixed(2)} / $1</strong>
                <span className="muted"> · {discountFold.toFixed(1)} 折</span>
                {cfg.disable_cache_discount && activeCost.total.no_cache_penalty_usd > 0 && (
                  <div style={{ color: "var(--coral)", marginTop: 4 }}>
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
              rows={activeCost.by_day.slice(-18)}
              formatMoney={(u) => fmtMoney(u, cfg)}
              height={196}
            />
          </div>
        </section>

        {/* Bottom Two Col: Project/Model Breakdown + Session Bloat Inspector */}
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
                  const totalUsd = Math.max(0.0001, activeCost.total.cost_usd);
                  const maxUsd = Math.max(0.0001, ...bySource.map((x) => x.usage.cost_usd));
                  const pct = Math.max(3, (s.usage.cost_usd / maxUsd) * 100);
                  const share = Math.round((s.usage.cost_usd / totalUsd) * 100);
                  return (
                    <div key={s.source} style={{ display: "flex", flexDirection: "column", gap: 5 }}>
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
                    </div>
                  );
                })}
                {bySource.length === 0 && <div className="muted">暂无 Agent 消耗记录</div>}
              </div>
            ) : groupTab === "project" ? (
              <div style={{ display: "flex", flexDirection: "column", gap: 11 }}>
                {activeCost.by_project.slice(0, 8).map((p) => {
                  const totalUsd = Math.max(0.0001, activeCost.total.cost_usd);
                  const maxUsd = Math.max(0.0001, ...activeCost.by_project.map((x) => x.usage.cost_usd));
                  const pct = Math.max(3, (p.usage.cost_usd / maxUsd) * 100);
                  const share = Math.round((p.usage.cost_usd / totalUsd) * 100);
                  return (
                    <div key={p.project} style={{ display: "flex", flexDirection: "column", gap: 5 }}>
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
                    </div>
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
                        <div className="mono truncate" style={{ fontWeight: 500 }}>
                          {m.model}
                          {m.estimated_pricing ? "*" : ""}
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

          {/* High-Burn Session Inspector */}
          <div className="card" style={{ minWidth: 0 }}>
            <div className="section-head">
              <span className="section-label">高耗能会话</span>
            </div>

            {activeCost.top_sessions.length === 0 ? (
              <div className="muted" style={{ padding: "20px 0", textAlign: "center" }}>
                当前时间窗口无单会话明细
              </div>
            ) : (
              <div className="inset-group" style={{ boxShadow: "none" }}>
                {activeCost.top_sessions.slice(0, 6).map((s) => {
                  const diag = sessionDiagnosisLabel(s.diagnosis_code);
                  const isSel = selectedSession?.session_id === s.session_id;
                  return (
                    <div
                      key={s.session_id}
                      className={`list-row clickable ${isSel ? "selected" : ""}`}
                      style={{ flexDirection: "column", alignItems: "stretch", gap: 6, padding: "10px 12px" }}
                      onClick={() => setSelectedSession(s)}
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
          onClose={() => setSelectedSession(null)}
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
            <span className="kv-label">快速瘦身指令</span>
            <div style={{ display: "flex", gap: 6 }}>
              <button className="btn sm primary" onClick={() => onCopy("/compact", "压缩指令")}>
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
