import { useEffect, useMemo, useState } from "react";
import { Activity, AlertTriangle, RefreshCw } from "lucide-react";
import { MacPopUpButton } from "../../components/ui/MacPopUpButton";
import { SegmentedControl } from "../../components/ui/SegmentedControl";
import type { CageConfig, StatusSnapshot, ToolTraceReport } from "../../types";
import { fmtLocalTime, fmtTokens } from "../../utils";

interface GuardTraceTabProps {
  status: StatusSnapshot;
  toolTrace: ToolTraceReport | null;
  loadingToolTrace: boolean;
  onRefreshToolTrace?: (hours?: number) => Promise<void> | void;
  onResetToolTraceLoop?: (cwd?: string) => Promise<void>;
  onSaveConfig?: (next: CageConfig) => void;
  onOpenMcpGateway?: () => void;
  onDisableMcpByName?: (serverName: string) => void;
  onSwitchToGuardTab: () => void;
}

export function GuardTraceTab({
  status,
  toolTrace,
  loadingToolTrace,
  onRefreshToolTrace,
  onResetToolTraceLoop,
  onSaveConfig,
  onOpenMcpGateway,
  onDisableMcpByName,
  onSwitchToGuardTab,
}: GuardTraceTabProps) {
  const [traceHours, setTraceHours] = useState<number>(toolTrace?.hours_window ?? 24);
  const [traceServerFilter, setTraceServerFilter] = useState<string>("all");
  const [traceStatusFilter, setTraceStatusFilter] = useState<"all" | "ok" | "error" | "blocked">("all");
  const [traceQuery, setTraceQuery] = useState<string>("");
  const [resettingLoop, setResettingLoop] = useState(false);

  useEffect(() => {
    if (toolTrace?.hours_window) {
      setTraceHours(toolTrace.hours_window);
    }
  }, [toolTrace?.hours_window]);

  const traceServerOptions = useMemo(() => {
    const servers = new Set<string>();
    (toolTrace?.recent_events ?? []).forEach((ev) => {
      if (ev.server) servers.add(ev.server);
    });
    return [
      { value: "all", label: "全部来源" },
      ...Array.from(servers)
        .sort()
        .map((srv) => ({ value: srv, label: srv })),
    ];
  }, [toolTrace?.recent_events]);

  const effectiveServerFilter =
    traceServerOptions.length > 2 && traceServerOptions.some((o) => o.value === traceServerFilter)
      ? traceServerFilter
      : "all";

  const filteredTraceEvents = useMemo(() => {
    const q = traceQuery.trim().toLowerCase();
    return (toolTrace?.recent_events ?? []).filter((ev) => {
      if (effectiveServerFilter !== "all" && ev.server !== effectiveServerFilter) return false;
      if (traceStatusFilter !== "all" && ev.status !== traceStatusFilter) return false;
      if (!q) return true;
      return (
        ev.tool.toLowerCase().includes(q) ||
        ev.server.toLowerCase().includes(q) ||
        ev.agent.toLowerCase().includes(q) ||
        ev.excerpt.toLowerCase().includes(q)
      );
    });
  }, [toolTrace?.recent_events, effectiveServerFilter, traceStatusFilter, traceQuery]);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <Activity size={14} style={{ color: "var(--accent)" }} />
            <strong style={{ fontSize: 13 }}>工具调用追踪与死循环熔断</strong>
            {toolTrace && (
              <span className={`tag ${toolTrace.loop_alerts.length > 0 ? "coral" : "emerald"}`}>
                {toolTrace.loop_alerts.length > 0
                  ? `异常循环 · ${toolTrace.loop_alerts.length}`
                  : "运行平稳"}
              </span>
            )}
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
            {onSaveConfig && (
              <div style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                <span className="muted" style={{ fontSize: 12 }}>死循环熔断</span>
                <SegmentedControl<string>
                  value={status.config.loop_guard_mode ?? "warn"}
                  onChange={(mode) =>
                    onSaveConfig({ ...status.config, loop_guard_mode: mode })
                  }
                  options={[
                    { value: "off", label: "关闭" },
                    { value: "warn", label: "告警" },
                    { value: "block", label: "阻断" },
                  ]}
                />
              </div>
            )}
            {onResetToolTraceLoop && toolTrace && toolTrace.loop_alerts.length > 0 && (
              <button
                type="button"
                className="btn danger sm"
                disabled={resettingLoop}
                onClick={async () => {
                  setResettingLoop(true);
                  try {
                    await onResetToolTraceLoop();
                  } finally {
                    setResettingLoop(false);
                  }
                }}
              >
                {resettingLoop ? "解除中..." : "解除熔断"}
              </button>
            )}
            <SegmentedControl<string>
              value={String(traceHours)}
              onChange={(next) => {
                const h = Number(next) || 24;
                setTraceHours(h);
                onRefreshToolTrace?.(h);
              }}
              options={[
                { value: "1", label: "1 小时" },
                { value: "6", label: "6 小时" },
                { value: "24", label: "24 小时" },
                { value: "72", label: "3 天" },
              ]}
            />
            {onRefreshToolTrace && (
              <button
                type="button"
                className="btn sm"
                disabled={loadingToolTrace}
                onClick={() => onRefreshToolTrace(traceHours)}
              >
                <RefreshCw size={12} className={loadingToolTrace ? "spin" : ""} />
                <span>{loadingToolTrace ? "刷新中" : "刷新"}</span>
              </button>
            )}
          </div>
        </div>

        {toolTrace ? (
          <div style={{ display: "grid", gridTemplateColumns: "repeat(4, minmax(0, 1fr))", gap: 8 }}>
            <div className="kv-block">
              <span className="kv-label">调用次数</span>
              <span className="mono" style={{ fontSize: 16, fontWeight: 700 }}>{toolTrace.total_calls}</span>
            </div>
            <div className="kv-block">
              <span className="kv-label">错误与拦截</span>
              <span className="mono" style={{ fontSize: 16, fontWeight: 700, color: toolTrace.error_rate_pct >= 20 ? "var(--coral)" : undefined }}>
                {toolTrace.error_calls + toolTrace.blocked_calls} · {toolTrace.error_rate_pct}%
              </span>
            </div>
            <div className="kv-block">
              <span className="kv-label">平均耗时</span>
              <span className="mono" style={{ fontSize: 16, fontWeight: 700 }}>{toolTrace.avg_latency_ms} ms</span>
            </div>
            <div className="kv-block">
              <span className="kv-label">响应估算</span>
              <span className="mono" style={{ fontSize: 16, fontWeight: 700 }}>{fmtTokens(toolTrace.total_response_tokens_est)}</span>
            </div>
          </div>
        ) : (
          <div className="muted" style={{ fontSize: 12 }}>
            暂无工具调用记录
          </div>
        )}
      </div>

      {toolTrace && toolTrace.loop_alerts.length > 0 && (
        <div>
          <div className="group-caption">死循环熔断告警 · {toolTrace.loop_alerts.length}</div>
          <div className="inset-group" style={{ borderColor: "var(--coral-border)" }}>
            {toolTrace.loop_alerts.map((al, idx) => (
              <div className="list-row" key={`${al.server}-${al.tool}-${idx}`} style={{ gap: 10 }}>
                <AlertTriangle size={14} style={{ color: "var(--coral)", flexShrink: 0 }} />
                <div style={{ minWidth: 0, flex: 1 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 7, flexWrap: "wrap" }}>
                    <span className={`tag ${al.severity === "critical" || al.severity === "high" ? "coral" : "amber"}`}>
                      {al.kind === "ping_pong_cycle" ? "交替死循环" : "重复失败"}
                    </span>
                    <strong className="mono" style={{ fontSize: 12.5 }}>
                      {al.server} / {al.tool}
                    </strong>
                    <span className="muted mono" style={{ fontSize: 11 }}>
                      连续 {al.repeat_count} 次
                    </span>
                  </div>
                  <div className="secondary" style={{ fontSize: 12, marginTop: 2 }}>
                    {al.detail} · {al.recommendation}
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {toolTrace && toolTrace.top_bloated_tools.length > 0 && (
        <div>
          <div className="group-caption">高负载返回工具 · {toolTrace.top_bloated_tools.length}</div>
          <div className="inset-group">
            {toolTrace.top_bloated_tools.slice(0, 6).map((bt) => {
              const isMcpServer = bt.server !== "hook" && bt.server !== "cage";
              return (
                <div className="list-row" key={`${bt.server}-${bt.tool}`} style={{ gap: 8, flexWrap: "wrap" }}>
                  <div style={{ minWidth: 0, flex: 1 }}>
                    <span className="mono" style={{ fontWeight: 600 }}>{bt.server} / {bt.tool}</span>
                    <span className="muted mono" style={{ fontSize: 11, marginLeft: 8 }}>
                      {bt.calls} 次 · 单次峰值 {fmtTokens(bt.max_tokens_est)}
                    </span>
                  </div>
                  <div style={{ display: "flex", alignItems: "center", gap: 6, flexShrink: 0 }}>
                    <span className="tag amber mono">累计 {fmtTokens(bt.total_tokens_est)}</span>
                    {isMcpServer && onOpenMcpGateway && (
                      <button
                        type="button"
                        className="btn ghost sm"
                        onClick={onOpenMcpGateway}
                      >
                        按需网关
                      </button>
                    )}
                    {isMcpServer && onDisableMcpByName && (
                      <button
                        type="button"
                        className="btn ghost sm"
                        style={{ color: "var(--coral)" }}
                        onClick={() => onDisableMcpByName(bt.server)}
                      >
                        停用
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {toolTrace && (
        <div>
          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 8,
              flexWrap: "wrap",
              marginBottom: 8,
            }}
          >
            <span className="group-caption" style={{ paddingBottom: 0 }}>
              最近工具调用 · {filteredTraceEvents.length}
            </span>
            <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
              {traceServerOptions.length > 2 && (
                <MacPopUpButton
                  value={effectiveServerFilter}
                  options={traceServerOptions}
                  onChange={setTraceServerFilter}
                />
              )}
              <SegmentedControl<"all" | "ok" | "error" | "blocked">
                value={traceStatusFilter}
                onChange={setTraceStatusFilter}
                options={[
                  { value: "all", label: "全部" },
                  { value: "ok", label: "成功" },
                  { value: "error", label: "失败" },
                  { value: "blocked", label: "拦截" },
                ]}
              />
              <input
                className="mac-input"
                style={{ width: 155 }}
                placeholder="过滤工具或摘要..."
                value={traceQuery}
                onChange={(e) => setTraceQuery(e.target.value)}
              />
            </div>
          </div>
          <div className="inset-group">
            {filteredTraceEvents.length === 0 ? (
              <div
                className="list-row"
                style={{
                  flexDirection: "column",
                  alignItems: "center",
                  justifyContent: "center",
                  gap: 8,
                  padding: 22,
                }}
              >
                <span className="muted" style={{ fontSize: 12 }}>
                  {toolTrace.recent_events.length === 0
                    ? "该时间窗口内暂无调用记录"
                    : "当前筛选条件下暂无匹配记录"}
                </span>
                <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                  {toolTrace.recent_events.length > 0 ? (
                    <button
                      type="button"
                      className="btn sm"
                      onClick={() => {
                        setTraceServerFilter("all");
                        setTraceStatusFilter("all");
                        setTraceQuery("");
                      }}
                    >
                      重置筛选
                    </button>
                  ) : (
                    <>
                      <button
                        type="button"
                        className="btn primary sm"
                        onClick={onSwitchToGuardTab}
                      >
                        一键布防钩子
                      </button>
                      {onOpenMcpGateway && (
                        <button
                          type="button"
                          className="btn sm"
                          onClick={onOpenMcpGateway}
                        >
                          接入按需网关
                        </button>
                      )}
                    </>
                  )}
                </div>
              </div>
            ) : (
              filteredTraceEvents.slice(0, 40).map((ev, idx) => (
                <div className="list-row" key={`${ev.timestamp}-${ev.tool}-${idx}`} style={{ gap: 10 }}>
                  <div style={{ minWidth: 0, flex: 1 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 7, flexWrap: "wrap" }}>
                      <span
                        className={`tag ${
                          ev.status === "ok" ? "emerald" : ev.status === "blocked" ? "coral" : "amber"
                        }`}
                      >
                        {ev.status === "ok" ? "成功" : ev.status === "blocked" ? "拦截" : "失败"}
                      </span>
                      <strong className="mono" style={{ fontSize: 12 }}>
                        {ev.server} / {ev.tool}
                      </strong>
                      <span className="muted" style={{ fontSize: 11 }}>{ev.agent}</span>
                      <span className="muted mono" style={{ fontSize: 11 }}>
                        {ev.latency_ms} ms · {fmtTokens(ev.response_tokens_est)}
                      </span>
                    </div>
                    {ev.excerpt && (
                      <div className="muted mono truncate" style={{ fontSize: 11, marginTop: 2 }} title={ev.excerpt}>
                        {ev.excerpt}
                      </div>
                    )}
                  </div>
                  <span className="muted mono" style={{ fontSize: 10.5, flexShrink: 0 }}>
                    {fmtLocalTime(ev.timestamp)}
                  </span>
                </div>
              ))
            )}
          </div>
        </div>
      )}
    </div>
  );
}
