import { useEffect, useMemo, useState } from "react";
import {
  ArrowRight,
  Check,
  ChevronRight,
  Cpu,
  Radar,
  RefreshCw,
  Trash2,
  Zap,
} from "lucide-react";
import { SegmentedBar } from "../../components/charts/SegmentedBar";
import { MacPopUpButton } from "../../components/ui/MacPopUpButton";
import { MacToggle } from "../../components/ui/MacToggle";
import { clickableRowProps } from "../../lib/a11y";
import type {
  CageMcpStatusOverview,
  ManagedMcpServer,
  McpProbeResult,
  McpSecurityReport,
  StatusSnapshot,
} from "../../types";
import { fmtMoney, fmtTokens, sevLabel, sevTone } from "../../utils";
import { findProbeForServer, SEG_COLORS, SYNC_OPTIONS } from "./types";

interface Props {
  visible: boolean;
  status: StatusSnapshot;
  cageMcpStatus: CageMcpStatusOverview | null;
  registeringCageMcp: boolean;
  mcpSecurity: McpSecurityReport | null;
  probeMap: Map<string, McpProbeResult>;
  probingMcp: boolean;
  activeMcpKey: string | null;
  hasDrawer: boolean;
  loadingPinDiff: string | null;
  canDiffMcpPin: boolean;
  onSelectMcp: (rowKey: string) => void;
  onClearSelection: () => void;
  onToggleMcp: (srv: ManagedMcpServer, dryRun: boolean) => void;
  onUninstallMcp: (srv: ManagedMcpServer, dryRun: boolean) => Promise<boolean>;
  onSyncMcp: (fromId: string, toId: string, dryRun: boolean) => void;
  onOptimizeToolSearch: (dryRun: boolean) => void;
  onRegisterCageMcp: (agentId: string) => Promise<void>;
  onProbeMcpServers: () => Promise<void>;
  onOpenPinDiff: (srv: ManagedMcpServer) => void;
}

export function McpServersTab({
  visible,
  status,
  cageMcpStatus,
  registeringCageMcp,
  mcpSecurity,
  probeMap,
  probingMcp,
  activeMcpKey,
  hasDrawer,
  loadingPinDiff,
  canDiffMcpPin,
  onSelectMcp,
  onClearSelection,
  onToggleMcp,
  onUninstallMcp,
  onSyncMcp,
  onOptimizeToolSearch,
  onRegisterCageMcp,
  onProbeMcpServers,
  onOpenPinDiff,
}: Props) {
  const [mcpFilter, setMcpFilter] = useState<"all" | "idle" | "risk">("all");
  const [syncFrom, setSyncFrom] = useState("claude");
  const [syncTo, setSyncTo] = useState("antigravity");
  const [hoverMcp, setHoverMcp] = useState<string | null>(null);
  const [confirmInlineMcp, setConfirmInlineMcp] = useState<string | null>(null);
  const [uninstallingKey, setUninstallingKey] = useState<string | null>(null);

  useEffect(() => {
    setConfirmInlineMcp(null);
  }, [activeMcpKey, visible]);

  const hub = status.mcp_overview;

  const pinnedCount = mcpSecurity
    ? mcpSecurity.probes.filter((p) => p.pin_status.status === "pinned").length
    : hub.pinned_count ?? 0;
  const tamperedCount =
    mcpSecurity?.probes.filter((p) => p.pin_status.status === "tampered").length ?? 0;
  const hasPinStoreError = Boolean(
    mcpSecurity?.pin_store_error ||
      mcpSecurity?.probes.some((p) => p.pin_status.status === "pin_store_corrupted")
  );
  const poisoningCount = mcpSecurity?.poisoning_findings.length ?? 0;
  const shadowingCount = mcpSecurity?.shadowing_conflicts.length ?? 0;

  const ctxPct = Math.min(100, (hub.effective_tokens / 200_000) * 100);

  const barSegments = useMemo(() => {
    const seen = new Set<string>();
    const list: { id: string; label: string; value: number; color: string }[] = [];
    hub.servers.forEach((s) => {
      if (!s.enabled) return;
      const key = s.name.toLowerCase();
      if (seen.has(key)) return;
      seen.add(key);
      list.push({
        id: key,
        label: `${s.name} · 约 ${fmtTokens(s.estimated_tokens)} Tokens`,
        value: s.estimated_tokens,
        color: SEG_COLORS[list.length % SEG_COLORS.length],
      });
    });
    return list;
  }, [hub.servers]);

  const filteredServers = useMemo(() => {
    return hub.servers.filter((srv) => {
      if (mcpFilter === "idle") return Boolean(srv.idle_bloat);
      if (mcpFilter === "risk") {
        const pr = findProbeForServer(probeMap, srv);
        const pCount = pr
          ? pr.tools.reduce((acc, t) => acc + t.risk_findings.length, 0) +
            (pr.instructions_risk_findings?.length ?? 0)
          : 0;
        return (
          srv.risk_flags.length > 0 ||
          pCount > 0 ||
          pr?.pin_status.status === "tampered" ||
          pr?.pin_status.status === "pin_store_corrupted"
        );
      }
      return true;
    });
  }, [hub.servers, mcpFilter, probeMap]);

  if (!visible) return null;

  return (
    <>
      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
          <div>
            <div style={{ fontWeight: 600, fontSize: 13.5, display: "flex", alignItems: "center", gap: 7, flexWrap: "wrap" }}>
              <span>MCP 上下文 Token 占用</span>
              {(hub.measured_server_count ?? 0) > 0 && (
                <span className="tag emerald">实测 · {hub.measured_server_count}</span>
              )}
              {(hub.idle_bloat_count ?? 0) > 0 && (
                <span className="tag amber">闲置高耗 · {hub.idle_bloat_count}</span>
              )}
            </div>
            <div className="muted" style={{ fontSize: 12, marginTop: 2 }}>
              已启用 <strong className="mono">{hub.enabled_count}</strong> 项 · 每轮预占{" "}
              <strong className="mono" style={{ color: ctxPct > 12 ? "var(--amber)" : "var(--ink-primary)" }}>
                {fmtTokens(hub.effective_tokens)}
              </strong>{" "}
              / 200K · {ctxPct.toFixed(1)}%
              {(hub.monthly_overhead_usd ?? 0) >= 0.01 && (
                <span>
                  {" "}· 预估月开销{" "}
                  <strong className="mono">{fmtMoney(hub.monthly_overhead_usd ?? 0, status.config)}</strong>
                </span>
              )}
              {hub.tool_search_enabled && (
                <span className="tag emerald" style={{ marginLeft: 8 }}>
                  按需加载已开启 · 省约 85%
                </span>
              )}
            </div>
          </div>

          {!hub.tool_search_enabled && hub.total_raw_tokens >= 6000 && (
            <button
              className="btn primary sm"
              onClick={() => onOptimizeToolSearch(false)}
            >
              <Zap size={12} /> 开启按需加载
            </button>
          )}
        </div>

        <SegmentedBar
          segments={barSegments}
          totalCapacity={Math.max(hub.total_raw_tokens, 60_000)}
          height={14}
          highlightId={hoverMcp}
          onHover={setHoverMcp}
        />

        {barSegments.length > 0 && (
          <div style={{ display: "flex", flexWrap: "wrap", gap: 12, fontSize: 11.5 }}>
            {barSegments.map((seg) => (
              <span
                key={seg.id}
                className="secondary"
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: 5,
                  opacity: hoverMcp && hoverMcp !== seg.id ? 0.4 : 1,
                  cursor: "pointer",
                }}
                onMouseEnter={() => setHoverMcp(seg.id)}
                onMouseLeave={() => setHoverMcp(null)}
              >
                <span className="dot" style={{ background: seg.color }} />
                <span className="mono">{seg.label}</span>
              </span>
            ))}
          </div>
        )}

        {hub.duplicate_browser_warning && (
          <div style={{ fontSize: 12, color: "var(--amber)" }}>
            检测到同时启用了 Playwright 与 Chrome DevTools 两个浏览器 MCP，建议关闭其中一个以节省约 4K–7K 上下文。
          </div>
        )}
      </div>

      {cageMcpStatus && (
        <div
          className="card"
          style={{
            padding: "12px 16px",
            display: "flex",
            flexDirection: "column",
            gap: 10,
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
            <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
              <Cpu size={14} style={{ color: "var(--accent)" }} />
              <strong style={{ fontSize: 13 }}>Cage 本地记忆 MCP</strong>
              <span className="muted mono" style={{ fontSize: 11.5 }}>
                {cageMcpStatus.targets.filter((t) => t.registered).length} /{" "}
                {cageMcpStatus.targets.length} 已接入
              </span>
            </div>
            <button
              className="btn primary sm"
              disabled={registeringCageMcp}
              onClick={() => onRegisterCageMcp("all")}
            >
              <Zap size={12} />
              <span>{registeringCageMcp ? "接入中..." : "一键接入全部"}</span>
            </button>
          </div>
          <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
            {cageMcpStatus.targets.map((t) => (
              <button
                key={t.agent_id}
                className={`btn sm ${t.registered ? "ghost" : ""}`}
                style={
                  t.registered
                    ? {
                        borderColor: "var(--emerald-border)",
                        color: "var(--emerald)",
                        background: "var(--emerald-soft)",
                      }
                    : undefined
                }
                disabled={registeringCageMcp}
                title={`${t.config_path}${t.registered ? " · 已注册，点击可刷新路径" : " · 点击一键注册"}`}
                onClick={() => onRegisterCageMcp(t.agent_id)}
              >
                {t.registered && <Check size={11} />}
                <span>{t.label}</span>
              </button>
            ))}
          </div>
        </div>
      )}

      <div
        className="card"
        style={{
          padding: "11px 16px",
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 12,
          flexWrap: "wrap",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
          <span style={{ fontWeight: 600, fontSize: 12.5 }}>跨工具增量同步</span>
          <MacPopUpButton value={syncFrom} options={SYNC_OPTIONS} onChange={setSyncFrom} />
          <ArrowRight size={14} className="muted" />
          <MacPopUpButton value={syncTo} options={SYNC_OPTIONS} onChange={setSyncTo} />
        </div>
        <div style={{ display: "flex", gap: 6 }}>
          <button
            className="btn sm"
            disabled={syncFrom === syncTo}
            onClick={() => onSyncMcp(syncFrom, syncTo, true)}
          >
            演练预览
          </button>
          <button
            className="btn primary sm"
            disabled={syncFrom === syncTo}
            onClick={() => onSyncMcp(syncFrom, syncTo, false)}
          >
            一键同步
          </button>
        </div>
      </div>

      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <Radar size={14} style={{ color: "var(--accent)" }} />
            <strong style={{ fontSize: 13 }}>MCP 工具安全探测与定义锁定</strong>
            <span className={`tag ${pinnedCount > 0 ? "emerald" : "muted"}`}>
              {pinnedCount > 0 || mcpSecurity ? `已锁定 · ${pinnedCount}` : "尚未探测"}
            </span>
            {hasPinStoreError && <span className="tag coral">锁定文件异常</span>}
            {tamperedCount > 0 && <span className="tag coral">定义已变更 · {tamperedCount}</span>}
            {poisoningCount > 0 && <span className="tag coral">工具投毒 · {poisoningCount}</span>}
            {shadowingCount > 0 && <span className="tag amber">工具遮蔽 · {shadowingCount}</span>}
          </div>
          <button
            className="btn primary sm"
            disabled={probingMcp}
            onClick={onProbeMcpServers}
          >
            <RefreshCw size={12} className={probingMcp ? "spin" : ""} />
            <span>{probingMcp ? "探测中..." : "立即探测"}</span>
          </button>
        </div>

        {mcpSecurity?.pin_store_error && (
          <div
            className="kv-code"
            style={{
              fontFamily: "var(--font-sans)",
              borderColor: "var(--coral-border)",
              background: "var(--coral-soft)",
              display: "flex",
              flexDirection: "column",
              gap: 3,
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 7, flexWrap: "wrap" }}>
              <span className="tag coral">高危</span>
              <strong>MCP 锁定文件异常</strong>
            </div>
            <div className="secondary" style={{ fontSize: 11.5 }}>
              {mcpSecurity.pin_store_error}
            </div>
          </div>
        )}

        {mcpSecurity && mcpSecurity.shadowing_conflicts.length > 0 && (
          <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            {mcpSecurity.shadowing_conflicts.map((sc, idx) => {
              const firstSrv = hub.servers.find((s) =>
                sc.servers.some((label) => label === s.name || label.startsWith(`${s.name} `))
              );
              return (
                <div
                  key={`${sc.tool_name}-${idx}`}
                  className={`kv-code ${firstSrv ? "clickable" : ""}`}
                  style={{
                    fontFamily: "var(--font-sans)",
                    borderColor: "var(--amber-border)",
                    background: "var(--amber-soft)",
                    display: "flex",
                    flexDirection: "column",
                    gap: 3,
                    cursor: firstSrv ? "pointer" : "default",
                  }}
                  onClick={() => {
                    if (firstSrv) {
                      onSelectMcp(`${firstSrv.source_id}::${firstSrv.name}`);
                    }
                  }}
                  {...(firstSrv
                    ? clickableRowProps(() => onSelectMcp(`${firstSrv.source_id}::${firstSrv.name}`))
                    : {})}
                >
                  <div style={{ display: "flex", alignItems: "center", gap: 7, flexWrap: "wrap" }}>
                    <span className={`tag ${sevTone(sc.severity)}`}>{sevLabel(sc.severity)}</span>
                    <strong>工具遮蔽冲突 · {sc.tool_name}</strong>
                    <span className="muted mono" style={{ fontSize: 11 }}>{sc.servers.join(" · ")}</span>
                  </div>
                  <div className="secondary" style={{ fontSize: 11.5 }}>{sc.detail}</div>
                </div>
              );
            })}
          </div>
        )}

        {mcpSecurity && mcpSecurity.poisoning_findings.length > 0 && (
          <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            {mcpSecurity.poisoning_findings.map((pf, idx) => {
              const matchedSrv =
                hub.servers.find(
                  (s) =>
                    s.name === pf.server_name &&
                    (s.source_id === pf.source || s.source === pf.source)
                ) ?? hub.servers.find((s) => s.name === pf.server_name);
              return (
                <div
                  key={`${pf.server_name}-${pf.tool_name}-${idx}`}
                  className={`kv-code ${matchedSrv ? "clickable" : ""}`}
                  style={{
                    fontFamily: "var(--font-sans)",
                    borderColor: "var(--coral-border)",
                    background: "var(--coral-soft)",
                    display: "flex",
                    flexDirection: "column",
                    gap: 3,
                    cursor: matchedSrv ? "pointer" : "default",
                  }}
                  onClick={() => {
                    if (matchedSrv) {
                      onSelectMcp(`${matchedSrv.source_id}::${matchedSrv.name}`);
                    }
                  }}
                  {...(matchedSrv
                    ? clickableRowProps(() =>
                        onSelectMcp(`${matchedSrv.source_id}::${matchedSrv.name}`)
                      )
                    : {})}
                >
                  <div style={{ display: "flex", alignItems: "center", gap: 7, flexWrap: "wrap" }}>
                    <span className={`tag ${sevTone(pf.finding.severity)}`}>{sevLabel(pf.finding.severity)}</span>
                    <strong>工具投毒告警 · {pf.server_name} / {pf.tool_name}</strong>
                    <span className="muted mono" style={{ fontSize: 11 }}>{pf.finding.rule_id}</span>
                  </div>
                  <div className="secondary" style={{ fontSize: 11.5 }}>{pf.finding.detail}</div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      <div>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, marginBottom: 6, flexWrap: "wrap" }}>
          <div className="group-caption" style={{ paddingBottom: 0 }}>本地 MCP 服务</div>
          <div style={{ display: "flex", gap: 5 }}>
            {(
              [
                ["all", "全部"],
                ["idle", "闲置高耗"],
                ["risk", "有风险"],
              ] as const
            ).map(([val, label]) => (
              <button
                key={val}
                type="button"
                className={`btn sm ${mcpFilter === val ? "primary" : "ghost"}`}
                onClick={() => setMcpFilter(val)}
              >
                {label}
              </button>
            ))}
          </div>
        </div>
        <div className="inset-group">
          {filteredServers.length === 0 ? (
            <div className="list-row muted" style={{ justifyContent: "center", padding: 26 }}>
              {mcpFilter === "all"
                ? "暂未在 Claude Code、Codex、Antigravity、OpenCode、Cursor 或 Gemini 配置中发现 MCP 服务"
                : "当前筛选条件下无匹配服务"}
            </div>
          ) : (
            filteredServers.map((srv) => {
              const rowKey = `${srv.source_id}::${srv.name}`;
              const nameKey = srv.name.toLowerCase();
              const isSel = activeMcpKey === rowKey;
              const highlighted = hoverMcp === nameKey;
              const probe = findProbeForServer(probeMap, srv);
              const serverPoisonCount = probe
                ? probe.tools.reduce((acc, t) => acc + t.risk_findings.length, 0) +
                  (probe.instructions_risk_findings?.length ?? 0)
                : 0;
              const dotClass = !srv.enabled
                ? "hollow"
                : probe?.pin_status.status === "tampered" ||
                  probe?.pin_status.status === "pin_store_corrupted" ||
                  serverPoisonCount > 0
                ? "coral"
                : srv.risk_flags.length > 0
                ? "amber"
                : srv.health === "online"
                ? "emerald pulse"
                : srv.health === "offline"
                ? "coral"
                : "muted";
              const healthText = !srv.enabled
                ? "已停用"
                : srv.health === "online"
                ? "就绪"
                : srv.health === "offline"
                ? "未响应"
                : "未知";

              return (
                <div
                  key={rowKey}
                  className={`list-row clickable ${isSel || highlighted ? "selected" : ""}`}
                  onMouseEnter={() => setHoverMcp(nameKey)}
                  onMouseLeave={() => setHoverMcp(null)}
                  onClick={() => onSelectMcp(rowKey)}
                  {...clickableRowProps(() => onSelectMcp(rowKey))}
                >
                  <div style={{ display: "flex", alignItems: "center", gap: 11, minWidth: 0, flex: 1 }}>
                    <span className={`dot ${dotClass}`} title={`健康状态：${healthText}`} />
                    <div style={{ minWidth: 0, flex: 1 }}>
                      <div style={{ display: "flex", alignItems: "center", gap: 7, flexWrap: "wrap" }}>
                        <strong style={{ opacity: srv.enabled ? 1 : 0.6 }}>{srv.name}</strong>
                        <span className="tag muted">{srv.source}</span>
                        <span className="muted mono" style={{ fontSize: 11 }}>
                          {srv.transport} · {healthText}
                        </span>
                        {probe && (
                          <span
                            className={`tag ${
                              probe.pin_status.status === "pinned"
                                ? "emerald"
                                : probe.pin_status.status === "tampered" ||
                                  probe.pin_status.status === "pin_store_corrupted"
                                ? "coral"
                                : "muted"
                            }`}
                          >
                            {probe.pin_status.status === "pinned"
                              ? "已锁定"
                              : probe.pin_status.status === "tampered"
                              ? "定义已变更"
                              : probe.pin_status.status === "pin_store_corrupted"
                              ? "锁定文件异常"
                              : "未锁定"}
                          </span>
                        )}
                        {probe?.pin_status.status === "tampered" && canDiffMcpPin && (
                          <button
                            type="button"
                            className="btn ghost sm"
                            style={{ height: 22, padding: "0 7px", fontSize: 11, color: "var(--coral)" }}
                            disabled={loadingPinDiff === rowKey}
                            onClick={(e) => {
                              e.stopPropagation();
                              onOpenPinDiff(srv);
                            }}
                          >
                            {loadingPinDiff === rowKey ? "比对中..." : "查看变更"}
                          </button>
                        )}
                        {serverPoisonCount > 0 && (
                          <span className="tag coral">工具投毒 · {serverPoisonCount}</span>
                        )}
                        {probe && !probe.reachable && (
                          <span className="tag amber">探测未响应</span>
                        )}
                        {srv.risk_flags.map((rf) => (
                          <span key={rf} className="tag amber">
                            {rf}
                          </span>
                        ))}
                      </div>
                      <div className="muted mono truncate" style={{ fontSize: 11, marginTop: 2 }}>
                        {srv.command_or_url}
                      </div>
                    </div>
                  </div>

                  <div
                    style={{ display: "flex", alignItems: "center", gap: 8, flexShrink: 0 }}
                    onClick={(e) => e.stopPropagation()}
                  >
                    {!hasDrawer && (
                      <span className="muted mono" style={{ fontSize: 11.5, display: "inline-flex", alignItems: "center", gap: 5 }}>
                        {srv.idle_bloat && <span className="tag amber">闲置高耗</span>}
                        {srv.tokens_measured ? "" : "~"}
                        {fmtTokens(srv.estimated_tokens)} tok
                        {(srv.monthly_usd_est ?? 0) >= 0.05
                          ? ` · ${fmtMoney(srv.monthly_usd_est ?? 0, status.config)}/月`
                          : ""}
                      </span>
                    )}
                    {confirmInlineMcp === rowKey ? (
                      <span style={{ display: "inline-flex", gap: 4 }}>
                        <button
                          className="btn sm"
                          onClick={() => onUninstallMcp(srv, true)}
                        >
                          演练
                        </button>
                        <button
                          className="btn danger sm"
                          disabled={uninstallingKey !== null}
                          onClick={async () => {
                            if (uninstallingKey !== null) return;
                            setUninstallingKey(rowKey);
                            try {
                              const ok = await onUninstallMcp(srv, false);
                              if (ok) {
                                setConfirmInlineMcp(null);
                                if (isSel) onClearSelection();
                              }
                            } finally {
                              setUninstallingKey(null);
                            }
                          }}
                        >
                          {uninstallingKey === rowKey ? "卸载中" : "确认卸载"}
                        </button>
                        <button
                          className="btn ghost sm"
                          onClick={() => setConfirmInlineMcp(null)}
                        >
                          取消
                        </button>
                      </span>
                    ) : (
                      <>
                        <span className="row-actions-hover">
                          <button
                            className="icon-btn"
                            style={{ color: "var(--coral)" }}
                            title={`从 ${srv.source} 卸载 ${srv.name} · 自动备份`}
                            onClick={() => setConfirmInlineMcp(rowKey)}
                          >
                            <Trash2 size={13} />
                          </button>
                        </span>
                        <MacToggle
                          checked={srv.enabled}
                          onChange={() => onToggleMcp(srv, false)}
                          title={srv.enabled ? "停用该 MCP" : "启用该 MCP"}
                        />
                        <ChevronRight size={14} className="row-chevron" />
                      </>
                    )}
                  </div>
                </div>
              );
            })
          )}
        </div>
      </div>
    </>
  );
}
