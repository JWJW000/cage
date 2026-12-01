import { useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  Check,
  ChevronRight,
  Cpu,
  FileCode2,
  FolderOpen,
  Link2,
  Lock,
  Radar,
  RefreshCw,
  ShieldAlert,
  Sparkles,
  Trash2,
  Unlock,
  Zap,
} from "lucide-react";
import { SegmentedBar } from "../components/charts/SegmentedBar";
import { InspectorDrawer } from "../components/ui/InspectorDrawer";
import { MacPopUpButton } from "../components/ui/MacPopUpButton";
import { MacToggle } from "../components/ui/MacToggle";
import { SegmentedControl } from "../components/ui/SegmentedControl";
import type {
  AgentUninstallPlan,
  CageMcpStatusOverview,
  DetectedAgent,
  ManagedMcpServer,
  McpProbeResult,
  McpSecurityReport,
  SkillRuleItem,
  StatusSnapshot,
} from "../types";
import { fmtBytes, fmtTokens, sevLabel, sevTone } from "../utils";

const SYNC_OPTIONS = [
  { value: "claude", label: "Claude Code" },
  { value: "codex", label: "Codex CLI" },
  { value: "antigravity", label: "Antigravity" },
  { value: "opencode", label: "OpenCode" },
  { value: "zcode", label: "ZCode" },
  { value: "pi", label: "Pi / Oh-My-Pi" },
  { value: "copilot", label: "GitHub Copilot" },
  { value: "cursor", label: "Cursor" },
  { value: "gemini", label: "Gemini CLI" },
  { value: "claude-desktop", label: "Claude Desktop" },
  { value: "windsurf", label: "Windsurf" },
  { value: "trae", label: "Trae" },
];

const AGENT_CAT_LABELS: Record<string, string> = {
  cli: "终端 CLI",
  ide: "AI IDE",
  desktop: "桌面端",
  orchestrator: "编排中枢",
  extension: "扩展插件",
};

const SEG_COLORS = [
  "var(--accent)",
  "var(--indigo)",
  "var(--teal)",
  "var(--emerald)",
  "var(--amber)",
];

type SelectedItem =
  | { kind: "agent"; id: string }
  | { kind: "mcp"; key: string }
  | { kind: "skill"; path: string };

interface Props {
  status: StatusSnapshot;
  onToggleMcp: (srv: ManagedMcpServer, dryRun: boolean) => void;
  onUninstallMcp: (srv: ManagedMcpServer, dryRun: boolean) => Promise<boolean>;
  onSyncMcp: (fromId: string, toId: string, dryRun: boolean) => void;
  onOptimizeToolSearch: (dryRun: boolean) => void;
  onUninstallSkill: (item: SkillRuleItem, dryRun: boolean) => Promise<boolean>;
  onLoadAgentUninstallPlan: (agent: DetectedAgent) => Promise<AgentUninstallPlan | null>;
  onUninstallAgent: (
    agent: DetectedAgent,
    removeConfig: boolean,
    dryRun: boolean
  ) => Promise<boolean>;
  cageMcpStatus: CageMcpStatusOverview | null;
  registeringCageMcp: boolean;
  onRegisterCageMcp: (agentId: string) => Promise<void>;
  mcpSecurity: McpSecurityReport | null;
  probingMcp: boolean;
  pinningKey: string | null;
  onProbeMcpServers: () => Promise<void>;
  onPinMcpServer: (srv: ManagedMcpServer) => Promise<void>;
  onUnpinMcpServer: (srv: ManagedMcpServer) => Promise<void>;
  onOpenPath: (path: string) => void;
}

export function McpSkillsView({
  status,
  onToggleMcp,
  onUninstallMcp,
  onSyncMcp,
  onOptimizeToolSearch,
  onUninstallSkill,
  onLoadAgentUninstallPlan,
  onUninstallAgent,
  cageMcpStatus,
  registeringCageMcp,
  onRegisterCageMcp,
  mcpSecurity,
  probingMcp,
  pinningKey,
  onProbeMcpServers,
  onPinMcpServer,
  onUnpinMcpServer,
  onOpenPath,
}: Props) {
  const [subTab, setSubTab] = useState<"agents" | "mcp" | "skills">("agents");
  const [agentFilter, setAgentFilter] = useState<string>("all");
  const [syncFrom, setSyncFrom] = useState("claude");
  const [syncTo, setSyncTo] = useState("antigravity");
  const [hoverMcp, setHoverMcp] = useState<string | null>(null);

  const [selected, setSelected] = useState<SelectedItem | null>(null);
  const [confirmInlineMcp, setConfirmInlineMcp] = useState<string | null>(null);
  const [confirmDrawerUninstall, setConfirmDrawerUninstall] = useState(false);
  const [removeAgentConfig, setRemoveAgentConfig] = useState(false);
  const [agentPlan, setAgentPlan] = useState<AgentUninstallPlan | null>(null);
  const [loadingPlan, setLoadingPlan] = useState(false);
  const [uninstalling, setUninstalling] = useState(false);

  const hub = status.mcp_overview;
  const agents = status.detected_agents;
  const runningAgentCount = agents.filter((a) => a.running).length;

  const visibleAgents = useMemo(() => {
    if (agentFilter === "all") return agents;
    if (agentFilter === "running") return agents.filter((a) => a.running);
    return agents.filter((a) => a.category === agentFilter);
  }, [agents, agentFilter]);

  const activeAgent = useMemo(
    () =>
      selected?.kind === "agent"
        ? agents.find((a) => a.id === selected.id) ?? null
        : null,
    [agents, selected]
  );

  const activeMcp = useMemo(
    () =>
      selected?.kind === "mcp"
        ? hub.servers.find((s) => `${s.source_id}::${s.name}` === selected.key) ?? null
        : null,
    [hub.servers, selected]
  );

  const findProbeForServer = (srv: ManagedMcpServer): McpProbeResult | undefined =>
    mcpSecurity?.probes.find(
      (p) => p.server_name === srv.name && (p.source_id === srv.source_id || p.source === srv.source)
    );

  const activeMcpProbe = activeMcp ? findProbeForServer(activeMcp) : undefined;
  const pinnedCount = mcpSecurity?.probes.filter((p) => p.pin_status.status === "pinned").length ?? 0;
  const tamperedCount =
    mcpSecurity?.probes.filter((p) => p.pin_status.status === "tampered").length ?? 0;
  const hasPinStoreError = Boolean(
    mcpSecurity?.pin_store_error ||
      mcpSecurity?.probes.some((p) => p.pin_status.status === "pin_store_corrupted")
  );
  const poisoningCount = mcpSecurity?.poisoning_findings.length ?? 0;
  const shadowingCount = mcpSecurity?.shadowing_conflicts.length ?? 0;

  const activeSkill = useMemo(
    () =>
      selected?.kind === "skill"
        ? hub.skills.find((s) => s.path === selected.path) ?? null
        : null,
    [hub.skills, selected]
  );

  // Reset sub-state when switching selection or tabs
  useEffect(() => {
    setConfirmDrawerUninstall(false);
    setRemoveAgentConfig(false);
    setConfirmInlineMcp(null);
  }, [selected, subTab]);

  const activeAgentId = activeAgent?.id ?? null;
  const activeAgentRef = useRef<DetectedAgent | null>(activeAgent);
  activeAgentRef.current = activeAgent;

  // Load agent uninstall plan only when the selected Agent ID changes (prevents 20s poll skeleton flash)
  useEffect(() => {
    const target = activeAgentRef.current;
    if (!activeAgentId || !target) {
      setAgentPlan(null);
      setLoadingPlan(false);
      return;
    }
    let cancelled = false;
    setLoadingPlan(true);
    setAgentPlan(null);
    onLoadAgentUninstallPlan(target)
      .then((plan) => {
        if (!cancelled) setAgentPlan(plan);
      })
      .finally(() => {
        if (!cancelled) setLoadingPlan(false);
      });
    return () => {
      cancelled = true;
    };
  }, [activeAgentId, onLoadAgentUninstallPlan]);

  const ctxPct = Math.min(100, (hub.effective_tokens / 200_000) * 100);

  // Unique enabled servers for segmented context bar
  const barSegments = (() => {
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
  })();

  const hasDrawer = Boolean(activeAgent || activeMcp || activeSkill);

  const agentCanExecute = Boolean(
    agentPlan &&
      !agentPlan.protected &&
      !agentPlan.running &&
      (agentPlan.program_items.length > 0 ||
        (removeAgentConfig && agentPlan.config_items.length > 0))
  );

  const agentPlannedBytes = agentPlan
    ? agentPlan.total_program_bytes + (removeAgentConfig ? agentPlan.total_config_bytes : 0)
    : 0;

  return (
    <div className="split-pane">
      <div className="split-main">
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 10,
            flexWrap: "wrap",
          }}
        >
          <SegmentedControl
            value={subTab}
            onChange={(t) => {
              setSubTab(t);
              setSelected(null);
            }}
            options={[
              { value: "agents", label: `本机 Agent · ${agents.length}` },
              { value: "mcp", label: `MCP 服务 · ${hub.servers.length}` },
              { value: "skills", label: `规则与技能 · ${hub.skills.length}` },
            ]}
          />
          {subTab === "agents" && (
            <span className="muted" style={{ fontSize: 12 }}>
              {agents.length} 个 Agent · {runningAgentCount} 运行中
            </span>
          )}
        </div>

        {/* TAB 1: Local Agents Panorama */}
        {subTab === "agents" && (
          <>
            <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
              {[
                ["all", `全部 · ${agents.length}`],
                ["running", `运行中 · ${runningAgentCount}`],
                ["ide", "AI IDE"],
                ["cli", "终端 CLI"],
                ["desktop", "桌面端"],
                ["orchestrator", "编排中枢"],
              ].map(([val, label]) => (
                <button
                  key={val}
                  className={`btn sm ${agentFilter === val ? "primary" : "ghost"}`}
                  onClick={() => setAgentFilter(val)}
                >
                  {label}
                </button>
              ))}
            </div>

            <div className="skills-grid">
              {visibleAgents.map((ag) => {
                const isSel = activeAgent?.id === ag.id;
                const openTarget = ag.config_dir ?? ag.app_or_bin_path;
                return (
                  <div
                    key={ag.id}
                    className={`skill-card ${isSel ? "selected" : ""}`}
                    onClick={() => setSelected({ kind: "agent", id: ag.id })}
                  >
                    <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                      <span style={{ display: "inline-flex", alignItems: "center", gap: 7, minWidth: 0 }}>
                        <span className={`dot ${ag.running ? "emerald pulse" : "hollow"}`} />
                        <strong className="truncate">{ag.name}</strong>
                      </span>
                      <span className={`tag ${ag.running ? "emerald" : "muted"}`} style={{ flexShrink: 0 }}>
                        {ag.running ? "运行中" : AGENT_CAT_LABELS[ag.category] ?? ag.category}
                      </span>
                    </div>

                    <div className="secondary" style={{ fontSize: 12, lineHeight: 1.45 }}>
                      {ag.summary}
                    </div>

                    <div style={{ display: "flex", gap: 5, flexWrap: "wrap", marginTop: 2 }}>
                      {ag.mcp_count > 0 && <span className="tag accent">MCP {ag.mcp_count}</span>}
                      {ag.skills_count > 0 && <span className="tag indigo">技能 {ag.skills_count}</span>}
                      {ag.rules_count > 0 && <span className="tag muted">规则 {ag.rules_count}</span>}
                      {ag.memory_sources_count > 0 && (
                        <span className="tag muted">记忆源 {ag.memory_sources_count}</span>
                      )}
                      {ag.hook_supported && (
                        <span className={`tag ${ag.hook_installed ? "emerald" : "amber"}`}>
                          {ag.hook_installed ? "护栏已布防" : "支持护栏"}
                        </span>
                      )}
                    </div>

                    <div
                      className="muted mono"
                      style={{
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "space-between",
                        gap: 6,
                        fontSize: 11,
                        marginTop: "auto",
                        paddingTop: 6,
                        borderTop: "1px solid var(--hairline)",
                      }}
                    >
                      <span className="truncate">{openTarget ?? "已安装"}</span>
                      <span
                        style={{ display: "inline-flex", alignItems: "center", gap: 2, flexShrink: 0 }}
                        onClick={(e) => e.stopPropagation()}
                      >
                        {openTarget && (
                          <button
                            type="button"
                            className="icon-btn"
                            style={{ width: 22, height: 22 }}
                            title={`在访达中打开 ${openTarget}`}
                            onClick={() => onOpenPath(openTarget)}
                          >
                            <FolderOpen size={11} />
                          </button>
                        )}
                        <button
                          type="button"
                          className="icon-btn"
                          style={{ width: 22, height: 22, color: "var(--coral)" }}
                          title={`管理与卸载 ${ag.name}`}
                          onClick={() => setSelected({ kind: "agent", id: ag.id })}
                        >
                          <Trash2 size={11} />
                        </button>
                      </span>
                    </div>
                  </div>
                );
              })}
            </div>
          </>
        )}

        {/* TAB 2: MCP Servers */}
        {subTab === "mcp" && (
          <>
            {/* Hero Context Token Tax Card */}
            <div className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
                <div>
                  <div style={{ fontWeight: 600, fontSize: 13.5 }}>
                    MCP 上下文 Token 占用估算
                  </div>
                  <div className="muted" style={{ fontSize: 12, marginTop: 2 }}>
                    已启用 <strong className="mono">{hub.enabled_count}</strong> 项 · 实际每轮预占约{" "}
                    <strong className="mono" style={{ color: ctxPct > 12 ? "var(--amber)" : "var(--ink-primary)" }}>
                      {fmtTokens(hub.effective_tokens)}
                    </strong>{" "}
                    / 200K · {ctxPct.toFixed(1)}%
                    {hub.tool_search_enabled && (
                      <span className="tag emerald" style={{ marginLeft: 8 }}>
                        已开启按需加载 · 省约 85%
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

            {/* Built-in Cage Local Code-Graph & Memory MCP Registration Strip */}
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
                      {cageMcpStatus.targets.length} 已接入 · 6 个图谱与记忆工具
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

            {/* Custom MacPopUpButton Sync Strip */}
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

            {/* MCP Security Probe & Pin Summary Card */}
            <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
                <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                  <Radar size={14} style={{ color: "var(--accent)" }} />
                  <strong style={{ fontSize: 13 }}>MCP 工具安全探测与定义锁定</strong>
                  <span className="tag emerald">已锁定 · {pinnedCount}</span>
                  {hasPinStoreError && (
                    <span className="tag coral">锁定文件异常</span>
                  )}
                  {tamperedCount > 0 && (
                    <span className="tag coral">定义已变更 · {tamperedCount}</span>
                  )}
                  {poisoningCount > 0 && (
                    <span className="tag coral">工具投毒 · {poisoningCount}</span>
                  )}
                  {shadowingCount > 0 && (
                    <span className="tag amber">工具遮蔽 · {shadowingCount}</span>
                  )}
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
                  {mcpSecurity.shadowing_conflicts.map((sc, idx) => (
                    <div
                      key={`${sc.tool_name}-${idx}`}
                      className="kv-code"
                      style={{
                        fontFamily: "var(--font-sans)",
                        borderColor: "var(--amber-border)",
                        background: "var(--amber-soft)",
                        display: "flex",
                        flexDirection: "column",
                        gap: 3,
                      }}
                    >
                      <div style={{ display: "flex", alignItems: "center", gap: 7, flexWrap: "wrap" }}>
                        <span className={`tag ${sevTone(sc.severity)}`}>{sevLabel(sc.severity)}</span>
                        <strong>工具遮蔽冲突 · {sc.tool_name}</strong>
                        <span className="muted mono" style={{ fontSize: 11 }}>{sc.servers.join(" · ")}</span>
                      </div>
                      <div className="secondary" style={{ fontSize: 11.5 }}>{sc.detail}</div>
                    </div>
                  ))}
                </div>
              )}

              {mcpSecurity && mcpSecurity.poisoning_findings.length > 0 && (
                <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                  {mcpSecurity.poisoning_findings.map((pf, idx) => (
                    <div
                      key={`${pf.server_name}-${pf.tool_name}-${idx}`}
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
                        <span className={`tag ${sevTone(pf.finding.severity)}`}>{sevLabel(pf.finding.severity)}</span>
                        <strong>工具投毒告警 · {pf.server_name} / {pf.tool_name}</strong>
                        <span className="muted mono" style={{ fontSize: 11 }}>{pf.finding.rule_id}</span>
                      </div>
                      <div className="secondary" style={{ fontSize: 11.5 }}>{pf.finding.detail}</div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* MCP Grouped List */}
            <div>
              <div className="group-caption">本地 MCP 服务</div>
              <div className="inset-group">
                {hub.servers.length === 0 ? (
                  <div className="list-row muted" style={{ justifyContent: "center", padding: 26 }}>
                    暂未在 Claude Code、Codex、Antigravity、OpenCode、Cursor 或 Gemini 配置中发现 MCP 服务
                  </div>
                ) : (
                  hub.servers.map((srv) => {
                    const rowKey = `${srv.source_id}::${srv.name}`;
                    const nameKey = srv.name.toLowerCase();
                    const isSel = activeMcp && `${activeMcp.source_id}::${activeMcp.name}` === rowKey;
                    const highlighted = hoverMcp === nameKey;
                    const probe = findProbeForServer(srv);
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
                        onClick={() => setSelected({ kind: "mcp", key: rowKey })}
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
                            <span className="muted mono" style={{ fontSize: 11.5 }}>
                              ~{fmtTokens(srv.estimated_tokens)} tok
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
                                onClick={async () => {
                                  const ok = await onUninstallMcp(srv, false);
                                  if (ok) {
                                    setConfirmInlineMcp(null);
                                    if (isSel) setSelected(null);
                                  }
                                }}
                              >
                                确认卸载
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
                                  title={`从 ${srv.source} 卸载 ${srv.name}（自动备份）`}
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
        )}

        {/* TAB 3: Rules & Skills */}
        {subTab === "skills" && (
          <div>
            <div className="group-caption">
              规则与技能
            </div>
            {hub.skills.length === 0 ? (
              <div className="card muted" style={{ textAlign: "center", padding: 28 }}>
                暂未发现本地 CLAUDE.md、AGENTS.md 或 Skills 技能文件
              </div>
            ) : (
              <div className="skills-grid">
                {hub.skills.map((item) => {
                  const isSel = activeSkill?.path === item.path;
                  return (
                    <div
                      key={item.path}
                      className={`skill-card ${isSel ? "selected" : ""}`}
                      onClick={() => setSelected({ kind: "skill", path: item.path })}
                    >
                      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                        <span style={{ display: "inline-flex", alignItems: "center", gap: 6, fontWeight: 600, minWidth: 0, flex: 1 }}>
                          {item.kind === "skill" ? (
                            <Sparkles size={13} style={{ color: "var(--indigo)", flexShrink: 0 }} />
                          ) : (
                            <FileCode2 size={13} style={{ color: "var(--accent)", flexShrink: 0 }} />
                          )}
                          <span className="truncate">{item.name}</span>
                        </span>
                        <span style={{ display: "inline-flex", gap: 4, flexShrink: 0 }}>
                          {item.is_symlink && (
                            <span className="tag muted" title={`软链指向 ${item.symlink_target ?? ""}`}>
                              <Link2 size={10} /> 软链
                            </span>
                          )}
                          <span className={`tag ${item.kind === "skill" ? "indigo" : "accent"}`}>
                            {item.kind === "skill" ? "技能" : "规则"}
                          </span>
                        </span>
                      </div>
                      <div className="secondary" style={{ fontSize: 12, lineHeight: 1.45 }}>
                        {item.summary}
                      </div>
                      <div
                        className="muted mono"
                        style={{
                          display: "flex",
                          alignItems: "center",
                          justifyContent: "space-between",
                          gap: 6,
                          fontSize: 11,
                          marginTop: "auto",
                          paddingTop: 6,
                          borderTop: "1px solid var(--hairline)",
                        }}
                      >
                        <span className="truncate">
                          {item.source} · {fmtBytes(item.size_bytes)} · ~{fmtTokens(item.estimated_tokens)} tok
                        </span>
                        <span
                          style={{ display: "inline-flex", gap: 2, flexShrink: 0 }}
                          onClick={(e) => e.stopPropagation()}
                        >
                          <button
                            type="button"
                            className="icon-btn"
                            style={{ width: 22, height: 22 }}
                            title="打开原文件"
                            onClick={() => onOpenPath(item.path)}
                          >
                            <FolderOpen size={11} />
                          </button>
                          <button
                            type="button"
                            className="icon-btn"
                            style={{ width: 22, height: 22, color: "var(--coral)" }}
                            title={`卸载 ${item.name}`}
                            onClick={() => setSelected({ kind: "skill", path: item.path })}
                          >
                            <Trash2 size={11} />
                          </button>
                        </span>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Right-Side Inspector Drawer for Agent / MCP / Skill Uninstall & Details */}
      {activeAgent && (
        <InspectorDrawer
          title={`Agent 管理 · ${activeAgent.name}`}
          onClose={() => setSelected(null)}
        >
          <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
            <span className={`tag ${activeAgent.running ? "emerald" : "muted"}`}>
              {activeAgent.running ? "运行中" : "未运行"}
            </span>
            <span className="tag accent">
              {AGENT_CAT_LABELS[activeAgent.category] ?? activeAgent.category}
            </span>
            {activeAgent.hook_installed && <span className="tag emerald">护栏已布防</span>}
          </div>

          <div className="secondary" style={{ fontSize: 12, lineHeight: 1.5 }}>
            {activeAgent.summary}
          </div>

          {activeAgent.app_or_bin_path && (
            <div className="kv-block">
              <span className="kv-label">程序 / CLI 路径</span>
              <div className="kv-code">{activeAgent.app_or_bin_path}</div>
            </div>
          )}

          {activeAgent.config_dir && (
            <div className="kv-block">
              <span className="kv-label">配置目录</span>
              <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                <div className="kv-code" style={{ flex: 1, minWidth: 0 }}>
                  {activeAgent.config_dir}
                </div>
                <button
                  className="btn sm"
                  style={{ flexShrink: 0 }}
                  onClick={() => onOpenPath(activeAgent.config_dir!)}
                >
                  <FolderOpen size={12} /> 打开
                </button>
              </div>
            </div>
          )}

          <div style={{ borderTop: "1px solid var(--hairline)", paddingTop: 12, display: "flex", flexDirection: "column", gap: 10 }}>
            <div style={{ fontWeight: 600, fontSize: 12.5, display: "flex", alignItems: "center", gap: 6 }}>
              <Trash2 size={13} style={{ color: "var(--coral)" }} />
              <span>卸载计划</span>
            </div>

            {loadingPlan ? (
              <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                <div className="skeleton" style={{ height: 42 }} />
                <div className="skeleton" style={{ height: 34 }} />
              </div>
            ) : !agentPlan ? (
              <div className="muted" style={{ fontSize: 12 }}>
                暂未能读取卸载计划
              </div>
            ) : (
              <>
                {agentPlan.warnings.map((w, idx) => (
                  <div
                    key={idx}
                    className="kv-code"
                    style={{
                      fontFamily: "var(--font-sans)",
                      borderColor: agentPlan.protected || agentPlan.running ? "var(--coral-border)" : "var(--amber-border)",
                      background: agentPlan.protected || agentPlan.running ? "var(--coral-soft)" : "var(--amber-soft)",
                      color: agentPlan.protected || agentPlan.running ? "var(--coral)" : "var(--amber)",
                      display: "flex",
                      alignItems: "flex-start",
                      gap: 7,
                    }}
                  >
                    <AlertTriangle size={13} style={{ flexShrink: 0, marginTop: 2 }} />
                    <span>{w}</span>
                  </div>
                ))}

                {!agentPlan.protected && (
                  <>
                    <div className="kv-block">
                      <span className="kv-label">
                        程序本体 · {agentPlan.program_items.length} 项 · {fmtBytes(agentPlan.total_program_bytes)}
                      </span>
                      {agentPlan.program_items.length === 0 ? (
                        <div className="muted" style={{ fontSize: 12 }}>
                          未检测到独立 .app 或 CLI 可执行程序
                        </div>
                      ) : (
                        <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
                          {agentPlan.program_items.map((item, idx) => (
                            <div key={idx} className="kv-code" style={{ display: "flex", flexDirection: "column", gap: 2 }}>
                              <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
                                <strong style={{ fontFamily: "var(--font-sans)" }}>{item.label}</strong>
                                {item.size_bytes > 0 && (
                                  <span className="muted" style={{ flexShrink: 0 }}>
                                    {fmtBytes(item.size_bytes)}
                                  </span>
                                )}
                              </div>
                              <div className="muted" style={{ fontSize: 10.5 }}>
                                {item.command_preview ?? item.path}
                              </div>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>

                    {agentPlan.config_items.length > 0 && (
                      <div className="kv-block">
                        <label
                          style={{
                            display: "flex",
                            alignItems: "center",
                            justifyContent: "space-between",
                            gap: 8,
                            cursor: "pointer",
                            padding: "6px 8px",
                            borderRadius: 7,
                            background: "var(--bg-well)",
                            border: "1px solid var(--border-subtle)",
                          }}
                        >
                          <div>
                            <div style={{ fontSize: 12, fontWeight: 500 }}>同时清理配置与记忆目录</div>
                            <div className="muted" style={{ fontSize: 11 }}>
                              {agentPlan.config_items.length} 项 · {fmtBytes(agentPlan.total_config_bytes)}
                            </div>
                          </div>
                          <MacToggle checked={removeAgentConfig} onChange={setRemoveAgentConfig} />
                        </label>

                        {removeAgentConfig && (
                          <div style={{ display: "flex", flexDirection: "column", gap: 5, marginTop: 4 }}>
                            {agentPlan.config_items.map((item, idx) => (
                              <div
                                key={idx}
                                className="kv-code"
                                style={{
                                  borderColor: "var(--amber-border)",
                                  display: "flex",
                                  justifyContent: "space-between",
                                  gap: 8,
                                }}
                              >
                                <span className="truncate">{item.label}</span>
                                <span className="muted" style={{ flexShrink: 0 }}>
                                  {fmtBytes(item.size_bytes)}
                                </span>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    )}

                    {confirmDrawerUninstall && (
                      <div
                        className="kv-code"
                        style={{
                          fontFamily: "var(--font-sans)",
                          borderColor: "var(--coral-border)",
                          background: "var(--coral-soft)",
                          display: "flex",
                          flexDirection: "column",
                          gap: 8,
                        }}
                      >
                        <div style={{ fontSize: 12, color: "var(--coral)" }}>
                          确认卸载「{activeAgent.name}」？
                          {removeAgentConfig ? "将同时移除配置与记忆目录。" : "将保留配置目录。"}
                        </div>
                        <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                          <button
                            className="btn danger sm"
                            disabled={uninstalling}
                            onClick={async () => {
                              setUninstalling(true);
                              try {
                                const ok = await onUninstallAgent(activeAgent, removeAgentConfig, false);
                                if (ok) {
                                  setConfirmDrawerUninstall(false);
                                  setSelected(null);
                                }
                              } finally {
                                setUninstalling(false);
                              }
                            }}
                          >
                            {uninstalling ? "卸载中..." : "确认卸载"}
                          </button>
                          <button
                            className="btn ghost sm"
                            onClick={() => setConfirmDrawerUninstall(false)}
                          >
                            取消
                          </button>
                        </div>
                      </div>
                    )}

                    <div style={{ display: "flex", gap: 6, flexWrap: "wrap", paddingTop: 2 }}>
                      <button
                        className="btn sm"
                        disabled={
                          uninstalling ||
                          (agentPlan.program_items.length === 0 &&
                            (!removeAgentConfig || agentPlan.config_items.length === 0))
                        }
                        onClick={() => onUninstallAgent(activeAgent, removeAgentConfig, true)}
                      >
                        演练预览
                      </button>
                      <button
                        className="btn danger sm"
                        disabled={!agentCanExecute || uninstalling}
                        onClick={() => setConfirmDrawerUninstall((v) => !v)}
                      >
                        <Trash2 size={12} />{" "}
                        {removeAgentConfig ? "彻底卸载" : "卸载程序"}
                        {agentPlannedBytes > 0 ? ` · ${fmtBytes(agentPlannedBytes)}` : ""}
                      </button>
                    </div>
                  </>
                )}
              </>
            )}
          </div>
        </InspectorDrawer>
      )}

      {activeMcp && (
        <InspectorDrawer
          title={`MCP 详情 · ${activeMcp.name}`}
          onClose={() => setSelected(null)}
        >
          <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
            <span className={`tag ${activeMcp.enabled ? "emerald" : "muted"}`}>
              {activeMcp.enabled ? "已启用" : "已停用"}
            </span>
            <span className="tag accent">{activeMcp.source}</span>
            <span className="tag muted">{activeMcp.transport}</span>
          </div>

          <div className="kv-block">
            <span className="kv-label">启动命令 / 服务端点</span>
            <div className="kv-code">{activeMcp.command_or_url}</div>
          </div>

          <div className="kv-block">
            <span className="kv-label">所属配置文件</span>
            <div className="kv-code">{activeMcp.config_path}</div>
          </div>

          <div className="kv-block">
            <span className="kv-label">上下文开销估算</span>
            <div className="kv-code">
              约 {fmtTokens(activeMcp.estimated_tokens)} Tokens · 约 {activeMcp.tool_count_est} 个工具
            </div>
          </div>

          {activeMcp.risk_flags.length > 0 && (
            <div className="kv-block">
              <span className="kv-label">安全风险提示</span>
              <div className="kv-code" style={{ color: "var(--amber)", borderColor: "var(--amber-border)" }}>
                {activeMcp.risk_flags.join(" · ")}
              </div>
            </div>
          )}

          {/* Tool Schema Pinning & Probed Tool Inventory */}
          <div className="kv-block">
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
              <span className="kv-label">工具定义锁定</span>
              {activeMcpProbe && (
                <span
                  className={`tag ${
                    activeMcpProbe.pin_status.status === "pinned"
                      ? "emerald"
                      : activeMcpProbe.pin_status.status === "tampered" ||
                        activeMcpProbe.pin_status.status === "pin_store_corrupted"
                      ? "coral"
                      : "muted"
                  }`}
                >
                  {activeMcpProbe.pin_status.status === "pinned"
                    ? "已锁定"
                    : activeMcpProbe.pin_status.status === "tampered"
                    ? "定义已变更"
                    : activeMcpProbe.pin_status.status === "pin_store_corrupted"
                    ? "锁定文件异常"
                    : "未锁定"}
                </span>
              )}
            </div>
            {activeMcpProbe?.pin_status.status === "tampered" && (
              <div className="kv-code" style={{ color: "var(--coral)", borderColor: "var(--coral-border)" }}>
                已锁定指纹：{activeMcpProbe.pin_status.pinned_sha256.slice(0, 12)}
                {"\n"}当前指纹：{activeMcpProbe.pin_status.current_sha256.slice(0, 12)}
              </div>
            )}
            {activeMcpProbe?.pin_status.status === "pin_store_corrupted" && (
              <div className="kv-code" style={{ color: "var(--coral)", borderColor: "var(--coral-border)" }}>
                {activeMcpProbe.pin_status.error}
              </div>
            )}
            {activeMcpProbe?.error && (
              <div className="kv-code" style={{ color: "var(--amber)", borderColor: "var(--amber-border)" }}>
                {activeMcpProbe.error}
              </div>
            )}
            <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginTop: 4 }}>
              <button
                className="btn primary sm"
                disabled={pinningKey === `${activeMcp.source_id}::${activeMcp.name}`}
                onClick={() => onPinMcpServer(activeMcp)}
              >
                <Lock size={11} />
                <span>
                  {activeMcpProbe?.pin_status.status === "tampered"
                    ? "重新锁定"
                    : activeMcpProbe?.pin_status.status === "pinned"
                    ? "刷新锁定"
                    : "锁定定义"}
                </span>
              </button>
              {(activeMcpProbe?.pin_status.status === "pinned" ||
                activeMcpProbe?.pin_status.status === "tampered") && (
                <button
                  className="btn ghost sm"
                  disabled={pinningKey === `${activeMcp.source_id}::${activeMcp.name}`}
                  onClick={() => onUnpinMcpServer(activeMcp)}
                >
                  <Unlock size={11} /> 解除锁定
                </button>
              )}
            </div>
          </div>

          {activeMcpProbe && activeMcpProbe.tools.length > 0 && (
            <div className="kv-block">
              <span className="kv-label">探测工具清单 · {activeMcpProbe.tools.length}</span>
              <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                {activeMcpProbe.tools.map((tool) => (
                  <div key={tool.name} className="kv-code" style={{ fontFamily: "var(--font-sans)", display: "flex", flexDirection: "column", gap: 4 }}>
                    <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
                      <strong className="mono" style={{ fontSize: 11.5 }}>{tool.name}</strong>
                      {tool.risk_findings.length > 0 ? (
                        <span className="tag coral">风险 · {tool.risk_findings.length}</span>
                      ) : (
                        <span className="tag emerald">正常</span>
                      )}
                    </div>
                    {tool.description && (
                      <div className="muted" style={{ fontSize: 11, lineHeight: 1.4 }}>
                        {tool.description}
                      </div>
                    )}
                    {tool.risk_findings.map((rf, idx) => (
                      <div
                        key={`${rf.rule_id}-${idx}`}
                        style={{
                          fontSize: 11,
                          color: "var(--coral)",
                          borderTop: "1px solid var(--hairline)",
                          paddingTop: 4,
                        }}
                      >
                        <span className="mono">{rf.rule_id}</span> · {rf.detail}
                        {rf.matched_snippet && (
                          <div className="mono muted" style={{ fontSize: 10.5, marginTop: 2 }}>
                            {rf.matched_snippet}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                ))}
              </div>
            </div>
          )}

          {confirmDrawerUninstall && (
            <div
              className="kv-code"
              style={{
                fontFamily: "var(--font-sans)",
                borderColor: "var(--coral-border)",
                background: "var(--coral-soft)",
                display: "flex",
                flexDirection: "column",
                gap: 8,
              }}
            >
              <div style={{ fontSize: 12, color: "var(--coral)" }}>
                确认从「{activeMcp.source}」移除 MCP「{activeMcp.name}」？
              </div>
              <div style={{ display: "flex", gap: 6 }}>
                <button
                  className="btn danger sm"
                  disabled={uninstalling}
                  onClick={async () => {
                    setUninstalling(true);
                    try {
                      const ok = await onUninstallMcp(activeMcp, false);
                      if (ok) {
                        setConfirmDrawerUninstall(false);
                        setSelected(null);
                      }
                    } finally {
                      setUninstalling(false);
                    }
                  }}
                >
                  确认卸载
                </button>
                <button className="btn ghost sm" onClick={() => setConfirmDrawerUninstall(false)}>
                  取消
                </button>
              </div>
            </div>
          )}

          <div style={{ display: "flex", gap: 6, flexWrap: "wrap", paddingTop: 4 }}>
            <button className="btn sm" onClick={() => onToggleMcp(activeMcp, false)}>
              {activeMcp.enabled ? "暂时停用" : "重新启用"}
            </button>
            <button className="btn sm" onClick={() => onUninstallMcp(activeMcp, true)}>
              演练卸载
            </button>
            <button
              className="btn danger sm"
              onClick={() => setConfirmDrawerUninstall((v) => !v)}
            >
              <Trash2 size={12} /> 卸载此 MCP
            </button>
          </div>
        </InspectorDrawer>
      )}

      {activeSkill && (
        <InspectorDrawer
          title={`${activeSkill.kind === "skill" ? "技能" : "规则"}详情 · ${activeSkill.name}`}
          onClose={() => setSelected(null)}
        >
          <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
            <span className={`tag ${activeSkill.kind === "skill" ? "indigo" : "accent"}`}>
              {activeSkill.kind === "skill" ? "Agent 技能" : "全局规则"}
            </span>
            <span className="tag muted">{activeSkill.source}</span>
            {activeSkill.is_symlink && (
              <span className="tag accent">
                <Link2 size={10} /> 软链接
              </span>
            )}
          </div>

          <div className="secondary" style={{ fontSize: 12, lineHeight: 1.5 }}>
            {activeSkill.summary}
          </div>

          <div className="kv-block">
            <span className="kv-label">卸载目标路径</span>
            <div className="kv-code">{activeSkill.uninstall_target || activeSkill.path}</div>
          </div>

          {activeSkill.is_symlink ? (
            <div
              className="kv-code"
              style={{
                fontFamily: "var(--font-sans)",
                borderColor: "var(--accent-border)",
                background: "var(--accent-soft)",
                display: "flex",
                flexDirection: "column",
                gap: 4,
              }}
            >
              <div style={{ fontWeight: 600, color: "var(--accent)", fontSize: 12 }}>
                软链接安全保护
              </div>
              <div style={{ fontSize: 11.5 }}>
                卸载仅解除当前 Agent 下的软链接，不会删除源目录：
                <span className="mono"> {activeSkill.symlink_target ?? "-"}</span>
              </div>
            </div>
          ) : (
            <div
              className="kv-code"
              style={{
                fontFamily: "var(--font-sans)",
                display: "flex",
                alignItems: "flex-start",
                gap: 7,
              }}
            >
              <ShieldAlert size={13} style={{ color: "var(--emerald)", flexShrink: 0, marginTop: 2 }} />
              <span className="secondary" style={{ fontSize: 11.5 }}>
                卸载时将移入回收站，可手动恢复。
              </span>
            </div>
          )}

          <div className="kv-block">
            <span className="kv-label">文件体积与 Token 估算</span>
            <div className="kv-code">
              {fmtBytes(activeSkill.size_bytes)} · 约 {fmtTokens(activeSkill.estimated_tokens)} Tokens
            </div>
          </div>

          {confirmDrawerUninstall && (
            <div
              className="kv-code"
              style={{
                fontFamily: "var(--font-sans)",
                borderColor: "var(--coral-border)",
                background: "var(--coral-soft)",
                display: "flex",
                flexDirection: "column",
                gap: 8,
              }}
            >
              <div style={{ fontSize: 12, color: "var(--coral)" }}>
                {activeSkill.is_symlink
                  ? `确认解除「${activeSkill.name}」的软链接？`
                  : `确认卸载「${activeSkill.name}」并移入回收站？`}
              </div>
              <div style={{ display: "flex", gap: 6 }}>
                <button
                  className="btn danger sm"
                  disabled={uninstalling}
                  onClick={async () => {
                    setUninstalling(true);
                    try {
                      const ok = await onUninstallSkill(activeSkill, false);
                      if (ok) {
                        setConfirmDrawerUninstall(false);
                        setSelected(null);
                      }
                    } finally {
                      setUninstalling(false);
                    }
                  }}
                >
                  确认卸载
                </button>
                <button className="btn ghost sm" onClick={() => setConfirmDrawerUninstall(false)}>
                  取消
                </button>
              </div>
            </div>
          )}

          <div style={{ display: "flex", gap: 6, flexWrap: "wrap", paddingTop: 4 }}>
            <button className="btn sm" onClick={() => onOpenPath(activeSkill.path)}>
              <FolderOpen size={12} /> 打开文件
            </button>
            <button className="btn sm" onClick={() => onUninstallSkill(activeSkill, true)}>
              演练预览
            </button>
            <button
              className="btn danger sm"
              onClick={() => setConfirmDrawerUninstall((v) => !v)}
            >
              <Trash2 size={12} /> {activeSkill.is_symlink ? "移除软链" : "卸载"}
            </button>
          </div>
        </InspectorDrawer>
      )}
    </div>
  );
}
