import { useEffect, useMemo, useRef, useState } from "react";
import { SegmentedControl } from "../components/ui/SegmentedControl";
import type { ManagedMcpServer, McpPinDiffReport, McpProbeResult } from "../types";
import { AgentDetailDrawer } from "./mcp/AgentDetailDrawer";
import { AgentsTab } from "./mcp/AgentsTab";
import { GatewayTab } from "./mcp/GatewayTab";
import { McpDetailDrawer, PinDiffDrawer } from "./mcp/McpDetailDrawer";
import { McpServersTab } from "./mcp/McpServersTab";
import { SkillDetailDrawer } from "./mcp/SkillDetailDrawer";
import { SkillsTab } from "./mcp/SkillsTab";
import {
  findProbeForServer,
  type McpSkillsViewProps,
  type McpSubTab,
  type SelectedMcpItem,
} from "./mcp/types";

export type { McpSubTab } from "./mcp/types";

export function McpSkillsView({
  status,
  activeSubTab: controlledSubTab,
  onSubTabChange,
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
  pinningKeys,
  onProbeMcpServers,
  onPinMcpServer,
  onUnpinMcpServer,
  mcpGateway = null,
  gatewayError = null,
  refreshingGateway = false,
  registeringGateway = false,
  onRefreshGateway,
  onRegisterMcpGateway,
  onMigrateGateway,
  onDiffMcpPin,
  skillsSecurity = null,
  scanningSkills = false,
  onScanSkillsSecurity,
  onSyncSkill,
  onOpenPath,
  onCopy,
}: McpSkillsViewProps) {
  const [internalSubTab, setInternalSubTab] = useState<McpSubTab>("agents");
  const subTab = controlledSubTab ?? internalSubTab;
  const setSubTab = (next: McpSubTab) => {
    setInternalSubTab(next);
    onSubTabChange?.(next);
  };

  useEffect(() => {
    pinDiffSeqRef.current += 1;
    setLoadingPinDiff(null);
    setActivePinDiff(null);
    setSelected(null);
  }, [subTab]);

  const [skillSyncTargets, setSkillSyncTargets] = useState<string[]>([
    "agents",
    "claude",
    "codex",
    "cursor",
    "antigravity",
    "opencode",
  ]);
  const toggleSkillSyncTarget = (id: string) => {
    setSkillSyncTargets((prev) =>
      prev.includes(id)
        ? prev.length > 1
          ? prev.filter((x) => x !== id)
          : prev
        : [...prev, id]
    );
  };

  const [selected, setSelected] = useState<SelectedMcpItem | null>(null);
  const [activePinDiff, setActivePinDiff] = useState<McpPinDiffReport | null>(null);
  const [loadingPinDiff, setLoadingPinDiff] = useState<string | null>(null);
  const pinDiffSeqRef = useRef(0);

  const selectItem = (next: SelectedMcpItem | null) => {
    pinDiffSeqRef.current += 1;
    setLoadingPinDiff(null);
    setActivePinDiff(null);
    setSelected(next);
  };

  const openPinDiff = async (srv: ManagedMcpServer) => {
    if (!onDiffMcpPin) return;
    const seq = ++pinDiffSeqRef.current;
    const key = `${srv.source_id}::${srv.name}`;
    setLoadingPinDiff(key);
    try {
      const rep = await onDiffMcpPin(srv.name, srv.source_id);
      if (pinDiffSeqRef.current !== seq) return;
      if (rep) {
        setSelected(null);
        setActivePinDiff(rep);
      }
    } finally {
      if (pinDiffSeqRef.current === seq) setLoadingPinDiff(null);
    }
  };

  const hub = status.mcp_overview;
  const agents = status.detected_agents;
  const runningAgentCount = agents.filter((a) => a.running).length;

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

  const activeSkill = useMemo(
    () =>
      selected?.kind === "skill"
        ? hub.skills.find((s) => s.path === selected.path) ?? null
        : null,
    [hub.skills, selected]
  );

  const probeMap = useMemo(() => {
    const map = new Map<string, McpProbeResult>();
    for (const p of mcpSecurity?.probes ?? []) {
      if (p.source_id) map.set(`${p.source_id}::${p.server_name}`, p);
      if (p.source) map.set(`${p.source}::${p.server_name}`, p);
    }
    return map;
  }, [mcpSecurity?.probes]);

  const activeMcpProbe = activeMcp ? findProbeForServer(probeMap, activeMcp) : undefined;
  const hasDrawer = Boolean(activeAgent || activeMcp || activeSkill || activePinDiff);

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
          <SegmentedControl<McpSubTab>
            value={subTab}
            onChange={(t) => {
              setSubTab(t);
              selectItem(null);
            }}
            options={[
              { value: "agents", label: `本机 Agent · ${agents.length}` },
              { value: "mcp", label: `MCP 服务 · ${hub.servers.length}` },
              { value: "gateway", label: "MCP 网关" },
              { value: "skills", label: `规则与技能 · ${hub.skills.length}` },
            ]}
          />
          {subTab === "agents" && (
            <span className="muted" style={{ fontSize: 12 }}>
              {agents.length} 个 Agent · {runningAgentCount} 运行中
            </span>
          )}
        </div>

        <AgentsTab
          visible={subTab === "agents"}
          agents={agents}
          runningAgentCount={runningAgentCount}
          activeAgentId={activeAgent?.id ?? null}
          onSelectAgent={(id) => selectItem({ kind: "agent", id })}
          onOpenPath={onOpenPath}
        />

        <McpServersTab
          visible={subTab === "mcp"}
          status={status}
          cageMcpStatus={cageMcpStatus}
          registeringCageMcp={registeringCageMcp}
          mcpSecurity={mcpSecurity}
          probeMap={probeMap}
          probingMcp={probingMcp}
          activeMcpKey={activeMcp ? `${activeMcp.source_id}::${activeMcp.name}` : null}
          hasDrawer={hasDrawer}
          loadingPinDiff={loadingPinDiff}
          canDiffMcpPin={Boolean(onDiffMcpPin)}
          onSelectMcp={(key) => selectItem({ kind: "mcp", key })}
          onClearSelection={() => selectItem(null)}
          onToggleMcp={onToggleMcp}
          onUninstallMcp={onUninstallMcp}
          onSyncMcp={onSyncMcp}
          onOptimizeToolSearch={onOptimizeToolSearch}
          onRegisterCageMcp={onRegisterCageMcp}
          onProbeMcpServers={onProbeMcpServers}
          onOpenPinDiff={(srv) => void openPinDiff(srv)}
        />

        <GatewayTab
          visible={subTab === "gateway"}
          mcpGateway={mcpGateway}
          gatewayError={gatewayError}
          refreshingGateway={refreshingGateway}
          registeringGateway={registeringGateway}
          onRefreshGateway={onRefreshGateway}
          onRegisterMcpGateway={onRegisterMcpGateway}
          onMigrateGateway={onMigrateGateway}
          onCopy={onCopy}
        />

        <SkillsTab
          visible={subTab === "skills"}
          skills={hub.skills}
          activeSkillPath={activeSkill?.path ?? null}
          skillsSecurity={skillsSecurity}
          scanningSkills={scanningSkills}
          skillSyncTargets={skillSyncTargets}
          onToggleSkillSyncTarget={toggleSkillSyncTarget}
          onScanSkillsSecurity={onScanSkillsSecurity}
          onSyncSkill={onSyncSkill}
          onSelectSkill={(path) => selectItem({ kind: "skill", path })}
          onOpenPath={onOpenPath}
        />
      </div>

      <AgentDetailDrawer
        activeAgent={activeAgent}
        onClose={() => selectItem(null)}
        onOpenPath={onOpenPath}
        onLoadAgentUninstallPlan={onLoadAgentUninstallPlan}
        onUninstallAgent={onUninstallAgent}
      />

      <McpDetailDrawer
        activeMcp={activeMcp}
        activeMcpProbe={activeMcpProbe}
        config={status.config}
        pinningKeys={pinningKeys}
        onClose={() => selectItem(null)}
        onToggleMcp={onToggleMcp}
        onUninstallMcp={onUninstallMcp}
        onPinMcpServer={onPinMcpServer}
        onUnpinMcpServer={onUnpinMcpServer}
      />

      <SkillDetailDrawer
        activeSkill={activeSkill}
        skillSyncTargets={skillSyncTargets}
        onToggleSkillSyncTarget={toggleSkillSyncTarget}
        onSyncSkill={onSyncSkill}
        onUninstallSkill={onUninstallSkill}
        onOpenPath={onOpenPath}
        onClose={() => selectItem(null)}
      />

      <PinDiffDrawer
        activePinDiff={activePinDiff}
        onClose={() => {
          pinDiffSeqRef.current += 1;
          setLoadingPinDiff(null);
          setActivePinDiff(null);
        }}
      />
    </div>
  );
}
