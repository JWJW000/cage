import { Suspense, lazy, useMemo, useRef, useState } from "react";
import { SegmentedControl } from "../components/ui/SegmentedControl";
import type { ManagedMcpServer, McpPinDiffReport, McpProbeResult } from "../types";
import { AgentsTab } from "./mcp/AgentsTab";
import {
  findProbeForServer,
  type McpSkillsViewProps,
  type McpSubTab,
  type SelectedMcpItem,
} from "./mcp/types";

const AgentDetailDrawer = lazy(() =>
  import("./mcp/AgentDetailDrawer").then((m) => ({ default: m.AgentDetailDrawer }))
);
const GatewayTab = lazy(() =>
  import("./mcp/GatewayTab").then((m) => ({ default: m.GatewayTab }))
);
const McpDetailDrawer = lazy(() =>
  import("./mcp/McpDetailDrawer").then((m) => ({ default: m.McpDetailDrawer }))
);
const PinDiffDrawer = lazy(() =>
  import("./mcp/McpDetailDrawer").then((m) => ({ default: m.PinDiffDrawer }))
);
const McpServersTab = lazy(() =>
  import("./mcp/McpServersTab").then((m) => ({ default: m.McpServersTab }))
);
const SkillDetailDrawer = lazy(() =>
  import("./mcp/SkillDetailDrawer").then((m) => ({ default: m.SkillDetailDrawer }))
);
const SkillsTab = lazy(() =>
  import("./mcp/SkillsTab").then((m) => ({ default: m.SkillsTab }))
);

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
  pinningKey,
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
    pinDiffSeqRef.current += 1;
    setLoadingPinDiff(null);
    setActivePinDiff(null);
    setInternalSubTab(next);
    onSubTabChange?.(next);
  };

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

        {subTab === "mcp" && (
          <Suspense fallback={<div className="skeleton" style={{ height: 220 }} />}>
            <McpServersTab
              visible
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
          </Suspense>
        )}

        {subTab === "gateway" && (
          <Suspense fallback={<div className="skeleton" style={{ height: 220 }} />}>
            <GatewayTab
              visible
              mcpGateway={mcpGateway}
              gatewayError={gatewayError}
              refreshingGateway={refreshingGateway}
              registeringGateway={registeringGateway}
              onRefreshGateway={onRefreshGateway}
              onRegisterMcpGateway={onRegisterMcpGateway}
              onMigrateGateway={onMigrateGateway}
              onCopy={onCopy}
            />
          </Suspense>
        )}

        {subTab === "skills" && (
          <Suspense fallback={<div className="skeleton" style={{ height: 220 }} />}>
            <SkillsTab
              visible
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
          </Suspense>
        )}
      </div>

      {activeAgent && (
        <Suspense fallback={null}>
          <AgentDetailDrawer
            activeAgent={activeAgent}
            onClose={() => selectItem(null)}
            onOpenPath={onOpenPath}
            onLoadAgentUninstallPlan={onLoadAgentUninstallPlan}
            onUninstallAgent={onUninstallAgent}
          />
        </Suspense>
      )}

      {activeMcp && (
        <Suspense fallback={null}>
          <McpDetailDrawer
            activeMcp={activeMcp}
            activeMcpProbe={activeMcpProbe}
            config={status.config}
            pinningKey={pinningKey}
            onClose={() => selectItem(null)}
            onToggleMcp={onToggleMcp}
            onUninstallMcp={onUninstallMcp}
            onPinMcpServer={onPinMcpServer}
            onUnpinMcpServer={onUnpinMcpServer}
          />
        </Suspense>
      )}

      {activeSkill && (
        <Suspense fallback={null}>
          <SkillDetailDrawer
            activeSkill={activeSkill}
            skillSyncTargets={skillSyncTargets}
            onToggleSkillSyncTarget={toggleSkillSyncTarget}
            onSyncSkill={onSyncSkill}
            onUninstallSkill={onUninstallSkill}
            onOpenPath={onOpenPath}
            onClose={() => selectItem(null)}
          />
        </Suspense>
      )}

      {activePinDiff && (
        <Suspense fallback={null}>
          <PinDiffDrawer
            activePinDiff={activePinDiff}
            onClose={() => {
              pinDiffSeqRef.current += 1;
              setLoadingPinDiff(null);
              setActivePinDiff(null);
            }}
          />
        </Suspense>
      )}
    </div>
  );
}
