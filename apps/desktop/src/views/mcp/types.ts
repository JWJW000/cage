import type {
  AgentUninstallPlan,
  CageMcpStatusOverview,
  DetectedAgent,
  GatewayMigrateResult,
  ManagedMcpServer,
  McpGatewayStatus,
  McpPinDiffReport,
  McpProbeResult,
  McpSecurityReport,
  SkillRuleItem,
  SkillsSecurityReport,
  StatusSnapshot,
} from "../../types";

export type McpSubTab = "agents" | "mcp" | "gateway" | "skills";

export type SelectedMcpItem =
  | { kind: "agent"; id: string }
  | { kind: "mcp"; key: string }
  | { kind: "skill"; path: string };

export const SYNC_OPTIONS = [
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

export const SKILL_SYNC_TARGET_CHIPS = [
  { id: "agents", label: "通用池" },
  { id: "claude", label: "Claude Code" },
  { id: "codex", label: "Codex CLI" },
  { id: "cursor", label: "Cursor" },
  { id: "antigravity", label: "Antigravity" },
  { id: "opencode", label: "OpenCode" },
];

export const AGENT_CAT_LABELS: Record<string, string> = {
  cli: "终端 CLI",
  ide: "AI IDE",
  desktop: "桌面端",
  orchestrator: "编排中枢",
  extension: "扩展插件",
};

export const SEG_COLORS = [
  "var(--accent)",
  "var(--indigo)",
  "var(--teal)",
  "var(--emerald)",
  "var(--amber)",
];

export interface McpSkillsViewProps {
  status: StatusSnapshot;
  activeSubTab?: McpSubTab;
  onSubTabChange?: (tab: McpSubTab) => void;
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
  mcpGateway?: McpGatewayStatus | null;
  gatewayError?: string | null;
  refreshingGateway?: boolean;
  registeringGateway?: boolean;
  onRefreshGateway?: () => Promise<void>;
  onRegisterMcpGateway?: (agentId: string) => Promise<void>;
  onMigrateGateway?: (
    agentId: string,
    dryRun?: boolean,
    rollback?: boolean
  ) => Promise<GatewayMigrateResult | null>;
  onDiffMcpPin?: (serverName: string, sourceId?: string) => Promise<McpPinDiffReport | null>;
  skillsSecurity?: SkillsSecurityReport | null;
  scanningSkills?: boolean;
  onScanSkillsSecurity?: () => Promise<void>;
  onSyncSkill?: (skillName: string, targets?: string[]) => Promise<void>;
  onOpenPath: (path: string) => void;
  onCopy?: (text: string, label: string) => void;
}

export function skillCategoryLabel(cat: string): string {
  switch (cat) {
    case "hidden_binary":
      return "编译态二进制";
    case "dangerous_script":
      return "高危脚本";
    case "whitespace_inflation":
      return "空白填充";
    case "symlink_escape":
      return "符号链接越界";
    case "unicode_stealth":
      return "隐形字符";
    case "prompt_injection":
      return "提示词注入";
    case "poisoning_tag":
      return "投毒标签";
    case "exfiltration":
      return "凭据外传";
    case "base64_payload":
      return "编码负载";
    default:
      return cat;
  }
}

export function findProbeForServer(
  probeMap: Map<string, McpProbeResult>,
  srv: ManagedMcpServer
): McpProbeResult | undefined {
  return probeMap.get(`${srv.source_id}::${srv.name}`) ?? probeMap.get(`${srv.source}::${srv.name}`);
}
