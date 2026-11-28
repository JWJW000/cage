export interface PortEntry {
  port: number;
  address: string;
  pid: number;
  process_name: string;
  framework: string;
  is_dev: boolean;
  memory_bytes: number;
  cpu_percent: number;
  cwd: string | null;
  git_repo: string | null;
  command: string;
}

export interface KillResult {
  port: number;
  dry_run: boolean;
  targets: PortEntry[];
  terminated_pids: number[];
  signal_used: string;
  message: string;
}

export interface TokenBucket {
  input_tokens: number;
  cache_write_tokens: number;
  cache_read_tokens: number;
  output_tokens: number;
  cost_usd: number;
  cache_savings_usd: number;
  turns: number;
}

export interface ModelCostRow {
  source: string;
  model: string;
  estimated_pricing: boolean;
  usage: TokenBucket;
}

export interface ProjectCostRow {
  project: string;
  usage: TokenBucket;
}

export interface DailyCostRow {
  date: string;
  usage: TokenBucket;
}

export interface CostReport {
  days_window: number | null;
  files_scanned: number;
  total: TokenBucket;
  by_model: ModelCostRow[];
  by_project: ProjectCostRow[];
  by_day: DailyCostRow[];
  notes: string[];
}

export type Severity = "info" | "low" | "medium" | "high" | "critical";

export interface AuditFinding {
  id: string;
  category: string;
  severity: Severity;
  title: string;
  target: string;
  detail: string;
  remediation: string;
}

export interface McpServerInfo {
  source: string;
  name: string;
  transport: string;
  command_or_url: string;
  risk_flags: string[];
}

export interface ManagedMcpServer {
  source: string;
  source_id: string;
  config_path: string;
  name: string;
  transport: string;
  command_or_url: string;
  enabled: boolean;
  risk_flags: string[];
}

export interface McpActionResult {
  source: string;
  name: string;
  enabled: boolean;
  dry_run: boolean;
  config_path: string;
  backup_path: string | null;
  message: string;
}

export interface McpSyncResult {
  from: string;
  to: string;
  dry_run: boolean;
  added: string[];
  skipped_existing: string[];
  target_path: string;
  backup_path: string | null;
  message: string;
}

export interface LiveAiProcess {
  pid: number;
  name: string;
  kind: string;
  memory_bytes: number;
  is_orphan: boolean;
  outbound_endpoints: string[];
  telemetry_flags: string[];
}

export interface DockerContainer {
  id: string;
  name: string;
  image: string;
  state: string;
  status: string;
  ports: string;
}

export interface DockerSummary {
  available: boolean;
  running_containers: number;
  stopped_containers: number;
  containers: DockerContainer[];
}

export interface AuditReport {
  score: number;
  grade: string;
  findings: AuditFinding[];
  mcp_servers: McpServerInfo[];
  ai_processes: LiveAiProcess[];
  docker: DockerSummary;
}

export interface GuardEvent {
  timestamp: string;
  tool_name: string;
  decision: "allow" | "warn" | "block";
  rule_id: string | null;
  reason: string;
  excerpt: string;
}

export interface StatusSnapshot {
  generated_at: string;
  ports: PortEntry[];
  dev_port_count: number;
  total_dev_memory_bytes: number;
  today_cost_usd: number;
  cost_7d: CostReport;
  cost_30d: CostReport;
  audit: AuditReport;
  guard_installed: boolean;
  guard_events: GuardEvent[];
}

export interface GuardVerdict {
  decision: "allow" | "warn" | "block";
  rule_id: string | null;
  reason: string;
  matched_excerpt: string | null;
}

export interface HookInstallResult {
  settings_path: string;
  dry_run: boolean;
  already_installed: boolean;
  backup_path: string | null;
  hook_command: string;
  message: string;
}

export interface LicenseState {
  plan: string;
  active: boolean;
  masked_key: string | null;
  instance_id: string | null;
  provider: string;
  activated_at: string | null;
  last_verified_at: string | null;
  offline_grace_until: string | null;
  message: string;
}
