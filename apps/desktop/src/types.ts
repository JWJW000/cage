export interface SystemMetrics {
  cpu_percent: number;
  memory_used_bytes: number;
  memory_total_bytes: number;
  memory_percent: number;
  disk_used_bytes: number;
  disk_total_bytes: number;
  disk_free_bytes: number;
  uptime_secs: number;
}

export interface InstalledApp {
  id: string;
  name: string;
  kind: "ide" | "terminal" | string;
  bundle_id: string;
  app_path: string;
}

export interface CustomGuardRule {
  id: string;
  name: string;
  pattern: string;
  decision: "block" | "warn" | string;
  reason: string;
  enabled: boolean;
}

export interface LlmConfig {
  enabled: boolean;
  provider: "openai_compatible" | "anthropic" | string;
  base_url: string;
  model: string;
  api_key: string;
  use_proxy: boolean;
}

export interface LlmHeader {
  key: string;
  value: string;
}

export interface LlmModelItem {
  id: string;
  display_name: string;
  enabled: boolean;
  tags: string[];
  context_k: number | null;
  last_latency_ms: number | null;
}

export interface LlmProviderConfig {
  id: string;
  name: string;
  preset: string;
  protocol: "openai_chat" | "openai_responses" | "anthropic" | "gemini" | string;
  base_url: string;
  endpoint_override: string;
  api_key: string;
  enabled: boolean;
  use_proxy: boolean;
  timeout_secs: number;
  custom_headers: LlmHeader[];
  models: LlmModelItem[];
  source_tag: string;
  website: string;
}

export interface LlmModelRef {
  provider_id: string;
  model_id: string;
}

export interface LlmHubConfig {
  providers: LlmProviderConfig[];
  default_model: LlmModelRef | null;
  audit_model: LlmModelRef | null;
  fallback_model: LlmModelRef | null;
  failover_policy: "errors_429_5xx" | "any_error" | "off" | string;
  temperature: number;
  max_tokens: number;
  reasoning_effort: "off" | "low" | "medium" | "high" | string;
}

export interface LlmPresetDef {
  id: string;
  name: string;
  group: "domestic" | "global" | "local" | "relay" | string;
  protocol: string;
  base_url: string;
  default_models: string[];
  key_optional: boolean;
  recommended_proxy: boolean;
  website: string;
  note: string;
  env_var: string | null;
}

export interface LlmTestResult {
  ok: boolean;
  http_status: number;
  latency_ms: number;
  resolved_url: string;
  model_id: string;
  reply_preview: string;
  diagnostic_hint: string;
  error: string | null;
}

export interface LlmFetchModelsResult {
  ok: boolean;
  endpoint: string;
  latency_ms: number;
  models: LlmModelItem[];
  message: string;
}

export interface LocalImportCandidate {
  ref_id: string;
  from: string;
  name: string;
  preset: string;
  protocol: string;
  base_url: string;
  key_hint: string;
  has_key: boolean;
  models: string[];
  status: "new" | "same" | "conflict" | string;
  existing_name: string | null;
  off_reason: string | null;
  skip_reason: string | null;
}

export interface LocalImportSource {
  id: string;
  name: string;
  path: string;
  found: boolean;
  error: string | null;
  items: LocalImportCandidate[];
}

export interface LocalImportPick {
  source_id: string;
  ref_id: string;
  mode: "add" | "replace";
}

export interface LocalImportResult {
  imported_count: number;
  skipped_count: number;
  added_names: string[];
  config: CageConfig;
}

export interface ModelPricingOverride {
  model_pattern: string;
  input_per_m: number;
  output_per_m: number;
  cache_read_per_m: number;
  cache_write_per_m: number;
}

export interface ModelPricingOverrideInput {
  model_pattern: string;
  input_per_m: number;
  output_per_m: number;
  cache_read_per_m: number | null;
  cache_write_per_m: number | null;
}

export interface CageConfig {
  currency: "CNY" | "USD" | string;
  fx_rate: number;
  group_multiplier: number;
  disable_cache_discount: boolean;
  monthly_budget_usd: number;
  block_limit_usd: number;
  notify_on_guard_block: boolean;
  notify_on_budget_alert: boolean;
  rule_overrides: Record<string, string>;
  custom_rules: CustomGuardRule[];
  trusted_dirs: string[];
  memory_watch_roots: string[];
  custom_model_pricing?: ModelPricingOverride[];
  llm: LlmConfig;
  llm_hub: LlmHubConfig;
}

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
  no_cache_penalty_usd: number;
  turns: number;
}

export interface SourceCostRow {
  source: string;
  sessions: number;
  usage: TokenBucket;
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

export interface SessionCostRow {
  session_id: string;
  source: string;
  project: string;
  model: string;
  last_active: string;
  turns: number;
  input_tokens: number;
  cache_write_tokens: number;
  cache_read_tokens: number;
  output_tokens: number;
  latest_context_tokens: number;
  cost_usd: number;
  cache_hit_pct: number;
  bloat_level: "ok" | "warn" | "critical" | string;
  diagnosis_code: "healthy" | "high_context" | "context_bloat" | "cache_thrash" | string;
  per_turn_extra_usd: number;
}

export interface ActiveBlock5h {
  active: boolean;
  block_start: string | null;
  block_end: string | null;
  reset_in_minutes: number;
  cost_usd: number;
  usd_per_hour: number;
  projected_usd: number;
  tokens: number;
  turns: number;
  limit_usd: number;
  status: "ok" | "warning" | "exceeds" | string;
  sparkline: number[];
}

export interface CostReport {
  days_window: number | null;
  files_scanned: number;
  total: TokenBucket;
  by_source?: SourceCostRow[];
  by_model: ModelCostRow[];
  by_project: ProjectCostRow[];
  by_day: DailyCostRow[];
  top_sessions: SessionCostRow[];
  notes: string[];
}

export interface SubscriptionQuota {
  provider: string;
  plan: string;
  window_label: string;
  used_pct: number;
  remaining_pct: number;
  reset_at_iso: string;
  reset_in_secs: number;
  burn_rate_status: string;
  source: string;
}

export interface CostExportResult {
  format: string;
  window: string;
  file_name: string;
  content: string;
  written_path: string | null;
  bytes: number;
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

export interface ManagedMcpServer {
  source: string;
  source_id: string;
  config_path: string;
  name: string;
  transport: string;
  command_or_url: string;
  enabled: boolean;
  risk_flags: string[];
  estimated_tokens: number;
  tool_count_est: number;
  health: "online" | "offline" | "disabled" | "unknown" | string;
}

export interface SkillRuleItem {
  name: string;
  source: string;
  kind: "skill" | "rule" | string;
  path: string;
  size_bytes: number;
  estimated_tokens: number;
  summary: string;
  is_symlink?: boolean;
  symlink_target?: string | null;
  uninstall_target?: string;
}

export interface McpUninstallResult {
  source: string;
  source_id: string;
  name: string;
  dry_run: boolean;
  config_path: string;
  backup_path: string | null;
  removed_from: string[];
  message: string;
}

export interface SkillUninstallResult {
  name: string;
  kind: string;
  dry_run: boolean;
  target_path: string;
  is_symlink: boolean;
  symlink_target: string | null;
  size_bytes: number;
  trash_path: string | null;
  message: string;
}

export interface UninstallActionItem {
  kind:
    | "app_bundle"
    | "cli_binary"
    | "npm_package"
    | "brew_package"
    | "guard_hook"
    | "config_dir"
    | "config_file"
    | string;
  label: string;
  path: string;
  size_bytes: number;
  is_program: boolean;
  is_symlink: boolean;
  command_preview: string | null;
}

export interface AgentUninstallPlan {
  agent_id: string;
  agent_name: string;
  running: boolean;
  protected: boolean;
  protected_reason: string | null;
  program_items: UninstallActionItem[];
  config_items: UninstallActionItem[];
  total_program_bytes: number;
  total_config_bytes: number;
  warnings: string[];
}

export interface AgentUninstallResult {
  agent_id: string;
  agent_name: string;
  dry_run: boolean;
  remove_config: boolean;
  removed: string[];
  failed: string[];
  trash_paths: string[];
  freed_bytes: number;
  message: string;
}

export interface McpOverview {
  servers: ManagedMcpServer[];
  enabled_count: number;
  total_raw_tokens: number;
  effective_tokens: number;
  tool_search_enabled: boolean;
  duplicate_browser_warning: boolean;
  skills: SkillRuleItem[];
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

export type McpPinStatus =
  | { status: "unpinned" }
  | { status: "pinned" }
  | { status: "tampered"; pinned_sha256: string; current_sha256: string }
  | { status: "pin_store_corrupted"; error: string };

export interface ToolRiskFinding {
  rule_id: string;
  severity: Severity;
  category: string;
  detail: string;
  matched_snippet: string | null;
}

export interface McpToolInfo {
  name: string;
  title?: string;
  description: string;
  input_schema_json: string;
  output_schema_json?: string | null;
  annotations_json?: string | null;
  schema_sha256: string;
  risk_findings: ToolRiskFinding[];
}

export interface McpProbeResult {
  server_name: string;
  source: string;
  source_id: string;
  scope_path?: string | null;
  reachable: boolean;
  transport: string;
  instructions?: string | null;
  instructions_risk_findings?: ToolRiskFinding[];
  tools: McpToolInfo[];
  schema_bundle_sha256: string;
  pin_status: McpPinStatus;
  error: string | null;
}

export interface McpPoisoningFinding {
  server_name: string;
  source: string;
  tool_name: string;
  finding: ToolRiskFinding;
}

export interface ToolShadowingConflict {
  tool_name: string;
  servers: string[];
  severity: Severity;
  detail: string;
}

export interface McpSecurityReport {
  probes: McpProbeResult[];
  poisoning_findings: McpPoisoningFinding[];
  shadowing_conflicts: ToolShadowingConflict[];
  pin_store_error?: string | null;
}

export interface McpPinRecord {
  source_id: string;
  server_name: string;
  schema_bundle_sha256: string;
  tool_hashes: Record<string, string>;
  pinned_at: string;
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
  mcp_servers: { source: string; name: string; transport: string; command_or_url: string; risk_flags: string[] }[];
  ai_processes: LiveAiProcess[];
  docker: DockerSummary;
}

export interface CacheItem {
  id: string;
  category: "ai" | "ide" | "packages" | "build" | string;
  name: string;
  description: string;
  path_display: string;
  size_bytes: number;
  file_count: number;
  safe_default: boolean;
  app_running_blocker: string | null;
  warning: string | null;
}

export interface CacheCategoryTotal {
  category: string;
  bytes: number;
}

export interface CleanerReport {
  total_reclaimable_bytes: number;
  safe_reclaimable_bytes: number;
  categories: CacheCategoryTotal[];
  items: CacheItem[];
}

export interface CleanResult {
  dry_run: boolean;
  freed_bytes: number;
  cleaned_ids: string[];
  skipped: string[];
  message: string;
}

export interface AgentHookInfo {
  agent_id: "claude" | "cursor" | "gemini" | "codex" | string;
  agent_name: string;
  config_path: string;
  config_exists: boolean;
  installed: boolean;
  hook_command: string | null;
}

export interface GuardRuleInfo {
  id: string;
  name: string;
  description: string;
  pattern: string;
  default_mode: string;
  current_mode: "block" | "warn" | "off" | string;
  is_custom: boolean;
}

export interface GuardEvent {
  timestamp: string;
  tool_name: string;
  decision: "allow" | "warn" | "block";
  rule_id: string | null;
  reason: string;
  excerpt: string;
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

export interface DetectedAgent {
  id: string;
  name: string;
  category: "cli" | "ide" | "desktop" | "orchestrator" | "extension" | string;
  installed: boolean;
  running: boolean;
  app_or_bin_path: string | null;
  config_dir: string | null;
  mcp_config_path: string | null;
  mcp_count: number;
  skills_count: number;
  rules_count: number;
  memory_sources_count: number;
  hook_supported: boolean;
  hook_installed: boolean;
  summary: string;
}

export interface SourceBucketCount {
  kind: string;
  label: string;
  count: number;
}

export interface ProjectMemorySummary {
  id: string;
  name: string;
  path: string;
  is_git: boolean;
  is_global: boolean;
  last_code_commit: string | null;
  total_sources: number;
  total_facts: number;
  verified_count: number;
  stale_count: number;
  hallucinated_count: number;
  conflict_count: number;
  pinned_count: number;
  trust_score: number;
  llm_distilled_at: string | null;
  source_buckets: SourceBucketCount[];
}

export interface MemoryOverview {
  projects: ProjectMemorySummary[];
  total_projects: number;
  total_sources: number;
  total_hallucinations: number;
  total_conflicts: number;
}

export interface ProjectTruthAnchor {
  package_manager: string | null;
  tech_stack: string[];
  declared_deps_count: number;
  real_files_count: number;
  top_dirs: string[];
  recent_hot_dirs: string[];
  git_branch: string | null;
  last_commit_at: string | null;
}

export interface MemorySourceItem {
  id: string;
  kind: string;
  agent_label: string;
  title: string;
  path: string;
  size_bytes: number;
  updated_at: string | null;
  line_count: number;
  fact_count: number;
  drift_count: number;
  stale: boolean;
}

export interface PathCheck {
  path: string;
  exists: boolean;
}

export interface ContextLine {
  line_number: number;
  text: string;
  is_match: boolean;
}

export interface MemoryLineEditResult {
  path: string;
  line_number: number;
  dry_run: boolean;
  removed_line: string;
  backup_path: string | null;
  undo_id?: string | null;
  message: string;
}

export interface MemorySuggestedFix {
  kind: "path_rename" | "path_fuzzy" | "command_pm" | "script_fuzzy" | string;
  confidence: "high" | "medium" | string;
  label: string;
  old_token: string;
  new_token: string;
  original_line: string;
  replacement_line: string;
  alternatives: string[];
}

export interface MemoryLineDiff {
  path: string;
  label: string;
  line_number: number;
  old_line: string;
  new_line: string;
}

export interface CrossFileSyncCandidate {
  path: string;
  label: string;
  line_number: number;
  old_line: string;
  new_line: string;
}

export interface CrossFileSyncItem {
  path: string;
  line_number: number;
  new_line: string;
}

export interface BatchFixItem {
  source_path: string;
  line_number: number;
  new_line: string;
}

export interface MemoryUndoFileRecord {
  target_path: string;
  backup_path: string;
  existed_before: boolean;
}

export interface MemoryUndoEntry {
  id: string;
  project_path: string;
  timestamp: string;
  action_kind: "replace" | "delete" | "conflict" | "batch" | "promote" | string;
  summary: string;
  files: MemoryUndoFileRecord[];
  undone: boolean;
}

export interface MemoryMutationResult {
  ok: boolean;
  dry_run: boolean;
  undo_id: string | null;
  changed_files: string[];
  diffs: MemoryLineDiff[];
  message: string;
}

export interface MemoryFactAnalysis {
  fact_id: string;
  original_line: string;
  detected_lang: "en" | "zh" | "mixed" | string;
  zh_translation: string;
  verdict: "accurate" | "outdated" | "incorrect" | "ambiguous" | string;
  analysis: string;
  recommended_action: "keep" | "rewrite" | "delete" | "promote" | string;
  recommended_direction: string;
  model_used: string;
  latency_ms: number;
}

export interface MemoryRewriteDraft {
  fact_id: string;
  original_line: string;
  suggested_line: string;
  zh_preview?: string | null;
  reason: string;
  model_used: string;
  latency_ms: number;
}

export interface MemoryFact {
  id: string;
  category: "constraint" | "architecture" | "decision" | "gotcha" | "command" | string;
  title: string;
  detail: string;
  source_id: string;
  source_kind: string;
  source_label: string;
  source_path: string;
  line_number: number | null;
  updated_at: string | null;
  status: "verified" | "stale" | "hallucinated" | "conflict" | "unverified" | string;
  confidence?: "EXTRACTED" | "INFERRED" | "AMBIGUOUS" | string;
  evidence: string;
  referenced_paths: PathCheck[];
  context_lines?: ContextLine[];
  pinned: boolean;
  dismissed: boolean;
  origin: "deterministic" | "llm" | string;
  fix_prompt: string | null;
  importance?: number;
  editable?: boolean;
  suggested_fix?: MemorySuggestedFix | null;
}

export interface MemoryConflict {
  id: string;
  topic: string;
  left_fact_id: string;
  left_label: string;
  left_claim: string;
  right_fact_id: string;
  right_label: string;
  right_claim: string;
  explanation: string;
}

export interface MemoryTimelineEvent {
  timestamp: string;
  kind: string;
  title: string;
  actor: string;
  files: string[];
  commit_hash: string | null;
}

export interface GraphNode {
  id: string;
  kind: "project" | "group" | "source" | "fact" | "code" | string;
  label: string;
  status: string;
  category: string;
  ref_id: string | null;
  subtitle?: string | null;
  count?: number;
  fixable?: boolean;
  pinned?: boolean;
}

export interface GraphEdge {
  from: string;
  to: string;
  kind:
    | "contains"
    | "extracts"
    | "references"
    | "broken_ref"
    | "conflict"
    | "rename_hint"
    | "imports"
    | "community_member"
    | string;
  label?: string | null;
  confidence?: "EXTRACTED" | "INFERRED" | "AMBIGUOUS" | string;
}

export interface MemoryGraph {
  nodes: GraphNode[];
  edges: GraphEdge[];
}

export interface CodeCommunity {
  id: string;
  label: string;
  file_count: number;
  symbol_count: number;
  cohesion: number;
  internal_edges: number;
  external_edges: number;
  doc_fact_count: number;
  top_files: string[];
  top_symbols: string[];
}

export interface GodNode {
  path: string;
  community_id: string;
  community_label: string;
  in_degree: number;
  out_degree: number;
  doc_mentions: number;
  symbols: string[];
  undocumented: boolean;
}

export interface CrossCommunityBridge {
  from_file: string;
  to_file: string;
  from_community: string;
  to_community: string;
  relation: string;
  confidence: string;
}

export interface InlineRationale {
  path: string;
  line_number: number;
  tag: string;
  text: string;
}

export interface EdgeConfidenceSummary {
  extracted: number;
  inferred: number;
  ambiguous: number;
}

export interface ArchitectureInsights {
  files_parsed: number;
  symbols_extracted: number;
  import_edges_count: number;
  communities: CodeCommunity[];
  god_nodes: GodNode[];
  undocumented_hubs: GodNode[];
  cross_bridges: CrossCommunityBridge[];
  inline_rationales: InlineRationale[];
  confidence_summary: EdgeConfidenceSummary;
}

export interface GraphReportExportResult {
  markdown: string;
  written_path: string | null;
  message: string;
}

export interface MemoryTopicDigest {
  id: string;
  title: string;
  source_label: string;
  source_path: string;
  line_start: number;
  line_end: number;
  snippet: string;
  sample_query: string;
  char_count: number;
}

export interface MemoryEvidenceHit {
  id: string;
  source_label: string;
  source_path: string;
  agent_label: string;
  heading: string;
  line_start: number;
  line_end: number;
  snippet: string;
  matched_terms: string[];
  score: number;
  editable: boolean;
}

export interface MemoryQueryAnswer {
  query: string;
  mode: "search" | "ai" | string;
  answer_md: string | null;
  key_points: string[];
  hits: MemoryEvidenceHit[];
  total_docs_scanned: number;
  total_chunks_scanned: number;
  model_used: string | null;
  latency_ms: number;
}

export interface ProjectMemoryDetail {
  summary: ProjectMemorySummary;
  truth_anchor: ProjectTruthAnchor;
  sources: MemorySourceItem[];
  facts: MemoryFact[];
  conflicts: MemoryConflict[];
  timeline: MemoryTimelineEvent[];
  graph: MemoryGraph;
  llm_summary: string | null;
  undo_history?: MemoryUndoEntry[];
  auto_fixable_count?: number;
  topics?: MemoryTopicDigest[];
  architecture?: ArchitectureInsights | null;
}

export interface StatusSnapshot {
  generated_at: string;
  system: SystemMetrics;
  ports: PortEntry[];
  dev_port_count: number;
  total_dev_memory_bytes: number;
  today_cost_usd: number;
  active_block_5h: ActiveBlock5h;
  cost_7d: CostReport;
  cost_30d: CostReport;
  audit: AuditReport;
  mcp_overview: McpOverview;
  cleaner: CleanerReport;
  guard_installed: boolean;
  agent_hooks: AgentHookInfo[];
  guard_rules: GuardRuleInfo[];
  guard_events: GuardEvent[];
  detected_agents: DetectedAgent[];
  memory_overview: MemoryOverview;
  installed_apps: InstalledApp[];
  config: CageConfig;
  autostart_enabled: boolean;
}

export interface AppUpdateInfo {
  current_version: string;
  latest_version: string;
  has_update: boolean;
  release_name: string;
  release_notes: string;
  published_at: string | null;
  html_url: string;
  asset_name: string | null;
  asset_api_url: string | null;
  asset_browser_url: string | null;
  asset_size_bytes: number;
  sha256_asset_api_url: string | null;
  dmg_asset_api_url: string | null;
  can_auto_replace: boolean;
  install_target_path: string | null;
  checked_at: string;
}

export interface AppUpdateInstallResult {
  dry_run: boolean;
  installed_version: string;
  replaced_in_place: boolean;
  target_path: string;
  backup_path: string | null;
  sha256_verified: boolean;
  should_relaunch: boolean;
  message: string;
}

export interface CageMcpTargetStatus {
  agent_id: string;
  label: string;
  config_path: string;
  config_exists: boolean;
  registered: boolean;
  enabled: boolean;
}

export interface CageMcpStatusOverview {
  cli_bin: string;
  cli_found: boolean;
  targets: CageMcpTargetStatus[];
}

export interface ImpactNode {
  path: string;
  community_label: string;
  hop: number;
  in_degree: number;
  symbols: string[];
  via: string;
}

export interface ImpactFactRef {
  id: string;
  title: string;
  status: string;
  source_label: string;
  line_number: number | null;
}

export interface ImpactReport {
  query: string;
  matched_files: string[];
  direct_dependents: ImpactNode[];
  transitive_dependents: ImpactNode[];
  direct_dependencies: ImpactNode[];
  affected_communities: string[];
  total_blast_radius: number;
  risk_level: "low" | "medium" | "high" | "critical" | string;
  risk_reason: string;
  is_god_node: boolean;
  related_facts: ImpactFactRef[];
}

export interface RuleSyncTargetPreview {
  id: string;
  label: string;
  rel_path: string;
  exists: boolean;
  already_synced: boolean;
  in_sync: boolean;
  status: "in_sync" | "outdated" | "create" | "merge" | string;
  changed_lines: number;
}

export interface RuleSyncPlan {
  project_path: string;
  canonical_rel_path: string;
  canonical_exists: boolean;
  canonical_line_count: number;
  available_sources: string[];
  targets: RuleSyncTargetPreview[];
}

export interface MemoryGitHookStatus {
  project_path: string;
  is_git_repo: boolean;
  hook_path: string;
  installed: boolean;
  has_other_hooks: boolean;
  cli_bin: string;
  graph_report_tracked: boolean;
}

export interface MemoryGitHookResult {
  ok: boolean;
  installed: boolean;
  dry_run: boolean;
  hook_path: string;
  message: string;
}

export type AttentionKind = "approval_wait" | "task_completed";

export interface AttentionEvent {
  id: string;
  agent: string;
  event_type: AttentionKind | string;
  project: string;
  message: string;
  cwd?: string | null;
  timestamp: string;
  acknowledged: boolean;
}

export interface OrphanProcess {
  pid: number;
  ppid: number;
  name: string;
  cmd: string;
  category: string;
  memory_kb: number;
  uptime_secs: number;
}

export interface OrphanSkippedEntry {
  pid: number;
  reason: string;
}

export interface OrphanCleanupResult {
  dry_run: boolean;
  inspected: number;
  targets: OrphanProcess[];
  killed_pids: number[];
  skipped: OrphanSkippedEntry[];
  message: string;
}

export interface TrayPopoverState {
  today_cost_usd: number;
  active_block_5h: ActiveBlock5h;
  attention_events: AttentionEvent[];
  unacknowledged_attention_count: number;
  dev_ports: PortEntry[];
  dev_port_count: number;
  orphans: OrphanProcess[];
  orphan_count: number;
  orphan_memory_kb: number;
  config: CageConfig;
}
