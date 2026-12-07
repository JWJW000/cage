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

export type SandboxProfile = "workspace" | "strict" | "offline" | "review";
export type SandboxEnvPolicy = "scrub" | "inherit";

export interface LaunchPreset {
  name: string;
  agent: string;
  sandbox_profile: SandboxProfile | string;
  env_policy: SandboxEnvPolicy | string;
  terminal_id: string;
  allow_write: string[];
  pass_env: string[];
  prompt_prefix: string;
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
  budget_guard_mode?: "off" | "warn" | "block" | string;
  session_cost_warn_usd?: number;
  rule_overrides: Record<string, string>;
  custom_rules: CustomGuardRule[];
  trusted_dirs: string[];
  memory_watch_roots: string[];
  custom_model_pricing?: ModelPricingOverride[];
  llm: LlmConfig;
  llm_hub: LlmHubConfig;
  preferred_terminal?: string;
  interactive_approval?: boolean;
  approval_timeout_secs?: number;
  notify_filter?: "all" | "approvals" | "off" | string;
  notify_sound?: boolean;
  launch_presets?: LaunchPreset[];
  loop_guard_mode?: "off" | "warn" | "block" | string;
  auto_checkpoint_mode?: "off" | "risky" | "turn" | string;
  auto_checkpoint_keep?: number;
  mcp_tool_rules?: string[];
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
  tokens_measured?: boolean;
  monthly_usd_est?: number;
  recent_calls_14d?: number | null;
  idle_bloat?: boolean;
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
  measured_server_count?: number;
  monthly_overhead_usd?: number;
  idle_bloat_count?: number;
  pinned_count?: number;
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
  hook_complete?: boolean;
  missing_events?: string[];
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
  expected_old_line?: string | null;
  expected_file_sha256?: string | null;
}

export interface BatchFixItem {
  source_path: string;
  line_number: number;
  new_line: string;
  expected_old_line?: string | null;
  expected_file_sha256?: string | null;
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
  raw_line?: string | null;
  file_sha256?: string | null;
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
  scanned_at?: string | null;
  from_cache?: boolean;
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

export type ApprovalDecision = "allow" | "deny" | "timeout";

export interface PendingApprovalRequest {
  request_id: string;
  agent: string;
  project: string;
  cwd: string | null;
  tool_name: string;
  summary: string;
  rule_verdict: string | null;
  created_at: string;
  expires_at: string;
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
  live_sessions?: LiveSessionsReport | null;
  pending_approvals?: PendingApprovalRequest[];
  quotas?: SubscriptionQuota[];
  loop_alerts?: LoopAlert[];
  config: CageConfig;
}

export interface LiveAgentSession {
  id: string;
  agent_id: string;
  agent_name: string;
  project_name: string;
  project_path: string;
  state: "waiting_approval" | "working" | "stalled" | "idle" | string;
  model: string | null;
  last_tool: string | null;
  git_branch: string | null;
  attention_message: string | null;
  last_activity_at: string;
  active_duration_secs: number;
  idle_secs: number;
  turns: number;
  context_tokens: number;
  context_limit_tokens: number;
  context_pct: number;
  pid: number | null;
  start_time?: number | null;
  memory_bytes: number;
  session_cost_usd?: number;
  cache_hit_pct?: number;
  transcript_path?: string | null;
}

export interface LiveSessionsReport {
  generated_at: string;
  working_count: number;
  waiting_count: number;
  stalled_count: number;
  total_count: number;
  sessions: LiveAgentSession[];
}

export interface ChangedFileImpact {
  path: string;
  git_status: string;
  community_label: string;
  is_god_node: boolean;
  direct_dependents_count: number;
}

export interface DocGapHint {
  doc_path: string;
  reason: string;
}

export interface GitDiffImpactReport {
  project_path: string;
  base_ref: string;
  changed_files: ChangedFileImpact[];
  direct_dependents: ImpactNode[];
  transitive_dependents: ImpactNode[];
  affected_communities: string[];
  total_blast_radius: number;
  god_nodes_touched: number;
  overall_risk_level: "low" | "medium" | "high" | "critical" | string;
  risk_summary: string;
  related_facts: ImpactFactRef[];
  stale_doc_hints: DocGapHint[];
}

export interface MemoryCandidate {
  id: string;
  category: string;
  title: string;
  suggested_line: string;
  source_agent: string;
  source_session: string;
  source_timestamp: string | null;
  evidence_excerpt: string;
  confidence: string;
}

export interface CandidateHarvestResult {
  project_path: string;
  mode: "deterministic" | "ai" | string;
  sessions_scanned: number;
  candidates: MemoryCandidate[];
  model_used: string | null;
  latency_ms: number;
}

export interface CandidateApproveResult {
  ok: boolean;
  candidate_id: string;
  target_rel_path: string;
  synced_files: string[];
  undo_id: string | null;
  message: string;
}

export interface WeeklyReportResult {
  format: string;
  days: number;
  generated_at: string;
  content: string;
  written_path: string | null;
  summary: string;
}

export interface SessionWasteRow {
  session_id: string;
  source: string;
  project: string;
  model: string;
  total_cost_usd: number;
  wasted_usd: number;
  ttl_expiry_events: number;
  ttl_expiry_waste_usd: number;
  thrash_events: number;
  thrash_waste_usd: number;
  uncompacted_turns: number;
  uncompacted_waste_usd: number;
  cache_hit_pct: number;
  recommendation: string;
}

export interface CacheWasteReport {
  days_window: number;
  total_cost_usd: number;
  total_wasted_usd: number;
  ttl_expiry_waste_usd: number;
  cache_thrash_waste_usd: number;
  uncompacted_tail_waste_usd: number;
  ttl_expiry_events: number;
  thrash_events: number;
  uncompacted_turns: number;
  overall_cache_hit_pct: number;
  top_waste_sessions: SessionWasteRow[];
}

export interface RepoTrustFinding {
  id: string;
  severity: Severity;
  category: string;
  file: string;
  title: string;
  detail: string;
  remediation: string;
  auto_fixable?: boolean;
}

export interface RepoTrustReport {
  project_path: string;
  trust_level: "safe" | "caution" | "danger" | string;
  score: number;
  checked_files: number;
  scrubbable_local_secrets: number;
  findings: RepoTrustFinding[];
}

export interface ScrubLocalSettingsResult {
  file_path: string;
  dry_run: boolean;
  removed_count: number;
  backup_path: string | null;
  removed_previews: string[];
  message: string;
}

export interface SkillSecurityFinding {
  skill_name: string;
  source: string;
  path: string;
  severity: Severity;
  rule_id: string;
  category: string;
  detail: string;
}

export interface SkillsSecurityReport {
  scanned_skills: number;
  scanned_rules: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  findings: SkillSecurityFinding[];
}

export interface SkillSyncResult {
  skill_name: string;
  source_path: string;
  dry_run: boolean;
  linked_targets: string[];
  skipped_targets: string[];
  message: string;
}

export interface SandboxProfilePreview {
  profile: SandboxProfile | string;
  workspace: string;
  supported_on_os: boolean;
  denied_read_paths: string[];
  allowed_write_paths: string[];
  denied_workspace_writes: string[];
  network_mode: string;
  seatbelt_sbpl: string;
  sample_commands: string[];
  env_policy?: SandboxEnvPolicy | string;
  stripped_env_keys?: string[];
}

export interface StagedSecretFinding {
  file: string;
  line: number;
  rule_id: string;
  label: string;
  severity: Severity;
  masked_preview: string;
  kind: "secret_diff" | "forbidden_file" | "pem_block" | string;
}

export interface StagedSecretsReport {
  repo_path: string;
  mode: string;
  scanned_files: number;
  skipped_ignored_files: number;
  findings: StagedSecretFinding[];
}

export interface BrokenMemoryRef {
  doc_path: string;
  broken_target: string;
  reason: string;
}

export interface PreCommitGateReport {
  repo_path: string;
  passed: boolean;
  blocked_reasons: string[];
  warnings: string[];
  secret_findings: StagedSecretFinding[];
  critical_trust_findings: RepoTrustFinding[];
  broken_memory_refs: BrokenMemoryRef[];
  latency_ms: number;
}

export interface WorktreeSessionBadge {
  id: string;
  agent_id: string;
  agent_name: string;
  state: string;
  pid: number | null;
  last_tool: string | null;
  session_cost_usd: number;
}

export interface WorktreePortBadge {
  port: number;
  framework: string;
  pid: number;
  memory_bytes: number;
}

export interface WorktreeItem {
  path: string;
  name: string;
  branch: string;
  head_short: string;
  is_main: boolean;
  is_detached: boolean;
  is_locked: boolean;
  is_prunable: boolean;
  is_merged: boolean;
  is_stale_clean: boolean;
  dirty_files: string[];
  dirty_count: number;
  missing_env_files: string[];
  bloat_bytes: number;
  last_commit_at: string | null;
  active_sessions: WorktreeSessionBadge[];
  active_ports: WorktreePortBadge[];
  safe_to_prune: boolean;
  prune_block_reason: string | null;
}

export interface WorktreeCollision {
  repo_name: string;
  repo_common_dir: string;
  severity: "critical" | "high" | "medium" | string;
  kind: "same_file" | "semantic_dependency" | string;
  file_path: string;
  related_file_path: string | null;
  worktrees: string[];
  agents: string[];
  detail: string;
}

export interface WorktreeRepoGroup {
  repo_name: string;
  common_dir: string;
  main_worktree_path: string;
  worktrees: WorktreeItem[];
  collisions: WorktreeCollision[];
  total_bloat_bytes: number;
}

export interface WorktreeRadarReport {
  generated_at: string;
  total_repos: number;
  multi_worktree_repos: number;
  total_worktrees: number;
  collision_count: number;
  critical_collisions: number;
  missing_env_count: number;
  prunable_count: number;
  total_bloat_bytes: number;
  repos: WorktreeRepoGroup[];
  collisions: WorktreeCollision[];
}

export interface WorktreePruneResult {
  ok: boolean;
  path: string;
  dry_run: boolean;
  message: string;
}

export interface WorktreeDiffFile {
  path: string;
  status: "M" | "A" | "D" | "R" | "U" | string;
  additions: number;
  deletions: number;
  is_binary: boolean;
  truncated: boolean;
  patch: string;
}

export interface WorktreeDiffReport {
  worktree_path: string;
  branch: string;
  base_ref: string;
  total_files: number;
  total_additions: number;
  total_deletions: number;
  truncated_total: boolean;
  files: WorktreeDiffFile[];
  secret_scan: StagedSecretsReport;
  diff_impact: GitDiffImpactReport | null;
}

export interface WorktreeCommitResult {
  ok: boolean;
  worktree_path: string;
  branch: string;
  commit_sha: string | null;
  gate_report: PreCommitGateReport;
  message: string;
}

export interface WorktreeDiscardResult {
  ok: boolean;
  worktree_path: string;
  dry_run: boolean;
  discarded_files: string[];
  safety_checkpoint_id?: string | null;
  message: string;
}

export interface WorktreeCreateResult {
  ok: boolean;
  repo_path: string;
  worktree_path: string;
  branch: string;
  copied_env_files: string[];
  linked_deps: string[];
  allocated_port: number | null;
  repo_trust: RepoTrustReport;
  launched_terminal?: string | null;
  message: string;
}

export interface TerminalLaunchResult {
  terminal_id: string;
  terminal_name: string;
  bundle_id: string;
  cwd: string;
  command: string;
  launched: boolean;
  message: string;
}

export interface SessionSearchHit {
  session_id: string;
  agent_id: string;
  agent_name: string;
  project: string;
  model: string | null;
  timestamp: string;
  matched_turns: number;
  score: number;
  snippet: string;
  source_path: string;
}

export interface SessionSearchReport {
  query: string;
  total_files_scanned: number;
  total_hits: number;
  latency_ms: number;
  hits: SessionSearchHit[];
}

export interface ReplayTurn {
  turn_index: number;
  role: "user" | "assistant" | "tool" | string;
  timestamp: string | null;
  model: string | null;
  text: string;
  tools_called: string[];
  input_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
  output_tokens: number;
  turn_cost_usd: number;
  cache_waste_tag: "ttl_expiry" | "thrash" | "uncompacted_tail" | string | null;
  cache_waste_usd: number;
  cache_waste_hint: string | null;
}

export interface SessionReplayReport {
  session_id: string;
  agent_id: string;
  agent_name: string;
  project: string;
  model: string | null;
  started_at: string | null;
  ended_at: string | null;
  total_turns: number;
  total_cost_usd: number;
  total_wasted_usd: number;
  cache_hit_pct: number;
  redacted: boolean;
  source_path: string;
  turns: ReplayTurn[];
}

export interface SessionExportResult {
  session_id: string;
  format: string;
  redacted: boolean;
  anonymized_paths: boolean;
  written_path: string | null;
  content: string;
  summary: string;
}

export interface SessionHandoffReport {
  session_id: string;
  source_agent: string;
  target_agent: string;
  project_name: string;
  project_path: string;
  branch: string | null;
  goal_summary: string;
  touched_files: string[];
  recent_errors: string[];
  git_status_short: string[];
  prompt_markdown: string;
  char_count: number;
  written_path: string | null;
  redacted: boolean;
}

export interface ResumePlan {
  session_id: string;
  agent_id: string;
  cwd: string;
  argv: string[];
  shell_command: string;
  supported: boolean;
  note: string;
}

export interface GatewayServerSummary {
  server_name: string;
  source_id: string;
  transport: string;
  tool_count: number;
  estimated_tokens: number;
  cached: boolean;
  builtin: boolean;
}

export interface McpGatewayStatus {
  catalog_path: string;
  catalog_updated_at: string | null;
  upstream_server_count: number;
  cached_server_count: number;
  total_upstream_tools: number;
  raw_upfront_tokens: number;
  gateway_meta_tokens: number;
  token_savings_pct: number;
  cli_command: string;
  claude_mcp_snippet: string;
  codex_toml_snippet: string;
  servers: GatewayServerSummary[];
  targets?: CageMcpTargetStatus[];
  vault_server_count?: number;
  duplicate_direct_servers?: string[];
}

export interface GatewayMigrateResult {
  agent_id: string;
  dry_run: boolean;
  rollback: boolean;
  migrated_servers: string[];
  restored_servers: string[];
  skipped_servers: string[];
  gateway_registered: boolean;
  vault_path: string;
  message: string;
}

export interface McpPinToolDiff {
  tool_name: string;
  pinned_sha256: string;
  current_sha256: string;
  pinned_description: string | null;
  current_description: string;
  schema_changed: boolean;
  new_risk_findings: ToolRiskFinding[];
}

export interface McpPinDiffReport {
  server_name: string;
  source_id: string;
  pin_status: McpPinStatus;
  pinned_at: string | null;
  pinned_sha256: string | null;
  current_sha256: string;
  reachable: boolean;
  error: string | null;
  instructions_changed: boolean;
  pinned_instructions: string | null;
  current_instructions: string | null;
  new_instructions_risk_findings: ToolRiskFinding[];
  added_tools: string[];
  removed_tools: string[];
  changed_tools: McpPinToolDiff[];
}

export interface CheckpointItem {
  id: string;
  ref_name: string;
  commit_sha: string;
  tree_sha: string;
  label: string;
  agent: string;
  branch: string;
  head_sha: string;
  changed_files: number;
  created_at: string;
}

export interface CheckpointCreateResult {
  created: boolean;
  deduplicated: boolean;
  repo_path: string;
  checkpoint: CheckpointItem;
  message: string;
}

export interface CheckpointDiffResult {
  repo_path: string;
  checkpoint_id: string;
  label: string;
  changed_files: string[];
  additions: number;
  deletions: number;
  truncated: boolean;
  patch: string;
}

export interface CheckpointRestoreResult {
  ok: boolean;
  dry_run: boolean;
  repo_path: string;
  checkpoint_id: string;
  safety_checkpoint_id: string | null;
  restored_files: string[];
  removed_files: string[];
  message: string;
}

export interface CheckpointPruneResult {
  ok: boolean;
  dry_run: boolean;
  repo_path: string;
  kept_count: number;
  removed_ids: string[];
  message: string;
}

export interface ToolTraceEvent {
  timestamp: string;
  source: string;
  agent: string;
  server: string;
  tool: string;
  status: "ok" | "error" | "blocked" | string;
  latency_ms: number;
  response_tokens_est: number;
  args_fingerprint: string;
  excerpt: string;
  cwd?: string | null;
}

export interface LoopAlert {
  kind: string;
  severity: "critical" | "high" | "medium" | string;
  server: string;
  tool: string;
  repeat_count: number;
  window_secs: number;
  detail: string;
  recommendation: string;
}

export interface TraceServerStat {
  server: string;
  calls: number;
  errors: number;
  blocked: number;
  avg_latency_ms: number;
  total_response_tokens_est: number;
}

export interface TraceBloatedTool {
  server: string;
  tool: string;
  calls: number;
  max_tokens_est: number;
  total_tokens_est: number;
}

export interface ToolTraceReport {
  hours_window: number;
  total_calls: number;
  error_calls: number;
  blocked_calls: number;
  error_rate_pct: number;
  avg_latency_ms: number;
  total_response_tokens_est: number;
  loop_alerts: LoopAlert[];
  top_servers: TraceServerStat[];
  top_bloated_tools: TraceBloatedTool[];
  recent_events: ToolTraceEvent[];
}

export interface DoctorCheckItem {
  id: string;
  title: string;
  status: "ok" | "warn" | "fail" | string;
  detail: string;
  fixable: boolean;
  fix_applied: boolean;
  remediation: string;
}

export interface DoctorReport {
  generated_at: string;
  score: number;
  healthy_count: number;
  warn_count: number;
  fail_count: number;
  fixed_count: number;
  checks: DoctorCheckItem[];
}

export interface DietInstructionFile {
  path: string;
  relative_path: string;
  scope: "repo" | "global" | string;
  lines: number;
  bytes: number;
  tokens_est: number;
  over_budget: boolean;
  duplicate_of: string | null;
}

export interface DietMcpItem {
  source: string;
  source_id?: string;
  name: string;
  estimated_tokens: number;
  measured: boolean;
}

export interface DietAgentBreakdown {
  agent_id: string;
  agent_name: string;
  instruction_tokens: number;
  mcp_schema_tokens: number;
  skills_tokens: number;
  total_tokens: number;
  budget_pct: number;
  grade: string;
}

export interface DietLargeFile {
  relative_path: string;
  bytes: number;
  suggested_pattern: string;
  already_ignored: boolean;
}

export interface DietRecommendation {
  id: string;
  priority: "high" | "medium" | "low" | string;
  title: string;
  detail: string;
  estimated_savings_tokens: number;
  action_kind: string;
}

export interface ContextDietReport {
  generated_at: string;
  project_path: string;
  cold_start_tokens_total: number;
  instruction_tokens: number;
  mcp_schema_tokens: number;
  mcp_raw_tokens: number;
  skills_tokens: number;
  context_window_tokens: number;
  context_budget_pct: number;
  grade: string;
  tool_search_enabled: boolean;
  instruction_files: DietInstructionFile[];
  heavy_mcp_servers: DietMcpItem[];
  large_unignored_files: DietLargeFile[];
  suggested_claudeignore_patterns: string[];
  recommendations: DietRecommendation[];
  by_agent?: DietAgentBreakdown[];
}

export interface ClaudeIgnoreApplyResult {
  file_path: string;
  dry_run: boolean;
  added_patterns: string[];
  skipped_patterns: string[];
}

export interface RepoPolicySpec {
  sandbox_profile: string | null;
  env_policy: string | null;
  protected_write_paths: string[];
  allowed_write_paths: string[];
  pass_env: string[];
  blocked_command_patterns: string[];
  allowed_mcp_servers: string[];
  allowed_mcp_servers_enforced?: boolean;
  mcp_tool_rules?: string[];
  daily_budget_usd: number | null;
  monthly_budget_usd: number | null;
}

export interface PolicyCheckItem {
  kind: "command" | "write" | "mcp" | string;
  target: string;
  decision: "allow" | "warn" | "approve" | "block" | string;
  rule_id: string | null;
  reason: string;
}

export interface PolicyCheckReport {
  project_path: string;
  trust_state: string;
  policy_exists: boolean;
  overall_decision: "allow" | "warn" | "approve" | "block" | string;
  checks: PolicyCheckItem[];
}

export interface RepoPolicyReport {
  project_path: string;
  policy_path: string;
  exists: boolean;
  trust_state: "absent" | "trusted" | "untrusted" | "tampered" | string;
  sha256: string | null;
  trusted_at: string | null;
  raw_policy: RepoPolicySpec | null;
  effective_policy: RepoPolicySpec;
  applied_tightenings: string[];
  ignored_relaxations: string[];
  high_risk_relaxations?: string[];
  parse_error: string | null;
}

export interface ApprovalBridgeHealth {
  online: boolean;
  socket_path: string | null;
  last_error: string | null;
}

export interface DashboardBundle {
  status: StatusSnapshot;
  license: LicenseState;
  attention_events: AttentionEvent[];
  pending_approvals: PendingApprovalRequest[];
  orphans: OrphanProcess[];
  live_sessions: LiveSessionsReport;
  quotas: SubscriptionQuota[];
  tool_trace: ToolTraceReport;
  doctor: DoctorReport;
  approval_bridge: ApprovalBridgeHealth;
}
