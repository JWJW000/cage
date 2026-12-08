export interface WorktreeSessionBadge {
  id: string;
  agent_id: string;
  agent_name: string;
  state: "waiting_approval" | "working" | "stalled" | "idle" | string;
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
  base_branch: string;
  ahead_count: number;
  behind_count: number;
  is_main: boolean;
  is_detached: boolean;
  is_locked: boolean;
  is_prunable: boolean;
  is_merged: boolean;
  is_stale_clean: boolean;
  dirty_files: string[];
  dirty_count: number;
  colliding_files: string[];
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
  worktree_paths: string[];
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
  start_time: number | null;
  memory_bytes: number;
  session_cost_usd: number;
  cache_hit_pct: number;
  transcript_path: string | null;
}

export interface LiveSessionsReport {
  generated_at: string;
  working_count: number;
  waiting_count: number;
  stalled_count: number;
  total_count: number;
  sessions: LiveAgentSession[];
}

export interface PortEntry {
  port: number;
  pid: number;
  process_name: string;
  framework: string;
  memory_bytes: number;
  cwd: string | null;
  command: string;
  is_dev: boolean;
}

export interface CodingAgentInfo {
  id: string;
  name: string;
  cli_bin: string;
  resolved_path: string | null;
  installed: boolean;
  supports_prompt_launch: boolean;
  supports_resume: boolean;
}

export interface InstalledApp {
  id: string;
  name: string;
  kind: string;
  bundle_id: string;
  app_path: string;
}

export interface AgentHookInfo {
  agent_id: string;
  agent_name: string;
  config_path: string;
  installed: boolean;
  detail: string;
}

export interface HookInstallResult {
  installed: boolean;
  config_path: string;
  backup_path: string | null;
  message: string;
}

export interface AttentionEvent {
  id: string;
  agent: string;
  event_type: "approval_wait" | "task_completed" | string;
  project: string;
  message: string;
  cwd: string | null;
  timestamp: string;
  acknowledged: boolean;
}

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

export interface ApprovalBridgeHealth {
  online: boolean;
  socket_path: string | null;
  last_error: string | null;
}

export interface CustomGuardRule {
  id: string;
  name: string;
  pattern: string;
  decision: string;
  reason: string;
  enabled: boolean;
}

export interface CageConfig {
  pinned_repos: string[];
  default_agent: string;
  default_sandbox_profile: string;
  default_land_strategy: string;
  preferred_terminal: string;
  notify_on_guard_block: boolean;
  rule_overrides: Record<string, string>;
  custom_rules: CustomGuardRule[];
  trusted_dirs: string[];
  interactive_approval: boolean;
  approval_timeout_secs: number;
  notify_filter: string;
  notify_sound: boolean;
  auto_checkpoint_mode: string;
  auto_checkpoint_keep: number;
}

export interface WorkbenchSnapshot {
  generated_at: string;
  worktrees: WorktreeRadarReport;
  live_sessions: LiveSessionsReport;
  ports: PortEntry[];
  coding_agents: CodingAgentInfo[];
  terminals: InstalledApp[];
  agent_hooks: AgentHookInfo[];
  attention_events: AttentionEvent[];
  config: CageConfig;
  autostart_enabled: boolean;
}

export interface WorkbenchBundle {
  snapshot: WorkbenchSnapshot;
  pending_approvals: PendingApprovalRequest[];
  approval_bridge: ApprovalBridgeHealth;
}

export interface TraySummary {
  active_sessions: number;
  attention_sessions: number;
  total_worktrees: number;
  collision_count: number;
  dev_port_count: number;
  unacked_attention_count: number;
  latest_attention_event: AttentionEvent | null;
  config: CageConfig;
}

export interface TrayPopoverState {
  summary: TraySummary;
  worktrees: WorktreeRadarReport;
  live_sessions: LiveSessionsReport;
  attention_events: AttentionEvent[];
  pending_approvals: PendingApprovalRequest[];
  dev_ports: PortEntry[];
}

export interface StagedSecretFinding {
  file: string;
  line: number;
  rule_id: string;
  label: string;
  masked_preview: string;
}

export interface StagedSecretsReport {
  repo_path: string;
  scanned_files: number;
  findings: StagedSecretFinding[];
  passed: boolean;
}

export interface WorktreeDiffFile {
  path: string;
  status: string;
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
}

export interface WorktreeFileCompareReport {
  rel_path: string;
  worktree_a: string;
  branch_a: string;
  patch_a: string;
  worktree_b: string;
  branch_b: string;
  patch_b: string;
  cross_diff: string;
}

export interface WorktreeDispatchOptions {
  repo_path: string;
  branch?: string | null;
  task: string;
  base_ref?: string | null;
  prompt?: string | null;
  agent: string;
  sandbox_profile?: string | null;
  copy_env: boolean;
  allocate_port: boolean;
  link_deps: boolean;
  create_checkpoint: boolean;
  terminal_id?: string | null;
  launch_terminal: boolean;
}

export interface WorktreeCreateResult {
  ok: boolean;
  repo_path: string;
  worktree_path: string;
  branch: string;
  base_ref: string;
  copied_env_files: string[];
  linked_dep_dirs: string[];
  allocated_port: number | null;
  launched_terminal: string | null;
  message: string;
}

export interface WorktreeDispatchResult {
  ok: boolean;
  worktree: WorktreeCreateResult;
  agent: string;
  sandbox_profile: string | null;
  launch_command: string;
  checkpoint_id: string | null;
  task_file: string | null;
  terminal_launched: boolean;
  terminal_name: string | null;
  message: string;
}

export interface WorktreeCommitResult {
  ok: boolean;
  worktree_path: string;
  branch: string;
  commit_sha: string | null;
  message: string;
}

export interface WorktreeLandOptions {
  worktree_path: string;
  target_branch?: string | null;
  strategy: "squash" | "merge" | "ff-only" | string;
  commit_message?: string | null;
  auto_commit_dirty: boolean;
  cleanup_worktree: boolean;
  delete_branch: boolean;
  bypass_gate: boolean;
}

export interface WorktreeCommitSummary {
  short_sha: string;
  subject: string;
  relative_time: string;
  author: string;
}

export interface WorktreeLandPreview {
  worktree_path: string;
  main_worktree_path: string;
  source_branch: string;
  target_branch: string;
  strategy: string;
  commits_ahead: number;
  commits_behind: number;
  dirty_count: number;
  target_worktree_clean: boolean;
  has_conflicts: boolean;
  conflicting_files: string[];
  secret_findings: StagedSecretFinding[];
  commits: WorktreeCommitSummary[];
  can_land: boolean;
  block_reasons: string[];
  suggested_commit_message: string;
}

export interface WorktreeSyncResult {
  ok: boolean;
  worktree_path: string;
  branch: string;
  base_branch: string;
  mode: string;
  synced_commits: number;
  pre_sync_checkpoint_id: string | null;
  conflicting_files: string[];
  message: string;
}

export interface WorktreeLandResult {
  ok: boolean;
  worktree_path: string;
  main_worktree_path: string;
  source_branch: string;
  target_branch: string;
  strategy: string;
  landed_commit_sha: string | null;
  pre_land_checkpoint_id: string | null;
  cleaned_up: boolean;
  branch_deleted: boolean;
  conflicting_files: string[];
  secret_findings: StagedSecretFinding[];
  message: string;
}

export interface WorktreeDiscardResult {
  ok: boolean;
  worktree_path: string;
  dry_run: boolean;
  discarded_files: string[];
  safety_checkpoint_id: string | null;
  message: string;
}

export interface WorktreePruneResult {
  ok: boolean;
  path: string;
  dry_run: boolean;
  message: string;
}

export interface HandoffLaunchOptions {
  worktree_path: string;
  session_ref?: string | null;
  target_agent: string;
  extra_note?: string | null;
  sandbox_profile?: string | null;
  terminal_id?: string | null;
  launch_terminal: boolean;
}

export interface HandoffLaunchResult {
  ok: boolean;
  worktree_path: string;
  target_agent: string;
  source_session_id: string | null;
  handoff_file: string;
  prompt_markdown: string;
  launch_command: string;
  terminal_launched: boolean;
  terminal_name: string | null;
  message: string;
}

export interface SessionReplayTurn {
  index: number;
  role: string;
  timestamp: string | null;
  text: string;
  tools: string[];
  model: string | null;
}

export interface SessionReplayReport {
  session_id: string;
  agent_id: string;
  agent_name: string;
  project: string;
  cwd: string | null;
  model: string | null;
  total_turns: number;
  total_cost_usd: number;
  redacted: boolean;
  turns: SessionReplayTurn[];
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

export interface TerminalLaunchResult {
  terminal_name: string;
  message: string;
}

export interface AppUpdateInfo {
  current_version: string;
  latest_version: string;
  has_update: boolean;
  release_url: string;
  notes: string;
}

export interface AppUpdateInstallResult {
  ok: boolean;
  should_relaunch: boolean;
  target_path: string;
  message: string;
}

export interface KillResult {
  port: number;
  pid: number;
  process_name: string;
  killed: boolean;
  message: string;
}

export type ThemeMode = "dark" | "light" | "system";
