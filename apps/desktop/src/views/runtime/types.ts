import type {
  CheckpointDiffResult,
  CheckpointItem,
  CheckpointPruneResult,
  CheckpointRestoreResult,
  DockerContainer,
  InstalledApp,
  LiveAiProcess,
  OrphanProcess,
  PortEntry,
  RepoTrustReport,
  SandboxProfile,
  SessionHandoffReport,
  SessionReplayReport,
  SessionSearchReport,
  StatusSnapshot,
  WorktreeCommitResult,
  WorktreeCreateResult,
  WorktreeDiffReport,
  WorktreeDiscardResult,
  WorktreeRadarReport,
} from "../../types";

export type RuntimeTab =
  | "all"
  | "ports"
  | "docker"
  | "ai"
  | "worktrees"
  | "checkpoints"
  | "sessions";

export type SelectedRuntimeItem =
  | { kind: "port"; data: PortEntry }
  | { kind: "docker"; data: DockerContainer }
  | { kind: "ai"; data: LiveAiProcess };

export const WORKTREE_AGENT_OPTIONS = [
  { value: "claude", label: "Claude Code" },
  { value: "codex", label: "Codex CLI" },
  { value: "opencode", label: "OpenCode" },
  { value: "gemini", label: "Gemini CLI" },
  { value: "zsh", label: "Zsh 终端" },
];

export const HANDOFF_TARGET_OPTIONS = [
  { value: "codex", label: "Codex CLI" },
  { value: "claude", label: "Claude Code" },
  { value: "opencode", label: "OpenCode" },
  { value: "gemini", label: "Gemini CLI" },
  { value: "generic", label: "通用 Markdown" },
];

export interface RuntimeViewProps {
  status: StatusSnapshot;
  orphans: OrphanProcess[];
  activeTab?: RuntimeTab;
  onTabChange?: (tab: RuntimeTab) => void;
  availableTerminals?: InstalledApp[];
  worktreeRadar?: WorktreeRadarReport | null;
  loadingWorktrees?: boolean;
  onRefreshWorktrees?: (includeBloat: boolean) => Promise<void>;
  onPruneWorktree?: (path: string, dryRun: boolean) => Promise<boolean>;
  onInspectWorktreeDiff?: (worktreePath: string, baseRef?: string) => Promise<WorktreeDiffReport | null>;
  onCommitWorktree?: (
    worktreePath: string,
    message: string,
    stageAll: boolean
  ) => Promise<WorktreeCommitResult | null>;
  onDiscardWorktreeChanges?: (
    worktreePath: string,
    files: string[]
  ) => Promise<WorktreeDiscardResult | null>;
  onCreateWorktree?: (opts: {
    repoPath: string;
    branch: string;
    baseRef?: string;
    copyEnv: boolean;
    allocatePort: boolean;
    agent?: string;
    profile?: SandboxProfile;
    terminal?: string;
  }) => Promise<WorktreeCreateResult | null>;
  onAuditRepoTrust?: (projectPath: string) => Promise<RepoTrustReport | null>;
  onListCheckpoints?: (repoPath: string) => Promise<CheckpointItem[]>;
  onCreateCheckpoint?: (repoPath: string, label?: string) => Promise<CheckpointItem | null>;
  onDiffCheckpoint?: (repoPath: string, checkpointId: string) => Promise<CheckpointDiffResult | null>;
  onRestoreCheckpoint?: (
    repoPath: string,
    checkpointId: string,
    files: string[],
    dryRun: boolean
  ) => Promise<CheckpointRestoreResult | null>;
  onPruneCheckpoints?: (repoPath: string, keep: number) => Promise<CheckpointPruneResult | null>;
  sessionSearch?: SessionSearchReport | null;
  searchingSessions?: boolean;
  onSearchSessions?: (query: string, agent?: string, days?: number) => Promise<void>;
  activeReplay?: SessionReplayReport | null;
  activeReplayRef?: string | null;
  loadingReplay?: boolean;
  onReplaySession?: (
    sessionRef: string,
    redact?: boolean,
    anonymizePaths?: boolean
  ) => Promise<void>;
  onCloseReplay?: () => void;
  onExportSession?: (
    sessionRef: string,
    format: "markdown" | "html",
    redact: boolean,
    anonymizePaths: boolean
  ) => Promise<void>;
  onGenerateHandoff?: (sessionRef: string, targetAgent: string) => Promise<SessionHandoffReport | null>;
  onSaveHandoff?: (sessionRef: string, targetAgent: string) => Promise<SessionHandoffReport | null>;
  onResumeSession?: (sessionRef: string, terminal?: string) => Promise<void>;
  onKillPort: (port: number, dryRun: boolean, force: boolean) => void;
  onDockerAction: (id: string, action: "start" | "stop" | "restart") => void;
  onDockerPrune: () => void;
  onKillPid: (pid: number) => void;
  onCleanupOrphans: (dryRun: boolean, pids?: number[]) => void;
  onOpenUrl: (port: number) => void;
  onOpenFolder: (path: string) => void;
  onOpenInApp: (bundleId: string, path: string) => void;
  onCopy: (text: string, label: string) => void;
}

export function collisionSevLabel(sev: string): { label: string; tone: string } {
  if (sev === "critical") return { label: "高危冲突", tone: "coral" };
  if (sev === "high") return { label: "文件冲突", tone: "amber" };
  return { label: "依赖提示", tone: "indigo" };
}

export function roleLabel(role: string): { label: string; tone: string } {
  if (role === "user") return { label: "用户", tone: "accent" };
  if (role === "assistant") return { label: "助手", tone: "emerald" };
  return { label: "工具", tone: "muted" };
}
