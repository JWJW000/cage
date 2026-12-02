import { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  ChevronRight,
  Copy,
  Download,
  ExternalLink,
  FolderOpen,
  GitBranch,
  History,
  Play,
  Plus,
  RefreshCw,
  RotateCw,
  Search,
  Square,
  Terminal,
  Trash2,
} from "lucide-react";
import { InlineMeter } from "../components/charts/InlineMeter";
import { InspectorDrawer } from "../components/ui/InspectorDrawer";
import { MacPopUpButton } from "../components/ui/MacPopUpButton";
import { MacToggle } from "../components/ui/MacToggle";
import { SegmentedControl } from "../components/ui/SegmentedControl";
import type {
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
} from "../types";
import { fmtBytes, fmtMoney, fmtTokens } from "../utils";

export type RuntimeTab = "all" | "ports" | "docker" | "ai" | "worktrees" | "sessions";
type SelectedItem =
  | { kind: "port"; data: PortEntry }
  | { kind: "docker"; data: DockerContainer }
  | { kind: "ai"; data: LiveAiProcess };

const WORKTREE_AGENT_OPTIONS = [
  { value: "claude", label: "Claude Code" },
  { value: "codex", label: "Codex CLI" },
  { value: "opencode", label: "OpenCode" },
  { value: "gemini", label: "Gemini CLI" },
  { value: "zsh", label: "Zsh 终端" },
];

const HANDOFF_TARGET_OPTIONS = [
  { value: "codex", label: "Codex CLI" },
  { value: "claude", label: "Claude Code" },
  { value: "opencode", label: "OpenCode" },
  { value: "gemini", label: "Gemini CLI" },
  { value: "generic", label: "通用 Markdown" },
];

function terminalDisplayLabel(app: InstalledApp): string {
  switch (app.id) {
    case "ghostty":
      return "Ghostty";
    case "iterm2":
      return "iTerm2";
    case "warp":
      return "Warp";
    case "wezterm":
      return "WezTerm";
    case "terminal":
      return "终端";
    default:
      return app.name;
  }
}

interface Props {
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
  sessionSearch?: SessionSearchReport | null;
  searchingSessions?: boolean;
  onSearchSessions?: (query: string, agent?: string, days?: number) => Promise<void>;
  activeReplay?: SessionReplayReport | null;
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

function collisionSevLabel(sev: string): { label: string; tone: string } {
  if (sev === "critical") return { label: "高危冲突", tone: "coral" };
  if (sev === "high") return { label: "文件冲突", tone: "amber" };
  return { label: "依赖提示", tone: "indigo" };
}

function roleLabel(role: string): { label: string; tone: string } {
  if (role === "user") return { label: "用户", tone: "accent" };
  if (role === "assistant") return { label: "助手", tone: "emerald" };
  return { label: "工具", tone: "muted" };
}

export function RuntimeView({
  status,
  orphans,
  activeTab: controlledTab,
  onTabChange,
  availableTerminals = [],
  worktreeRadar = null,
  loadingWorktrees = false,
  onRefreshWorktrees,
  onPruneWorktree,
  onInspectWorktreeDiff,
  onCommitWorktree,
  onDiscardWorktreeChanges,
  onCreateWorktree,
  onAuditRepoTrust,
  sessionSearch = null,
  searchingSessions = false,
  onSearchSessions,
  activeReplay = null,
  loadingReplay = false,
  onReplaySession,
  onCloseReplay,
  onExportSession,
  onGenerateHandoff,
  onSaveHandoff,
  onResumeSession,
  onKillPort,
  onDockerAction,
  onDockerPrune,
  onKillPid,
  onCleanupOrphans,
  onOpenUrl,
  onOpenFolder,
  onOpenInApp,
  onCopy,
}: Props) {
  const [internalTab, setInternalTab] = useState<RuntimeTab>("all");
  const tab = controlledTab ?? internalTab;
  const setTab = (next: RuntimeTab) => {
    setInternalTab(next);
    onTabChange?.(next);
  };

  const [devOnly, setDevOnly] = useState(true);
  const [query, setQuery] = useState("");
  const [confirmPort, setConfirmPort] = useState<number | null>(null);
  const [confirmOrphanPid, setConfirmOrphanPid] = useState<number | null>(null);
  const [confirmBatchOrphans, setConfirmBatchOrphans] = useState(false);
  const [confirmPruneWt, setConfirmPruneWt] = useState<string | null>(null);
  const [selected, setSelected] = useState<SelectedItem | null>(null);

  // W4-F1: Worktree Diff Review state
  const [activeDiff, setActiveDiff] = useState<WorktreeDiffReport | null>(null);
  const [loadingDiff, setLoadingDiff] = useState(false);
  const [expandedDiffFiles, setExpandedDiffFiles] = useState<Record<string, boolean>>({});
  const [commitMessage, setCommitMessage] = useState("");
  const [committingWt, setCommittingWt] = useState(false);
  const [confirmDiscardTarget, setConfirmDiscardTarget] = useState<string | null>(null);

  // W4-F2: Create Isolated Worktree state
  const [createWorktreeOpen, setCreateWorktreeOpen] = useState(false);
  const [createRepoPath, setCreateRepoPath] = useState("");
  const [createBranch, setCreateBranch] = useState("feat/auth");
  const [createCopyEnv, setCreateCopyEnv] = useState(true);
  const [createAllocatePort, setCreateAllocatePort] = useState(true);
  const [createAgent, setCreateAgent] = useState("claude");
  const [createProfile, setCreateProfile] = useState<SandboxProfile>("strict");
  const [createTerminal, setCreateTerminal] = useState(
    () => status.config.preferred_terminal ?? "auto"
  );
  const [creatingWorktree, setCreatingWorktree] = useState(false);
  const [createRepoTrust, setCreateRepoTrust] = useState<RepoTrustReport | null>(null);

  // W4-F4: Session Handoff drawer state
  const [activeHandoff, setActiveHandoff] = useState<SessionHandoffReport | null>(null);
  const [handoffTarget, setHandoffTarget] = useState("codex");
  const [loadingHandoff, setLoadingHandoff] = useState(false);

  // Session transcript search & replay controls
  const [sessionQuery, setSessionQuery] = useState("");
  const [sessionAgent, setSessionAgent] = useState<string>("all");
  const [sessionDays, setSessionDays] = useState<string>("30");
  const [replayRedact, setReplayRedact] = useState(true);
  const [replayAnon, setReplayAnon] = useState(false);

  const repoOptions = useMemo(() => {
    const fromRadar = (worktreeRadar?.repos ?? []).map((r) => ({
      value: r.main_worktree_path,
      label: r.repo_name,
    }));
    if (fromRadar.length > 0) return fromRadar;
    return status.memory_overview.projects
      .filter((p) => !p.is_global && p.path && p.path !== "/")
      .map((p) => ({ value: p.path, label: p.name }));
  }, [worktreeRadar?.repos, status.memory_overview.projects]);

  const terminalOptions = useMemo(() => {
    const list =
      availableTerminals.length > 0
        ? availableTerminals
        : status.installed_apps.filter((a) => a.kind === "terminal");
    return [
      { value: "auto", label: "自动检测" },
      ...list.map((app) => ({ value: app.id, label: terminalDisplayLabel(app) })),
    ];
  }, [availableTerminals, status.installed_apps]);

  const suggestedFreePort = useMemo(() => {
    const used = new Set(status.ports.map((p) => p.port));
    for (let port = 3001; port <= 3999; port += 1) {
      if (!used.has(port)) return port;
    }
    return 3001;
  }, [status.ports]);

  useEffect(() => {
    if (!createRepoPath && repoOptions.length > 0) {
      setCreateRepoPath(repoOptions[0].value);
    }
  }, [createRepoPath, repoOptions]);

  useEffect(() => {
    if (!createWorktreeOpen || !createRepoPath || !onAuditRepoTrust) return;
    let cancelled = false;
    onAuditRepoTrust(createRepoPath).then((rep) => {
      if (!cancelled) setCreateRepoTrust(rep);
    });
    return () => {
      cancelled = true;
    };
  }, [createWorktreeOpen, createRepoPath, onAuditRepoTrust]);

  const openDiffDrawer = async (wtPath: string) => {
    if (!onInspectWorktreeDiff) return;
    setSelected(null);
    setCreateWorktreeOpen(false);
    setActiveHandoff(null);
    onCloseReplay?.();
    setConfirmDiscardTarget(null);
    setLoadingDiff(true);
    try {
      const rep = await onInspectWorktreeDiff(wtPath);
      if (rep) {
        setActiveDiff(rep);
        const initExpanded: Record<string, boolean> = {};
        rep.files.slice(0, 3).forEach((f) => {
          initExpanded[f.path] = true;
        });
        setExpandedDiffFiles(initExpanded);
      }
    } finally {
      setLoadingDiff(false);
    }
  };

  const openCreateWorktreeDrawer = () => {
    setSelected(null);
    setActiveDiff(null);
    setActiveHandoff(null);
    onCloseReplay?.();
    if (!createRepoPath && repoOptions.length > 0) {
      setCreateRepoPath(repoOptions[0].value);
    }
    setCreateWorktreeOpen(true);
  };

  const openHandoffDrawer = async (sessionRef: string, target = handoffTarget) => {
    if (!onGenerateHandoff) return;
    setSelected(null);
    setActiveDiff(null);
    setCreateWorktreeOpen(false);
    setLoadingHandoff(true);
    try {
      const rep = await onGenerateHandoff(sessionRef, target);
      if (rep) {
        setActiveHandoff(rep);
        setHandoffTarget(rep.target_agent);
      }
    } finally {
      setLoadingHandoff(false);
    }
  };

  useEffect(() => {
    if (tab === "worktrees" && !worktreeRadar && !loadingWorktrees && onRefreshWorktrees) {
      onRefreshWorktrees(false);
    }
  }, [tab, worktreeRadar, loadingWorktrees, onRefreshWorktrees]);

  useEffect(() => {
    if (tab === "sessions" && !sessionSearch && !searchingSessions && onSearchSessions) {
      onSearchSessions("", undefined, 30);
    }
  }, [tab, sessionSearch, searchingSessions, onSearchSessions]);

  const runSessionSearch = (q = sessionQuery, ag = sessionAgent, d = sessionDays) => {
    if (!onSearchSessions) return;
    const daysNum = d === "all" ? undefined : parseInt(d, 10);
    onSearchSessions(q.trim(), ag === "all" ? undefined : ag, daysNum);
  };

  const handleOpenReplay = (sessionRef: string) => {
    setSelected(null);
    setActiveDiff(null);
    setCreateWorktreeOpen(false);
    setActiveHandoff(null);
    onReplaySession?.(sessionRef, replayRedact, replayAnon);
  };

  const visiblePorts = useMemo(() => {
    const q = query.trim().toLowerCase();
    return status.ports.filter((p) => {
      if (devOnly && !p.is_dev) return false;
      if (!q) return true;
      return (
        String(p.port).includes(q) ||
        p.framework.toLowerCase().includes(q) ||
        p.process_name.toLowerCase().includes(q) ||
        (p.git_repo ?? "").toLowerCase().includes(q) ||
        (p.cwd ?? "").toLowerCase().includes(q)
      );
    });
  }, [status.ports, devOnly, query]);

  const visibleContainers = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return status.audit.docker.containers;
    return status.audit.docker.containers.filter(
      (c) =>
        c.name.toLowerCase().includes(q) ||
        c.image.toLowerCase().includes(q) ||
        c.ports.toLowerCase().includes(q)
    );
  }, [status.audit.docker.containers, query]);

  const visibleAiProcesses = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return status.audit.ai_processes;
    return status.audit.ai_processes.filter(
      (p) =>
        p.name.toLowerCase().includes(q) ||
        p.kind.toLowerCase().includes(q) ||
        String(p.pid).includes(q)
    );
  }, [status.audit.ai_processes, query]);

  const maxPortMem = Math.max(100 * 1024 * 1024, ...visiblePorts.map((p) => p.memory_bytes));
  const maxAiMem = Math.max(
    100 * 1024 * 1024,
    ...status.audit.ai_processes.map((p) => p.memory_bytes)
  );

  const primaryIde: InstalledApp | undefined = status.installed_apps.find((a) => a.kind === "ide");
  const primaryTerm: InstalledApp | undefined = status.installed_apps.find(
    (a) => a.kind === "terminal"
  );

  return (
    <div className="split-pane">
      <div className="split-main" style={{ gap: 16 }}>
        {/* Filter Bar */}
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
          <SegmentedControl<RuntimeTab>
            value={tab}
            onChange={(next) => {
              setTab(next);
              setConfirmBatchOrphans(false);
              setConfirmOrphanPid(null);
            }}
            options={[
              { value: "all", label: "全部" },
              { value: "ports", label: `开发端口 · ${status.dev_port_count}` },
              { value: "docker", label: `Docker · ${status.audit.docker.containers.length}` },
              { value: "ai", label: `AI 进程 · ${status.audit.ai_processes.length}` },
              {
                value: "worktrees",
                label: worktreeRadar
                  ? `Worktree · ${worktreeRadar.total_worktrees}`
                  : "Worktree",
              },
              { value: "sessions", label: "历史会话" },
            ]}
          />
          {tab !== "worktrees" && tab !== "sessions" && (
            <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
              {(tab === "all" || tab === "ports") && (
                <label style={{ display: "inline-flex", alignItems: "center", gap: 7, fontSize: 12, color: "var(--ink-secondary)", cursor: "pointer" }}>
                  <span>仅开发服务</span>
                  <MacToggle checked={devOnly} onChange={setDevOnly} />
                </label>
              )}
              <input
                className="mac-input"
                style={{ width: 210, maxWidth: "100%" }}
                placeholder="过滤端口、框架或仓库..."
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
            </div>
          )}
        </div>

        {/* Ports Section */}
        {(tab === "all" || tab === "ports") && (
          <div>
            <div className="group-caption">
              开发端口 · {visiblePorts.length} · {fmtBytes(status.total_dev_memory_bytes)}
            </div>
            <div className="inset-group">
              {visiblePorts.length === 0 ? (
                <div className="list-row muted" style={{ justifyContent: "center", padding: 24 }}>
                  暂无匹配的监听端口
                </div>
              ) : (
                visiblePorts.map((p) => {
                  const isSel = selected?.kind === "port" && selected.data.port === p.port && selected.data.pid === p.pid;
                  return (
                    <div
                      key={`${p.port}-${p.pid}`}
                      className={`list-row clickable ${isSel ? "selected" : ""}`}
                      onClick={() => setSelected({ kind: "port", data: p })}
                    >
                      <div style={{ display: "flex", alignItems: "center", gap: 10, minWidth: 0, flex: 1, overflow: "hidden" }}>
                        <span className={`dot ${p.is_dev ? "emerald" : "muted"}`} />
                        <span
                          className="mono"
                          style={{ width: 56, fontWeight: 700, color: "var(--accent)", flexShrink: 0 }}
                          onClick={(e) => {
                            e.stopPropagation();
                            onCopy(`http://localhost:${p.port}`, "端口地址");
                          }}
                          title="点击复制 localhost 地址"
                        >
                          :{p.port}
                        </span>
                        <span className={`tag ${p.is_dev ? "accent" : "muted"}`} style={{ flexShrink: 0 }}>
                          {p.framework}
                        </span>
                        <span className="truncate" style={{ fontWeight: 500, minWidth: 0 }}>
                          {p.git_repo ? p.git_repo : p.process_name}
                        </span>
                        {!selected && (
                          <span className="muted mono truncate" style={{ fontSize: 11.5, flexShrink: 0 }}>
                            PID {p.pid}
                          </span>
                        )}
                      </div>

                      <div style={{ display: "flex", alignItems: "center", gap: 10, flexShrink: 0 }}>
                        <div style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
                          {!selected && <InlineMeter ratio={p.memory_bytes / maxPortMem} />}
                          <span className="mono secondary" style={{ width: 64, textAlign: "right", fontSize: 12 }}>
                            {fmtBytes(p.memory_bytes)}
                          </span>
                        </div>

                        {confirmPort === p.port ? (
                          <span
                            style={{ display: "inline-flex", gap: 4 }}
                            onClick={(e) => e.stopPropagation()}
                          >
                            <button className="btn danger sm" onClick={() => { onKillPort(p.port, false, false); setConfirmPort(null); }}>
                              终止
                            </button>
                            <button className="btn danger sm" onClick={() => { onKillPort(p.port, false, true); setConfirmPort(null); }}>
                              强杀
                            </button>
                            <button className="btn ghost sm" onClick={() => setConfirmPort(null)}>
                              取消
                            </button>
                          </span>
                        ) : (
                          <>
                            <span
                              className="row-actions-hover"
                              onClick={(e) => e.stopPropagation()}
                            >
                              <button className="icon-btn" title="浏览器打开" onClick={() => onOpenUrl(p.port)}>
                                <ExternalLink size={13} />
                              </button>
                              {p.cwd && p.cwd !== "/" && (
                                <button className="icon-btn" title="在访达中打开" onClick={() => onOpenFolder(p.cwd!)}>
                                  <FolderOpen size={13} />
                                </button>
                              )}
                              {p.cwd && p.cwd !== "/" && primaryTerm && (
                                <button
                                  className="icon-btn"
                                  title={`在 ${primaryTerm.name} 中打开`}
                                  onClick={() => onOpenInApp(primaryTerm.bundle_id, p.cwd!)}
                                >
                                  <Terminal size={13} />
                                </button>
                              )}
                              <button
                                className="icon-btn"
                                style={{ color: "var(--coral)" }}
                                title="释放端口"
                                onClick={() => setConfirmPort(p.port)}
                              >
                                <Trash2 size={13} />
                              </button>
                            </span>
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
        )}

        {/* Docker Section */}
        {(tab === "all" || tab === "docker") && (
          <div>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 6 }}>
              <span className="group-caption" style={{ paddingBottom: 0 }}>
                Docker 容器 · {status.audit.docker.running_containers} 运行 / {status.audit.docker.stopped_containers} 停止
              </span>
              {status.audit.docker.available && status.audit.docker.stopped_containers > 0 && (
                <button className="btn danger sm" onClick={onDockerPrune}>
                  清理已停止容器 · {status.audit.docker.stopped_containers}
                </button>
              )}
            </div>
            <div className="inset-group">
              {!status.audit.docker.available ? (
                <div className="list-row muted" style={{ justifyContent: "center", padding: 20 }}>
                  Docker 服务未启动或未安装
                </div>
              ) : visibleContainers.length === 0 ? (
                <div className="list-row muted" style={{ justifyContent: "center", padding: 20 }}>
                  {query.trim() ? "无匹配的 Docker 容器" : "当前无 Docker 容器"}
                </div>
              ) : (
                visibleContainers.map((c) => {
                  const running = c.state === "running";
                  const isSel = selected?.kind === "docker" && selected.data.id === c.id;
                  return (
                    <div
                      key={c.id}
                      className={`list-row clickable ${isSel ? "selected" : ""}`}
                      onClick={() => setSelected({ kind: "docker", data: c })}
                    >
                      <div style={{ display: "flex", alignItems: "center", gap: 10, minWidth: 0, flex: 1 }}>
                        <span className={`dot ${running ? "emerald" : "hollow"}`} />
                        <strong className="truncate">{c.name}</strong>
                        <span className="muted mono truncate" style={{ fontSize: 11.5 }}>
                          {c.image}
                        </span>
                      </div>
                      <div style={{ display: "flex", alignItems: "center", gap: 10, flexShrink: 0 }}>
                        <span
                          className="muted mono truncate"
                          style={{ fontSize: 11.5, maxWidth: selected ? 110 : 190 }}
                          title={c.ports || c.status}
                        >
                          {c.ports || c.status}
                        </span>
                        <span
                          className="row-actions-hover"
                          onClick={(e) => e.stopPropagation()}
                        >
                          {running ? (
                            <>
                              <button className="icon-btn" title="重启容器" onClick={() => onDockerAction(c.id, "restart")}>
                                <RotateCw size={13} />
                              </button>
                              <button className="icon-btn" style={{ color: "var(--coral)" }} title="停止容器" onClick={() => onDockerAction(c.id, "stop")}>
                                <Square size={12} />
                              </button>
                            </>
                          ) : (
                            <button className="icon-btn" style={{ color: "var(--emerald)" }} title="启动容器" onClick={() => onDockerAction(c.id, "start")}>
                              <Play size={13} />
                            </button>
                          )}
                        </span>
                        <ChevronRight size={14} className="row-chevron" />
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </div>
        )}

        {/* AI & MCP Processes Section */}
        {(tab === "all" || tab === "ai") && (
          <div>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, marginBottom: 6, flexWrap: "wrap" }}>
              <span className="group-caption" style={{ paddingBottom: 0 }}>
                AI 后台进程 · {visibleAiProcesses.length}
              </span>
              <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                <span className="muted mono" style={{ fontSize: 11.5 }}>
                  孤儿进程 · {orphans.length}
                  {orphans.length > 0
                    ? ` · ${fmtBytes(orphans.reduce((acc, o) => acc + o.memory_kb * 1024, 0))}`
                    : ""}
                </span>
                <button
                  className="btn sm"
                  disabled={orphans.length === 0}
                  onClick={() => onCleanupOrphans(true)}
                >
                  演练预览
                </button>
                {confirmBatchOrphans ? (
                  <>
                    <button
                      className="btn danger sm"
                      onClick={() => {
                        onCleanupOrphans(false);
                        setConfirmBatchOrphans(false);
                      }}
                    >
                      确认清理 · {orphans.length}
                    </button>
                    <button
                      className="btn ghost sm"
                      onClick={() => setConfirmBatchOrphans(false)}
                    >
                      取消
                    </button>
                  </>
                ) : (
                  <button
                    className="btn danger sm"
                    disabled={orphans.length === 0}
                    onClick={() => setConfirmBatchOrphans(true)}
                  >
                    <Trash2 size={12} /> 清理孤儿
                  </button>
                )}
              </div>
            </div>
            <div className="inset-group">
              {visibleAiProcesses.length === 0 ? (
                <div className="list-row muted" style={{ justifyContent: "center", padding: 20 }}>
                  {query.trim() ? "无匹配的 AI 进程" : "当前无活跃 AI / MCP 进程"}
                </div>
              ) : (
                visibleAiProcesses.map((p) => {
                  const isSel = selected?.kind === "ai" && selected.data.pid === p.pid;
                  return (
                    <div
                      key={p.pid}
                      className={`list-row clickable ${isSel ? "selected" : ""}`}
                      onClick={() => setSelected({ kind: "ai", data: p })}
                    >
                      <div style={{ display: "flex", alignItems: "center", gap: 10, minWidth: 0, flex: 1 }}>
                        <span className={`dot ${p.telemetry_flags.length > 0 ? "coral" : p.is_orphan ? "amber" : "indigo"}`} />
                        <strong className="truncate">{p.name}</strong>
                        <span className="tag muted" style={{ flexShrink: 0 }}>{p.kind}</span>
                        {p.is_orphan && <span className="tag amber" style={{ flexShrink: 0 }}>孤儿进程</span>}
                        {p.telemetry_flags.length > 0 && <span className="tag coral" style={{ flexShrink: 0 }}>存在遥测外联</span>}
                      </div>
                      <div style={{ display: "flex", alignItems: "center", gap: 10, flexShrink: 0 }}>
                        <span className="muted mono" style={{ fontSize: 11.5 }}>
                          {p.outbound_endpoints.length} 个外联
                        </span>
                        {!selected && <InlineMeter ratio={p.memory_bytes / maxAiMem} />}
                        <span className="mono secondary" style={{ width: 64, textAlign: "right", fontSize: 12 }}>
                          {fmtBytes(p.memory_bytes)}
                        </span>
                        {p.is_orphan ? (
                          confirmOrphanPid === p.pid ? (
                            <span
                              style={{ display: "inline-flex", gap: 4 }}
                              onClick={(e) => e.stopPropagation()}
                            >
                              <button
                                className="btn danger sm"
                                onClick={() => {
                                  onKillPid(p.pid);
                                  setConfirmOrphanPid(null);
                                }}
                              >
                                确认清理
                              </button>
                              <button
                                className="btn ghost sm"
                                onClick={() => setConfirmOrphanPid(null)}
                              >
                                取消
                              </button>
                            </span>
                          ) : (
                            <button
                              className="btn ghost sm"
                              onClick={(e) => {
                                e.stopPropagation();
                                setConfirmOrphanPid(p.pid);
                              }}
                            >
                              清理
                            </button>
                          )
                        ) : (
                          <ChevronRight size={14} className="muted" />
                        )}
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </div>
        )}

        {/* Parallel Git Worktree & Multi-Agent File-Collision Radar */}
        {tab === "worktrees" && (
          <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
            <div className="card" style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
              <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                <GitBranch size={14} style={{ color: "var(--accent)" }} />
                <strong style={{ fontSize: 13 }}>多 Worktree 冲突雷达</strong>
                {worktreeRadar && (
                  <>
                    <span className="tag muted">
                      {worktreeRadar.total_repos} 仓库 · {worktreeRadar.total_worktrees} Worktree
                    </span>
                    {worktreeRadar.collision_count > 0 ? (
                      <span className="tag coral">文件冲突 · {worktreeRadar.collision_count}</span>
                    ) : (
                      <span className="tag emerald">无文件冲突</span>
                    )}
                    {worktreeRadar.missing_env_count > 0 && (
                      <span className="tag amber">缺 .env · {worktreeRadar.missing_env_count}</span>
                    )}
                    {worktreeRadar.total_bloat_bytes > 0 && (
                      <span className="tag muted mono">
                        冗余缓存 · {fmtBytes(worktreeRadar.total_bloat_bytes)}
                      </span>
                    )}
                  </>
                )}
              </div>
              <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                {onCreateWorktree && (
                  <button
                    type="button"
                    className="btn primary sm"
                    onClick={openCreateWorktreeDrawer}
                  >
                    <Plus size={12} /> 新建隔离工作区
                  </button>
                )}
                {onRefreshWorktrees && (
                  <>
                    <button
                      type="button"
                      className="btn sm"
                      disabled={loadingWorktrees}
                      onClick={() => onRefreshWorktrees(true)}
                    >
                      缓存诊断
                    </button>
                    <button
                      type="button"
                      className="btn sm"
                      disabled={loadingWorktrees}
                      onClick={() => onRefreshWorktrees(false)}
                    >
                      <RefreshCw size={12} className={loadingWorktrees ? "spin" : ""} />
                      <span>{loadingWorktrees ? "扫描中..." : "刷新雷达"}</span>
                    </button>
                  </>
                )}
              </div>
            </div>

            {worktreeRadar && worktreeRadar.collisions.length > 0 && (
              <div className="card" style={{ display: "flex", flexDirection: "column", gap: 8, borderColor: "var(--coral-border)" }}>
                <div style={{ display: "flex", alignItems: "center", gap: 7 }}>
                  <AlertTriangle size={14} style={{ color: "var(--coral)" }} />
                  <strong style={{ fontSize: 13 }}>并行改写碰撞告警 · {worktreeRadar.collisions.length}</strong>
                </div>
                <div className="inset-group" style={{ boxShadow: "none" }}>
                  {worktreeRadar.collisions.map((c, idx) => {
                    const sev = collisionSevLabel(c.severity);
                    return (
                      <div key={`${c.repo_name}-${c.file_path}-${idx}`} className="list-row" style={{ flexDirection: "column", alignItems: "stretch", gap: 4 }}>
                        <div style={{ display: "flex", alignItems: "center", gap: 7, flexWrap: "wrap" }}>
                          <span className={`tag ${sev.tone}`}>{sev.label}</span>
                          <span className="tag muted">
                            {c.kind === "same_file" ? "同文件编辑" : "直接依赖波及"}
                          </span>
                          <strong className="mono" style={{ fontSize: 12 }}>{c.repo_name}</strong>
                          <span className="mono" style={{ fontSize: 12, color: "var(--coral)" }}>
                            {c.file_path}
                            {c.related_file_path ? ` -> ${c.related_file_path}` : ""}
                          </span>
                        </div>
                        <div className="secondary" style={{ fontSize: 11.5 }}>{c.detail}</div>
                        <div className="muted mono" style={{ fontSize: 11 }}>
                          Worktree：{c.worktrees.join(" · ")}
                          {c.agents.length > 0 ? ` · Agent：${c.agents.join(" · ")}` : ""}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            {!worktreeRadar ? (
              <div className="card muted" style={{ textAlign: "center", padding: 26 }}>
                {loadingWorktrees ? "正在扫描本机 Git Worktree 与并行 Agent..." : "点击「刷新雷达」开始扫描"}
              </div>
            ) : worktreeRadar.repos.length === 0 ? (
              <div className="card muted" style={{ textAlign: "center", padding: 26 }}>
                暂未发现本地 Git 仓库或并行 Worktree
              </div>
            ) : (
              worktreeRadar.repos.map((repo) => (
                <div key={repo.common_dir}>
                  <div className="group-caption">
                    {repo.repo_name} · {repo.worktrees.length} Worktree
                    {repo.collisions.length > 0 ? ` · ${repo.collisions.length} 冲突` : ""}
                    {repo.total_bloat_bytes > 0 ? ` · 缓存 ${fmtBytes(repo.total_bloat_bytes)}` : ""}
                  </div>
                  <div className="inset-group">
                    {repo.worktrees.map((wt) => (
                      <div
                        key={wt.path}
                        className={`list-row ${onInspectWorktreeDiff ? "clickable" : ""} ${
                          activeDiff?.worktree_path === wt.path ? "selected" : ""
                        }`}
                        style={{ gap: 10 }}
                        onClick={() => {
                          if (onInspectWorktreeDiff) openDiffDrawer(wt.path);
                        }}
                      >
                        <div style={{ minWidth: 0, flex: 1 }}>
                          <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                            <span className={`dot ${wt.active_sessions.length > 0 ? "emerald pulse" : wt.dirty_count > 0 ? "amber" : "hollow"}`} />
                            <strong className="mono" style={{ fontSize: 12.5 }}>{wt.branch || wt.name}</strong>
                            {wt.is_main && <span className="tag accent">主工作区</span>}
                            <span className="muted mono" style={{ fontSize: 11 }}>{wt.head_short}</span>
                            {wt.dirty_count > 0 && (
                              <span className="tag amber">未提交 · {wt.dirty_count}</span>
                            )}
                            {wt.is_merged && !wt.is_main && (
                              <span className="tag emerald">已合并</span>
                            )}
                            {wt.missing_env_files.length > 0 && (
                              <span className="tag coral" title={`缺失 ${wt.missing_env_files.join(", ")}`}>
                                缺 {wt.missing_env_files[0]}
                              </span>
                            )}
                            {wt.active_sessions.map((s) => (
                              <span key={s.id} className="tag indigo">
                                {s.agent_name} · {s.state === "waiting_approval" ? "待审批" : s.state === "working" ? "运行中" : s.state}
                              </span>
                            ))}
                            {wt.active_ports.map((p) => (
                              <span key={p.port} className="tag muted mono">:{p.port}</span>
                            ))}
                            {wt.bloat_bytes > 0 && (
                              <span className="muted mono" style={{ fontSize: 11 }}>
                                {fmtBytes(wt.bloat_bytes)}
                              </span>
                            )}
                          </div>
                          <div className="muted mono truncate" style={{ fontSize: 11, marginTop: 2 }}>
                            {wt.path}
                            {wt.dirty_files.length > 0 ? ` · ${wt.dirty_files.slice(0, 3).join(", ")}` : ""}
                          </div>
                        </div>
                        <div
                          style={{ display: "flex", alignItems: "center", gap: 6, flexShrink: 0 }}
                          onClick={(e) => e.stopPropagation()}
                        >
                          {onInspectWorktreeDiff && (
                            <button
                              type="button"
                              className="btn sm"
                              disabled={loadingDiff}
                              onClick={() => openDiffDrawer(wt.path)}
                            >
                              审查变更
                            </button>
                          )}
                          <button
                            type="button"
                            className="icon-btn"
                            title="在访达中打开"
                            onClick={() => onOpenFolder(wt.path)}
                          >
                            <FolderOpen size={13} />
                          </button>
                          {wt.safe_to_prune && onPruneWorktree && (
                            confirmPruneWt === wt.path ? (
                              <span style={{ display: "inline-flex", gap: 4 }}>
                                <button
                                  type="button"
                                  className="btn sm"
                                  onClick={() => onPruneWorktree(wt.path, true)}
                                >
                                  演练
                                </button>
                                <button
                                  type="button"
                                  className="btn danger sm"
                                  onClick={async () => {
                                    const ok = await onPruneWorktree(wt.path, false);
                                    if (ok) setConfirmPruneWt(null);
                                  }}
                                >
                                  确认清理
                                </button>
                                <button
                                  type="button"
                                  className="btn ghost sm"
                                  onClick={() => setConfirmPruneWt(null)}
                                >
                                  取消
                                </button>
                              </span>
                            ) : (
                              <button
                                type="button"
                                className="btn ghost sm"
                                style={{ color: "var(--coral)" }}
                                onClick={() => setConfirmPruneWt(wt.path)}
                              >
                                <Trash2 size={12} /> 清理
                              </button>
                            )
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              ))
            )}
          </div>
        )}

        {/* Cross-Agent Session Transcript Search & Replay */}
        {tab === "sessions" && (
          <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                <div style={{ position: "relative", flex: 1, minWidth: 200 }}>
                  <input
                    className="mac-input"
                    style={{ width: "100%" }}
                    placeholder="检索跨 Agent 历史会话关键词、文件名或报错..."
                    value={sessionQuery}
                    onChange={(e) => setSessionQuery(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") runSessionSearch();
                    }}
                  />
                </div>
                <SegmentedControl
                  value={sessionDays}
                  onChange={(d) => {
                    setSessionDays(d);
                    runSessionSearch(sessionQuery, sessionAgent, d);
                  }}
                  options={[
                    { value: "7", label: "近 7 天" },
                    { value: "30", label: "近 30 天" },
                    { value: "90", label: "近 90 天" },
                    { value: "all", label: "全部" },
                  ]}
                />
                <button
                  type="button"
                  className="btn primary sm"
                  disabled={searchingSessions}
                  onClick={() => runSessionSearch()}
                >
                  <Search size={12} />
                  <span>{searchingSessions ? "检索中..." : "检索"}</span>
                </button>
              </div>
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
                <div style={{ display: "flex", gap: 5, flexWrap: "wrap" }}>
                  {[
                    ["all", "全部"],
                    ["claude", "Claude"],
                    ["codex", "Codex"],
                    ["opencode", "OpenCode"],
                    ["gemini", "Gemini"],
                    ["cursor", "Cursor"],
                  ].map(([id, label]) => (
                    <button
                      key={id}
                      type="button"
                      className={`btn sm ${sessionAgent === id ? "primary" : "ghost"}`}
                      onClick={() => {
                        setSessionAgent(id);
                        runSessionSearch(sessionQuery, id, sessionDays);
                      }}
                    >
                      {label}
                    </button>
                  ))}
                </div>
                {sessionSearch && (
                  <span className="muted mono" style={{ fontSize: 11 }}>
                    命中 {sessionSearch.total_hits} · 扫描 {sessionSearch.total_files_scanned} 文件 · {sessionSearch.latency_ms} ms
                  </span>
                )}
              </div>
            </div>

            <div className="inset-group">
              {!sessionSearch ? (
                <div className="list-row muted" style={{ justifyContent: "center", padding: 26 }}>
                  {searchingSessions ? "正在检索本地多 Agent 会话记录..." : "输入关键词检索历史会话"}
                </div>
              ) : sessionSearch.hits.length === 0 ? (
                <div className="list-row muted" style={{ justifyContent: "center", padding: 26 }}>
                  未找到匹配的会话记录
                </div>
              ) : (
                sessionSearch.hits.map((hit) => {
                  const isSel = activeReplay?.session_id === hit.session_id;
                  return (
                    <div
                      key={`${hit.agent_id}-${hit.session_id}`}
                      className={`list-row clickable ${isSel ? "selected" : ""}`}
                      style={{ flexDirection: "column", alignItems: "stretch", gap: 5, padding: "10px 14px" }}
                      onClick={() => handleOpenReplay(hit.source_path || hit.session_id)}
                    >
                      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                        <div style={{ display: "flex", alignItems: "center", gap: 7, minWidth: 0, flex: 1, flexWrap: "wrap" }}>
                          <History size={13} style={{ color: "var(--accent)", flexShrink: 0 }} />
                          <span className="tag indigo">{hit.agent_name}</span>
                          <strong className="mono truncate" style={{ fontSize: 12.5 }}>{hit.project}</strong>
                          {hit.model && <span className="muted mono" style={{ fontSize: 11 }}>{hit.model}</span>}
                          <span className="tag muted">命中 {hit.matched_turns} 轮</span>
                        </div>
                        <div style={{ display: "flex", alignItems: "center", gap: 6, flexShrink: 0 }}>
                          <span className="muted mono" style={{ fontSize: 11 }}>
                            {hit.timestamp ? new Date(hit.timestamp).toLocaleDateString() : ""}
                          </span>
                          <ChevronRight size={14} className="muted" />
                        </div>
                      </div>
                      <div className="secondary" style={{ fontSize: 12, lineHeight: 1.45 }}>
                        {hit.snippet}
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </div>
        )}
      </div>

      {/* Session Transcript Replay & Redacted Export Drawer */}
      {(activeReplay || loadingReplay) &&
        !selected &&
        !activeDiff &&
        !createWorktreeOpen &&
        !activeHandoff && (
        <InspectorDrawer
          title={
            activeReplay
              ? `会话回放 · ${activeReplay.project}`
              : "会话回放加载中..."
          }
          onClose={() => onCloseReplay?.()}
        >
          {loadingReplay && !activeReplay ? (
            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              <div className="skeleton" style={{ height: 48 }} />
              <div className="skeleton" style={{ height: 90 }} />
              <div className="skeleton" style={{ height: 90 }} />
            </div>
          ) : activeReplay ? (
            <>
              <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center", justifyContent: "space-between" }}>
                <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                  <span className="tag indigo">{activeReplay.agent_name}</span>
                  {activeReplay.model && <span className="tag muted mono">{activeReplay.model}</span>}
                  <span className="tag muted">{activeReplay.total_turns} 轮</span>
                  <span className="tag emerald mono">
                    {fmtMoney(activeReplay.total_cost_usd, status.config)}
                  </span>
                  {activeReplay.total_wasted_usd > 0.01 && (
                    <span className="tag coral mono">
                      浪费 {fmtMoney(activeReplay.total_wasted_usd, status.config)}
                    </span>
                  )}
                </div>
                {(onGenerateHandoff || onResumeSession) && (
                  <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                    {onGenerateHandoff && (
                      <button
                        type="button"
                        className="btn sm"
                        disabled={loadingHandoff}
                        onClick={() => openHandoffDrawer(activeReplay.session_id)}
                      >
                        交接摘要
                      </button>
                    )}
                    {onResumeSession && (
                      <button
                        type="button"
                        className="btn primary sm"
                        onClick={() => onResumeSession(activeReplay.session_id)}
                      >
                        继续会话
                      </button>
                    )}
                  </div>
                )}
              </div>

              <div
                className="kv-code"
                style={{
                  fontFamily: "var(--font-sans)",
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 10,
                  flexWrap: "wrap",
                }}
              >
                <div style={{ display: "flex", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
                  <label style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 11.5, cursor: "pointer" }}>
                    <span>密钥脱敏</span>
                    <MacToggle
                      checked={replayRedact}
                      onChange={(next) => {
                        setReplayRedact(next);
                        onReplaySession?.(
                          activeReplay.source_path || activeReplay.session_id,
                          next,
                          replayAnon
                        );
                      }}
                    />
                  </label>
                  <label style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 11.5, cursor: "pointer" }}>
                    <span>路径匿名</span>
                    <MacToggle
                      checked={replayAnon}
                      onChange={(next) => {
                        setReplayAnon(next);
                        onReplaySession?.(
                          activeReplay.source_path || activeReplay.session_id,
                          replayRedact,
                          next
                        );
                      }}
                    />
                  </label>
                </div>
                {onExportSession && (
                  <div style={{ display: "flex", gap: 6 }}>
                    <button
                      type="button"
                      className="btn sm"
                      onClick={() =>
                        onExportSession(
                          activeReplay.source_path || activeReplay.session_id,
                          "markdown",
                          replayRedact,
                          replayAnon
                        )
                      }
                    >
                      <Download size={11} /> 导出 MD
                    </button>
                    <button
                      type="button"
                      className="btn sm primary"
                      onClick={() =>
                        onExportSession(
                          activeReplay.source_path || activeReplay.session_id,
                          "html",
                          replayRedact,
                          replayAnon
                        )
                      }
                    >
                      <Download size={11} /> 导出 HTML
                    </button>
                  </div>
                )}
              </div>

              <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                {activeReplay.turns.map((turn) => {
                  const rl = roleLabel(turn.role);
                  return (
                    <div
                      key={turn.turn_index}
                      className="kv-code"
                      style={{
                        fontFamily: "var(--font-sans)",
                        display: "flex",
                        flexDirection: "column",
                        gap: 5,
                        borderColor: turn.cache_waste_hint ? "var(--amber-border)" : undefined,
                      }}
                    >
                      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, flexWrap: "wrap" }}>
                        <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                          <span className={`tag ${rl.tone}`}>{rl.label}</span>
                          <span className="muted mono" style={{ fontSize: 10.5 }}>#{turn.turn_index}</span>
                          {turn.model && (
                            <span className="muted mono" style={{ fontSize: 10.5 }}>{turn.model}</span>
                          )}
                        </div>
                        <div className="muted mono" style={{ fontSize: 10.5 }}>
                          {turn.turn_cost_usd > 0 ? fmtMoney(turn.turn_cost_usd, status.config) : ""}
                          {turn.input_tokens + turn.cache_read_tokens > 0
                            ? ` · ${fmtTokens(turn.input_tokens + turn.cache_read_tokens + turn.cache_write_tokens)}`
                            : ""}
                        </div>
                      </div>
                      {turn.tools_called.length > 0 && (
                        <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
                          {turn.tools_called.map((tc, i) => (
                            <span key={`${tc}-${i}`} className="tag muted mono" style={{ fontSize: 10 }}>
                              {tc}
                            </span>
                          ))}
                        </div>
                      )}
                      {turn.cache_waste_hint && (
                        <div
                          style={{
                            fontSize: 11,
                            color: "var(--amber)",
                            background: "var(--amber-soft)",
                            padding: "4px 7px",
                            borderRadius: 6,
                          }}
                        >
                          {turn.cache_waste_hint}
                          {turn.cache_waste_usd > 0.005
                            ? ` · 浪费 ${fmtMoney(turn.cache_waste_usd, status.config)}`
                            : ""}
                        </div>
                      )}
                      <div style={{ fontSize: 12, lineHeight: 1.5, whiteSpace: "pre-wrap", wordBreak: "break-word" }}>
                        {turn.text}
                      </div>
                    </div>
                  );
                })}
              </div>
            </>
          ) : null}
        </InspectorDrawer>
      )}

      {/* Proxyman-Style Right Inspector Drawer */}
      {selected && (
        <InspectorDrawer
          title={
            selected.kind === "port"
              ? `:${selected.data.port} · ${selected.data.framework}`
              : selected.kind === "docker"
              ? selected.data.name
              : `${selected.data.name} · PID ${selected.data.pid}`
          }
          onClose={() => setSelected(null)}
        >
          {selected.kind === "port" && (
            <>
              <div className="kv-block">
                <span className="kv-label">监听地址与进程</span>
                <div className="kv-code">
                  {selected.data.address}:{selected.data.port} · PID {selected.data.pid} · 内存{" "}
                  {fmtBytes(selected.data.memory_bytes)}
                </div>
              </div>
              {selected.data.cwd && (
                <div className="kv-block">
                  <span className="kv-label">工作目录</span>
                  <div className="kv-code">{selected.data.cwd}</div>
                </div>
              )}
              {selected.data.command && (
                <div className="kv-block">
                  <span className="kv-label">完整启动命令</span>
                  <div className="kv-code">{selected.data.command}</div>
                </div>
              )}
              <div className="kv-block">
                <span className="kv-label">快捷打开</span>
                <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                  <button className="btn sm" onClick={() => onOpenUrl(selected.data.port)}>
                    <ExternalLink size={12} /> 浏览器
                  </button>
                  {selected.data.cwd && selected.data.cwd !== "/" && (
                    <>
                      <button className="btn sm" onClick={() => onOpenFolder(selected.data.cwd!)}>
                        <FolderOpen size={12} /> 访达
                      </button>
                      {status.installed_apps.map((app) => (
                        <button
                          key={app.id}
                          className="btn sm"
                          onClick={() => onOpenInApp(app.bundle_id, selected.data.cwd!)}
                        >
                          {app.name}
                        </button>
                      ))}
                    </>
                  )}
                </div>
              </div>
              <div style={{ borderTop: "1px solid var(--hairline)", paddingTop: 12, display: "flex", gap: 6 }}>
                <button className="btn sm" onClick={() => onKillPort(selected.data.port, true, false)}>
                  安全演练
                </button>
                <button className="btn danger sm" onClick={() => onKillPort(selected.data.port, false, false)}>
                  优雅终止
                </button>
                <button className="btn danger sm" onClick={() => onKillPort(selected.data.port, false, true)}>
                  强制结束
                </button>
              </div>
            </>
          )}

          {selected.kind === "docker" && (
            <>
              <div className="kv-block">
                <span className="kv-label">容器镜像</span>
                <div className="kv-code">{selected.data.image}</div>
              </div>
              <div className="kv-block">
                <span className="kv-label">容器 ID 与状态</span>
                <div className="kv-code">
                  {selected.data.id} · {selected.data.status}
                </div>
              </div>
              {selected.data.ports && (
                <div className="kv-block">
                  <span className="kv-label">端口映射</span>
                  <div className="kv-code">{selected.data.ports}</div>
                </div>
              )}
              <div style={{ display: "flex", gap: 6, marginTop: 4 }}>
                {selected.data.state === "running" ? (
                  <>
                    <button className="btn sm" onClick={() => onDockerAction(selected.data.id, "restart")}>
                      重启容器
                    </button>
                    <button className="btn danger sm" onClick={() => onDockerAction(selected.data.id, "stop")}>
                      停止容器
                    </button>
                  </>
                ) : (
                  <button className="btn primary sm" onClick={() => onDockerAction(selected.data.id, "start")}>
                    启动容器
                  </button>
                )}
              </div>
            </>
          )}

          {selected.kind === "ai" && (
            <>
              <div className="kv-block">
                <span className="kv-label">进程类型与内存</span>
                <div className="kv-code">
                  {selected.data.kind} · PID {selected.data.pid} · {fmtBytes(selected.data.memory_bytes)}
                </div>
              </div>
              <div className="kv-block">
                <span className="kv-label">外部连接 · {selected.data.outbound_endpoints.length}</span>
                {selected.data.outbound_endpoints.length === 0 ? (
                  <div className="muted" style={{ fontSize: 12 }}>当前无外部 TCP 连接</div>
                ) : (
                  <div className="kv-code">
                    {selected.data.outbound_endpoints.join("\n")}
                  </div>
                )}
              </div>
              {selected.data.telemetry_flags.length > 0 && (
                <div className="kv-block">
                  <span className="kv-label">遥测告警</span>
                  <div className="kv-code" style={{ color: "var(--coral)" }}>
                    {selected.data.telemetry_flags.join("\n")}
                  </div>
                </div>
              )}
              <div style={{ display: "flex", gap: 6 }}>
                <button
                  className="btn danger sm"
                  title={`向 PID ${selected.data.pid} 发送 SIGTERM`}
                  onClick={() => onKillPid(selected.data.pid)}
                >
                  结束进程
                </button>
                {primaryIde && (
                  <span className="muted" style={{ fontSize: 11, alignSelf: "center" }}>
                    主 IDE: {primaryIde.name}
                  </span>
                )}
              </div>
            </>
          )}
        </InspectorDrawer>
      )}

      {/* W4-F1: Worktree Diff Review Drawer */}
      {activeDiff && !selected && !createWorktreeOpen && !activeHandoff && (
        <InspectorDrawer
          title={`变更审查 · ${activeDiff.branch}`}
          onClose={() => {
            setActiveDiff(null);
            setConfirmDiscardTarget(null);
          }}
        >
          <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
            <span className="tag muted mono">
              {activeDiff.total_files} 个文件 · +{activeDiff.total_additions} -{activeDiff.total_deletions}
            </span>
            {activeDiff.secret_scan.findings.length === 0 ? (
              <span className="tag emerald">密钥预检通过</span>
            ) : (
              <span className="tag coral">
                拦截 {activeDiff.secret_scan.findings.length} 项风险
              </span>
            )}
            {activeDiff.diff_impact && (
              <span className="tag indigo">
                影响 {activeDiff.diff_impact.total_blast_radius} 文件
              </span>
            )}
          </div>

          {activeDiff.files.length === 0 ? (
            <div className="muted" style={{ textAlign: "center", padding: "24px 8px", fontSize: 12 }}>
              当前工作区无未提交变更
            </div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              {activeDiff.files.map((file) => {
                const isOpen = Boolean(expandedDiffFiles[file.path]);
                const isConfirmFile = confirmDiscardTarget === file.path;
                return (
                  <div key={file.path} className="diff-file-card">
                    <div
                      className="diff-file-head"
                      onClick={() =>
                        setExpandedDiffFiles((prev) => ({
                          ...prev,
                          [file.path]: !prev[file.path],
                        }))
                      }
                    >
                      <div style={{ display: "flex", alignItems: "center", gap: 6, minWidth: 0, flex: 1 }}>
                        <span className="tag muted mono">{file.status}</span>
                        <span className="mono truncate" style={{ fontSize: 11.5, fontWeight: 600 }}>
                          {file.path}
                        </span>
                      </div>
                      <div
                        style={{ display: "flex", alignItems: "center", gap: 5, flexShrink: 0 }}
                        onClick={(e) => e.stopPropagation()}
                      >
                        <span className="mono muted" style={{ fontSize: 10.5 }}>
                          +{file.additions} -{file.deletions}
                        </span>
                        {file.is_binary && <span className="tag muted">二进制文件</span>}
                        {file.truncated && <span className="tag muted">内容已截断</span>}
                        {onDiscardWorktreeChanges && (
                          isConfirmFile ? (
                            <>
                              <button
                                type="button"
                                className="btn danger sm"
                                onClick={async () => {
                                  const res = await onDiscardWorktreeChanges(
                                    activeDiff.worktree_path,
                                    [file.path]
                                  );
                                  if (res?.ok && onInspectWorktreeDiff) {
                                    const next = await onInspectWorktreeDiff(activeDiff.worktree_path);
                                    if (next) setActiveDiff(next);
                                  }
                                  setConfirmDiscardTarget(null);
                                }}
                              >
                                确认丢弃
                              </button>
                              <button
                                type="button"
                                className="btn ghost sm"
                                onClick={() => setConfirmDiscardTarget(null)}
                              >
                                取消
                              </button>
                            </>
                          ) : (
                            <button
                              type="button"
                              className="btn ghost sm"
                              onClick={() => setConfirmDiscardTarget(file.path)}
                            >
                              丢弃
                            </button>
                          )
                        )}
                      </div>
                    </div>
                    {isOpen && file.patch && (
                      <div className="mem-diff-box" style={{ borderRadius: 0, borderLeft: "none", borderRight: "none", borderBottom: "none", maxHeight: 180, overflow: "auto" }}>
                        {file.patch.split("\n").map((line, idx) => {
                          const isAdd = line.startsWith("+") && !line.startsWith("+++");
                          const isDel = line.startsWith("-") && !line.startsWith("---");
                          return (
                            <div
                              key={`${file.path}-${idx}`}
                              className={`mem-diff-line ${isAdd ? "mem-diff-add" : isDel ? "mem-diff-del" : ""}`}
                            >
                              <span>{line}</span>
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}

          <div
            style={{
              marginTop: "auto",
              paddingTop: 10,
              borderTop: "1px solid var(--hairline)",
              display: "flex",
              flexDirection: "column",
              gap: 8,
            }}
          >
            <input
              className="mac-input"
              placeholder="输入提交说明"
              title="提交前自动校验敏感信息"
              value={commitMessage}
              onChange={(e) => setCommitMessage(e.target.value)}
            />
            <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
              {onCommitWorktree && (
                <button
                  type="button"
                  className="btn primary sm"
                  disabled={committingWt || !commitMessage.trim()}
                  onClick={async () => {
                    setCommittingWt(true);
                    try {
                      const res = await onCommitWorktree(
                        activeDiff.worktree_path,
                        commitMessage.trim(),
                        true
                      );
                      if (res?.ok) {
                        setCommitMessage("");
                        if (onInspectWorktreeDiff) {
                          const next = await onInspectWorktreeDiff(activeDiff.worktree_path);
                          if (next) setActiveDiff(next);
                        }
                      }
                    } finally {
                      setCommittingWt(false);
                    }
                  }}
                >
                  {committingWt ? "提交中..." : "预检并提交"}
                </button>
              )}
              {onDiscardWorktreeChanges && (
                confirmDiscardTarget === "__all__" ? (
                  <>
                    <button
                      type="button"
                      className="btn danger sm"
                      onClick={async () => {
                        const res = await onDiscardWorktreeChanges(activeDiff.worktree_path, []);
                        if (res?.ok && onInspectWorktreeDiff) {
                          const next = await onInspectWorktreeDiff(activeDiff.worktree_path);
                          if (next) setActiveDiff(next);
                        }
                        setConfirmDiscardTarget(null);
                      }}
                    >
                      确认丢弃
                    </button>
                    <button
                      type="button"
                      className="btn ghost sm"
                      onClick={() => setConfirmDiscardTarget(null)}
                    >
                      取消
                    </button>
                  </>
                ) : (
                  <button
                    type="button"
                    className="btn danger sm"
                    disabled={activeDiff.files.length === 0}
                    onClick={() => setConfirmDiscardTarget("__all__")}
                  >
                    丢弃全部
                  </button>
                )
              )}
            </div>
          </div>
        </InspectorDrawer>
      )}

      {/* W4-F2: Create Isolated Worktree Drawer */}
      {createWorktreeOpen && !selected && !activeHandoff && (
        <InspectorDrawer
          title="新建隔离工作区"
          onClose={() => setCreateWorktreeOpen(false)}
        >
          <div className="kv-block">
            <span className="kv-label">所属仓库</span>
            {repoOptions.length > 0 ? (
              <MacPopUpButton
                value={createRepoPath}
                options={repoOptions}
                onChange={setCreateRepoPath}
              />
            ) : (
              <input
                className="mac-input mono"
                value={createRepoPath}
                placeholder="输入 Git 仓库路径"
                onChange={(e) => setCreateRepoPath(e.target.value)}
              />
            )}
          </div>

          <div className="kv-block">
            <span className="kv-label">分支名称</span>
            <input
              className="mac-input mono"
              placeholder="例如 feat/auth"
              title="仅支持字母、数字、斜杠、横线与下划线"
              value={createBranch}
              onChange={(e) => setCreateBranch(e.target.value)}
            />
          </div>

          <div className="inset-group" style={{ boxShadow: "none" }}>
            <div className="list-row">
              <span style={{ fontSize: 12.5, fontWeight: 500 }}>同步环境变量</span>
              <MacToggle checked={createCopyEnv} onChange={setCreateCopyEnv} />
            </div>
            <div className="list-row">
              <span style={{ fontSize: 12.5, fontWeight: 500 }}>分配独立端口</span>
              <MacToggle checked={createAllocatePort} onChange={setCreateAllocatePort} />
            </div>
          </div>

          <div className="muted mono" style={{ fontSize: 11 }}>
            可用端口 :{suggestedFreePort} · .worktrees/{createBranch.trim().replace(/\//g, "-") || "feat"}
          </div>

          <div className="kv-block">
            <span className="kv-label">启动 Agent</span>
            <MacPopUpButton
              value={createAgent}
              options={WORKTREE_AGENT_OPTIONS}
              onChange={setCreateAgent}
            />
          </div>

          <div className="kv-block">
            <span className="kv-label">安全档位</span>
            <SegmentedControl<SandboxProfile>
              value={createProfile}
              onChange={setCreateProfile}
              options={[
                { value: "workspace", label: "工作区" },
                { value: "strict", label: "严格模式" },
                { value: "offline", label: "断网隔离" },
                { value: "review", label: "只读审查" },
              ]}
            />
          </div>

          <div className="kv-block">
            <span className="kv-label">目标终端</span>
            <MacPopUpButton
              value={createTerminal}
              options={terminalOptions}
              onChange={setCreateTerminal}
            />
          </div>

          <div
            className="list-row"
            style={{
              borderRadius: 8,
              background: "var(--bg-well)",
              border: "1px solid var(--border-subtle)",
              padding: "7px 10px",
            }}
          >
            <span style={{ fontSize: 12, fontWeight: 500 }}>工作区信任</span>
            <span
              className={`tag ${
                createRepoTrust?.trust_level === "danger"
                  ? "coral"
                  : createRepoTrust?.trust_level === "caution"
                  ? "amber"
                  : "emerald"
              }`}
            >
              {createRepoTrust?.trust_level === "danger"
                ? "高风险"
                : createRepoTrust?.trust_level === "caution"
                ? "需确认"
                : "可信"}
            </span>
          </div>

          <div style={{ display: "flex", gap: 6, flexWrap: "wrap", paddingTop: 4 }}>
            {onCreateWorktree && (
              <>
                <button
                  type="button"
                  className="btn primary sm"
                  disabled={creatingWorktree || !createRepoPath.trim() || !createBranch.trim()}
                  onClick={async () => {
                    setCreatingWorktree(true);
                    try {
                      const res = await onCreateWorktree({
                        repoPath: createRepoPath.trim(),
                        branch: createBranch.trim(),
                        copyEnv: createCopyEnv,
                        allocatePort: createAllocatePort,
                        agent: createAgent,
                        profile: createProfile,
                        terminal: createTerminal,
                      });
                      if (res?.ok) setCreateWorktreeOpen(false);
                    } finally {
                      setCreatingWorktree(false);
                    }
                  }}
                >
                  创建并启动
                </button>
                <button
                  type="button"
                  className="btn sm"
                  disabled={creatingWorktree || !createRepoPath.trim() || !createBranch.trim()}
                  onClick={async () => {
                    setCreatingWorktree(true);
                    try {
                      const res = await onCreateWorktree({
                        repoPath: createRepoPath.trim(),
                        branch: createBranch.trim(),
                        copyEnv: createCopyEnv,
                        allocatePort: createAllocatePort,
                      });
                      if (res?.ok) setCreateWorktreeOpen(false);
                    } finally {
                      setCreatingWorktree(false);
                    }
                  }}
                >
                  仅创建工作区
                </button>
              </>
            )}
          </div>
        </InspectorDrawer>
      )}

      {/* W4-F4: Session Handoff Drawer */}
      {activeHandoff && !selected && (
        <InspectorDrawer
          title={`会话交接 · ${activeHandoff.project_name}`}
          onClose={() => setActiveHandoff(null)}
        >
          <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
            <span className="tag emerald">已脱敏 · {activeHandoff.char_count} 字符</span>
            <span className="tag indigo">{activeHandoff.source_agent}</span>
            {activeHandoff.branch && (
              <span className="tag muted mono">{activeHandoff.branch}</span>
            )}
          </div>

          <div className="kv-block">
            <span className="kv-label">目标 Agent</span>
            <MacPopUpButton
              value={handoffTarget}
              options={HANDOFF_TARGET_OPTIONS}
              onChange={(next) => {
                setHandoffTarget(next);
                openHandoffDrawer(activeHandoff.session_id, next);
              }}
            />
          </div>

          <div className="kv-block">
            <span className="kv-label">交接提示词预览</span>
            <pre
              className="kv-code"
              style={{ maxHeight: 320, overflow: "auto", margin: 0, whiteSpace: "pre-wrap" }}
            >
              {activeHandoff.prompt_markdown}
            </pre>
          </div>

          <div style={{ display: "flex", gap: 6, flexWrap: "wrap", paddingTop: 4 }}>
            <button
              type="button"
              className="btn primary sm"
              onClick={() => onCopy(activeHandoff.prompt_markdown, "交接摘要")}
            >
              <Copy size={12} /> 复制提示词
            </button>
            {onSaveHandoff && (
              <button
                type="button"
                className="btn sm"
                onClick={() => onSaveHandoff(activeHandoff.session_id, handoffTarget)}
              >
                保存交接文件
              </button>
            )}
            {onResumeSession && (
              <button
                type="button"
                className="btn sm"
                onClick={() => onResumeSession(activeHandoff.session_id)}
              >
                在新终端继续
              </button>
            )}
          </div>
        </InspectorDrawer>
      )}
    </div>
  );
}
