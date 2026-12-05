import { Suspense, lazy, useMemo, useRef, useState } from "react";
import { MacToggle } from "../components/ui/MacToggle";
import { SegmentedControl } from "../components/ui/SegmentedControl";
import type {
  InstalledApp,
  SessionHandoffReport,
  WorktreeDiffReport,
} from "../types";
import { terminalDisplayLabel } from "../utils";
import { RuntimeProcessesSection } from "./runtime/RuntimeProcessesSection";
import type { RuntimeTab, RuntimeViewProps, SelectedRuntimeItem } from "./runtime/types";

const CheckpointsTab = lazy(() =>
  import("./runtime/CheckpointsTab").then((m) => ({ default: m.CheckpointsTab }))
);
const RuntimeInspectorDrawer = lazy(() =>
  import("./runtime/RuntimeInspectorDrawer").then((m) => ({
    default: m.RuntimeInspectorDrawer,
  }))
);
const SessionReplayDrawer = lazy(() =>
  import("./runtime/SessionDrawers").then((m) => ({ default: m.SessionReplayDrawer }))
);
const SessionHandoffDrawer = lazy(() =>
  import("./runtime/SessionDrawers").then((m) => ({ default: m.SessionHandoffDrawer }))
);
const SessionsTab = lazy(() =>
  import("./runtime/SessionsTab").then((m) => ({ default: m.SessionsTab }))
);
const CreateWorktreeDrawer = lazy(() =>
  import("./runtime/WorktreeDrawers").then((m) => ({ default: m.CreateWorktreeDrawer }))
);
const WorktreeDiffDrawer = lazy(() =>
  import("./runtime/WorktreeDrawers").then((m) => ({ default: m.WorktreeDiffDrawer }))
);
const WorktreesTab = lazy(() =>
  import("./runtime/WorktreesTab").then((m) => ({ default: m.WorktreesTab }))
);

export type { RuntimeTab } from "./runtime/types";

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
  onListCheckpoints,
  onCreateCheckpoint,
  onDiffCheckpoint,
  onRestoreCheckpoint,
  onPruneCheckpoints,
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
}: RuntimeViewProps) {
  const [internalTab, setInternalTab] = useState<RuntimeTab>("all");
  const tab = controlledTab ?? internalTab;
  const setTab = (next: RuntimeTab) => {
    setInternalTab(next);
    onTabChange?.(next);
  };

  const [devOnly, setDevOnly] = useState(true);
  const [query, setQuery] = useState("");
  const [selectedKey, setSelectedKey] = useState<
    | { kind: "port"; port: number; pid: number }
    | { kind: "docker"; id: string }
    | { kind: "ai"; pid: number }
    | null
  >(null);
  const [clearCkptDiffToken, setClearCkptDiffToken] = useState(0);

  const [activeDiff, setActiveDiff] = useState<WorktreeDiffReport | null>(null);
  const [diffSessionKey, setDiffSessionKey] = useState(0);
  const [loadingDiff, setLoadingDiff] = useState(false);
  const diffSeqRef = useRef(0);
  const [createWorktreeOpen, setCreateWorktreeOpen] = useState(false);

  const [activeHandoff, setActiveHandoff] = useState<SessionHandoffReport | null>(null);
  const [handoffTarget, setHandoffTarget] = useState("codex");
  const [loadingHandoff, setLoadingHandoff] = useState(false);
  const handoffSeqRef = useRef(0);

  const selected = useMemo<SelectedRuntimeItem | null>(() => {
    if (!selectedKey) return null;
    if (selectedKey.kind === "port") {
      const hit = status.ports.find(
        (p) => p.port === selectedKey.port && p.pid === selectedKey.pid
      );
      return hit ? { kind: "port", data: hit } : null;
    }
    if (selectedKey.kind === "docker") {
      const hit = status.audit.docker.containers.find((c) => c.id === selectedKey.id);
      return hit ? { kind: "docker", data: hit } : null;
    }
    const hit = status.audit.ai_processes.find((p) => p.pid === selectedKey.pid);
    return hit ? { kind: "ai", data: hit } : null;
  }, [selectedKey, status.ports, status.audit.docker.containers, status.audit.ai_processes]);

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

  const clearNonCheckpointDrawers = () => {
    diffSeqRef.current += 1;
    handoffSeqRef.current += 1;
    setSelectedKey(null);
    setActiveDiff(null);
    setLoadingDiff(false);
    setCreateWorktreeOpen(false);
    setActiveHandoff(null);
    setLoadingHandoff(false);
  };

  const openDiffDrawer = async (wtPath: string) => {
    if (!onInspectWorktreeDiff) return;
    const seq = ++diffSeqRef.current;
    handoffSeqRef.current += 1;
    setSelectedKey(null);
    setCreateWorktreeOpen(false);
    setActiveHandoff(null);
    setLoadingHandoff(false);
    onCloseReplay?.();
    setLoadingDiff(true);
    try {
      const rep = await onInspectWorktreeDiff(wtPath);
      if (diffSeqRef.current !== seq) return;
      if (rep) {
        setActiveDiff(rep);
        setDiffSessionKey((k) => k + 1);
      }
    } finally {
      if (diffSeqRef.current === seq) setLoadingDiff(false);
    }
  };

  const openCreateWorktreeDrawer = () => {
    diffSeqRef.current += 1;
    handoffSeqRef.current += 1;
    setSelectedKey(null);
    setActiveDiff(null);
    setLoadingDiff(false);
    setActiveHandoff(null);
    setLoadingHandoff(false);
    onCloseReplay?.();
    setCreateWorktreeOpen(true);
  };

  const openHandoffDrawer = async (sessionRef: string, target = handoffTarget) => {
    if (!onGenerateHandoff) return;
    const seq = ++handoffSeqRef.current;
    diffSeqRef.current += 1;
    setSelectedKey(null);
    setActiveDiff(null);
    setLoadingDiff(false);
    setCreateWorktreeOpen(false);
    setLoadingHandoff(true);
    try {
      const rep = await onGenerateHandoff(sessionRef, target);
      if (handoffSeqRef.current !== seq) return;
      if (rep) {
        setActiveHandoff(rep);
        setHandoffTarget(rep.target_agent);
      }
    } finally {
      if (handoffSeqRef.current === seq) setLoadingHandoff(false);
    }
  };

  const handleOpenReplay = (sessionRef: string) => {
    clearNonCheckpointDrawers();
    onReplaySession?.(sessionRef, replayRedact, replayAnon);
  };

  const selectInspectorItem = (item: SelectedRuntimeItem) => {
    diffSeqRef.current += 1;
    handoffSeqRef.current += 1;
    setActiveDiff(null);
    setLoadingDiff(false);
    setClearCkptDiffToken((n) => n + 1);
    setCreateWorktreeOpen(false);
    setActiveHandoff(null);
    setLoadingHandoff(false);
    onCloseReplay?.();
    if (item.kind === "port") {
      setSelectedKey({ kind: "port", port: item.data.port, pid: item.data.pid });
    } else if (item.kind === "docker") {
      setSelectedKey({ kind: "docker", id: item.data.id });
    } else {
      setSelectedKey({ kind: "ai", pid: item.data.pid });
    }
  };

  const primaryIde: InstalledApp | undefined = status.installed_apps.find((a) => a.kind === "ide");
  const primaryTerm: InstalledApp | undefined = status.installed_apps.find(
    (a) => a.kind === "terminal"
  );

  return (
    <div className="split-pane">
      <div className="split-main" style={{ gap: 16 }}>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
          <SegmentedControl<RuntimeTab>
            value={tab}
            onChange={setTab}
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
              { value: "checkpoints", label: "影子快照" },
              { value: "sessions", label: "历史会话" },
            ]}
          />
          {tab !== "worktrees" && tab !== "sessions" && tab !== "checkpoints" && (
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

        <RuntimeProcessesSection
          tab={tab}
          status={status}
          orphans={orphans}
          devOnly={devOnly}
          query={query}
          selected={selected}
          primaryTerm={primaryTerm}
          onSelect={selectInspectorItem}
          onKillPort={onKillPort}
          onDockerAction={onDockerAction}
          onDockerPrune={onDockerPrune}
          onKillPid={onKillPid}
          onCleanupOrphans={onCleanupOrphans}
          onOpenUrl={onOpenUrl}
          onOpenFolder={onOpenFolder}
          onOpenInApp={onOpenInApp}
          onCopy={onCopy}
        />

        {tab === "worktrees" && (
          <Suspense fallback={<div className="skeleton" style={{ height: 220 }} />}>
            <WorktreesTab
              visible
              worktreeRadar={worktreeRadar}
              loadingWorktrees={loadingWorktrees}
              loadingDiff={loadingDiff}
              activeDiffPath={activeDiff?.worktree_path ?? null}
              canInspectDiff={Boolean(onInspectWorktreeDiff)}
              canCreateWorktree={Boolean(onCreateWorktree)}
              onRefreshWorktrees={onRefreshWorktrees}
              onPruneWorktree={onPruneWorktree}
              onOpenDiffDrawer={openDiffDrawer}
              onOpenCreateDrawer={openCreateWorktreeDrawer}
              onOpenFolder={onOpenFolder}
            />
          </Suspense>
        )}

        {tab === "checkpoints" && (
          <Suspense fallback={<div className="skeleton" style={{ height: 220 }} />}>
            <CheckpointsTab
              visible
              status={status}
              worktreeRadar={worktreeRadar}
              clearDiffToken={clearCkptDiffToken}
              onClearDrawers={clearNonCheckpointDrawers}
              onListCheckpoints={onListCheckpoints}
              onCreateCheckpoint={onCreateCheckpoint}
              onDiffCheckpoint={onDiffCheckpoint}
              onRestoreCheckpoint={onRestoreCheckpoint}
              onPruneCheckpoints={onPruneCheckpoints}
            />
          </Suspense>
        )}

        {tab === "sessions" && (
          <Suspense fallback={<div className="skeleton" style={{ height: 220 }} />}>
            <SessionsTab
              visible
              sessionSearch={sessionSearch}
              searchingSessions={searchingSessions}
              activeReplaySessionId={activeReplay?.session_id ?? null}
              onSearchSessions={onSearchSessions}
              onOpenReplay={handleOpenReplay}
            />
          </Suspense>
        )}
      </div>

      {(activeReplay || loadingReplay) &&
        !selected &&
        !activeDiff &&
        !createWorktreeOpen &&
        !activeHandoff && (
          <Suspense fallback={null}>
            <SessionReplayDrawer
              open
              activeReplay={activeReplay}
              loadingReplay={loadingReplay}
              loadingHandoff={loadingHandoff}
              config={status.config}
              replayRedact={replayRedact}
              replayAnon={replayAnon}
              onChangeReplayRedact={setReplayRedact}
              onChangeReplayAnon={setReplayAnon}
              onReplaySession={onReplaySession}
              onCloseReplay={onCloseReplay}
              onExportSession={onExportSession}
              onOpenHandoff={onGenerateHandoff ? (id) => void openHandoffDrawer(id) : undefined}
              onResumeSession={onResumeSession}
            />
          </Suspense>
        )}

      {selected && (
        <Suspense fallback={null}>
          <RuntimeInspectorDrawer
            selected={selected}
            installedApps={status.installed_apps}
            primaryIde={primaryIde}
            onClose={() => setSelectedKey(null)}
            onKillPort={onKillPort}
            onDockerAction={onDockerAction}
            onKillPid={onKillPid}
            onOpenUrl={onOpenUrl}
            onOpenFolder={onOpenFolder}
            onOpenInApp={onOpenInApp}
          />
        </Suspense>
      )}

      {activeDiff && !selected && !createWorktreeOpen && !activeHandoff && (
        <Suspense fallback={null}>
          <WorktreeDiffDrawer
            key={diffSessionKey}
            open
            activeDiff={activeDiff}
            onUpdateDiff={setActiveDiff}
            onClose={() => {
              diffSeqRef.current += 1;
              setActiveDiff(null);
              setLoadingDiff(false);
            }}
            onInspectWorktreeDiff={onInspectWorktreeDiff}
            onCommitWorktree={onCommitWorktree}
            onDiscardWorktreeChanges={onDiscardWorktreeChanges}
          />
        </Suspense>
      )}

      {createWorktreeOpen && !selected && !activeHandoff && (
        <Suspense fallback={null}>
          <CreateWorktreeDrawer
            open
            repoOptions={repoOptions}
            terminalOptions={terminalOptions}
            suggestedFreePort={suggestedFreePort}
            defaultTerminal={status.config.preferred_terminal ?? "auto"}
            onClose={() => setCreateWorktreeOpen(false)}
            onCreateWorktree={onCreateWorktree}
            onAuditRepoTrust={onAuditRepoTrust}
          />
        </Suspense>
      )}

      {activeHandoff && !selected && (
        <Suspense fallback={null}>
          <SessionHandoffDrawer
            open
            activeHandoff={activeHandoff}
            handoffTarget={handoffTarget}
            onChangeTarget={(next, sessionId) => {
              setHandoffTarget(next);
              void openHandoffDrawer(sessionId, next);
            }}
            onClose={() => {
              handoffSeqRef.current += 1;
              setActiveHandoff(null);
              setLoadingHandoff(false);
            }}
            onCopy={onCopy}
            onSaveHandoff={onSaveHandoff}
            onResumeSession={onResumeSession}
          />
        </Suspense>
      )}
    </div>
  );
}
