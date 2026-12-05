import { useMemo, useState } from "react";
import { MacToggle } from "../components/ui/MacToggle";
import { SegmentedControl } from "../components/ui/SegmentedControl";
import type {
  InstalledApp,
  SessionHandoffReport,
  WorktreeDiffReport,
} from "../types";
import { terminalDisplayLabel } from "../utils";
import { CheckpointsTab } from "./runtime/CheckpointsTab";
import { RuntimeInspectorDrawer } from "./runtime/RuntimeInspectorDrawer";
import { RuntimeProcessesSection } from "./runtime/RuntimeProcessesSection";
import { SessionHandoffDrawer, SessionReplayDrawer } from "./runtime/SessionDrawers";
import { SessionsTab } from "./runtime/SessionsTab";
import type { RuntimeTab, RuntimeViewProps, SelectedRuntimeItem } from "./runtime/types";
import { CreateWorktreeDrawer, WorktreeDiffDrawer } from "./runtime/WorktreeDrawers";
import { WorktreesTab } from "./runtime/WorktreesTab";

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
  const [selected, setSelected] = useState<SelectedRuntimeItem | null>(null);
  const [clearCkptDiffToken, setClearCkptDiffToken] = useState(0);

  const [activeDiff, setActiveDiff] = useState<WorktreeDiffReport | null>(null);
  const [diffSessionKey, setDiffSessionKey] = useState(0);
  const [loadingDiff, setLoadingDiff] = useState(false);
  const [createWorktreeOpen, setCreateWorktreeOpen] = useState(false);

  const [activeHandoff, setActiveHandoff] = useState<SessionHandoffReport | null>(null);
  const [handoffTarget, setHandoffTarget] = useState("codex");
  const [loadingHandoff, setLoadingHandoff] = useState(false);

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
    setSelected(null);
    setActiveDiff(null);
    setCreateWorktreeOpen(false);
    setActiveHandoff(null);
  };

  const openDiffDrawer = async (wtPath: string) => {
    if (!onInspectWorktreeDiff) return;
    setSelected(null);
    setCreateWorktreeOpen(false);
    setActiveHandoff(null);
    onCloseReplay?.();
    setLoadingDiff(true);
    try {
      const rep = await onInspectWorktreeDiff(wtPath);
      if (rep) {
        setActiveDiff(rep);
        setDiffSessionKey((k) => k + 1);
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

  const handleOpenReplay = (sessionRef: string) => {
    clearNonCheckpointDrawers();
    onReplaySession?.(sessionRef, replayRedact, replayAnon);
  };

  const selectInspectorItem = (item: SelectedRuntimeItem) => {
    setActiveDiff(null);
    setClearCkptDiffToken((n) => n + 1);
    setCreateWorktreeOpen(false);
    setActiveHandoff(null);
    onCloseReplay?.();
    setSelected(item);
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

        <WorktreesTab
          visible={tab === "worktrees"}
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

        <CheckpointsTab
          visible={tab === "checkpoints"}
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

        <SessionsTab
          visible={tab === "sessions"}
          sessionSearch={sessionSearch}
          searchingSessions={searchingSessions}
          activeReplaySessionId={activeReplay?.session_id ?? null}
          onSearchSessions={onSearchSessions}
          onOpenReplay={handleOpenReplay}
        />
      </div>

      <SessionReplayDrawer
        open={!selected && !activeDiff && !createWorktreeOpen && !activeHandoff}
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

      <RuntimeInspectorDrawer
        selected={selected}
        installedApps={status.installed_apps}
        primaryIde={primaryIde}
        onClose={() => setSelected(null)}
        onKillPort={onKillPort}
        onDockerAction={onDockerAction}
        onKillPid={onKillPid}
        onOpenUrl={onOpenUrl}
        onOpenFolder={onOpenFolder}
        onOpenInApp={onOpenInApp}
      />

      <WorktreeDiffDrawer
        open={Boolean(activeDiff) && !selected && !createWorktreeOpen && !activeHandoff}
        activeDiff={activeDiff}
        diffSessionKey={diffSessionKey}
        onUpdateDiff={setActiveDiff}
        onClose={() => setActiveDiff(null)}
        onInspectWorktreeDiff={onInspectWorktreeDiff}
        onCommitWorktree={onCommitWorktree}
        onDiscardWorktreeChanges={onDiscardWorktreeChanges}
      />

      <CreateWorktreeDrawer
        open={createWorktreeOpen && !selected && !activeHandoff}
        repoOptions={repoOptions}
        terminalOptions={terminalOptions}
        suggestedFreePort={suggestedFreePort}
        defaultTerminal={status.config.preferred_terminal ?? "auto"}
        onClose={() => setCreateWorktreeOpen(false)}
        onCreateWorktree={onCreateWorktree}
        onAuditRepoTrust={onAuditRepoTrust}
      />

      <SessionHandoffDrawer
        open={Boolean(activeHandoff) && !selected}
        activeHandoff={activeHandoff}
        handoffTarget={handoffTarget}
        onChangeTarget={(next, sessionId) => {
          setHandoffTarget(next);
          void openHandoffDrawer(sessionId, next);
        }}
        onClose={() => setActiveHandoff(null)}
        onCopy={onCopy}
        onSaveHandoff={onSaveHandoff}
        onResumeSession={onResumeSession}
      />
    </div>
  );
}
