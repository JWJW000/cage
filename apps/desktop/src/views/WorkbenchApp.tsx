import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import {
  ArrowDownToLine,
  ArrowRightLeft,
  Camera,
  Check,
  ExternalLink,
  FolderOpen,
  FolderPlus,
  GitBranch,
  GitMerge,
  Plus,
  RefreshCw,
  Search,
  Settings,
  Terminal,
  Trash2,
  X,
  Zap,
} from "lucide-react";
import { api, fmtShortPath, isTauriRuntime } from "../api";
import { CommandPalette } from "../components/CommandPalette";
import { ConflictCompareModal } from "../components/ConflictCompareModal";
import { DispatchModal } from "../components/DispatchModal";
import { LandDrawer } from "../components/LandDrawer";
import { SettingsDrawer } from "../components/SettingsDrawer";
import { ApprovalCountdown } from "../components/ui/ApprovalCountdown";
import { SegmentedControl } from "../components/ui/SegmentedControl";
import { ChangesTab, type DiffScope } from "./ChangesTab";
import { CheckpointsTab } from "./CheckpointsTab";
import { SessionsHandoffTab } from "./SessionsHandoffTab";
import type {
  ThemeMode,
  WorkbenchBundle,
  WorktreeDiffReport,
  WorktreeDispatchOptions,
  WorktreeItem,
  WorktreeRepoGroup,
} from "../types";

type RailFilter = "all" | "active" | "collision";
type DetailTab = "changes" | "sessions" | "checkpoints";

function applyTheme(mode: ThemeMode) {
  const root = document.documentElement;
  if (mode === "system") {
    const dark = window.matchMedia("(prefers-color-scheme: dark)").matches;
    root.dataset.theme = dark ? "dark" : "light";
  } else {
    root.dataset.theme = mode;
  }
}

function isEditableElement(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName;
  return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || target.isContentEditable;
}

export function WorkbenchApp() {
  const [bundle, setBundle] = useState<WorkbenchBundle | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [railFilter, setRailFilter] = useState<RailFilter>("all");
  const [railQuery, setRailQuery] = useState("");
  const [selectedPath, setSelectedPath] = useState<string | null>(null);
  const [detailTab, setDetailTab] = useState<DetailTab>("changes");
  const [diffScope, setDiffScope] = useState<DiffScope>("branch");

  const [diff, setDiff] = useState<WorktreeDiffReport | null>(null);
  const [diffLoading, setDiffLoading] = useState(false);
  const [syncing, setSyncing] = useState(false);

  const [dispatchOpen, setDispatchOpen] = useState(false);
  const [dispatchBusy, setDispatchBusy] = useState(false);
  const [landOpen, setLandOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [compareState, setCompareState] = useState<{
    open: boolean;
    wtA: string;
    wtB: string;
    relPath: string;
  }>({ open: false, wtA: "", wtB: "", relPath: "" });

  const railSearchRef = useRef<HTMLInputElement | null>(null);

  const [toast, setToast] = useState<{ msg: string; tone: "ok" | "err" } | null>(null);
  const [theme, setTheme] = useState<ThemeMode>(() => {
    const saved = localStorage.getItem("cage.theme");
    return saved === "light" || saved === "dark" || saved === "system" ? saved : "dark";
  });

  const showToast = useCallback((msg: string, tone: "ok" | "err" = "ok") => {
    setToast({ msg, tone });
  }, []);

  useEffect(() => {
    if (!toast) return;
    const t = window.setTimeout(() => setToast(null), 3200);
    return () => window.clearTimeout(t);
  }, [toast]);

  useEffect(() => {
    localStorage.setItem("cage.theme", theme);
    applyTheme(theme);
    if (theme !== "system") return;
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const listener = () => applyTheme("system");
    mq.addEventListener("change", listener);
    return () => mq.removeEventListener("change", listener);
  }, [theme]);

  const loadBundle = useCallback(
    async (force = false) => {
      if (force) setRefreshing(true);
      try {
        const data = await api.getWorkbenchBundle(force);
        setBundle(data);
      } catch (e) {
        showToast(String(e), "err");
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [showToast]
  );

  useEffect(() => {
    loadBundle(false);
    const id = window.setInterval(() => loadBundle(false), 8000);
    return () => window.clearInterval(id);
  }, [loadBundle]);

  useEffect(() => {
    if (!isTauriRuntime()) return;
    const unsubs: Array<Promise<() => void>> = [
      listen("cage://approval-request", () => loadBundle(false)),
      listen("cage://approval-resolved", () => loadBundle(false)),
      listen("cage://attention", () => loadBundle(false)),
      listen("cage://attention-changed", () => loadBundle(false)),
      listen<string>("cage://action", (ev) => {
        if (ev.payload === "dispatch") setDispatchOpen(true);
        else if (ev.payload === "settings") setSettingsOpen(true);
      }),
    ];
    return () => {
      unsubs.forEach((p) => p.then((fn) => fn()).catch(() => {}));
    };
  }, [loadBundle]);

  const repos = bundle?.snapshot.worktrees.repos ?? [];
  const allWorktrees = useMemo(() => {
    const out: Array<{ repo: WorktreeRepoGroup; wt: WorktreeItem }> = [];
    for (const r of repos) {
      for (const w of r.worktrees) {
        out.push({ repo: r, wt: w });
      }
    }
    return out;
  }, [repos]);

  const filteredRepos = useMemo(() => {
    const q = railQuery.trim().toLowerCase();
    return repos
      .map((r) => ({
        ...r,
        worktrees: r.worktrees.filter((w) => {
          if (railFilter === "active" && !(w.active_sessions.length > 0 || w.dirty_count > 0)) {
            return false;
          }
          if (railFilter === "collision" && w.colliding_files.length === 0) {
            return false;
          }
          if (!q) return true;
          return (
            w.branch.toLowerCase().includes(q) ||
            r.repo_name.toLowerCase().includes(q) ||
            w.active_sessions.some((s) => s.agent_name.toLowerCase().includes(q))
          );
        }),
      }))
      .filter((r) => r.worktrees.length > 0 || (railFilter === "all" && !q));
  }, [repos, railFilter, railQuery]);

  const visibleWorktreePaths = useMemo(
    () => filteredRepos.flatMap((r) => r.worktrees.map((w) => w.path)),
    [filteredRepos]
  );

  useEffect(() => {
    if (allWorktrees.length === 0) {
      setSelectedPath(null);
      return;
    }
    if (selectedPath && allWorktrees.some((x) => x.wt.path === selectedPath)) return;
    const preferred =
      allWorktrees.find((x) => x.wt.colliding_files.length > 0) ??
      allWorktrees.find((x) => !x.wt.is_main && x.wt.active_sessions.length > 0) ??
      allWorktrees.find((x) => !x.wt.is_main) ??
      allWorktrees[0];
    setSelectedPath(preferred.wt.path);
  }, [allWorktrees, selectedPath]);

  const selectedEntry = useMemo(
    () => allWorktrees.find((x) => x.wt.path === selectedPath) ?? null,
    [allWorktrees, selectedPath]
  );

  const anyOverlayOpen =
    dispatchOpen || landOpen || settingsOpen || paletteOpen || compareState.open;

  // Global keyboard-first shortcuts
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const mod = e.metaKey || e.ctrlKey;
      if (mod) {
        const k = e.key.toLowerCase();
        if (k === "k") {
          e.preventDefault();
          setPaletteOpen((v) => !v);
        } else if (k === "n") {
          e.preventDefault();
          setDispatchOpen(true);
        } else if (k === "r") {
          e.preventDefault();
          loadBundle(true);
        } else if (k === ",") {
          e.preventDefault();
          setSettingsOpen(true);
        } else if (k === "1") {
          e.preventDefault();
          setDetailTab("changes");
        } else if (k === "2") {
          e.preventDefault();
          setDetailTab("sessions");
        } else if (k === "3") {
          e.preventDefault();
          setDetailTab("checkpoints");
        } else if (k === "l" && selectedEntry && !selectedEntry.wt.is_main) {
          e.preventDefault();
          setLandOpen(true);
        } else if ((e.key === "ArrowDown" || e.key === "ArrowUp") && visibleWorktreePaths.length > 1) {
          e.preventDefault();
          const idx = visibleWorktreePaths.indexOf(selectedPath ?? "");
          const delta = e.key === "ArrowDown" ? 1 : -1;
          const next = (idx + delta + visibleWorktreePaths.length) % visibleWorktreePaths.length;
          setSelectedPath(visibleWorktreePaths[next]);
        }
        return;
      }

      if (anyOverlayOpen || isEditableElement(e.target)) return;

      if (e.key === "/") {
        e.preventDefault();
        railSearchRef.current?.focus();
      } else if ((e.key === "j" || e.key === "k") && visibleWorktreePaths.length > 1) {
        e.preventDefault();
        const idx = visibleWorktreePaths.indexOf(selectedPath ?? "");
        const delta = e.key === "j" ? 1 : -1;
        const next = (idx + delta + visibleWorktreePaths.length) % visibleWorktreePaths.length;
        setSelectedPath(visibleWorktreePaths[next]);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [loadBundle, selectedEntry, selectedPath, visibleWorktreePaths, anyOverlayOpen]);

  const loadDiff = useCallback(async (wt: WorktreeItem | null, scope: DiffScope) => {
    if (!wt) {
      setDiff(null);
      return;
    }
    setDiffLoading(true);
    try {
      const baseRef =
        scope === "branch" && !wt.is_main && wt.base_branch ? wt.base_branch : null;
      const rep = await api.inspectWorktreeDiff(wt.path, baseRef);
      setDiff(rep);
    } catch {
      setDiff(null);
    } finally {
      setDiffLoading(false);
    }
  }, []);

  useEffect(() => {
    loadDiff(selectedEntry?.wt ?? null, diffScope);
  }, [
    selectedEntry?.wt.path,
    selectedEntry?.wt.dirty_count,
    selectedEntry?.wt.ahead_count,
    diffScope,
    loadDiff,
  ]);

  const selectedSessions = useMemo(() => {
    if (!selectedEntry || !bundle) return [];
    const target = selectedEntry.wt.path.replace(/\/+$/, "");
    return bundle.snapshot.live_sessions.sessions.filter((s) => {
      const p = s.project_path.replace(/\/+$/, "");
      return p === target || p.startsWith(`${target}/`);
    });
  }, [selectedEntry, bundle]);

  const selectedCollisions = useMemo(() => {
    if (!selectedEntry) return [];
    return selectedEntry.repo.collisions.filter((c) =>
      c.worktree_paths.includes(selectedEntry.wt.path)
    );
  }, [selectedEntry]);

  const handleDispatch = async (opts: WorktreeDispatchOptions) => {
    setDispatchBusy(true);
    try {
      const res = await api.dispatchAgentWorktree(opts);
      showToast(res.message);
      await loadBundle(true);
      setSelectedPath(res.worktree.worktree_path);
      setDetailTab("changes");
    } finally {
      setDispatchBusy(false);
    }
  };

  const handleSyncBase = async (wt: WorktreeItem) => {
    setSyncing(true);
    try {
      const res = await api.syncWorktreeFromBase(wt.path, wt.base_branch || null, "merge");
      if (!res.ok) {
        showToast(res.message, "err");
      } else {
        showToast(res.message);
        await loadBundle(true);
        await loadDiff(wt, diffScope);
      }
    } catch (e) {
      showToast(String(e), "err");
    } finally {
      setSyncing(false);
    }
  };

  const handleAddRepo = async () => {
    try {
      const picked = await api.pickDirectoryDialog();
      if (picked) {
        await api.pinRepo(picked);
        showToast("已添加仓库");
        await loadBundle(true);
      } else {
        setSettingsOpen(true);
      }
    } catch (e) {
      showToast(String(e), "err");
    }
  };

  const pendingApprovals = bundle?.pending_approvals ?? [];
  const unackedAttention = (bundle?.snapshot.attention_events ?? []).filter((e) => !e.acknowledged);
  const collisionCount = bundle?.snapshot.worktrees.collision_count ?? 0;
  const activeCount =
    (bundle?.snapshot.live_sessions.working_count ?? 0) +
    (bundle?.snapshot.live_sessions.waiting_count ?? 0);

  return (
    <div className="wb-shell">
      <header className="wb-topbar" data-tauri-drag-region>
        <div className="wb-topbar-left" data-tauri-drag-region>
          <span className="wb-brand">Cage</span>
          <span className="wb-metrics mono">
            {activeCount > 0
              ? `运行中 · ${activeCount}`
              : `工作区 · ${bundle?.snapshot.worktrees.total_worktrees ?? 0}`}
            {collisionCount > 0 ? ` · 冲突 · ${collisionCount}` : ""}
          </span>
        </div>

        <div className="wb-topbar-right">
          <button
            type="button"
            className="btn ghost sm"
            onClick={() => setPaletteOpen(true)}
            title="快速跳转"
          >
            <Search size={13} />
            <span className="kbd">⌘K</span>
          </button>
          <button
            type="button"
            className="icon-btn"
            onClick={() => loadBundle(true)}
            title="刷新"
            aria-label="刷新"
          >
            <RefreshCw size={14} className={refreshing ? "spin" : ""} />
          </button>
          <button
            type="button"
            className="icon-btn"
            onClick={() => setSettingsOpen(true)}
            title="设置"
            aria-label="设置"
          >
            <Settings size={14} />
          </button>
          <button
            type="button"
            className="btn primary"
            onClick={() => setDispatchOpen(true)}
          >
            <Plus size={14} />
            新建任务
          </button>
        </div>
      </header>

      {(pendingApprovals.length > 0 || unackedAttention.length > 0) && (
        <div className="approval-strip">
          {pendingApprovals.map((req) => (
            <div key={req.request_id} className="approval-banner">
              <div className="approval-banner-left">
                <span className="dot amber pulse" />
                <span style={{ fontWeight: 600 }}>{req.agent}</span>
                <span className="tag muted mono">{req.tool_name}</span>
                <span className="mono truncate" title={req.summary}>
                  {req.summary}
                </span>
                <ApprovalCountdown expiresAt={req.expires_at} compact />
              </div>
              <div className="row-inline-actions">
                <button
                  type="button"
                  className="btn sm danger"
                  onClick={async () => {
                    await api.resolveApprovalRequest(req.request_id, false, "用户拒绝");
                    showToast("已拒绝请求");
                    await loadBundle(false);
                  }}
                >
                  <X size={12} />
                  拒绝
                </button>
                <button
                  type="button"
                  className="btn sm success"
                  onClick={async () => {
                    await api.resolveApprovalRequest(req.request_id, true, null);
                    showToast("已放行请求");
                    await loadBundle(false);
                  }}
                >
                  <Check size={12} />
                  放行
                </button>
              </div>
            </div>
          ))}
          {unackedAttention.slice(0, 2).map((ev) => (
            <div key={ev.id} className="approval-banner attention">
              <div className="approval-banner-left">
                <span className="dot accent pulse" />
                <span style={{ fontWeight: 600 }}>{ev.agent}</span>
                <span className="secondary">{ev.project}</span>
                <span className="muted truncate">{ev.message}</span>
              </div>
              <div className="row-inline-actions">
                <button
                  type="button"
                  className="btn sm"
                  onClick={async () => {
                    await api.focusAttentionTarget(ev.cwd, ev.agent, ev.id);
                    await loadBundle(false);
                  }}
                >
                  <Terminal size={12} />
                  聚焦
                </button>
                <button
                  type="button"
                  className="icon-btn"
                  aria-label="已读"
                  onClick={async () => {
                    await api.acknowledgeAttentionEvent(ev.id);
                    await loadBundle(false);
                  }}
                >
                  <X size={13} />
                </button>
              </div>
            </div>
          ))}
        </div>
      )}

      <div className="wb-body">
        <aside className="wb-rail">
          <div className="wb-rail-head">
            <SegmentedControl
              value={railFilter}
              onChange={setRailFilter}
              options={[
                { value: "all", label: "全部" },
                { value: "active", label: "运行中" },
                {
                  value: "collision",
                  label: collisionCount > 0 ? `冲突 · ${collisionCount}` : "冲突",
                },
              ]}
            />
            <button
              type="button"
              className="icon-btn"
              title="添加仓库"
              aria-label="添加仓库"
              onClick={handleAddRepo}
            >
              <FolderPlus size={14} />
            </button>
          </div>

          <div className="rail-search-box">
            <Search size={12} className="muted" />
            <input
              ref={railSearchRef}
              type="text"
              className="rail-search-input"
              placeholder="筛选分支或仓库…"
              value={railQuery}
              onChange={(e) => setRailQuery(e.target.value)}
            />
            {railQuery && (
              <button
                type="button"
                className="icon-btn sm-btn"
                aria-label="清空"
                onClick={() => setRailQuery("")}
              >
                <X size={11} />
              </button>
            )}
          </div>

          <div className="wb-rail-scroll">
            {loading && !bundle ? (
              <div className="wb-rail-empty muted">加载工作区…</div>
            ) : filteredRepos.length === 0 ? (
              <div className="wb-rail-empty">
                <div className="muted">暂无匹配工作区</div>
                {railFilter === "all" && !railQuery && (
                  <button
                    type="button"
                    className="btn sm"
                    style={{ marginTop: 10 }}
                    onClick={handleAddRepo}
                  >
                    <FolderPlus size={12} />
                    添加仓库
                  </button>
                )}
              </div>
            ) : (
              filteredRepos.map((repo) => (
                <div key={repo.common_dir} className="rail-repo-group">
                  <div className="rail-repo-head">
                    <span className="truncate">{repo.repo_name}</span>
                    <button
                      type="button"
                      className="icon-btn sm-btn"
                      title="在此仓库新建任务"
                      onClick={() => {
                        setSelectedPath(repo.main_worktree_path);
                        setDispatchOpen(true);
                      }}
                    >
                      <Plus size={12} />
                    </button>
                  </div>

                  {repo.worktrees.map((wt) => {
                    const isSelected = wt.path === selectedPath;
                    const primarySess = wt.active_sessions[0];
                    const hasCollision = wt.colliding_files.length > 0;
                    const dotClass =
                      primarySess?.state === "waiting_approval"
                        ? "amber pulse"
                        : primarySess?.state === "working"
                        ? "emerald pulse"
                        : hasCollision
                        ? "coral"
                        : wt.dirty_count > 0
                        ? "accent"
                        : "muted";

                    return (
                      <button
                        key={wt.path}
                        type="button"
                        className={`rail-wt-item ${isSelected ? "selected" : ""}`}
                        onClick={() => setSelectedPath(wt.path)}
                      >
                        <div className="rail-wt-top">
                          <span className={`dot ${dotClass}`} />
                          <span className="rail-wt-branch mono truncate" title={wt.branch}>
                            {wt.branch}
                          </span>
                          {hasCollision && (
                            <Zap size={12} className="text-coral" style={{ flexShrink: 0 }} />
                          )}
                        </div>

                        <div className="rail-wt-meta mono">
                          {primarySess && (
                            <span className="rail-agent-pill">{primarySess.agent_name}</span>
                          )}
                          {wt.ahead_count > 0 && <span>↑{wt.ahead_count}</span>}
                          {wt.behind_count > 0 && (
                            <span className="text-amber">↓{wt.behind_count}</span>
                          )}
                          {wt.dirty_count > 0 && <span>{wt.dirty_count} 改</span>}
                          {wt.active_ports[0] && (
                            <span className="text-teal">:{wt.active_ports[0].port}</span>
                          )}
                          {!primarySess &&
                            wt.ahead_count === 0 &&
                            wt.behind_count === 0 &&
                            wt.dirty_count === 0 &&
                            !wt.active_ports[0] && (
                              <span className="muted">{wt.is_main ? "主分支" : wt.head_short}</span>
                            )}
                        </div>
                      </button>
                    );
                  })}
                </div>
              ))
            )}
          </div>
        </aside>

        <main className="wb-main">
          {!selectedEntry ? (
            <div className="wb-empty">
              <GitBranch size={28} className="muted" />
              <div className="wb-empty-title">选择一个工作区，或新建并行任务</div>
              <button
                type="button"
                className="btn primary"
                style={{ marginTop: 12 }}
                onClick={() => setDispatchOpen(true)}
              >
                <Plus size={14} />
                新建任务
              </button>
            </div>
          ) : (
            <>
              <div className="detail-header">
                <div className="detail-header-left">
                  <div className="detail-title-row">
                    <span className="detail-branch mono">{selectedEntry.wt.branch}</span>
                    {!selectedEntry.wt.is_main && selectedEntry.wt.base_branch && (
                      <span className="muted mono text-xs">
                        ← {selectedEntry.wt.base_branch}
                      </span>
                    )}
                    {selectedEntry.wt.ahead_count > 0 && (
                      <span className="tag accent mono">↑{selectedEntry.wt.ahead_count}</span>
                    )}
                    {selectedEntry.wt.behind_count > 0 && (
                      <span className="tag amber mono">↓{selectedEntry.wt.behind_count}</span>
                    )}
                    {selectedEntry.wt.active_ports.map((p) => (
                      <span key={p.port} className="port-chip mono">
                        <button
                          type="button"
                          className="port-chip-open"
                          title={`打开 localhost:${p.port}`}
                          onClick={() => api.openLocalUrl(p.port)}
                        >
                          :{p.port}
                          <ExternalLink size={10} />
                        </button>
                        <button
                          type="button"
                          className="port-chip-kill"
                          title={`释放端口 :${p.port}`}
                          onClick={async () => {
                            try {
                              const res = await api.releasePort(p.port, false);
                              showToast(res.message);
                              await loadBundle(true);
                            } catch (e) {
                              showToast(String(e), "err");
                            }
                          }}
                        >
                          <X size={10} />
                        </button>
                      </span>
                    ))}
                  </div>
                  <div className="muted mono text-xs truncate" title={selectedEntry.wt.path}>
                    {selectedEntry.repo.repo_name} · {fmtShortPath(selectedEntry.wt.path)}
                  </div>
                </div>

                <div className="detail-actions">
                  {!selectedEntry.wt.is_main && selectedEntry.wt.behind_count > 0 && (
                    <button
                      type="button"
                      className="btn"
                      disabled={syncing}
                      onClick={() => handleSyncBase(selectedEntry.wt)}
                    >
                      <ArrowDownToLine size={13} />
                      {syncing ? "同步中…" : `同步 ${selectedEntry.wt.base_branch || "主分支"}`}
                    </button>
                  )}
                  <button
                    type="button"
                    className="btn"
                    onClick={async () => {
                      try {
                        const msg = await api.openWorktreeTerminal(selectedEntry.wt.path);
                        showToast(msg);
                      } catch (e) {
                        showToast(String(e), "err");
                      }
                    }}
                  >
                    <Terminal size={13} />
                    打开终端
                  </button>
                  <button
                    type="button"
                    className="btn ghost"
                    title="在访达中打开"
                    onClick={() => api.openFolder(selectedEntry.wt.path)}
                  >
                    <FolderOpen size={13} />
                  </button>
                  <button
                    type="button"
                    className="btn"
                    onClick={() => setDetailTab("sessions")}
                  >
                    <ArrowRightLeft size={13} />
                    跨 Agent 接力
                  </button>
                  <button
                    type="button"
                    className="btn"
                    onClick={async () => {
                      try {
                        const res = await api.createCheckpoint(selectedEntry.wt.path);
                        showToast(res.message);
                      } catch (e) {
                        showToast(String(e), "err");
                      }
                    }}
                  >
                    <Camera size={13} />
                    快照
                  </button>
                  {!selectedEntry.wt.is_main && (
                    <button
                      type="button"
                      className="btn primary"
                      onClick={() => setLandOpen(true)}
                    >
                      <GitMerge size={13} />
                      审核并合入
                    </button>
                  )}
                  {!selectedEntry.wt.is_main && selectedEntry.wt.safe_to_prune && (
                    <button
                      type="button"
                      className="icon-btn"
                      title="移除工作区"
                      onClick={async () => {
                        try {
                          const res = await api.pruneWorktree(selectedEntry.wt.path, false);
                          showToast(res.message);
                          setSelectedPath(selectedEntry.repo.main_worktree_path);
                          await loadBundle(true);
                        } catch (e) {
                          showToast(String(e), "err");
                        }
                      }}
                    >
                      <Trash2 size={14} />
                    </button>
                  )}
                </div>
              </div>

              <div className="detail-tabs-bar">
                <SegmentedControl
                  value={detailTab}
                  onChange={setDetailTab}
                  options={[
                    {
                      value: "changes",
                      label:
                        selectedEntry.wt.dirty_count > 0
                          ? `改动与审核 · ${selectedEntry.wt.dirty_count}`
                          : "改动与审核",
                    },
                    {
                      value: "sessions",
                      label:
                        selectedSessions.length > 0
                          ? `会话与接力 · ${selectedSessions.length}`
                          : "会话与接力",
                    },
                    { value: "checkpoints", label: "快照与回滚" },
                  ]}
                />
              </div>

              <div className="detail-content">
                {detailTab === "changes" && (
                  <ChangesTab
                    worktree={selectedEntry.wt}
                    diff={diff}
                    diffScope={diffScope}
                    onDiffScopeChange={setDiffScope}
                    loading={diffLoading}
                    collisions={selectedCollisions}
                    onCompareCollision={(otherPath, relPath) =>
                      setCompareState({
                        open: true,
                        wtA: selectedEntry.wt.path,
                        wtB: otherPath,
                        relPath,
                      })
                    }
                    onRefresh={async () => {
                      await loadBundle(true);
                      await loadDiff(selectedEntry.wt, diffScope);
                    }}
                    onToast={showToast}
                  />
                )}

                {detailTab === "sessions" && (
                  <SessionsHandoffTab
                    worktree={selectedEntry.wt}
                    sessions={selectedSessions}
                    agents={bundle?.snapshot.coding_agents ?? []}
                    defaultSandbox={bundle?.snapshot.config.default_sandbox_profile ?? "off"}
                    onRefresh={() => loadBundle(true)}
                    onToast={showToast}
                  />
                )}

                {detailTab === "checkpoints" && (
                  <CheckpointsTab
                    worktree={selectedEntry.wt}
                    onRefresh={async () => {
                      await loadBundle(true);
                      await loadDiff(selectedEntry.wt, diffScope);
                    }}
                    onToast={showToast}
                  />
                )}
              </div>
            </>
          )}
        </main>
      </div>

      {bundle && (
        <>
          <DispatchModal
            open={dispatchOpen}
            repos={repos}
            defaultRepoPath={selectedEntry?.repo.main_worktree_path ?? null}
            agents={bundle.snapshot.coding_agents}
            terminals={bundle.snapshot.terminals}
            config={bundle.snapshot.config}
            busy={dispatchBusy}
            onClose={() => setDispatchOpen(false)}
            onSubmit={handleDispatch}
          />

          <LandDrawer
            open={landOpen}
            worktree={selectedEntry?.wt ?? null}
            defaultStrategy={bundle.snapshot.config.default_land_strategy}
            onClose={() => setLandOpen(false)}
            onLanded={async (res) => {
              showToast(res.message);
              if (res.cleaned_up && selectedEntry) {
                setSelectedPath(selectedEntry.repo.main_worktree_path);
              }
              await loadBundle(true);
            }}
          />

          <ConflictCompareModal
            open={compareState.open}
            worktreeA={compareState.wtA}
            worktreeB={compareState.wtB}
            relPath={compareState.relPath}
            defaultAgent={bundle.snapshot.config.default_agent}
            onClose={() => setCompareState((s) => ({ ...s, open: false }))}
            onToast={showToast}
          />

          <SettingsDrawer
            open={settingsOpen}
            config={bundle.snapshot.config}
            agents={bundle.snapshot.coding_agents}
            terminals={bundle.snapshot.terminals}
            hooks={bundle.snapshot.agent_hooks}
            autostartEnabled={bundle.snapshot.autostart_enabled}
            theme={theme}
            onThemeChange={setTheme}
            onClose={() => setSettingsOpen(false)}
            onConfigUpdated={() => loadBundle(true)}
            onToast={showToast}
          />

          <CommandPalette
            open={paletteOpen}
            repos={repos}
            onClose={() => setPaletteOpen(false)}
            onSelectWorktree={(p) => setSelectedPath(p)}
            onOpenDispatch={() => setDispatchOpen(true)}
            onRefresh={() => loadBundle(true)}
            onOpenSettings={() => setSettingsOpen(true)}
          />
        </>
      )}

      {toast && (
        <div className={`toast-pill ${toast.tone}`} role="status">
          {toast.msg}
        </div>
      )}
    </div>
  );
}
