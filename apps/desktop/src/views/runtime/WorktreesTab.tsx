import { useEffect, useRef, useState } from "react";
import { AlertTriangle, FolderOpen, GitBranch, Plus, RefreshCw, Trash2 } from "lucide-react";
import { clickableRowProps } from "../../lib/a11y";
import type { WorktreeRadarReport } from "../../types";
import { fmtBytes } from "../../utils";
import { collisionSevLabel } from "./types";

interface Props {
  visible: boolean;
  worktreeRadar: WorktreeRadarReport | null;
  loadingWorktrees: boolean;
  loadingDiff: boolean;
  activeDiffPath: string | null;
  canInspectDiff: boolean;
  canCreateWorktree: boolean;
  onRefreshWorktrees?: (includeBloat: boolean) => Promise<void>;
  onPruneWorktree?: (path: string, dryRun: boolean) => Promise<boolean>;
  onOpenDiffDrawer: (wtPath: string) => void;
  onOpenCreateDrawer: () => void;
  onOpenFolder: (path: string) => void;
}

export function WorktreesTab({
  visible,
  worktreeRadar,
  loadingWorktrees,
  loadingDiff,
  activeDiffPath,
  canInspectDiff,
  canCreateWorktree,
  onRefreshWorktrees,
  onPruneWorktree,
  onOpenDiffDrawer,
  onOpenCreateDrawer,
  onOpenFolder,
}: Props) {
  const [confirmPruneWt, setConfirmPruneWt] = useState<string | null>(null);
  const [pruningWt, setPruningWt] = useState<string | null>(null);
  const autoLoadedRef = useRef(false);

  useEffect(() => {
    if (!visible) {
      autoLoadedRef.current = false;
      return;
    }
    if (!worktreeRadar && !autoLoadedRef.current && onRefreshWorktrees) {
      autoLoadedRef.current = true;
      void onRefreshWorktrees(false);
    }
  }, [visible, worktreeRadar, onRefreshWorktrees]);

  if (!visible) return null;

  return (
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
          {canCreateWorktree && (
            <button
              type="button"
              className="btn primary sm"
              onClick={onOpenCreateDrawer}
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
                  className={`list-row ${canInspectDiff ? "clickable" : ""} ${
                    activeDiffPath === wt.path ? "selected" : ""
                  }`}
                  style={{ gap: 10 }}
                  onClick={() => {
                    if (canInspectDiff) onOpenDiffDrawer(wt.path);
                  }}
                  {...(canInspectDiff ? clickableRowProps(() => onOpenDiffDrawer(wt.path)) : {})}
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
                          {s.agent_name} ·{" "}
                          {s.state === "waiting_approval"
                            ? "待审批"
                            : s.state === "working"
                            ? "运行中"
                            : s.state === "stalled"
                            ? "疑似卡住"
                            : s.state === "idle"
                            ? "空闲"
                            : s.state}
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
                    {canInspectDiff && (
                      <button
                        type="button"
                        className="btn sm"
                        disabled={loadingDiff}
                        onClick={() => onOpenDiffDrawer(wt.path)}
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
                            disabled={pruningWt !== null}
                            onClick={async () => {
                              if (pruningWt !== null) return;
                              setPruningWt(wt.path);
                              try {
                                const ok = await onPruneWorktree(wt.path, false);
                                if (ok) setConfirmPruneWt(null);
                              } finally {
                                setPruningWt(null);
                              }
                            }}
                          >
                            {pruningWt === wt.path ? "清理中" : "确认清理"}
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
  );
}
