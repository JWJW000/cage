import { useEffect, useMemo, useState } from "react";
import { History, Plus, RefreshCw } from "lucide-react";
import { MacPopUpButton } from "../../components/ui/MacPopUpButton";
import type {
  CheckpointDiffResult,
  CheckpointItem,
  CheckpointPruneResult,
  CheckpointRestoreResult,
  StatusSnapshot,
  WorktreeRadarReport,
} from "../../types";

interface Props {
  visible: boolean;
  status: StatusSnapshot;
  worktreeRadar: WorktreeRadarReport | null;
  clearDiffToken: number;
  onClearDrawers: () => void;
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
}

export function CheckpointsTab({
  visible,
  status,
  worktreeRadar,
  clearDiffToken,
  onClearDrawers,
  onListCheckpoints,
  onCreateCheckpoint,
  onDiffCheckpoint,
  onRestoreCheckpoint,
  onPruneCheckpoints,
}: Props) {
  const [ckptRepo, setCkptRepo] = useState("");
  const [ckptCustomPathMode, setCkptCustomPathMode] = useState(false);
  const [ckptLabel, setCkptLabel] = useState("");
  const [checkpoints, setCheckpoints] = useState<CheckpointItem[]>([]);
  const [loadingCkpts, setLoadingCkpts] = useState(false);
  const [creatingCkpt, setCreatingCkpt] = useState(false);
  const [confirmPruneCkpts, setConfirmPruneCkpts] = useState(false);
  const [activeCkptDiff, setActiveCkptDiff] = useState<CheckpointDiffResult | null>(null);
  const [confirmRestoreId, setConfirmRestoreId] = useState<string | null>(null);
  const [restorePreview, setRestorePreview] = useState<CheckpointRestoreResult | null>(null);
  const [previewingRestoreId, setPreviewingRestoreId] = useState<string | null>(null);
  const [confirmRestoreFile, setConfirmRestoreFile] = useState<string | null>(null);
  const [selectedCkptFiles, setSelectedCkptFiles] = useState<string[]>([]);
  const [restoringCkptId, setRestoringCkptId] = useState<string | null>(null);

  useEffect(() => {
    if (clearDiffToken > 0) {
      setActiveCkptDiff(null);
      setSelectedCkptFiles([]);
    }
  }, [clearDiffToken]);

  const ckptRepoOptions = useMemo(() => {
    const map = new Map<string, string>();
    for (const p of status.memory_overview.projects) {
      if (p.path && p.path !== "__global__" && p.path !== "__cage_global_memory__") {
        map.set(p.path, p.name);
      }
    }
    if (worktreeRadar) {
      for (const r of worktreeRadar.repos) {
        if (r.main_worktree_path) map.set(r.main_worktree_path, r.repo_name);
      }
    }
    return Array.from(map.entries()).map(([value, label]) => ({ value, label }));
  }, [status.memory_overview.projects, worktreeRadar]);

  useEffect(() => {
    if (!ckptRepo && ckptRepoOptions.length > 0) {
      setCkptRepo(ckptRepoOptions[0].value);
    }
  }, [ckptRepo, ckptRepoOptions]);

  const reloadCheckpoints = async (repoPath: string) => {
    if (!repoPath.trim() || !onListCheckpoints) return;
    setLoadingCkpts(true);
    try {
      const list = await onListCheckpoints(repoPath.trim());
      setCheckpoints(list);
    } finally {
      setLoadingCkpts(false);
    }
  };

  useEffect(() => {
    if (!visible || !ckptRepo.trim() || !onListCheckpoints) return;
    let cancelled = false;
    const delayMs = ckptCustomPathMode ? 300 : 0;
    const timer = window.setTimeout(async () => {
      setLoadingCkpts(true);
      try {
        const list = await onListCheckpoints(ckptRepo.trim());
        if (!cancelled) setCheckpoints(list);
      } finally {
        if (!cancelled) setLoadingCkpts(false);
      }
    }, delayMs);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [visible, ckptRepo, ckptCustomPathMode, onListCheckpoints]);

  const handleCreateCheckpoint = async () => {
    if (!onCreateCheckpoint || creatingCkpt || !ckptRepo.trim()) return;
    setCreatingCkpt(true);
    try {
      const created = await onCreateCheckpoint(
        ckptRepo.trim(),
        ckptLabel.trim() || undefined
      );
      if (created) {
        setCkptLabel("");
        await reloadCheckpoints(ckptRepo);
      }
    } finally {
      setCreatingCkpt(false);
    }
  };

  if (!visible) return null;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <History size={14} style={{ color: "var(--accent)" }} />
            <strong style={{ fontSize: 13 }}>跨 Agent 影子快照与回滚</strong>
            <span className="tag muted mono">{checkpoints.length} 个快照</span>
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
            {ckptRepoOptions.length > 0 && !ckptCustomPathMode ? (
              <MacPopUpButton
                value={ckptRepo}
                options={ckptRepoOptions}
                onChange={(next) => {
                  setCkptRepo(next);
                  setActiveCkptDiff(null);
                  setConfirmRestoreId(null);
                  setRestorePreview(null);
                }}
              />
            ) : (
              <input
                className="mac-input mono"
                style={{ width: 220 }}
                placeholder="输入 Git 仓库绝对路径"
                value={ckptRepo}
                onChange={(e) => {
                  setCkptRepo(e.target.value);
                  setActiveCkptDiff(null);
                  setConfirmRestoreId(null);
                  setRestorePreview(null);
                }}
              />
            )}
            {ckptRepoOptions.length > 0 && (
              <button
                type="button"
                className="btn ghost sm"
                onClick={() => setCkptCustomPathMode((v) => !v)}
              >
                {ckptCustomPathMode ? "已发现仓库" : "自定义路径"}
              </button>
            )}
            <button
              type="button"
              className="btn sm"
              disabled={loadingCkpts || !ckptRepo.trim()}
              onClick={() => reloadCheckpoints(ckptRepo)}
            >
              <RefreshCw size={12} className={loadingCkpts ? "spin" : ""} />
              <span>{loadingCkpts ? "加载中" : "刷新"}</span>
            </button>
            {onPruneCheckpoints && checkpoints.length > 10 && (
              confirmPruneCkpts ? (
                <>
                  <button
                    type="button"
                    className="btn danger sm"
                    onClick={async () => {
                      await onPruneCheckpoints(ckptRepo.trim(), 10);
                      setConfirmPruneCkpts(false);
                      await reloadCheckpoints(ckptRepo);
                    }}
                  >
                    确认清理旧快照
                  </button>
                  <button
                    type="button"
                    className="btn ghost sm"
                    onClick={() => setConfirmPruneCkpts(false)}
                  >
                    取消
                  </button>
                </>
              ) : (
                <button
                  type="button"
                  className="btn ghost sm"
                  onClick={() => setConfirmPruneCkpts(true)}
                >
                  保留最近 10 个
                </button>
              )
            )}
          </div>
        </div>

        {onCreateCheckpoint && (
          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <input
              className="mac-input"
              style={{ flex: 1, minWidth: 180 }}
              placeholder="快照备注，例如 重构前基线"
              value={ckptLabel}
              onChange={(e) => setCkptLabel(e.target.value)}
              onKeyDown={(e) => {
                if (e.key !== "Enter") return;
                e.preventDefault();
                void handleCreateCheckpoint();
              }}
            />
            <button
              type="button"
              className="btn primary sm"
              disabled={creatingCkpt || !ckptRepo.trim()}
              onClick={() => void handleCreateCheckpoint()}
            >
              <Plus size={12} />
              <span>{creatingCkpt ? "创建中" : "新建快照"}</span>
            </button>
          </div>
        )}
      </div>

      <div className="inset-group">
        {checkpoints.length === 0 ? (
          <div className="list-row muted" style={{ justifyContent: "center", padding: 24 }}>
            {ckptRepo.trim() ? "当前仓库暂无影子快照" : "请选择或输入 Git 仓库路径"}
          </div>
        ) : (
          checkpoints.map((cp) => (
            <div className="list-row" key={cp.id} style={{ gap: 10, flexWrap: "wrap" }}>
              <div style={{ minWidth: 0, flex: 1 }}>
                <div style={{ display: "flex", alignItems: "center", gap: 7, flexWrap: "wrap" }}>
                  <span className="tag accent mono">{cp.branch}</span>
                  <strong style={{ fontSize: 12.5 }}>{cp.label}</strong>
                  <span className="tag muted">{cp.agent}</span>
                  <span className="muted mono" style={{ fontSize: 11 }}>
                    {cp.changed_files} 变更文件 · {cp.head_sha.slice(0, 7)}
                  </span>
                </div>
                <div className="muted mono" style={{ fontSize: 11, marginTop: 2 }}>
                  {cp.id} · {new Date(cp.created_at).toLocaleString()}
                </div>
              </div>
              <div style={{ display: "flex", alignItems: "center", gap: 6, flexShrink: 0 }}>
                {onDiffCheckpoint && (
                  <button
                    type="button"
                    className="btn ghost sm"
                    onClick={async () => {
                      const d = await onDiffCheckpoint(ckptRepo.trim(), cp.id);
                      if (d) {
                        onClearDrawers();
                        setSelectedCkptFiles([]);
                        setConfirmRestoreFile(null);
                        setActiveCkptDiff(d);
                      }
                    }}
                  >
                    查看差异
                  </button>
                )}
                {onRestoreCheckpoint &&
                  (confirmRestoreId === cp.id ? (
                    <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                      {restorePreview && restorePreview.checkpoint_id === cp.id && (
                        <span className="tag amber mono" style={{ fontSize: 10.5 }}>
                          恢复 {restorePreview.restored_files.length} · 清理 {restorePreview.removed_files.length}
                        </span>
                      )}
                      <button
                        type="button"
                        className="btn ghost sm"
                        onClick={() => {
                          setConfirmRestoreId(null);
                          setRestorePreview(null);
                        }}
                      >
                        取消
                      </button>
                      <button
                        type="button"
                        className="btn danger sm"
                        disabled={restoringCkptId === cp.id}
                        onClick={async () => {
                          setRestoringCkptId(cp.id);
                          try {
                            await onRestoreCheckpoint(ckptRepo.trim(), cp.id, [], false);
                            setConfirmRestoreId(null);
                            setRestorePreview(null);
                            setActiveCkptDiff(null);
                            await reloadCheckpoints(ckptRepo);
                          } finally {
                            setRestoringCkptId(null);
                          }
                        }}
                      >
                        {restoringCkptId === cp.id ? "回滚中" : "确认回滚"}
                      </button>
                    </div>
                  ) : (
                    <button
                      type="button"
                      className="btn sm"
                      disabled={previewingRestoreId === cp.id}
                      onClick={async () => {
                        setConfirmRestoreId(cp.id);
                        setRestorePreview(null);
                        setPreviewingRestoreId(cp.id);
                        try {
                          const preview = await onRestoreCheckpoint(
                            ckptRepo.trim(),
                            cp.id,
                            [],
                            true
                          );
                          if (preview) setRestorePreview(preview);
                        } finally {
                          setPreviewingRestoreId(null);
                        }
                      }}
                    >
                      {previewingRestoreId === cp.id ? "预演中" : "回滚至此"}
                    </button>
                  ))}
              </div>
            </div>
          ))
        )}
      </div>

      {activeCkptDiff && (
        <div className="card" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
              <strong style={{ fontSize: 12.5 }}>快照差异 · {activeCkptDiff.label}</strong>
              <span className="tag muted mono">
                {activeCkptDiff.changed_files.length} 文件 · +{activeCkptDiff.additions} -{activeCkptDiff.deletions}
              </span>
            </div>
            <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
              {activeCkptDiff.changed_files.length > 0 && onRestoreCheckpoint && (
                <>
                  <button
                    type="button"
                    className="btn ghost sm"
                    onClick={() =>
                      setSelectedCkptFiles((prev) =>
                        prev.length === activeCkptDiff.changed_files.length
                          ? []
                          : [...activeCkptDiff.changed_files]
                      )
                    }
                  >
                    {selectedCkptFiles.length === activeCkptDiff.changed_files.length
                      ? "取消全选"
                      : "全选"}
                  </button>
                  {selectedCkptFiles.length > 0 && (
                    <button
                      type="button"
                      className="btn danger sm"
                      disabled={restoringCkptId === activeCkptDiff.checkpoint_id}
                      onClick={async () => {
                        setRestoringCkptId(activeCkptDiff.checkpoint_id);
                        try {
                          await onRestoreCheckpoint(
                            ckptRepo.trim(),
                            activeCkptDiff.checkpoint_id,
                            selectedCkptFiles,
                            false
                          );
                          setSelectedCkptFiles([]);
                          setConfirmRestoreFile(null);
                          const refreshed = await onDiffCheckpoint?.(
                            ckptRepo.trim(),
                            activeCkptDiff.checkpoint_id
                          );
                          if (refreshed) setActiveCkptDiff(refreshed);
                          await reloadCheckpoints(ckptRepo);
                        } finally {
                          setRestoringCkptId(null);
                        }
                      }}
                    >
                      恢复选中文件 · {selectedCkptFiles.length}
                    </button>
                  )}
                </>
              )}
              <button
                type="button"
                className="btn ghost sm"
                onClick={() => {
                  setActiveCkptDiff(null);
                  setSelectedCkptFiles([]);
                  setConfirmRestoreFile(null);
                }}
              >
                收起
              </button>
            </div>
          </div>

          {activeCkptDiff.changed_files.length > 0 && onRestoreCheckpoint && (
            <div className="inset-group" style={{ boxShadow: "none" }}>
              {activeCkptDiff.changed_files.map((fp) => {
                const checked = selectedCkptFiles.includes(fp);
                return (
                  <div key={fp} className="list-row" style={{ gap: 8, padding: "6px 10px" }}>
                    <label style={{ display: "inline-flex", alignItems: "center", gap: 7, flex: 1, minWidth: 0, cursor: "pointer" }}>
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() =>
                          setSelectedCkptFiles((prev) =>
                            prev.includes(fp) ? prev.filter((x) => x !== fp) : [...prev, fp]
                          )
                        }
                      />
                      <span className="mono truncate" style={{ fontSize: 11.5 }}>
                        {fp}
                      </span>
                    </label>
                    {confirmRestoreFile === fp ? (
                      <div style={{ display: "flex", alignItems: "center", gap: 5, flexShrink: 0 }}>
                        <button
                          type="button"
                          className="btn danger sm"
                          disabled={restoringCkptId === activeCkptDiff.checkpoint_id}
                          onClick={async () => {
                            setRestoringCkptId(activeCkptDiff.checkpoint_id);
                            try {
                              await onRestoreCheckpoint(
                                ckptRepo.trim(),
                                activeCkptDiff.checkpoint_id,
                                [fp],
                                false
                              );
                              setConfirmRestoreFile(null);
                              setSelectedCkptFiles((prev) => prev.filter((x) => x !== fp));
                              const refreshed = await onDiffCheckpoint?.(
                                ckptRepo.trim(),
                                activeCkptDiff.checkpoint_id
                              );
                              if (refreshed) setActiveCkptDiff(refreshed);
                              await reloadCheckpoints(ckptRepo);
                            } finally {
                              setRestoringCkptId(null);
                            }
                          }}
                        >
                          确认恢复
                        </button>
                        <button
                          type="button"
                          className="btn ghost sm"
                          onClick={() => setConfirmRestoreFile(null)}
                        >
                          取消
                        </button>
                      </div>
                    ) : (
                      <button
                        type="button"
                        className="btn ghost sm"
                        style={{ flexShrink: 0 }}
                        onClick={() => setConfirmRestoreFile(fp)}
                      >
                        仅恢复此文件
                      </button>
                    )}
                  </div>
                );
              })}
            </div>
          )}

          {activeCkptDiff.patch ? (
            <div className="mem-diff-box" style={{ maxHeight: 300, overflow: "auto" }}>
              {activeCkptDiff.patch.split("\n").map((line, idx) => {
                const isAdd = line.startsWith("+") && !line.startsWith("+++");
                const isDel = line.startsWith("-") && !line.startsWith("---");
                const isHunk = line.startsWith("@@");
                return (
                  <div
                    key={`ckpt-diff-${idx}`}
                    className={`mem-diff-line ${
                      isAdd ? "mem-diff-add" : isDel ? "mem-diff-del" : ""
                    }`}
                    style={isHunk ? { color: "var(--accent)", fontWeight: 600 } : undefined}
                  >
                    <span>{line}</span>
                  </div>
                );
              })}
            </div>
          ) : (
            <div className="muted mono" style={{ fontSize: 11.5, padding: "8px 4px" }}>
              工作区与该快照完全一致
            </div>
          )}
        </div>
      )}
    </div>
  );
}
