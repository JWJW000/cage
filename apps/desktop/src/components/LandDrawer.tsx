import { useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, GitCommitHorizontal, GitMerge, ShieldAlert, X } from "lucide-react";
import { api } from "../api";
import { MacToggle } from "./ui/MacToggle";
import { SegmentedControl } from "./ui/SegmentedControl";
import { ESCAPE_PRIORITY, useEscapeLayer } from "./ui/escapeStack";
import type { WorktreeItem, WorktreeLandOptions, WorktreeLandPreview, WorktreeLandResult } from "../types";

interface Props {
  open: boolean;
  worktree: WorktreeItem | null;
  defaultStrategy: string;
  onClose: () => void;
  onLanded: (res: WorktreeLandResult) => void;
}

export function LandDrawer({ open, worktree, defaultStrategy, onClose, onLanded }: Props) {
  const [strategy, setStrategy] = useState<"squash" | "merge" | "ff-only">(
    (defaultStrategy as "squash" | "merge" | "ff-only") || "squash"
  );
  const [preview, setPreview] = useState<WorktreeLandPreview | null>(null);
  const [loading, setLoading] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [commitMessage, setCommitMessage] = useState("");
  const [autoCommitDirty, setAutoCommitDirty] = useState(true);
  const [cleanupWorktree, setCleanupWorktree] = useState(true);
  const [deleteBranch, setDeleteBranch] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEscapeLayer(open, ESCAPE_PRIORITY.DRAWER, onClose);

  useEffect(() => {
    if (!open || !worktree) return;
    let alive = true;
    setLoading(true);
    setError(null);
    api
      .previewLandWorktree(worktree.path, strategy, worktree.base_branch || null)
      .then((res) => {
        if (!alive) return;
        setPreview(res);
        setCommitMessage((prev) => prev.trim() || res.suggested_commit_message);
      })
      .catch((e) => {
        if (!alive) return;
        setError(String(e));
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [open, worktree, strategy]);

  useEffect(() => {
    if (!open) {
      setCommitMessage("");
      setPreview(null);
      setError(null);
    }
  }, [open]);

  if (!open || !worktree) return null;

  const canProceed =
    !!preview &&
    !preview.has_conflicts &&
    preview.secret_findings.length === 0 &&
    preview.target_worktree_clean &&
    (preview.commits_ahead > 0 || (preview.dirty_count > 0 && autoCommitDirty));

  const handleConfirm = async () => {
    setSubmitting(true);
    setError(null);
    try {
      const opts: WorktreeLandOptions = {
        worktree_path: worktree.path,
        target_branch: preview?.target_branch ?? (worktree.base_branch || null),
        strategy,
        commit_message: commitMessage.trim() || null,
        auto_commit_dirty: autoCommitDirty,
        cleanup_worktree: cleanupWorktree,
        delete_branch: cleanupWorktree && deleteBranch,
        bypass_gate: false,
      };
      const res = await api.landWorktree(opts);
      if (!res.ok) {
        setError(res.message);
      } else {
        onLanded(res);
        onClose();
      }
    } catch (e) {
      setError(String(e));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="drawer-backdrop" onMouseDown={onClose}>
      <div
        className="drawer-panel"
        role="dialog"
        aria-modal="true"
        aria-label="审核并合入"
        onMouseDown={(e) => e.stopPropagation()}
      >
        <div className="drawer-head">
          <div className="drawer-title">
            <GitMerge size={16} />
            <span>审核并合入</span>
          </div>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="关闭">
            <X size={15} />
          </button>
        </div>

        <div className="drawer-body">
          <div className="land-route-bar mono">
            <span className="tag accent">{worktree.branch}</span>
            <span className="muted">→</span>
            <span className="tag muted">{preview?.target_branch || worktree.base_branch || "main"}</span>
          </div>

          <div className="form-field">
            <label className="form-label">合入方式</label>
            <SegmentedControl
              value={strategy}
              onChange={(v) => setStrategy(v)}
              options={[
                { value: "squash", label: "压缩合并" },
                { value: "merge", label: "保留提交" },
                { value: "ff-only", label: "Fast-Forward" },
              ]}
            />
          </div>

          {loading ? (
            <div className="card muted">正在预检冲突与敏感凭据…</div>
          ) : (
            preview && (
              <>
                <div className="inset-group">
                  <div className="list-row">
                    <span className="secondary">分支进度</span>
                    <span className="mono">
                      ↑{preview.commits_ahead} · ↓{preview.commits_behind} · 未提交 {preview.dirty_count}
                    </span>
                  </div>
                  <div className="list-row">
                    <span className="secondary">合并预检</span>
                    {preview.has_conflicts ? (
                      <span className="tag coral">
                        <AlertTriangle size={12} />
                        {preview.conflicting_files.length} 个文件冲突
                      </span>
                    ) : (
                      <span className="tag emerald">
                        <CheckCircle2 size={12} />
                        无冲突
                      </span>
                    )}
                  </div>
                  <div className="list-row">
                    <span className="secondary">凭据检查</span>
                    {preview.secret_findings.length > 0 ? (
                      <span className="tag coral">
                        <ShieldAlert size={12} />
                        {preview.secret_findings.length} 项风险
                      </span>
                    ) : (
                      <span className="tag emerald">
                        <CheckCircle2 size={12} />
                        通过
                      </span>
                    )}
                  </div>
                </div>

                {preview.commits.length > 0 && (
                  <div className="form-field">
                    <div className="group-caption">待合入提交 · {preview.commits.length}</div>
                    <div className="inset-group land-commit-list">
                      {preview.commits.map((c) => (
                        <div key={c.short_sha} className="land-commit-row">
                          <GitCommitHorizontal size={13} className="muted" style={{ flexShrink: 0 }} />
                          <span className="mono text-xs muted" style={{ flexShrink: 0 }}>
                            {c.short_sha}
                          </span>
                          <span className="truncate" style={{ flex: 1 }} title={c.subject}>
                            {c.subject}
                          </span>
                          {c.relative_time && (
                            <span className="muted text-xs" style={{ flexShrink: 0 }}>
                              {c.relative_time}
                            </span>
                          )}
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </>
            )
          )}

          {preview && preview.conflicting_files.length > 0 && (
            <div className="inline-banner coral">
              <AlertTriangle size={14} />
              <div className="mono truncate">{preview.conflicting_files.join(" · ")}</div>
            </div>
          )}

          {preview && preview.block_reasons.length > 0 && !canProceed && (
            <div className="inline-banner amber">
              <AlertTriangle size={14} />
              <div>{preview.block_reasons.join("；")}</div>
            </div>
          )}

          {strategy !== "ff-only" && (
            <div className="form-field">
              <label className="form-label">提交说明</label>
              <input
                type="text"
                className="mac-input"
                value={commitMessage}
                onChange={(e) => setCommitMessage(e.target.value)}
                placeholder="输入合入提交说明"
              />
            </div>
          )}

          <div className="inset-group">
            {preview && preview.dirty_count > 0 && (
              <div className="list-row">
                <span>合入前自动提交改动</span>
                <MacToggle
                  checked={autoCommitDirty}
                  onChange={setAutoCommitDirty}
                  ariaLabel="合入前自动提交改动"
                />
              </div>
            )}
            <div className="list-row">
              <span>合入后清理工作区</span>
              <MacToggle
                checked={cleanupWorktree}
                onChange={setCleanupWorktree}
                ariaLabel="合入后清理工作区"
              />
            </div>
            {cleanupWorktree && (
              <div className="list-row">
                <span>删除已合入分支</span>
                <MacToggle
                  checked={deleteBranch}
                  onChange={setDeleteBranch}
                  ariaLabel="删除已合入分支"
                />
              </div>
            )}
          </div>

          {error && <div className="inline-banner coral">{error}</div>}
        </div>

        <div className="drawer-foot">
          <button type="button" className="btn ghost" onClick={onClose}>
            取消
          </button>
          <button
            type="button"
            className="btn primary"
            disabled={loading || submitting || !canProceed}
            onClick={handleConfirm}
          >
            <GitMerge size={14} />
            {submitting ? "合入中…" : "确认合入"}
          </button>
        </div>
      </div>
    </div>
  );
}
