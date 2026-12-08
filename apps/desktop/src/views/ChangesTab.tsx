import { useState } from "react";
import { Check, Zap } from "lucide-react";
import { api } from "../api";
import { DiffViewer } from "../components/DiffViewer";
import { SegmentedControl } from "../components/ui/SegmentedControl";
import type { WorktreeCollision, WorktreeDiffReport, WorktreeItem } from "../types";

export type DiffScope = "branch" | "working";

interface Props {
  worktree: WorktreeItem;
  diff: WorktreeDiffReport | null;
  diffScope: DiffScope;
  onDiffScopeChange: (scope: DiffScope) => void;
  loading: boolean;
  collisions: WorktreeCollision[];
  onCompareCollision: (otherWorktreePath: string, relPath: string) => void;
  onRefresh: () => Promise<void>;
  onToast: (msg: string, tone?: "ok" | "err") => void;
}

export function ChangesTab({
  worktree,
  diff,
  diffScope,
  onDiffScopeChange,
  loading,
  collisions,
  onCompareCollision,
  onRefresh,
  onToast,
}: Props) {
  const [commitMsg, setCommitMsg] = useState("");
  const [committing, setCommitting] = useState(false);

  const findOtherWorktree = (relPath: string): string | null => {
    const col = collisions.find(
      (c) => c.file_path === relPath && c.worktree_paths.includes(worktree.path)
    );
    if (!col) return null;
    return col.worktree_paths.find((p) => p !== worktree.path) ?? null;
  };

  const handleCompare = (relPath: string) => {
    const other = findOtherWorktree(relPath);
    if (other) {
      onCompareCollision(other, relPath);
    }
  };

  const handleDiscardFile = async (relPath: string) => {
    try {
      const res = await api.discardWorktreeChanges(worktree.path, [relPath], false);
      onToast(res.message);
      await onRefresh();
    } catch (e) {
      onToast(String(e), "err");
    }
  };

  const handleDiscardAll = async () => {
    try {
      const res = await api.discardWorktreeChanges(worktree.path, [], false);
      onToast(res.message);
      await onRefresh();
    } catch (e) {
      onToast(String(e), "err");
    }
  };

  const handleQuickCommit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!commitMsg.trim()) return;
    setCommitting(true);
    try {
      const res = await api.commitWorktree(worktree.path, commitMsg.trim(), true, false);
      if (!res.ok) {
        onToast(res.message, "err");
      } else {
        setCommitMsg("");
        onToast(res.message);
        await onRefresh();
      }
    } catch (err) {
      onToast(String(err), "err");
    } finally {
      setCommitting(false);
    }
  };

  const showScopeSwitch = !worktree.is_main && Boolean(worktree.base_branch);

  return (
    <div className="tab-pane">
      {collisions.length > 0 && (
        <div className="collision-strip">
          {collisions.map((c) => {
            const other = c.worktree_paths.find((p) => p !== worktree.path);
            const otherBranches = c.worktrees.filter((b) => b !== worktree.branch);
            return (
              <div key={`${c.file_path}-${c.worktrees.join(",")}`} className="collision-row">
                <div className="collision-row-left">
                  <Zap size={14} className="text-coral" />
                  <span className="mono">{c.file_path}</span>
                  <span className="muted">
                    与 {otherBranches.join(" · ") || "其他分支"} 同时改动
                  </span>
                </div>
                {other && (
                  <button
                    type="button"
                    className="btn sm danger"
                    onClick={() => onCompareCollision(other, c.file_path)}
                  >
                    对比冲突
                  </button>
                )}
              </div>
            );
          })}
        </div>
      )}

      {(showScopeSwitch || worktree.dirty_count > 0) && (
        <div className="changes-toolbar">
          {showScopeSwitch && (
            <SegmentedControl
              value={diffScope}
              onChange={onDiffScopeChange}
              options={[
                { value: "branch", label: `相对 ${worktree.base_branch}` },
                {
                  value: "working",
                  label: worktree.dirty_count > 0 ? `未提交 · ${worktree.dirty_count}` : "未提交",
                },
              ]}
            />
          )}

          {worktree.dirty_count > 0 && (
            <form className="quick-commit-bar" style={{ flex: 1 }} onSubmit={handleQuickCommit}>
              <input
                type="text"
                className="mac-input"
                style={{ flex: 1 }}
                placeholder="输入提交说明，将当前改动提交到此分支…"
                value={commitMsg}
                onChange={(e) => setCommitMsg(e.target.value)}
              />
              <button
                type="submit"
                className="btn primary"
                disabled={committing || !commitMsg.trim()}
              >
                <Check size={13} />
                {committing ? "提交中…" : "提交改动"}
              </button>
            </form>
          )}
        </div>
      )}

      <div className="diff-host">
        <DiffViewer
          diff={diff}
          loading={loading}
          collidingFiles={worktree.colliding_files}
          onCompareCollision={handleCompare}
          onDiscardFile={worktree.dirty_count > 0 ? handleDiscardFile : undefined}
          onDiscardAll={worktree.dirty_count > 0 ? handleDiscardAll : undefined}
        />
      </div>
    </div>
  );
}
