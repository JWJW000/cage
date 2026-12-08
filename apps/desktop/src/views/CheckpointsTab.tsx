import { useEffect, useState } from "react";
import { Camera, History, RotateCcw } from "lucide-react";
import { api, fmtRelativeTime } from "../api";
import { PatchCodeBlock } from "../components/DiffViewer";
import type { CheckpointDiffResult, CheckpointItem, WorktreeItem } from "../types";

interface Props {
  worktree: WorktreeItem;
  onRefresh: () => Promise<void>;
  onToast: (msg: string, tone?: "ok" | "err") => void;
}

export function CheckpointsTab({ worktree, onRefresh, onToast }: Props) {
  const [items, setItems] = useState<CheckpointItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [diff, setDiff] = useState<CheckpointDiffResult | null>(null);
  const [label, setLabel] = useState("");
  const [busy, setBusy] = useState(false);

  const loadList = async () => {
    setLoading(true);
    try {
      const list = await api.listCheckpoints(worktree.path);
      setItems(list);
      if (list.length > 0 && !list.some((c) => c.id === selectedId)) {
        setSelectedId(list[0].id);
      }
    } catch (e) {
      onToast(String(e), "err");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    setSelectedId(null);
    setDiff(null);
    loadList();
  }, [worktree.path]);

  useEffect(() => {
    if (!selectedId) {
      setDiff(null);
      return;
    }
    let alive = true;
    api
      .diffCheckpoint(worktree.path, selectedId)
      .then((rep) => {
        if (alive) setDiff(rep);
      })
      .catch(() => {
        if (alive) setDiff(null);
      });
    return () => {
      alive = false;
    };
  }, [worktree.path, selectedId]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const res = await api.createCheckpoint(worktree.path, label.trim() || null);
      setLabel("");
      onToast(res.message);
      await loadList();
    } catch (err) {
      onToast(String(err), "err");
    } finally {
      setBusy(false);
    }
  };

  const handleRestore = async (id: string, files: string[] = []) => {
    setBusy(true);
    try {
      const res = await api.restoreCheckpoint(worktree.path, id, files);
      onToast(res.message);
      await loadList();
      await onRefresh();
    } catch (err) {
      onToast(String(err), "err");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="tab-pane">
      <form className="quick-commit-bar" onSubmit={handleCreate}>
        <input
          type="text"
          className="mac-input"
          style={{ flex: 1 }}
          placeholder="可选：为新快照命名…"
          value={label}
          onChange={(e) => setLabel(e.target.value)}
        />
        <button type="submit" className="btn primary" disabled={busy}>
          <Camera size={13} />
          新建快照
        </button>
      </form>

      {loading && items.length === 0 ? (
        <div className="wb-empty">正在读取快照…</div>
      ) : items.length === 0 ? (
        <div className="wb-empty">
          <History size={22} className="muted" />
          <div className="wb-empty-title">暂无快照</div>
        </div>
      ) : (
        <div className="diff-split" style={{ flex: 1, minHeight: 0 }}>
          <div className="diff-file-list" style={{ width: 290 }}>
            <div className="diff-file-list-head">
              <span className="mono">快照 · {items.length}</span>
            </div>
            <div className="diff-file-scroll">
              {items.map((c) => (
                <button
                  key={c.id}
                  type="button"
                  className={`ckpt-row ${c.id === selectedId ? "selected" : ""}`}
                  onClick={() => setSelectedId(c.id)}
                >
                  <div className="ckpt-row-top">
                    <span className="truncate" style={{ fontWeight: 500 }}>
                      {c.label}
                    </span>
                    <span className="tag muted">{c.agent === "manual" ? "手动" : "自动"}</span>
                  </div>
                  <div className="muted mono text-xs">
                    {c.id} · {c.changed_files} 文件 · {fmtRelativeTime(c.created_at)}
                  </div>
                </button>
              ))}
            </div>
          </div>

          <div className="diff-patch-pane">
            {selectedId && (
              <>
                <div className="diff-patch-head">
                  <span className="mono truncate">
                    {diff
                      ? `${diff.changed_files.length} 个文件 · +${diff.additions} -${diff.deletions}`
                      : selectedId}
                  </span>
                  <button
                    type="button"
                    className="btn sm danger"
                    disabled={busy}
                    onClick={() => handleRestore(selectedId, [])}
                  >
                    <RotateCcw size={12} />
                    恢复全部
                  </button>
                </div>
                {diff && diff.changed_files.length > 0 && (
                  <div className="ckpt-file-chips">
                    {diff.changed_files.map((fp) => (
                      <button
                        key={fp}
                        type="button"
                        className="ckpt-file-chip mono"
                        title="仅恢复此文件"
                        disabled={busy}
                        onClick={() => handleRestore(selectedId, [fp])}
                      >
                        <span>{fp}</span>
                        <RotateCcw size={10} />
                      </button>
                    ))}
                  </div>
                )}
                <div className="diff-patch-body">
                  <PatchCodeBlock
                    patch={diff?.patch ?? ""}
                    emptyText="与当前工作区无差异"
                  />
                </div>
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
