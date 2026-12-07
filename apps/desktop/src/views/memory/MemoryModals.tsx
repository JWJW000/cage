import { useEffect, useRef, useState } from "react";
import { Check, History, RotateCcw, Wand2, X } from "lucide-react";
import { ESCAPE_PRIORITY, useEscapeLayer } from "../../components/ui/escapeStack";
import { useDialogFocusTrap } from "../../lib/a11y";
import type { BatchFixItem, MemoryFact, MemoryUndoEntry } from "../../types";
import { fmtLocalDateTime } from "../../utils";
import { UNDO_KIND_LABEL } from "./shared";

interface Props {
  batchModalOpen: boolean;
  undoModalOpen: boolean;
  autoFixableFacts: MemoryFact[];
  undoHistory: MemoryUndoEntry[];
  onCloseBatch: () => void;
  onCloseUndo: () => void;
  onBatchFix: (items: BatchFixItem[]) => Promise<boolean>;
  onUndoMutation: (undoId: string, force?: boolean) => Promise<"ok" | "conflict" | "error">;
}

export function MemoryModals({
  batchModalOpen,
  undoModalOpen,
  autoFixableFacts,
  undoHistory,
  onCloseBatch,
  onCloseUndo,
  onBatchFix,
  onUndoMutation,
}: Props) {
  const [batchCheckedIds, setBatchCheckedIds] = useState<Set<string>>(new Set());
  const [applyingBatch, setApplyingBatch] = useState(false);
  const [undoingId, setUndoingId] = useState<string | null>(null);
  const [confirmForceUndoId, setConfirmForceUndoId] = useState<string | null>(null);
  const prevBatchOpenRef = useRef(false);
  const batchDialogRef = useRef<HTMLDivElement | null>(null);
  const undoDialogRef = useRef<HTMLDivElement | null>(null);

  useDialogFocusTrap(batchModalOpen, batchDialogRef);
  useDialogFocusTrap(undoModalOpen, undoDialogRef);

  useEffect(() => {
    const wasOpen = prevBatchOpenRef.current;
    prevBatchOpenRef.current = batchModalOpen;
    if (!batchModalOpen) return;
    const validIds = new Set(autoFixableFacts.map((f) => f.id));
    if (!wasOpen) {
      setBatchCheckedIds(validIds);
    } else {
      setBatchCheckedIds((prev) => {
        let changed = false;
        const next = new Set<string>();
        for (const id of prev) {
          if (validIds.has(id)) next.add(id);
          else changed = true;
        }
        return changed ? next : prev;
      });
    }
  }, [batchModalOpen, autoFixableFacts]);

  useEffect(() => {
    if (!undoModalOpen) setConfirmForceUndoId(null);
  }, [undoModalOpen]);

  useEscapeLayer(batchModalOpen || undoModalOpen, ESCAPE_PRIORITY.MODAL, () => {
    onCloseBatch();
    onCloseUndo();
  });

  const handleApplyBatch = async () => {
    const picked = autoFixableFacts.filter((f) => batchCheckedIds.has(f.id));
    if (picked.length === 0) return;
    setApplyingBatch(true);
    try {
      const items: BatchFixItem[] = picked
        .filter((f) => f.line_number && f.suggested_fix)
        .map((f) => ({
          source_path: f.source_path,
          line_number: f.line_number!,
          new_line: f.suggested_fix!.replacement_line,
          expected_old_line: f.raw_line ?? f.suggested_fix!.original_line,
          expected_file_sha256: f.file_sha256 ?? null,
        }));
      const ok = await onBatchFix(items);
      if (ok) onCloseBatch();
    } finally {
      setApplyingBatch(false);
    }
  };

  return (
    <>
      {batchModalOpen && (
        <div
          className="modal-backdrop"
          onClick={(e) => {
            if (e.target === e.currentTarget) onCloseBatch();
          }}
        >
          <div
            ref={batchDialogRef}
            tabIndex={-1}
            className="modal-sheet"
            role="dialog"
            aria-modal="true"
            aria-label="批量修复"
          >
            <div className="modal-header">
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <Wand2 size={15} style={{ color: "var(--accent)" }} />
                <strong>批量修复 · {autoFixableFacts.length}</strong>
              </div>
              <button
                type="button"
                className="icon-btn"
                aria-label="关闭弹窗"
                onClick={() => onCloseBatch()}
              >
                <X size={14} />
              </button>
            </div>
            <div className="modal-body">
              {autoFixableFacts.length === 0 ? (
                <div className="muted" style={{ textAlign: "center", padding: 24 }}>
                  当前没有待批量修复的高置信度漂移项
                </div>
              ) : (
                autoFixableFacts.map((f) => {
                  const sf = f.suggested_fix!;
                  const checked = batchCheckedIds.has(f.id);
                  return (
                    <div key={f.id} className="mem-batch-item">
                      <label className="mem-sync-item" style={{ alignItems: "center" }}>
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => {
                            setBatchCheckedIds((prev) => {
                              const next = new Set(prev);
                              if (next.has(f.id)) next.delete(f.id);
                              else next.add(f.id);
                              return next;
                            });
                          }}
                        />
                        <span className="mono" style={{ fontSize: 11.5, fontWeight: 600 }}>
                          {f.source_label} · 第 {f.line_number} 行
                        </span>
                        <span className="tag accent">{sf.label}</span>
                      </label>
                      <div className="mem-diff-box">
                        <div className="mem-diff-line mem-diff-del">
                          <span className="mem-diff-sign">-</span>
                          <span>{sf.original_line}</span>
                        </div>
                        <div className="mem-diff-line mem-diff-add">
                          <span className="mem-diff-sign">+</span>
                          <span>{sf.replacement_line}</span>
                        </div>
                      </div>
                    </div>
                  );
                })
              )}
            </div>
            <div className="modal-footer">
              <span className="muted" style={{ fontSize: 12 }}>
                已选 {batchCheckedIds.size} / {autoFixableFacts.length}
              </span>
              <div style={{ display: "flex", gap: 8 }}>
                <button className="btn ghost sm" onClick={() => onCloseBatch()}>
                  取消
                </button>
                <button
                  className="btn primary sm"
                  disabled={applyingBatch || batchCheckedIds.size === 0}
                  onClick={handleApplyBatch}
                >
                  <Check size={12} /> {applyingBatch ? "应用中..." : `应用所选 · ${batchCheckedIds.size}`}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {undoModalOpen && (
        <div
          className="modal-backdrop"
          onClick={(e) => {
            if (e.target === e.currentTarget) onCloseUndo();
          }}
        >
          <div
            ref={undoDialogRef}
            tabIndex={-1}
            className="modal-sheet"
            role="dialog"
            aria-modal="true"
            aria-label="撤销记录"
          >
            <div className="modal-header">
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <History size={15} style={{ color: "var(--accent)" }} />
                <strong>撤销记录 · {undoHistory.length}</strong>
              </div>
              <button
                type="button"
                className="icon-btn"
                aria-label="关闭弹窗"
                onClick={() => onCloseUndo()}
              >
                <X size={14} />
              </button>
            </div>
            <div className="modal-body">
              {undoHistory.length === 0 ? (
                <div className="muted" style={{ textAlign: "center", padding: 24 }}>
                  暂无记忆修改记录
                </div>
              ) : (
                <div className="inset-group">
                  {undoHistory.map((entry) => {
                    const meta = UNDO_KIND_LABEL[entry.action_kind] ?? {
                      label: entry.action_kind,
                      tone: "muted" as const,
                    };
                    return (
                      <div key={entry.id} className="list-row">
                        <div style={{ flex: 1, minWidth: 0, display: "flex", flexDirection: "column", gap: 3 }}>
                          <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                            <span className={`tag ${meta.tone}`}>{meta.label}</span>
                            <strong className="truncate" style={{ fontSize: 12.5 }}>{entry.summary}</strong>
                          </div>
                          <div className="muted mono" style={{ fontSize: 11 }}>
                            {fmtLocalDateTime(entry.timestamp, true)} · {entry.files.length} 个文件
                          </div>
                        </div>
                        {entry.undone ? (
                          <span className="tag muted" style={{ flexShrink: 0 }}>已撤销</span>
                        ) : confirmForceUndoId === entry.id ? (
                          <div style={{ display: "flex", alignItems: "center", gap: 6, flexShrink: 0 }}>
                            <button
                              type="button"
                              className="btn danger sm"
                              disabled={undoingId !== null}
                              onClick={async () => {
                                if (undoingId !== null) return;
                                setUndoingId(entry.id);
                                try {
                                  const res = await onUndoMutation(entry.id, true);
                                  if (res === "ok") setConfirmForceUndoId(null);
                                } finally {
                                  setUndoingId(null);
                                }
                              }}
                            >
                              <RotateCcw size={11} /> {undoingId === entry.id ? "恢复中..." : "强制恢复"}
                            </button>
                            <button
                              type="button"
                              className="btn ghost sm"
                              disabled={undoingId !== null}
                              onClick={() => setConfirmForceUndoId(null)}
                            >
                              取消
                            </button>
                          </div>
                        ) : (
                          <button
                            type="button"
                            className="btn sm"
                            style={{ flexShrink: 0 }}
                            disabled={undoingId !== null}
                            onClick={async () => {
                              if (undoingId !== null) return;
                              setUndoingId(entry.id);
                              try {
                                const res = await onUndoMutation(entry.id, false);
                                if (res === "conflict") setConfirmForceUndoId(entry.id);
                              } finally {
                                setUndoingId(null);
                              }
                            }}
                          >
                            <RotateCcw size={11} /> {undoingId === entry.id ? "恢复中..." : "撤销"}
                          </button>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
            <div className="modal-footer">
              <span className="muted" style={{ fontSize: 11.5 }}>
                {undoHistory.length > 0 ? `共 ${undoHistory.length} 条快照` : "暂无快照"}
              </span>
              <button className="btn sm" onClick={() => onCloseUndo()}>
                关闭
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
