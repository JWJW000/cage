import { useEffect, useState } from "react";
import { X, Zap } from "lucide-react";
import { api } from "../api";
import { PatchCodeBlock } from "./DiffViewer";
import { SegmentedControl } from "./ui/SegmentedControl";
import { ESCAPE_PRIORITY, useEscapeLayer } from "./ui/escapeStack";
import type { WorktreeFileCompareReport } from "../types";

interface Props {
  open: boolean;
  worktreeA: string;
  worktreeB: string;
  relPath: string;
  onClose: () => void;
}

export function ConflictCompareModal({ open, worktreeA, worktreeB, relPath, onClose }: Props) {
  const [report, setReport] = useState<WorktreeFileCompareReport | null>(null);
  const [mode, setMode] = useState<"side" | "cross">("side");
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  useEscapeLayer(open, ESCAPE_PRIORITY.MODAL, onClose);

  useEffect(() => {
    if (!open || !worktreeA || !worktreeB || !relPath) return;
    let alive = true;
    setLoading(true);
    setErr(null);
    api
      .compareWorktreeFile(worktreeA, worktreeB, relPath)
      .then((rep) => {
        if (alive) setReport(rep);
      })
      .catch((e) => {
        if (alive) setErr(String(e));
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [open, worktreeA, worktreeB, relPath]);

  if (!open) return null;

  return (
    <div className="modal-backdrop" onMouseDown={onClose}>
      <div
        className="modal-card wide"
        role="dialog"
        aria-modal="true"
        aria-label="跨工作区冲突对比"
        onMouseDown={(e) => e.stopPropagation()}
      >
        <div className="modal-head">
          <div className="modal-title">
            <Zap size={15} className="text-coral" />
            <span className="mono">{relPath}</span>
          </div>
          <div className="row-inline-actions">
            <SegmentedControl
              value={mode}
              onChange={(v) => setMode(v)}
              options={[
                { value: "side", label: "并排对比" },
                { value: "cross", label: "交叉差异" },
              ]}
            />
            <button type="button" className="icon-btn" onClick={onClose} aria-label="关闭">
              <X size={15} />
            </button>
          </div>
        </div>

        <div className="compare-body">
          {loading ? (
            <div className="wb-empty">正在对比两个分支的修改…</div>
          ) : err ? (
            <div className="inline-banner coral">{err}</div>
          ) : report ? (
            mode === "side" ? (
              <div className="compare-grid">
                <div className="compare-col">
                  <div className="compare-col-head mono">{report.branch_a}</div>
                  <div className="compare-col-scroll">
                    <PatchCodeBlock patch={report.patch_a} />
                  </div>
                </div>
                <div className="compare-col">
                  <div className="compare-col-head mono">{report.branch_b}</div>
                  <div className="compare-col-scroll">
                    <PatchCodeBlock patch={report.patch_b} />
                  </div>
                </div>
              </div>
            ) : (
              <div className="compare-single">
                <div className="compare-col-head mono">
                  {report.branch_a} ↔ {report.branch_b}
                </div>
                <div className="compare-col-scroll">
                  <PatchCodeBlock patch={report.cross_diff} emptyText="两分支内容完全一致" />
                </div>
              </div>
            )
          ) : null}
        </div>
      </div>
    </div>
  );
}
