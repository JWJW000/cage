import { useEffect, useRef, useState } from "react";
import { AlertTriangle, Check, Copy, Wand2 } from "lucide-react";
import { clickableRowProps } from "../../lib/a11y";
import type { MemoryFact, MemoryMutationResult, ProjectMemoryDetail } from "../../types";
import { STATUS_META, type ConflictPreviewState } from "./shared";

interface Props {
  selectedProjectPath: string;
  detail: ProjectMemoryDetail;
  driftFacts: MemoryFact[];
  activeFactId: string | null;
  onSelectFact: (fact: MemoryFact) => void;
  onResolveConflict: (
    winnerFactId: string,
    loserFactId: string,
    customReplacement: string | null,
    dryRun: boolean
  ) => Promise<MemoryMutationResult | null>;
  onDismissFact: (factId: string, dismissed: boolean) => void;
  onCopy: (text: string, label: string) => void;
}

export function MemoryDriftTab({
  selectedProjectPath,
  detail,
  driftFacts,
  activeFactId,
  onSelectFact: setSelectedFact,
  onResolveConflict,
  onDismissFact,
  onCopy,
}: Props) {
  const [conflictPreview, setConflictPreview] = useState<ConflictPreviewState | null>(null);
  const [resolvingConflict, setResolvingConflict] = useState(false);
  const projectRef = useRef(selectedProjectPath);
  projectRef.current = selectedProjectPath;
  const conflictSeqRef = useRef(0);

  useEffect(() => {
    conflictSeqRef.current += 1;
    setResolvingConflict(false);
    setConflictPreview(null);
  }, [selectedProjectPath]);

  const handlePreviewConflict = async (
    conflictId: string,
    winnerFactId: string,
    loserFactId: string,
    winnerLabel: string,
    loserLabel: string
  ) => {
    const seq = ++conflictSeqRef.current;
    const targetProject = selectedProjectPath;
    setResolvingConflict(true);
    try {
      const res = await onResolveConflict(winnerFactId, loserFactId, null, true);
      if (conflictSeqRef.current !== seq || projectRef.current !== targetProject) return;
      if (res && res.diffs.length > 0) {
        setConflictPreview({
          conflictId,
          winnerFactId,
          loserFactId,
          winnerLabel,
          loserLabel,
          diff: res.diffs[0],
          customLine: res.diffs[0].new_line,
        });
      }
    } finally {
      if (conflictSeqRef.current === seq) setResolvingConflict(false);
    }
  };

  const handleApplyConflict = async () => {
    if (!conflictPreview) return;
    const nextLine = conflictPreview.customLine.replace(/[\r\n]+/g, " ").trimEnd();
    if (!nextLine.trim()) return;
    const seq = ++conflictSeqRef.current;
    const targetProject = selectedProjectPath;
    setResolvingConflict(true);
    try {
      const res = await onResolveConflict(
        conflictPreview.winnerFactId,
        conflictPreview.loserFactId,
        nextLine,
        false
      );
      if (conflictSeqRef.current === seq && projectRef.current === targetProject && res?.ok) {
        setConflictPreview(null);
      }
    } finally {
      if (conflictSeqRef.current === seq) setResolvingConflict(false);
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
      {detail.conflicts.length > 0 && (
        <div>
          <div className="group-caption">跨文档冲突 · {detail.conflicts.length}</div>
          <div className="inset-group">
            {detail.conflicts.map((c) => {
              const isPreviewing = conflictPreview?.conflictId === c.id;
              return (
                <div
                  key={c.id}
                  className="list-row"
                  style={{ flexDirection: "column", alignItems: "stretch", gap: 10, padding: "12px 14px" }}
                >
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 7, flexWrap: "wrap", minWidth: 0 }}>
                      <AlertTriangle size={14} style={{ color: "var(--coral)", flexShrink: 0 }} />
                      <strong>{c.topic}</strong>
                      <span className="muted" style={{ fontSize: 12 }}>{c.explanation}</span>
                    </div>
                    <button
                      className="btn ghost sm"
                      style={{ flexShrink: 0 }}
                      onClick={() =>
                        onCopy(
                          `项目存在记忆文档冲突 · ${c.topic}：「${c.left_label}」写的是“${c.left_claim}”，而「${c.right_label}」写的是“${c.right_claim}”。请核对当前仓库实际代码并统一修正过时文档。`,
                          "冲突纠偏提示词"
                        )
                      }
                    >
                      <Copy size={11} /> 复制提示词
                    </button>
                  </div>

                  <div
                    className="conflict-compare-grid"
                    style={activeFactId ? { gridTemplateColumns: "1fr" } : undefined}
                  >
                    <div className="kv-code" style={{ display: "flex", flexDirection: "column", gap: 6, minWidth: 0 }}>
                      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, minWidth: 0 }}>
                        <span className="muted truncate" style={{ fontSize: 10.5, flex: 1, minWidth: 0 }}>{c.left_label}</span>
                        <button
                          className="btn sm"
                          style={{ flexShrink: 0, whiteSpace: "nowrap" }}
                          disabled={resolvingConflict}
                          onClick={() =>
                            handlePreviewConflict(
                              c.id,
                              c.left_fact_id,
                              c.right_fact_id,
                              c.left_label,
                              c.right_label
                            )
                          }
                        >
                          <Check size={11} /> 以此为准
                        </button>
                      </div>
                      <div style={{ fontFamily: "var(--font-sans)", fontSize: 12, lineHeight: 1.45 }}>
                        {c.left_claim}
                      </div>
                    </div>

                    <div className="kv-code" style={{ display: "flex", flexDirection: "column", gap: 6, minWidth: 0 }}>
                      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, minWidth: 0 }}>
                        <span className="muted truncate" style={{ fontSize: 10.5, flex: 1, minWidth: 0 }}>{c.right_label}</span>
                        <button
                          className="btn sm"
                          style={{ flexShrink: 0, whiteSpace: "nowrap" }}
                          disabled={resolvingConflict}
                          onClick={() =>
                            handlePreviewConflict(
                              c.id,
                              c.right_fact_id,
                              c.left_fact_id,
                              c.right_label,
                              c.left_label
                            )
                          }
                        >
                          <Check size={11} /> 以此为准
                        </button>
                      </div>
                      <div style={{ fontFamily: "var(--font-sans)", fontSize: 12, lineHeight: 1.45 }}>
                        {c.right_claim}
                      </div>
                    </div>
                  </div>

                  {isPreviewing && conflictPreview && (
                    <div className="mem-fix-card">
                      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
                        <span style={{ fontSize: 12, fontWeight: 600 }}>
                          将更新 {conflictPreview.diff.label} · 第 {conflictPreview.diff.line_number} 行
                        </span>
                        <span className="tag accent">以 {conflictPreview.winnerLabel} 为准</span>
                      </div>
                      <div className="mem-diff-box">
                        <div className="mem-diff-line mem-diff-del">
                          <span className="mem-diff-sign">-</span>
                          <span>{conflictPreview.diff.old_line}</span>
                        </div>
                        <div className="mem-diff-line mem-diff-add">
                          <span className="mem-diff-sign">+</span>
                          <span>{conflictPreview.customLine}</span>
                        </div>
                      </div>
                      <input
                        className="mac-input mono"
                        style={{ width: "100%", fontSize: 11.5 }}
                        value={conflictPreview.customLine}
                        onChange={(e) =>
                          setConflictPreview({
                            ...conflictPreview,
                            customLine: e.target.value,
                          })
                        }
                      />
                      <div style={{ display: "flex", justifyContent: "flex-end", gap: 6 }}>
                        <button
                          className="btn ghost sm"
                          onClick={() => setConflictPreview(null)}
                        >
                          取消
                        </button>
                        <button
                          className="btn primary sm"
                          disabled={resolvingConflict || !conflictPreview.customLine.trim()}
                          onClick={handleApplyConflict}
                        >
                          <Check size={12} /> 确认裁决
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}

      <div>
        <div className="group-caption">漂移与过期 · {driftFacts.length}</div>
        <div className="inset-group">
          {driftFacts.length === 0 ? (
            <div className="list-row" style={{ justifyContent: "center", padding: 28, color: "var(--emerald)" }}>
              文档与仓库代码保持一致
            </div>
          ) : (
            driftFacts.map((f) => {
              const st = STATUS_META[f.status] ?? { label: f.status, tone: "coral" };
              return (
                <div
                  key={f.id}
                  className={`list-row clickable ${activeFactId === f.id ? "selected" : ""}`}
                  style={{ alignItems: "flex-start", padding: "11px 14px" }}
                  onClick={() => setSelectedFact(f)}
                  {...clickableRowProps(() => setSelectedFact(f), f.title)}
                >
                  <div style={{ flex: 1, minWidth: 0, display: "flex", flexDirection: "column", gap: 4 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 7, flexWrap: "wrap" }}>
                      <span className={`tag ${st.tone}`}>{st.label}</span>
                      {f.suggested_fix && (
                        <span className="tag emerald">{f.suggested_fix.label}</span>
                      )}
                      <strong className="truncate">{f.title}</strong>
                    </div>
                    <div className="secondary" style={{ fontSize: 12 }}>{f.evidence}</div>
                    <div className="muted mono truncate" style={{ fontSize: 11 }}>
                      {f.source_label}
                      {f.line_number ? ` · 第 ${f.line_number} 行` : ""}
                    </div>
                  </div>
                  <div
                    style={{ display: "flex", gap: 6, flexShrink: 0 }}
                    onClick={(e) => e.stopPropagation()}
                  >
                    <button
                      className={`btn sm ${f.suggested_fix ? "primary" : ""}`}
                      onClick={() => setSelectedFact(f)}
                    >
                      <Wand2 size={11} /> 修正
                    </button>
                    <button
                      className="btn ghost sm"
                      onClick={() => onDismissFact(f.id, true)}
                    >
                      忽略
                    </button>
                  </div>
                </div>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
