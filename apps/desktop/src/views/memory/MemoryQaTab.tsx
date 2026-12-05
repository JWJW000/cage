import { useEffect, useRef, useState } from "react";
import { Copy, FileCode2, FolderOpen, Search, Sparkles } from "lucide-react";
import type { MemoryQueryAnswer, ProjectMemoryDetail } from "../../types";
import { renderRichAnswerText } from "./shared";

interface Props {
  selectedProjectPath: string;
  detail: ProjectMemoryDetail;
  hasReadyLlm: boolean;
  onOpenLlmSettings: () => void;
  onQueryMemory: (query: string, useAi: boolean) => Promise<MemoryQueryAnswer | null>;
  onOpenPath: (path: string) => void;
  onCopy: (text: string, label: string) => void;
}

export function MemoryQaTab({
  selectedProjectPath,
  detail,
  hasReadyLlm,
  onOpenLlmSettings,
  onQueryMemory,
  onOpenPath,
  onCopy,
}: Props) {
  const [qaInput, setQaInput] = useState("");
  const [qaLoading, setQaLoading] = useState(false);
  const [qaResult, setQaResult] = useState<MemoryQueryAnswer | null>(null);
  const qaSeqRef = useRef(0);
  const projectRef = useRef(selectedProjectPath);
  projectRef.current = selectedProjectPath;

  useEffect(() => {
    qaSeqRef.current += 1;
    setQaLoading(false);
    setQaResult(null);
    setQaInput("");
  }, [selectedProjectPath]);

  const handleRunMemoryQuery = async (customQuery?: string, useAi = true) => {
    const q = (customQuery ?? qaInput).trim();
    if (!q || qaLoading) return;
    if (useAi && !hasReadyLlm) {
      onOpenLlmSettings();
      return;
    }
    if (customQuery !== undefined) setQaInput(customQuery);
    const seq = ++qaSeqRef.current;
    const targetProject = selectedProjectPath;
    setQaLoading(true);
    try {
      const res = await onQueryMemory(q, useAi);
      if (qaSeqRef.current === seq && projectRef.current === targetProject && res) {
        setQaResult(res);
      }
    } finally {
      if (qaSeqRef.current === seq) setQaLoading(false);
    }
  };

  return (
    <div className="mem-qa-shell">
      <div className="mem-qa-bar">
        <input
          className="mem-qa-input"
          value={qaInput}
          onChange={(e) => setQaInput(e.target.value)}
          onKeyDown={(e) => {
            if (e.nativeEvent.isComposing || e.keyCode === 229) return;
            if (e.key === "Enter" && qaInput.trim() && !qaLoading) {
              e.preventDefault();
              handleRunMemoryQuery(qaInput, hasReadyLlm);
            }
          }}
          placeholder="输入问题检索项目架构、规则或决策记录"
        />
        <button
          className="btn primary sm"
          disabled={qaLoading || !qaInput.trim()}
          onClick={() => handleRunMemoryQuery(qaInput, true)}
        >
          <Sparkles size={12} className={qaLoading ? "spin" : ""} />
          {qaLoading ? "检索中..." : "AI 回答"}
        </button>
        <button
          className="btn sm"
          disabled={qaLoading || !qaInput.trim()}
          onClick={() => handleRunMemoryQuery(qaInput, false)}
        >
          <Search size={12} /> 全文检索
        </button>
        {qaResult && (
          <button
            className="btn ghost sm"
            onClick={() => {
              setQaResult(null);
              setQaInput("");
            }}
          >
            清空
          </button>
        )}
      </div>

      {/* Q&A Result: Grounded AI Answer + Verbatim Evidence */}
      {qaResult && (
        <>
          {qaResult.answer_md && (
            <div className="mem-qa-answer">
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
                <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                  <Sparkles size={13} style={{ color: "var(--indigo)", flexShrink: 0 }} />
                  <strong style={{ fontSize: 13 }}>AI 记忆答复</strong>
                  <span className="muted mono" style={{ fontSize: 11 }}>
                    {qaResult.total_docs_scanned} 份来源 · {qaResult.total_chunks_scanned} 章节
                    {qaResult.model_used ? ` · ${qaResult.model_used}` : ""} · {qaResult.latency_ms} ms
                  </span>
                </div>
                <button
                  className="btn ghost sm"
                  onClick={() => onCopy(qaResult.answer_md!, "记忆答复")}
                >
                  <Copy size={11} /> 复制
                </button>
              </div>

              {qaResult.key_points.length > 0 && (
                <div className="mem-qa-points">
                  {qaResult.key_points.map((pt, idx) => (
                    <div
                      key={idx}
                      style={{ display: "flex", alignItems: "flex-start", gap: 6, fontSize: 12, lineHeight: 1.5 }}
                    >
                      <span style={{ color: "var(--indigo)", fontWeight: 700 }}>·</span>
                      <span>{pt}</span>
                    </div>
                  ))}
                </div>
              )}

              <div className="mem-qa-body">{renderRichAnswerText(qaResult.answer_md)}</div>
            </div>
          )}

          <div>
            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 8,
                marginBottom: 7,
                flexWrap: "wrap",
              }}
            >
              <div className="group-caption" style={{ marginBottom: 0 }}>
                原文依据 · {qaResult.hits.length}
                {!qaResult.answer_md && (
                  <span className="muted mono" style={{ marginLeft: 8, fontWeight: 400 }}>
                    {qaResult.total_docs_scanned} 份来源 · {qaResult.total_chunks_scanned} 章节 · {qaResult.latency_ms} ms
                  </span>
                )}
              </div>
              {!qaResult.answer_md && qaResult.hits.length > 0 && (
                <button
                  className="btn primary sm"
                  disabled={qaLoading}
                  onClick={() => handleRunMemoryQuery(qaResult.query, true)}
                >
                  <Sparkles size={11} /> AI 综合总结
                </button>
              )}
            </div>

            {qaResult.hits.length === 0 ? (
              <div className="card muted" style={{ textAlign: "center", padding: 26, fontSize: 12.5 }}>
                未在已扫描的 {qaResult.total_docs_scanned} 份记忆中找到匹配片段
              </div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 9 }}>
                {qaResult.hits.map((h) => (
                  <div key={h.id} className="mem-evidence-card">
                    <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
                      <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap", minWidth: 0 }}>
                        <FileCode2 size={13} style={{ color: "var(--accent)", flexShrink: 0 }} />
                        <strong className="truncate" style={{ fontSize: 12.5 }}>{h.heading}</strong>
                        <span className="muted mono" style={{ fontSize: 11 }}>
                          {h.source_label} · L{h.line_start}-{h.line_end}
                        </span>
                      </div>
                      <div style={{ display: "flex", gap: 5, flexShrink: 0 }}>
                        <button
                          className="btn ghost sm"
                          onClick={() => onCopy(h.snippet, "原文片段")}
                        >
                          <Copy size={11} /> 复制
                        </button>
                        <button
                          className="btn sm"
                          onClick={() => onOpenPath(h.source_path)}
                        >
                          <FolderOpen size={11} /> 打开
                        </button>
                      </div>
                    </div>

                    {h.matched_terms.length > 0 && (
                      <div style={{ display: "flex", gap: 5, flexWrap: "wrap" }}>
                        {h.matched_terms.map((t) => (
                          <span key={t} className="tag accent">{t}</span>
                        ))}
                      </div>
                    )}

                    <div className="mem-evidence-snippet">{h.snippet}</div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </>
      )}

      {/* Business Topic Digests (Shown cleanly by default or beneath results) */}
      {(detail.topics?.length ?? 0) > 0 && (
        <div>
          <div className="group-caption">业务专题 · {detail.topics!.length}</div>
          <div className="mem-topic-grid">
            {detail.topics!.map((tp) => (
              <button
                key={tp.id}
                type="button"
                className="mem-topic-card"
                disabled={qaLoading}
                onClick={() => handleRunMemoryQuery(tp.sample_query, hasReadyLlm)}
              >
                <strong className="truncate" style={{ fontSize: 12.5 }}>
                  {tp.title}
                </strong>
                <div
                  className="secondary"
                  style={{
                    fontSize: 11.5,
                    lineHeight: 1.45,
                    display: "-webkit-box",
                    WebkitLineClamp: 2,
                    WebkitBoxOrient: "vertical",
                    overflow: "hidden",
                  }}
                >
                  {tp.snippet}
                </div>
                <div className="muted mono truncate" style={{ fontSize: 10.5, marginTop: "auto" }}>
                  {tp.source_label} · L{tp.line_start}-{tp.line_end}
                </div>
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
