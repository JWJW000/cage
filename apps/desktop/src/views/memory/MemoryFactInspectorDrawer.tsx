import { useEffect, useMemo, useRef, useState } from "react";
import {
  Check,
  Copy,
  EyeOff,
  FilePlus2,
  FolderOpen,
  Pencil,
  Pin,
  Sparkles,
  Trash2,
  Wand2,
  X,
} from "lucide-react";
import { InspectorDrawer } from "../../components/ui/InspectorDrawer";
import { SegmentedControl } from "../../components/ui/SegmentedControl";
import type {
  CrossFileSyncCandidate,
  CrossFileSyncItem,
  MemoryFact,
  MemoryFactAnalysis,
  MemoryRewriteDraft,
  ProjectMemoryDetail,
} from "../../types";
import {
  CAT_META,
  STATUS_META,
  VERDICT_META,
  getFactOriginalLine,
  looksEnglish,
  replaceFirstToken,
  type DrawerPendingAction,
} from "./shared";

interface Props {
  detail: ProjectMemoryDetail | null;
  activeFact: MemoryFact;
  hasReadyLlm: boolean;
  pendingAction: DrawerPendingAction | null;
  onConsumePendingAction: () => void;
  onClose: () => void;
  onOpenLlmSettings: () => void;
  onRemoveLine: (
    sourcePath: string,
    lineNumber: number,
    dryRun: boolean,
    expectedOldLine?: string | null,
    expectedFileSha256?: string | null
  ) => Promise<boolean> | void;
  onReplaceLine: (
    sourcePath: string,
    lineNumber: number,
    newLine: string,
    syncItems: CrossFileSyncItem[],
    expectedOldLine?: string | null,
    expectedFileSha256?: string | null
  ) => Promise<boolean>;
  onFindCrossFileSync: (
    excludePath: string,
    oldToken: string,
    newToken: string
  ) => Promise<CrossFileSyncCandidate[]>;
  onAnalyzeFact: (factId: string) => Promise<MemoryFactAnalysis | null>;
  onDraftRewrite: (
    factId: string,
    userInstruction?: string | null,
    currentDraft?: string | null,
    previousAnalysis?: string | null
  ) => Promise<MemoryRewriteDraft | null>;
  onPromoteToDoc: (
    targetRelPath: string,
    contentLine: string,
    dismissFactId: string | null
  ) => Promise<boolean>;
  onPinFact: (factId: string, pinned: boolean) => void;
  onDismissFact: (factId: string, dismissed: boolean) => void;
  onOpenPath: (path: string) => void;
  onCopy: (text: string, label: string) => void;
}

export function MemoryFactInspectorDrawer({
  detail,
  activeFact,
  hasReadyLlm,
  pendingAction,
  onConsumePendingAction,
  onClose,
  onOpenLlmSettings,
  onRemoveLine,
  onReplaceLine,
  onFindCrossFileSync,
  onAnalyzeFact,
  onDraftRewrite,
  onPromoteToDoc,
  onPinFact,
  onDismissFact,
  onOpenPath,
  onCopy,
}: Props) {
  const [confirmDeleteLine, setConfirmDeleteLine] = useState(false);
  const [deletingLine, setDeletingLine] = useState(false);
  const [editingLine, setEditingLine] = useState(false);
  const [draftLine, setDraftLine] = useState("");
  const [savingLine, setSavingLine] = useState(false);
  const [draftingAi, setDraftingAi] = useState(false);
  const [aiDraftMeta, setAiDraftMeta] = useState<{
    reason: string;
    model: string;
    latencyMs: number;
  } | null>(null);
  const [analyzingAi, setAnalyzingAi] = useState(false);
  const [aiAnalysis, setAiAnalysis] = useState<MemoryFactAnalysis | null>(null);
  const [feedbackInput, setFeedbackInput] = useState("");
  const [aiReviewDraft, setAiReviewDraft] = useState<MemoryRewriteDraft | null>(null);
  const [reviewRound, setReviewRound] = useState(0);
  const [chosenAltToken, setChosenAltToken] = useState<string | null>(null);
  const [syncCandidates, setSyncCandidates] = useState<CrossFileSyncCandidate[]>([]);
  const [selectedSyncKeys, setSelectedSyncKeys] = useState<Set<string>>(new Set());
  const [promoting, setPromoting] = useState(false);
  const [promoteTarget, setPromoteTarget] = useState<"AGENTS.md" | "CLAUDE.md">("AGENTS.md");
  const [promoteText, setPromoteText] = useState("");
  const [promoteDismiss, setPromoteDismiss] = useState(false);
  const [savingPromote, setSavingPromote] = useState(false);

  const activeFactIdRef = useRef(activeFact.id);
  activeFactIdRef.current = activeFact.id;
  const analyzeSeqRef = useRef(0);
  const draftSeqRef = useRef(0);

  const activeSuggested = activeFact.suggested_fix ?? null;
  const activeOriginalLine = getFactOriginalLine(activeFact);
  const effectiveNewToken = chosenAltToken ?? activeSuggested?.new_token ?? "";
  const effectiveSuggestedLine = useMemo(() => {
    if (!activeSuggested) return "";
    if (chosenAltToken && chosenAltToken !== activeSuggested.new_token) {
      return replaceFirstToken(
        activeSuggested.original_line,
        activeSuggested.old_token,
        chosenAltToken
      );
    }
    return activeSuggested.replacement_line;
  }, [activeSuggested, chosenAltToken]);

  const canEditActiveLine = Boolean(activeFact.editable && activeFact.line_number);
  const altChoices = useMemo(() => {
    if (!activeSuggested) return [];
    const seen = new Set<string>([activeSuggested.new_token]);
    const list = [activeSuggested.new_token];
    for (const a of activeSuggested.alternatives) {
      if (a && !seen.has(a)) {
        seen.add(a);
        list.push(a);
      }
    }
    return list;
  }, [activeSuggested]);

  const openInlineEdit = (fact: MemoryFact, prefill?: string) => {
    setConfirmDeleteLine(false);
    setPromoting(false);
    setDraftLine(prefill ?? getFactOriginalLine(fact));
    setEditingLine(true);
  };

  const handleApplyQuickFix = async () => {
    if (!activeFact || !activeFact.line_number || !effectiveSuggestedLine) return;
    const targetFactId = activeFact.id;
    setSavingLine(true);
    try {
      const chosenSyncs: CrossFileSyncItem[] = syncCandidates
        .filter((c) => selectedSyncKeys.has(`${c.path}:${c.line_number}`))
        .map((c) => ({
          path: c.path,
          line_number: c.line_number,
          new_line: c.new_line,
          expected_old_line: c.old_line,
        }));
      const ok = await onReplaceLine(
        activeFact.source_path,
        activeFact.line_number,
        effectiveSuggestedLine,
        chosenSyncs,
        activeFact.raw_line ?? activeOriginalLine,
        activeFact.file_sha256 ?? null
      );
      if (ok && activeFactIdRef.current === targetFactId) {
        setEditingLine(false);
        setAiDraftMeta(null);
      }
    } finally {
      if (activeFactIdRef.current === targetFactId) setSavingLine(false);
    }
  };

  const handleSaveInlineEdit = async () => {
    if (!activeFact || !activeFact.line_number) return;
    const normalized = draftLine.replace(/[\r\n]+/g, " ").trimEnd();
    if (!normalized.trim() || normalized === activeOriginalLine) return;
    const targetFactId = activeFact.id;
    setSavingLine(true);
    try {
      const ok = await onReplaceLine(
        activeFact.source_path,
        activeFact.line_number,
        normalized,
        [],
        activeFact.raw_line ?? activeOriginalLine,
        activeFact.file_sha256 ?? null
      );
      if (ok && activeFactIdRef.current === targetFactId) {
        setEditingLine(false);
        setAiDraftMeta(null);
      }
    } finally {
      if (activeFactIdRef.current === targetFactId) setSavingLine(false);
    }
  };

  const handleAnalyzeFact = async (fact: MemoryFact) => {
    if (!hasReadyLlm) {
      onOpenLlmSettings();
      return;
    }
    const seq = ++analyzeSeqRef.current;
    const targetFactId = fact.id;
    setAnalyzingAi(true);
    setConfirmDeleteLine(false);
    try {
      const res = await onAnalyzeFact(fact.id);
      if (activeFactIdRef.current !== targetFactId || analyzeSeqRef.current !== seq) return;
      if (res) {
        setAiAnalysis(res);
      }
    } finally {
      if (activeFactIdRef.current === targetFactId && analyzeSeqRef.current === seq) {
        setAnalyzingAi(false);
      }
    }
  };

  const handleGuidedAiRevise = async (fact: MemoryFact, instructionOverride?: string) => {
    if (!hasReadyLlm) {
      onOpenLlmSettings();
      return;
    }
    const instr = (instructionOverride ?? feedbackInput).trim();
    if (!instr) return;
    const seq = ++draftSeqRef.current;
    const targetFactId = fact.id;
    setDraftingAi(true);
    setConfirmDeleteLine(false);
    try {
      const draft = await onDraftRewrite(
        fact.id,
        instr,
        aiReviewDraft?.suggested_line ?? null,
        aiAnalysis ? `${aiAnalysis.zh_translation}\n${aiAnalysis.analysis}` : null
      );
      if (activeFactIdRef.current !== targetFactId || draftSeqRef.current !== seq) return;
      if (draft) {
        setAiReviewDraft(draft);
        setReviewRound((r) => r + 1);
        setFeedbackInput("");
        setEditingLine(false);
      }
    } finally {
      if (activeFactIdRef.current === targetFactId && draftSeqRef.current === seq) {
        setDraftingAi(false);
      }
    }
  };

  const handleAcceptAiReview = async () => {
    if (!activeFact || !aiReviewDraft) return;
    const normalized = aiReviewDraft.suggested_line.replace(/[\r\n]+/g, " ").trimEnd();
    if (!normalized.trim()) return;
    if (canEditActiveLine && activeFact.line_number) {
      const targetFactId = activeFact.id;
      setSavingLine(true);
      try {
        const ok = await onReplaceLine(
          activeFact.source_path,
          activeFact.line_number,
          normalized,
          [],
          activeFact.raw_line ?? activeOriginalLine,
          activeFact.file_sha256 ?? null
        );
        if (ok && activeFactIdRef.current === targetFactId) {
          setAiReviewDraft(null);
          setAiAnalysis(null);
          setReviewRound(0);
          setFeedbackInput("");
        }
      } finally {
        if (activeFactIdRef.current === targetFactId) setSavingLine(false);
      }
    } else if (detail && !detail.summary.is_global) {
      setPromoteText(normalized.replace(/^[-*]\s*/, ""));
      setPromoteDismiss(
        activeFact.status === "hallucinated" || activeFact.status === "stale"
      );
      setPromoting(true);
      setAiReviewDraft(null);
    }
  };

  const handleAiRewrite = async (fact: MemoryFact) => {
    if (!hasReadyLlm) {
      onOpenLlmSettings();
      return;
    }
    const seq = ++draftSeqRef.current;
    const targetFactId = fact.id;
    setDraftingAi(true);
    try {
      const draft = await onDraftRewrite(
        fact.id,
        null,
        null,
        aiAnalysis ? `${aiAnalysis.zh_translation}\n${aiAnalysis.analysis}` : null
      );
      if (activeFactIdRef.current !== targetFactId || draftSeqRef.current !== seq) return;
      if (draft) {
        setDraftLine(draft.suggested_line);
        setAiDraftMeta({
          reason: draft.reason,
          model: draft.model_used,
          latencyMs: draft.latency_ms,
        });
        setEditingLine(true);
        setConfirmDeleteLine(false);
      }
    } finally {
      if (activeFactIdRef.current === targetFactId && draftSeqRef.current === seq) {
        setDraftingAi(false);
      }
    }
  };

  const handleConfirmPromote = async () => {
    if (!activeFact) return;
    const clean = promoteText.replace(/[\r\n]+/g, " ").trim();
    if (!clean) return;
    const targetFactId = activeFact.id;
    const shouldDismiss = promoteDismiss;
    setSavingPromote(true);
    try {
      const ok = await onPromoteToDoc(
        promoteTarget,
        clean,
        shouldDismiss ? targetFactId : null
      );
      if (ok && activeFactIdRef.current === targetFactId) {
        setPromoting(false);
        if (shouldDismiss) onClose();
      }
    } finally {
      if (activeFactIdRef.current === targetFactId) setSavingPromote(false);
    }
  };

  useEffect(() => {
    analyzeSeqRef.current += 1;
    draftSeqRef.current += 1;
    setConfirmDeleteLine(false);
    setDeletingLine(false);
    setEditingLine(false);
    setSavingLine(false);
    setAnalyzingAi(false);
    setDraftingAi(false);
    setSavingPromote(false);
    setDraftLine("");
    setAiDraftMeta(null);
    setAiAnalysis(null);
    setFeedbackInput("");
    setAiReviewDraft(null);
    setReviewRound(0);
    setChosenAltToken(null);
    setSyncCandidates([]);
    setSelectedSyncKeys(new Set());
    setPromoting(false);
    setPromoteText("");
    setPromoteDismiss(false);
  }, [activeFact.id]);

  const actionDispatchRef = useRef<{
    analyze: (fact: MemoryFact) => Promise<void>;
    edit: (fact: MemoryFact) => void;
  }>({ analyze: handleAnalyzeFact, edit: openInlineEdit });
  actionDispatchRef.current = { analyze: handleAnalyzeFact, edit: openInlineEdit };

  useEffect(() => {
    if (!pendingAction || pendingAction.factId !== activeFact.id) return;
    onConsumePendingAction();
    if (pendingAction.kind === "analyze") {
      void actionDispatchRef.current.analyze(activeFact);
    } else if (pendingAction.kind === "edit") {
      actionDispatchRef.current.edit(activeFact);
    }
  }, [activeFact, pendingAction, onConsumePendingAction]);

  useEffect(() => {
    if (!activeSuggested || !effectiveNewToken) {
      setSyncCandidates([]);
      setSelectedSyncKeys(new Set());
      return;
    }
    let cancelled = false;
    onFindCrossFileSync(
      activeFact.source_path,
      activeSuggested.old_token,
      effectiveNewToken
    )
      .then((cands) => {
        if (cancelled) return;
        setSyncCandidates(cands);
        setSelectedSyncKeys(new Set(cands.map((c) => `${c.path}:${c.line_number}`)));
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [
    activeFact.id,
    activeFact.source_path,
    activeSuggested?.old_token,
    effectiveNewToken,
    onFindCrossFileSync,
  ]);

  return (
    <InspectorDrawer
      title="记忆详情"
      onClose={() => onClose()}
    >
      <>
        <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
          <span className={`tag ${(STATUS_META[activeFact.status] ?? { tone: "muted" }).tone}`}>
            {(STATUS_META[activeFact.status] ?? { label: activeFact.status }).label}
          </span>
          <span className={`tag ${(CAT_META[activeFact.category] ?? { tone: "muted" }).tone}`}>
            {(CAT_META[activeFact.category] ?? { label: activeFact.category }).label}
          </span>
          {looksEnglish(`${activeFact.title} ${activeFact.detail}`) && (
            <span className="tag indigo">EN</span>
          )}
          {activeFact.pinned && <span className="tag accent">已锁定</span>}
          {!canEditActiveLine && <span className="tag muted">只读来源</span>}
        </div>

        <div style={{ fontWeight: 600, fontSize: 14, lineHeight: 1.45 }}>
          {activeFact.title}
        </div>

        {!aiAnalysis && !aiReviewDraft ? (
          <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
            <button
              className="btn sm"
              style={{ borderColor: "var(--indigo-border)", color: "var(--indigo)" }}
              disabled={analyzingAi}
              onClick={() => handleAnalyzeFact(activeFact)}
            >
              <Sparkles size={12} className={analyzingAi ? "spin" : ""} />
              {analyzingAi ? "AI 解析中..." : "AI 解析与指导修改"}
            </button>
          </div>
        ) : (
          <div className="mem-ai-card">
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, flexWrap: "wrap" }}>
              <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                <Sparkles size={12} style={{ color: "var(--indigo)", flexShrink: 0 }} />
                <span style={{ fontSize: 12, fontWeight: 600 }}>AI 解析</span>
                {aiAnalysis && (
                  <span
                    className={`tag ${(VERDICT_META[aiAnalysis.verdict] ?? { tone: "muted" }).tone}`}
                  >
                    {(VERDICT_META[aiAnalysis.verdict] ?? { label: aiAnalysis.verdict }).label}
                  </span>
                )}
              </div>
              <button
                className="icon-btn"
                title="收起"
                onClick={() => {
                  analyzeSeqRef.current += 1;
                  draftSeqRef.current += 1;
                  setAnalyzingAi(false);
                  setDraftingAi(false);
                  setAiAnalysis(null);
                  setAiReviewDraft(null);
                  setReviewRound(0);
                  setFeedbackInput("");
                }}
              >
                <X size={12} />
              </button>
            </div>

            {aiAnalysis && (
              <>
                <div className="muted mono" style={{ fontSize: 10.5 }}>
                  {aiAnalysis.model_used} · {aiAnalysis.latency_ms} ms
                </div>
                <div className="mem-ai-zh">{aiAnalysis.zh_translation}</div>
                <div className="secondary" style={{ fontSize: 12, lineHeight: 1.5 }}>
                  {aiAnalysis.analysis}
                </div>
                <div style={{ fontSize: 11.5, color: "var(--accent)", lineHeight: 1.45 }}>
                  建议：{aiAnalysis.recommended_direction}
                </div>
              </>
            )}

            {aiReviewDraft && (
              <div
                style={{
                  borderTop: "1px solid var(--hairline)",
                  paddingTop: 8,
                  display: "flex",
                  flexDirection: "column",
                  gap: 7,
                }}
              >
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, flexWrap: "wrap" }}>
                  <span style={{ fontSize: 12, fontWeight: 600 }}>
                    待评估修改 · 第 {reviewRound} 轮
                  </span>
                  <span className="muted mono" style={{ fontSize: 10.5 }}>
                    {aiReviewDraft.model_used} · {aiReviewDraft.latency_ms} ms
                  </span>
                </div>

                <div className="mem-diff-box">
                  <div className="mem-diff-line mem-diff-del">
                    <span className="mem-diff-sign">-</span>
                    <span>{aiReviewDraft.original_line}</span>
                  </div>
                  <div className="mem-diff-line mem-diff-add">
                    <span className="mem-diff-sign">+</span>
                    <span>{aiReviewDraft.suggested_line}</span>
                  </div>
                </div>

                {aiReviewDraft.zh_preview && (
                  <div className="mem-ai-review-zh">
                    <span className="muted" style={{ fontSize: 10.5, display: "block", marginBottom: 2 }}>
                      中文对照
                    </span>
                    {aiReviewDraft.zh_preview}
                  </div>
                )}

                <div className="secondary" style={{ fontSize: 11.5 }}>
                  {aiReviewDraft.reason}
                </div>

                <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                  {(canEditActiveLine && activeFact.line_number) ||
                  (detail && !detail.summary.is_global) ? (
                    <button
                      className="btn primary sm"
                      disabled={savingLine}
                      onClick={handleAcceptAiReview}
                    >
                      <Check size={12} />
                      {savingLine
                        ? "保存中..."
                        : canEditActiveLine
                        ? "采纳并保存"
                        : "写入项目文档"}
                    </button>
                  ) : (
                    <button
                      className="btn primary sm"
                      onClick={() => onCopy(aiReviewDraft.suggested_line, "已复制建议文本")}
                    >
                      <Copy size={12} /> 复制建议文本
                    </button>
                  )}
                  {canEditActiveLine && (
                    <button
                      className="btn sm"
                      onClick={() => {
                        openInlineEdit(activeFact, aiReviewDraft.suggested_line);
                        setAiReviewDraft(null);
                      }}
                    >
                      <Pencil size={12} /> 手动微调
                    </button>
                  )}
                  <button
                    className="btn ghost sm"
                    onClick={() => setAiReviewDraft(null)}
                  >
                    放弃
                  </button>
                </div>
              </div>
            )}

            <div
              style={{
                borderTop: "1px solid var(--hairline)",
                paddingTop: 8,
                display: "flex",
                flexDirection: "column",
                gap: 6,
              }}
            >
              <textarea
                className="mem-feedback-input"
                value={feedbackInput}
                onChange={(e) => setFeedbackInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.nativeEvent.isComposing || e.keyCode === 229) return;
                  if ((e.metaKey || e.ctrlKey) && e.key === "Enter" && feedbackInput.trim() && !draftingAi) {
                    e.preventDefault();
                    handleGuidedAiRevise(activeFact);
                  }
                }}
                placeholder={
                  aiReviewDraft
                    ? "继续输入修改意见进行下一轮调整..."
                    : "输入你的修改意见，如：路径改为 frontend/src，保留英文..."
                }
              />
              <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                <button
                  className="btn primary sm"
                  disabled={draftingAi || !feedbackInput.trim()}
                  onClick={() => handleGuidedAiRevise(activeFact)}
                >
                  <Sparkles size={12} className={draftingAi ? "spin" : ""} />
                  {draftingAi
                    ? "AI 修改中..."
                    : aiReviewDraft
                    ? "按意见继续改"
                    : "按意见修改"}
                </button>
                {aiAnalysis && !aiReviewDraft && (
                  <button
                    className="btn sm"
                    disabled={draftingAi}
                    onClick={() =>
                      handleGuidedAiRevise(activeFact, aiAnalysis.recommended_direction)
                    }
                  >
                    按建议生成草稿
                  </button>
                )}
                <button
                  className="btn ghost sm"
                  disabled={analyzingAi}
                  onClick={() => handleAnalyzeFact(activeFact)}
                >
                  重新解析
                </button>
              </div>
            </div>
          </div>
        )}

        {canEditActiveLine && activeSuggested && !editingLine && (
          <div className="mem-fix-card">
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, flexWrap: "wrap" }}>
              <span style={{ fontSize: 12, fontWeight: 600, display: "flex", alignItems: "center", gap: 5 }}>
                <Wand2 size={12} style={{ color: "var(--accent)" }} /> 建议修复
              </span>
              <div style={{ display: "flex", gap: 4 }}>
                <span className="tag accent">{activeSuggested.label}</span>
                <span className={`tag ${activeSuggested.confidence === "high" ? "emerald" : "amber"}`}>
                  {activeSuggested.confidence === "high" ? "高置信" : "候选"}
                </span>
              </div>
            </div>

            <div className="mem-diff-box">
              <div className="mem-diff-line mem-diff-del">
                <span className="mem-diff-sign">-</span>
                <span>{activeSuggested.original_line}</span>
              </div>
              <div className="mem-diff-line mem-diff-add">
                <span className="mem-diff-sign">+</span>
                <span>{effectiveSuggestedLine}</span>
              </div>
            </div>

            {altChoices.length > 1 && (
              <div className="mem-alt-row">
                {altChoices.map((tok) => (
                  <button
                    key={tok}
                    type="button"
                    className={`mem-alt-chip ${effectiveNewToken === tok ? "active" : ""}`}
                    onClick={() => setChosenAltToken(tok)}
                    title={tok}
                  >
                    {tok}
                  </button>
                ))}
              </div>
            )}

            {syncCandidates.length > 0 && (
              <div className="mem-sync-box">
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", fontSize: 11 }}>
                  <span className="secondary" style={{ fontWeight: 600 }}>
                    同步其他文档 · {selectedSyncKeys.size}/{syncCandidates.length}
                  </span>
                </div>
                {syncCandidates.map((c) => {
                  const key = `${c.path}:${c.line_number}`;
                  const checked = selectedSyncKeys.has(key);
                  return (
                    <label key={key} className="mem-sync-item">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => {
                          setSelectedSyncKeys((prev) => {
                            const next = new Set(prev);
                            if (next.has(key)) next.delete(key);
                            else next.add(key);
                            return next;
                          });
                        }}
                      />
                      <div style={{ minWidth: 0, flex: 1 }}>
                        <div className="mono" style={{ fontSize: 11, color: "var(--ink-primary)" }}>
                          {c.label} · 第 {c.line_number} 行
                        </div>
                        <div className="muted mono truncate" style={{ fontSize: 10.5 }}>
                          {c.new_line}
                        </div>
                      </div>
                    </label>
                  );
                })}
              </div>
            )}

            <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
              <button
                className="btn primary sm"
                disabled={savingLine}
                onClick={handleApplyQuickFix}
              >
                <Check size={12} /> {savingLine ? "写入中..." : "应用修复"}
              </button>
              <button
                className="btn sm"
                onClick={() => openInlineEdit(activeFact, effectiveSuggestedLine)}
              >
                <Pencil size={12} /> 编辑
              </button>
              <button
                className="btn ghost sm"
                disabled={draftingAi}
                onClick={() => handleAiRewrite(activeFact)}
              >
                <Sparkles size={12} className={draftingAi ? "spin" : ""} />
                {draftingAi ? "生成中..." : "AI 改写"}
              </button>
            </div>
          </div>
        )}

        {canEditActiveLine && editingLine && (
          <div className="mem-fix-card">
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6, flexWrap: "wrap" }}>
              <span style={{ fontSize: 12, fontWeight: 600 }}>
                改写第 {activeFact.line_number} 行
              </span>
              {aiDraftMeta && (
                <span className="muted mono" style={{ fontSize: 10.5 }}>
                  {aiDraftMeta.model} · {aiDraftMeta.latencyMs} ms
                </span>
              )}
            </div>

            <textarea
              className="mem-edit-area"
              value={draftLine}
              onChange={(e) => setDraftLine(e.target.value)}
              placeholder="输入修正后的单行记忆文本..."
            />

            {aiDraftMeta?.reason && (
              <div className="secondary" style={{ fontSize: 11.5 }}>
                {aiDraftMeta.reason}
              </div>
            )}

            {draftLine.replace(/[\r\n]+/g, " ").trimEnd() !== activeOriginalLine && (
              <div className="mem-diff-box">
                <div className="mem-diff-line mem-diff-del">
                  <span className="mem-diff-sign">-</span>
                  <span>{activeOriginalLine}</span>
                </div>
                <div className="mem-diff-line mem-diff-add">
                  <span className="mem-diff-sign">+</span>
                  <span>{draftLine.replace(/[\r\n]+/g, " ").trimEnd()}</span>
                </div>
              </div>
            )}

            <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
              <button
                className="btn primary sm"
                disabled={
                  savingLine ||
                  !draftLine.trim() ||
                  draftLine.replace(/[\r\n]+/g, " ").trimEnd() === activeOriginalLine
                }
                onClick={handleSaveInlineEdit}
              >
                <Check size={12} /> {savingLine ? "保存中..." : "保存"}
              </button>
              <button
                className="btn sm"
                disabled={draftingAi}
                onClick={() => handleAiRewrite(activeFact)}
              >
                <Sparkles size={12} className={draftingAi ? "spin" : ""} />
                {draftingAi ? "生成中..." : "AI 改写"}
              </button>
              <button
                className="btn ghost sm"
                onClick={() => {
                  setEditingLine(false);
                  setAiDraftMeta(null);
                }}
              >
                取消
              </button>
            </div>
          </div>
        )}

        {!canEditActiveLine && promoting && detail && !detail.summary.is_global && (
          <div className="mem-promote-box">
            <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
              <span style={{ fontSize: 12, fontWeight: 600 }}>写入项目文档</span>
              <SegmentedControl<"AGENTS.md" | "CLAUDE.md">
                value={promoteTarget}
                onChange={setPromoteTarget}
                options={[
                  { value: "AGENTS.md", label: "AGENTS.md" },
                  { value: "CLAUDE.md", label: "CLAUDE.md" },
                ]}
              />
            </div>

            <textarea
              className="mem-edit-area"
              value={promoteText}
              onChange={(e) => setPromoteText(e.target.value)}
              placeholder="输入要写入项目文档的记忆结论..."
            />

            {promoteText.trim() && (
              <div className="mem-diff-box">
                <div className="mem-diff-line mem-diff-add">
                  <span className="mem-diff-sign">+</span>
                  <span>
                    {promoteText.trim().startsWith("- ")
                      ? promoteText.replace(/[\r\n]+/g, " ").trim()
                      : `- ${promoteText.replace(/[\r\n]+/g, " ").trim()}`}
                  </span>
                </div>
              </div>
            )}

            {(activeFact.status === "hallucinated" || activeFact.status === "stale" || activeFact.status === "conflict") && (
              <label className="mem-sync-item">
                <input
                  type="checkbox"
                  checked={promoteDismiss}
                  onChange={(e) => setPromoteDismiss(e.target.checked)}
                />
                <span className="secondary">写入后忽略原告警</span>
              </label>
            )}

            <div style={{ display: "flex", gap: 6 }}>
              <button
                className="btn primary sm"
                disabled={savingPromote || !promoteText.trim()}
                onClick={handleConfirmPromote}
              >
                <Check size={12} /> {savingPromote ? "写入中..." : "确认写入"}
              </button>
              <button className="btn ghost sm" onClick={() => setPromoting(false)}>
                取消
              </button>
            </div>
          </div>
        )}

        <div className="kv-block">
          <span className="kv-label">验真依据</span>
          <div className="kv-code" style={{ fontFamily: "var(--font-sans)", lineHeight: 1.5 }}>
            {activeFact.evidence}
          </div>
        </div>

        {activeFact.referenced_paths.length > 0 && (
          <div className="kv-block">
            <span className="kv-label">路径核验</span>
            <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
              {activeFact.referenced_paths.map((pc) => (
                <div
                  key={pc.path}
                  className="kv-code"
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 8,
                    borderColor: pc.exists ? "var(--emerald-border)" : "var(--coral-border)",
                  }}
                >
                  <span className="truncate">{pc.path}</span>
                  <span style={{ color: pc.exists ? "var(--emerald)" : "var(--coral)", flexShrink: 0 }}>
                    {pc.exists ? <Check size={12} /> : <X size={12} />}
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}

        {activeFact.context_lines && activeFact.context_lines.length > 0 ? (
          <div className="kv-block">
            <span className="kv-label">上下文</span>
            <div className="kv-code" style={{ padding: "6px 0", overflowX: "auto", whiteSpace: "normal" }}>
              {activeFact.context_lines.map((cl) => (
                <div
                  key={cl.line_number}
                  style={{
                    display: "flex",
                    gap: 8,
                    padding: "2px 9px",
                    background: cl.is_match
                      ? activeFact.status === "hallucinated"
                        ? "var(--coral-soft)"
                        : "var(--accent-soft)"
                      : "transparent",
                    color: cl.is_match ? "var(--ink-primary)" : "var(--ink-tertiary)",
                    fontSize: 11,
                    lineHeight: 1.5,
                  }}
                >
                  <span style={{ width: 28, textAlign: "right", flexShrink: 0, opacity: 0.65 }}>
                    {cl.line_number}
                  </span>
                  <span style={{ whiteSpace: "pre-wrap", wordBreak: "break-word" }}>
                    {cl.text || " "}
                  </span>
                </div>
              ))}
            </div>
          </div>
        ) : (
          <div className="kv-block">
            <span className="kv-label">记忆内容</span>
            <div className="kv-code" style={{ fontFamily: "var(--font-sans)", lineHeight: 1.55 }}>
              {activeFact.detail}
            </div>
          </div>
        )}

        <div className="kv-block">
          <span className="kv-label">来源文件</span>
          <div className="kv-code">
            {activeFact.source_label}
            {activeFact.line_number ? ` · 第 ${activeFact.line_number} 行` : ""}
          </div>
        </div>

        {confirmDeleteLine && activeFact.line_number && (
          <div
            className="kv-code"
            style={{
              borderColor: "var(--coral-border)",
              background: "var(--coral-soft)",
              display: "flex",
              flexDirection: "column",
              gap: 8,
            }}
          >
            <div style={{ fontFamily: "var(--font-sans)", fontSize: 12, color: "var(--coral)" }}>
              确认删除第 {activeFact.line_number} 行？删除后可一键撤销。
            </div>
            <div style={{ display: "flex", gap: 6 }}>
              <button
                className="btn danger sm"
                disabled={deletingLine}
                onClick={async () => {
                  if (deletingLine || !activeFact.line_number) return;
                  const targetFactId = activeFact.id;
                  setDeletingLine(true);
                  try {
                    const ok = await onRemoveLine(
                      activeFact.source_path,
                      activeFact.line_number,
                      false,
                      activeFact.raw_line ?? activeOriginalLine,
                      activeFact.file_sha256 ?? null
                    );
                    if (ok !== false && activeFactIdRef.current === targetFactId) {
                      setConfirmDeleteLine(false);
                      onClose();
                    }
                  } finally {
                    if (activeFactIdRef.current === targetFactId) setDeletingLine(false);
                  }
                }}
              >
                {deletingLine ? "删除中..." : "确认删除"}
              </button>
              <button className="btn ghost sm" onClick={() => setConfirmDeleteLine(false)}>
                取消
              </button>
            </div>
          </div>
        )}

        <div style={{ display: "flex", gap: 6, flexWrap: "wrap", paddingTop: 4 }}>
          {canEditActiveLine && !editingLine && (
            <button
              className="btn sm"
              onClick={() => openInlineEdit(activeFact)}
            >
              <Pencil size={12} /> 编辑该行
            </button>
          )}
          {!canEditActiveLine && !promoting && detail && !detail.summary.is_global && (
            <button
              className="btn primary sm"
              onClick={() => {
                setPromoteText(activeFact.detail);
                setPromoteDismiss(
                  activeFact.status === "hallucinated" || activeFact.status === "stale"
                );
                setPromoting(true);
              }}
            >
              <FilePlus2 size={12} /> 写入项目文档
            </button>
          )}
          <button
            className={`btn sm ${activeFact.pinned ? "primary" : ""}`}
            onClick={() => onPinFact(activeFact.id, !activeFact.pinned)}
          >
            <Pin size={12} /> {activeFact.pinned ? "已锁定" : "锁定真相"}
          </button>
          <button
            className="btn sm"
            onClick={() => onOpenPath(activeFact.source_path)}
          >
            <FolderOpen size={12} /> 打开文件
          </button>
          {activeFact.fix_prompt && (
            <button
              className="btn sm"
              onClick={() => onCopy(activeFact.fix_prompt!, "纠偏提示词")}
            >
              <Copy size={12} /> 复制提示词
            </button>
          )}
          {canEditActiveLine && (
            <button
              className="btn danger sm"
              onClick={() => {
                setEditingLine(false);
                setConfirmDeleteLine((v) => !v);
              }}
            >
              <Trash2 size={12} /> 删除该行
            </button>
          )}
          <button
            className="btn ghost sm"
            onClick={() => {
              onDismissFact(activeFact.id, !activeFact.dismissed);
              setConfirmDeleteLine(false);
              onClose();
            }}
          >
            <EyeOff size={12} /> {activeFact.dismissed ? "恢复显示" : "忽略"}
          </button>
        </div>
      </>
    </InspectorDrawer>
  );
}
