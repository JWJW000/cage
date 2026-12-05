import { Suspense, lazy, useCallback, useEffect, useMemo, useState } from "react";
import { History, RefreshCw, SlidersHorizontal, Sparkles, Wand2 } from "lucide-react";
import { RingGauge } from "../components/charts/RingGauge";
import { SegmentedBar } from "../components/charts/SegmentedBar";
import { MacPopUpButton } from "../components/ui/MacPopUpButton";
import { SegmentedControl } from "../components/ui/SegmentedControl";
import type {
  BatchFixItem,
  CageConfig,
  CageMcpStatusOverview,
  CandidateHarvestResult,
  ClaudeIgnoreApplyResult,
  ContextDietReport,
  CrossFileSyncCandidate,
  CrossFileSyncItem,
  GitDiffImpactReport,
  GraphReportExportResult,
  ImpactReport,
  MemoryFact,
  MemoryFactAnalysis,
  MemoryGitHookStatus,
  MemoryMutationResult,
  MemoryQueryAnswer,
  MemoryRewriteDraft,
  PolicyCheckReport,
  ProjectMemoryDetail,
  RepoPolicyReport,
  RepoPolicySpec,
  RepoTrustReport,
  RuleSyncPlan,
  StatusSnapshot,
} from "../types";
import {
  fmtShortClock,
  type CatFilter,
  type DrawerPendingAction,
  type MemorySubTab,
  type StatusFilter,
} from "./memory/shared";
import { MemoryBoardTab } from "./memory/MemoryBoardTab";

const MemoryQaTab = lazy(() =>
  import("./memory/MemoryQaTab").then((m) => ({ default: m.MemoryQaTab }))
);
const MemoryDriftTab = lazy(() =>
  import("./memory/MemoryDriftTab").then((m) => ({ default: m.MemoryDriftTab }))
);
const MemoryGraphTab = lazy(() =>
  import("./memory/MemoryGraphTab").then((m) => ({ default: m.MemoryGraphTab }))
);
const MemorySourcesTab = lazy(() =>
  import("./memory/MemorySourcesTab").then((m) => ({ default: m.MemorySourcesTab }))
);
const MemoryFactInspectorDrawer = lazy(() =>
  import("./memory/MemoryFactInspectorDrawer").then((m) => ({
    default: m.MemoryFactInspectorDrawer,
  }))
);
const MemoryModals = lazy(() =>
  import("./memory/MemoryModals").then((m) => ({ default: m.MemoryModals }))
);

export type { MemorySubTab };

interface Props {
  status: StatusSnapshot;
  selectedProjectPath: string;
  detail: ProjectMemoryDetail | null;
  loading: boolean;
  distilling: boolean;
  onSelectProject: (path: string) => void;
  onReloadProject: () => void;
  onDistillWithLlm: () => void;
  onOpenLlmSettings: () => void;
  onOpenGeneralSettings?: () => void;
  onRemoveLine: (
    sourcePath: string,
    lineNumber: number,
    dryRun: boolean,
    expectedOldLine?: string | null,
    expectedFileSha256?: string | null
  ) => void;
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
  onResolveConflict: (
    winnerFactId: string,
    loserFactId: string,
    customReplacement: string | null,
    dryRun: boolean
  ) => Promise<MemoryMutationResult | null>;
  onBatchFix: (items: BatchFixItem[]) => Promise<boolean>;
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
  onUndoMutation: (undoId: string) => Promise<boolean>;
  onQueryMemory: (query: string, useAi: boolean) => Promise<MemoryQueryAnswer | null>;
  onExportGraphReport: (writeToRepo: boolean) => Promise<GraphReportExportResult | null>;
  cageMcpStatus: CageMcpStatusOverview | null;
  registeringCageMcp: boolean;
  onRegisterCageMcp: (agentId: string) => Promise<void>;
  onTraceImpact: (target: string) => Promise<ImpactReport | null>;
  onAnalyzeDiffImpact?: (baseRef?: string | null, stagedOnly?: boolean) => Promise<GitDiffImpactReport | null>;
  onHarvestCandidates?: (useAi: boolean) => Promise<CandidateHarvestResult | null>;
  onApproveCandidate?: (
    candidateId: string,
    targetRelPath: string,
    contentLine: string,
    alsoSyncAll: boolean
  ) => Promise<boolean>;
  onDismissCandidate?: (candidateId: string) => Promise<boolean>;
  onAuditRepoTrust?: () => Promise<RepoTrustReport | null>;
  onScrubLocalSettings?: () => Promise<boolean>;
  onAnalyzeContextDiet?: (
    projectPath: string,
    agent?: string | null
  ) => Promise<ContextDietReport | null>;
  onApplyClaudeIgnoreDiet?: (
    projectPath: string,
    patterns: string[]
  ) => Promise<ClaudeIgnoreApplyResult | null>;
  onInspectRepoPolicy?: (projectPath: string) => Promise<RepoPolicyReport | null>;
  onInitRepoPolicy?: (
    projectPath: string,
    preset: string,
    force?: boolean,
    autoTrust?: boolean
  ) => Promise<RepoPolicyReport | null>;
  onWriteRepoPolicy?: (
    projectPath: string,
    spec: RepoPolicySpec,
    force?: boolean,
    autoTrust?: boolean
  ) => Promise<RepoPolicyReport | null>;
  onTrustRepoPolicy?: (projectPath: string, force?: boolean) => Promise<RepoPolicyReport | null>;
  onRevokeRepoPolicy?: (projectPath: string) => Promise<RepoPolicyReport | null>;
  onCheckRepoPolicy?: (
    projectPath: string,
    cmd?: string,
    writePath?: string,
    mcpCall?: string
  ) => Promise<PolicyCheckReport | null>;
  onOpenMcpGateway?: () => void;
  onDisableMcpByName?: (serverName: string, sourceId?: string) => void;
  requestedSubTab?: MemorySubTab | null;
  onSubTabConsumed?: () => void;
  onPreviewRuleSync: (canonicalRelPath: string | null) => Promise<RuleSyncPlan | null>;
  onApplyRuleSync: (
    canonicalRelPath: string | null,
    targetIds: string[],
    dryRun: boolean
  ) => Promise<boolean>;
  gitHookStatus: MemoryGitHookStatus | null;
  togglingGitHook: boolean;
  onToggleGitHook: (install: boolean) => Promise<void>;
  onPinFact: (factId: string, pinned: boolean) => void;
  onDismissFact: (factId: string, dismissed: boolean) => void;
  onSaveConfig: (next: CageConfig) => void;
  onOpenPath: (path: string) => void;
  onCopy: (text: string, label: string) => void;
}

export function MemoryView({
  status,
  selectedProjectPath,
  detail,
  loading,
  distilling,
  onSelectProject,
  onReloadProject,
  onDistillWithLlm,
  onOpenLlmSettings,
  onOpenGeneralSettings,
  onRemoveLine,
  onReplaceLine,
  onFindCrossFileSync,
  onResolveConflict,
  onBatchFix,
  onAnalyzeFact,
  onDraftRewrite,
  onPromoteToDoc,
  onUndoMutation,
  onQueryMemory,
  onExportGraphReport,
  cageMcpStatus,
  registeringCageMcp,
  onRegisterCageMcp,
  onTraceImpact,
  onAnalyzeDiffImpact,
  onHarvestCandidates,
  onApproveCandidate,
  onDismissCandidate,
  onAuditRepoTrust,
  onScrubLocalSettings,
  onAnalyzeContextDiet,
  onApplyClaudeIgnoreDiet,
  onInspectRepoPolicy,
  onInitRepoPolicy,
  onWriteRepoPolicy,
  onTrustRepoPolicy,
  onRevokeRepoPolicy,
  onCheckRepoPolicy,
  onOpenMcpGateway,
  onDisableMcpByName,
  requestedSubTab,
  onSubTabConsumed,
  onPreviewRuleSync,
  onApplyRuleSync,
  gitHookStatus,
  togglingGitHook,
  onToggleGitHook,
  onPinFact,
  onDismissFact,
  onSaveConfig,
  onOpenPath,
  onCopy,
}: Props) {
  const [subTab, setSubTab] = useState<MemorySubTab>("qa");
  const [statusFilter, setStatusFilter] = useState<StatusFilter>("all");
  const [catFilter, setCatFilter] = useState<CatFilter>("all");
  const [query, setQuery] = useState("");
  const [selectedFact, setSelectedFact] = useState<MemoryFact | null>(null);
  const [drawerAction, setDrawerAction] = useState<DrawerPendingAction | null>(null);
  const [batchModalOpen, setBatchModalOpen] = useState(false);
  const [undoModalOpen, setUndoModalOpen] = useState(false);

  useEffect(() => {
    if (requestedSubTab) {
      setSubTab(requestedSubTab);
      onSubTabConsumed?.();
    }
  }, [requestedSubTab, onSubTabConsumed]);

  const projects = status.memory_overview.projects;
  const hub = status.config.llm_hub;

  const modelQuickOptions = useMemo(() => {
    const opts: { value: string; label: string }[] = [];
    for (const p of hub?.providers ?? []) {
      if (!p.enabled) continue;
      for (const m of p.models) {
        if (!m.enabled) continue;
        opts.push({ value: `${p.id}::${m.id}`, label: `${p.name} / ${m.id}` });
      }
    }
    return opts;
  }, [hub?.providers]);

  const activeAuditRef = hub?.audit_model ?? hub?.default_model ?? null;
  const activeAuditValue =
    activeAuditRef && activeAuditRef.provider_id && activeAuditRef.model_id
      ? `${activeAuditRef.provider_id}::${activeAuditRef.model_id}`
      : "";
  const hasReadyLlm = modelQuickOptions.length > 0 && Boolean(activeAuditValue);

  const projectOptions = useMemo(
    () =>
      projects.map((p) => {
        const drift = p.hallucinated_count + p.conflict_count;
        const badge = drift > 0 ? `⚠ ${drift}` : `${p.trust_score} 分`;
        return {
          value: p.path,
          label: `${p.name} · ${p.total_sources} 份 · ${badge}`,
        };
      }),
    [projects]
  );

  const activeFact = useMemo(() => {
    if (!selectedFact || !detail) return null;
    return detail.facts.find((f) => f.id === selectedFact.id) ?? null;
  }, [detail, selectedFact]);


  const dismissedFactsCount = useMemo(() => {
    if (!detail) return 0;
    return detail.facts.filter((f) => f.dismissed).length;
  }, [detail]);

  const filteredFacts = useMemo(() => {
    if (!detail) return [];
    const q = query.trim().toLowerCase();
    return detail.facts.filter((f) => {
      if (statusFilter === "dismissed") {
        if (!f.dismissed) return false;
      } else {
        if (f.dismissed) return false;
      }
      if (statusFilter === "drift" && f.status !== "hallucinated" && f.status !== "conflict") return false;
      if (statusFilter === "stale" && f.status !== "stale") return false;
      if (statusFilter === "pinned" && !f.pinned) return false;
      if (statusFilter === "llm" && f.origin !== "llm") return false;
      if (catFilter !== "all" && f.category !== catFilter) return false;
      if (!q) return true;
      return (
        f.title.toLowerCase().includes(q) ||
        f.detail.toLowerCase().includes(q) ||
        f.source_label.toLowerCase().includes(q) ||
        f.evidence.toLowerCase().includes(q)
      );
    });
  }, [detail, statusFilter, catFilter, query]);

  const driftFacts = useMemo(() => {
    if (!detail) return [];
    return detail.facts.filter(
      (f) => !f.dismissed && (f.status === "hallucinated" || f.status === "conflict" || f.status === "stale")
    );
  }, [detail]);

  const autoFixableFacts = useMemo(() => {
    if (!detail) return [];
    return detail.facts.filter(
      (f) =>
        !f.dismissed &&
        Boolean(f.editable) &&
        Boolean(f.line_number) &&
        f.suggested_fix?.confidence === "high"
    );
  }, [detail]);

  const undoHistory = detail?.undo_history ?? [];
  const activeUndoCount = undoHistory.filter((u) => !u.undone).length;

  const handleQuickSelectModel = (val: string) => {
    const idx = val.indexOf("::");
    if (idx <= 0 || !hub) return;
    const picked = { provider_id: val.slice(0, idx), model_id: val.slice(idx + 2) };
    onSaveConfig({
      ...status.config,
      llm_hub: {
        ...hub,
        default_model: hub.default_model ?? picked,
        audit_model: picked,
      },
    });
  };

  const handleSelectFactById = (factId: string) => {
    if (!detail) return;
    const found = detail.facts.find((f) => f.id === factId);
    if (found) setSelectedFact(found);
  };

  const handleConsumeDrawerAction = useCallback(() => setDrawerAction(null), []);

  const handleTriggerFactAction = (fact: MemoryFact, kind: "analyze" | "edit") => {
    setSelectedFact(fact);
    setDrawerAction((prev) => ({ factId: fact.id, kind, seq: (prev?.seq ?? 0) + 1 }));
  };

  const score = detail?.summary.trust_score ?? 100;
  const scoreColor =
    score >= 85 ? "var(--emerald)" : score >= 65 ? "var(--amber)" : "var(--coral)";
  const driftTotal =
    (detail?.summary.hallucinated_count ?? 0) + (detail?.summary.conflict_count ?? 0);

  return (
    <div className="split-pane">
      <div className="split-main">
        {/* Top Project Bar */}
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 10,
            flexWrap: "wrap",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            {projectOptions.length > 0 ? (
              <MacPopUpButton
                value={selectedProjectPath}
                options={projectOptions}
                onChange={(val) => {
                  setSelectedFact(null);
                  onSelectProject(val);
                }}
              />
            ) : (
              <span className="muted">暂未发现含记忆文档的项目</span>
            )}
            <button
              className="btn sm"
              disabled={loading}
              onClick={onReloadProject}
              title="重新扫描仓库代码并验真记忆"
            >
              <RefreshCw size={12} className={loading ? "spin" : ""} /> 验真
            </button>
            {fmtShortClock(detail?.scanned_at) && (
              <span className="muted mono" style={{ fontSize: 11 }}>
                上次验真 {fmtShortClock(detail?.scanned_at)}
              </span>
            )}
          </div>

          <div style={{ display: "flex", alignItems: "center", gap: 7, flexWrap: "wrap" }}>
            {modelQuickOptions.length > 0 && (
              <MacPopUpButton
                value={activeAuditValue}
                options={modelQuickOptions}
                onChange={handleQuickSelectModel}
              />
            )}
            <button className="btn sm" onClick={onOpenLlmSettings}>
              <SlidersHorizontal size={12} /> 模型服务
            </button>
            <button
              className="btn primary sm"
              disabled={distilling || !detail}
              onClick={() => {
                if (!hasReadyLlm) {
                  onOpenLlmSettings();
                  return;
                }
                onDistillWithLlm();
              }}
            >
              <Sparkles size={12} className={distilling ? "spin" : ""} />
              {distilling ? "提炼中..." : "AI 深度提炼"}
            </button>
          </div>
        </div>

        {loading && !detail ? (
          <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <div className="bento-hero">
              <div className="skeleton" style={{ height: 148 }} />
              <div className="skeleton" style={{ height: 148 }} />
            </div>
            <div className="skeleton" style={{ height: 260 }} />
          </div>
        ) : !detail ? (
          <div className="card" style={{ textAlign: "center", padding: 36 }}>
            <div style={{ fontWeight: 600, marginBottom: 6 }}>暂无项目记忆</div>
            <div className="muted" style={{ fontSize: 12, marginBottom: 12 }}>
              可在「设置与授权」中添加额外的工作区根目录
            </div>
            <button
              type="button"
              className="btn primary sm"
              onClick={onOpenGeneralSettings ?? onOpenLlmSettings}
            >
              前往设置添加目录
            </button>
          </div>
        ) : (
          <>
            {/* Hero Bento: Trust Score + Source Matrix */}
            <section
              className="bento-hero"
              style={activeFact ? { gridTemplateColumns: "1fr" } : undefined}
            >
              {/* Hero A: Memory Trust & Anti-Hallucination Radar */}
              <div
                className={`card card-hero ${
                  score >= 85 ? "glow-emerald" : score >= 65 ? "glow-amber" : "glow-coral"
                }`}
              >
                <div style={{ display: "flex", alignItems: "center", gap: 18 }}>
                  <RingGauge
                    ratio={score / 100}
                    size={98}
                    strokeWidth={8}
                    color={scoreColor}
                    centerPrimary={`${score} 分`}
                    centerSecondary="记忆可信度"
                  />
                  <div style={{ flex: 1, minWidth: 0, display: "flex", flexDirection: "column", gap: 8 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                      <strong style={{ fontSize: 15 }}>{detail.summary.name}</strong>
                      {detail.truth_anchor.git_branch && (
                        <span className="tag muted mono">{detail.truth_anchor.git_branch}</span>
                      )}
                      {detail.summary.llm_distilled_at && (
                        <span className="tag indigo">
                          <Sparkles size={10} /> 已 AI 提炼
                        </span>
                      )}
                    </div>

                    <SegmentedBar
                      height={9}
                      segments={[
                        {
                          id: "v",
                          label: `已验证 ${detail.summary.verified_count}`,
                          value: detail.summary.verified_count,
                          color: "var(--emerald)",
                        },
                        {
                          id: "s",
                          label: `疑似过期 ${detail.summary.stale_count}`,
                          value: detail.summary.stale_count,
                          color: "var(--amber)",
                        },
                        {
                          id: "h",
                          label: `疑似幻觉 ${detail.summary.hallucinated_count}`,
                          value: detail.summary.hallucinated_count,
                          color: "var(--coral)",
                        },
                        {
                          id: "c",
                          label: `文档冲突 ${detail.summary.conflict_count}`,
                          value: detail.summary.conflict_count,
                          color: "var(--indigo)",
                        },
                      ]}
                    />

                    <div style={{ display: "flex", gap: 12, flexWrap: "wrap", fontSize: 11.5 }}>
                      <span className="secondary">
                        已验证 <strong className="mono">{detail.summary.verified_count}</strong>
                      </span>
                      <span style={{ color: driftTotal > 0 ? "var(--coral)" : "var(--ink-secondary)" }}>
                        幻觉/冲突 <strong className="mono">{driftTotal}</strong>
                      </span>
                      <span className="secondary">
                        疑似过期 <strong className="mono">{detail.summary.stale_count}</strong>
                      </span>
                      <span className="secondary">
                        已锁定 <strong className="mono">{detail.summary.pinned_count}</strong>
                      </span>
                    </div>
                  </div>
                </div>
              </div>

              {/* Hero B: All Memory Sources + Code Truth Anchor */}
              <div
                className="card card-hero"
                style={{ display: "flex", flexDirection: "column", justifyContent: "space-between", gap: 10 }}
              >
                <div>
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 8 }}>
                    <span style={{ fontWeight: 600, fontSize: 13 }}>多源记忆覆盖</span>
                    <span className="muted mono" style={{ fontSize: 11.5 }}>
                      共 {detail.summary.total_sources} 份
                    </span>
                  </div>
                  <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                    {detail.summary.source_buckets.map((b) => (
                      <span key={b.kind} className="tag accent">
                        {b.label} <strong className="mono">{b.count}</strong>
                      </span>
                    ))}
                    {detail.summary.source_buckets.length === 0 && (
                      <span className="muted" style={{ fontSize: 12 }}>未检测到文档源</span>
                    )}
                  </div>
                </div>

                <div
                  style={{
                    borderTop: "1px solid var(--hairline)",
                    paddingTop: 9,
                    display: "flex",
                    flexDirection: "column",
                    gap: 4,
                    fontSize: 11.5,
                  }}
                >
                  <div className="secondary truncate">
                    {detail.truth_anchor.tech_stack.length > 0
                      ? detail.truth_anchor.tech_stack.join(" · ")
                      : "通用项目"}
                    {detail.truth_anchor.package_manager && ` · ${detail.truth_anchor.package_manager}`}
                  </div>
                  <div className="muted mono truncate">
                    {detail.truth_anchor.real_files_count > 0
                      ? `${detail.truth_anchor.real_files_count} 个文件 · ${detail.truth_anchor.declared_deps_count} 项依赖`
                      : detail.summary.path}
                  </div>
                </div>
              </div>
            </section>

            {/* Optional LLM Executive Summary Banner */}
            {detail.llm_summary && (
              <div
                className="card"
                style={{
                  padding: "12px 15px",
                  borderColor: "var(--indigo-border)",
                  background: "var(--indigo-soft)",
                  display: "flex",
                  alignItems: "flex-start",
                  gap: 10,
                }}
              >
                <Sparkles size={15} style={{ color: "var(--indigo)", marginTop: 2, flexShrink: 0 }} />
                <div style={{ fontSize: 12.5, lineHeight: 1.55 }}>
                  <strong style={{ color: "var(--indigo)" }}>AI 摘要：</strong>
                  {detail.llm_summary}
                </div>
              </div>
            )}

            {/* Sub-View Switcher + Quick Correction Toolbar */}
            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 10,
                flexWrap: "wrap",
              }}
            >
              <div style={{ maxWidth: "100%", overflowX: "auto" }}>
                <SegmentedControl<MemorySubTab>
                  value={subTab}
                  onChange={setSubTab}
                  options={[
                    { value: "qa", label: "记忆问答" },
                    { value: "board", label: `关键记忆 · ${detail.summary.total_facts}` },
                    { value: "drift", label: `漂移与冲突 · ${driftFacts.length + detail.conflicts.length}` },
                    { value: "graph", label: "记忆图谱" },
                    { value: "sources", label: `记忆源 · ${detail.sources.length}` },
                  ]}
                />
              </div>

              <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                {autoFixableFacts.length > 0 && (
                  <button
                    className="btn primary sm"
                    onClick={() => setBatchModalOpen(true)}
                  >
                    <Wand2 size={12} /> 批量修复 · {autoFixableFacts.length}
                  </button>
                )}
                {undoHistory.length > 0 && (
                  <button
                    className="btn sm"
                    onClick={() => setUndoModalOpen(true)}
                  >
                    <History size={12} /> 撤销记录{activeUndoCount > 0 ? ` · ${activeUndoCount}` : ""}
                  </button>
                )}
                {subTab === "board" && (
                  <input
                    className="mac-input"
                    style={{ width: 185 }}
                    placeholder="搜索记忆或来源..."
                    value={query}
                    onChange={(e) => setQuery(e.target.value)}
                  />
                )}
              </div>
            </div>


            {subTab === "qa" && (
              <Suspense fallback={<div className="skeleton" style={{ height: 240 }} />}>
                <MemoryQaTab
                  selectedProjectPath={selectedProjectPath}
                  detail={detail}
                  hasReadyLlm={hasReadyLlm}
                  onOpenLlmSettings={onOpenLlmSettings}
                  onQueryMemory={onQueryMemory}
                  onOpenPath={onOpenPath}
                  onCopy={onCopy}
                />
              </Suspense>
            )}

            {subTab === "board" && (
              <MemoryBoardTab
                detail={detail}
                filteredFacts={filteredFacts}
                driftTotal={driftTotal}
                statusFilter={statusFilter}
                catFilter={catFilter}
                dismissedFactsCount={dismissedFactsCount}
                activeFactId={activeFact?.id ?? null}
                onChangeStatusFilter={setStatusFilter}
                onChangeCatFilter={setCatFilter}
                onSelectFact={setSelectedFact}
                onPinFact={onPinFact}
                onTriggerFactAction={handleTriggerFactAction}
              />
            )}

            {subTab === "drift" && (
              <Suspense fallback={<div className="skeleton" style={{ height: 240 }} />}>
                <MemoryDriftTab
                  selectedProjectPath={selectedProjectPath}
                  detail={detail}
                  driftFacts={driftFacts}
                  activeFactId={activeFact?.id ?? null}
                  onSelectFact={setSelectedFact}
                  onResolveConflict={onResolveConflict}
                  onDismissFact={onDismissFact}
                  onCopy={onCopy}
                />
              </Suspense>
            )}

            {subTab === "graph" && (
              <Suspense fallback={<div className="skeleton" style={{ height: 320 }} />}>
                <MemoryGraphTab
                  selectedProjectPath={selectedProjectPath}
                  detail={detail}
                  activeFactId={activeFact?.id ?? null}
                  cageMcpStatus={cageMcpStatus}
                  registeringCageMcp={registeringCageMcp}
                  gitHookStatus={gitHookStatus}
                  togglingGitHook={togglingGitHook}
                  onSelectFactById={handleSelectFactById}
                  onOpenPath={onOpenPath}
                  onJumpConflicts={() => setSubTab("drift")}
                  onExportGraphReport={onExportGraphReport}
                  onRegisterCageMcp={onRegisterCageMcp}
                  onToggleGitHook={onToggleGitHook}
                  onTraceImpact={onTraceImpact}
                  onAnalyzeDiffImpact={onAnalyzeDiffImpact}
                  onCopy={onCopy}
                />
              </Suspense>
            )}

            {subTab === "sources" && (
              <Suspense fallback={<div className="skeleton" style={{ height: 240 }} />}>
                <MemorySourcesTab
                  selectedProjectPath={selectedProjectPath}
                  detail={detail}
                  hasReadyLlm={hasReadyLlm}
                  onHarvestCandidates={onHarvestCandidates}
                  onApproveCandidate={onApproveCandidate}
                  onDismissCandidate={onDismissCandidate}
                  onAuditRepoTrust={onAuditRepoTrust}
                  onScrubLocalSettings={onScrubLocalSettings}
                  onAnalyzeContextDiet={onAnalyzeContextDiet}
                  onApplyClaudeIgnoreDiet={onApplyClaudeIgnoreDiet}
                  onInspectRepoPolicy={onInspectRepoPolicy}
                  onInitRepoPolicy={onInitRepoPolicy}
                  onWriteRepoPolicy={onWriteRepoPolicy}
                  onTrustRepoPolicy={onTrustRepoPolicy}
                  onRevokeRepoPolicy={onRevokeRepoPolicy}
                  onCheckRepoPolicy={onCheckRepoPolicy}
                  onOpenMcpGateway={onOpenMcpGateway}
                  onDisableMcpByName={onDisableMcpByName}
                  onPreviewRuleSync={onPreviewRuleSync}
                  onApplyRuleSync={onApplyRuleSync}
                  onOpenPath={onOpenPath}
                />
              </Suspense>
            )}
          </>
        )}
      </div>

      {activeFact && (
        <Suspense fallback={null}>
          <MemoryFactInspectorDrawer
            detail={detail}
            activeFact={activeFact}
            hasReadyLlm={hasReadyLlm}
            pendingAction={drawerAction}
            onConsumePendingAction={handleConsumeDrawerAction}
            onClose={() => setSelectedFact(null)}
            onOpenLlmSettings={onOpenLlmSettings}
            onRemoveLine={onRemoveLine}
            onReplaceLine={onReplaceLine}
            onFindCrossFileSync={onFindCrossFileSync}
            onAnalyzeFact={onAnalyzeFact}
            onDraftRewrite={onDraftRewrite}
            onPromoteToDoc={onPromoteToDoc}
            onPinFact={onPinFact}
            onDismissFact={onDismissFact}
            onOpenPath={onOpenPath}
            onCopy={onCopy}
          />
        </Suspense>
      )}

      {(batchModalOpen || undoModalOpen) && (
        <Suspense fallback={null}>
          <MemoryModals
            batchModalOpen={batchModalOpen}
            undoModalOpen={undoModalOpen}
            autoFixableFacts={autoFixableFacts}
            undoHistory={undoHistory}
            onCloseBatch={() => setBatchModalOpen(false)}
            onCloseUndo={() => setUndoModalOpen(false)}
            onBatchFix={onBatchFix}
            onUndoMutation={onUndoMutation}
          />
        </Suspense>
      )}
    </div>
  );
}
