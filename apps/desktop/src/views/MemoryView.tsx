import { lazy, Suspense, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  Check,
  ChevronRight,
  Copy,
  Cpu,
  EyeOff,
  FileCode2,
  FilePlus2,
  FolderOpen,
  GitBranch,
  GitCommitHorizontal,
  History,
  Pencil,
  Pin,
  Radar,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  SlidersHorizontal,
  Sparkles,
  Trash2,
  Wand2,
  X,
} from "lucide-react";
import { RingGauge } from "../components/charts/RingGauge";
import { SegmentedBar } from "../components/charts/SegmentedBar";
import { InspectorDrawer } from "../components/ui/InspectorDrawer";
import { ESCAPE_PRIORITY, useEscapeLayer } from "../components/ui/escapeStack";
import { MacPopUpButton } from "../components/ui/MacPopUpButton";
import { SegmentedControl } from "../components/ui/SegmentedControl";

const MemoryGraphCanvas = lazy(() =>
  import("../components/charts/MemoryGraphCanvas").then((m) => ({
    default: m.MemoryGraphCanvas,
  }))
);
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
  MemoryLineDiff,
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
import { fmtBytes, fmtTokens } from "../utils";

function repoTrustCategoryLabel(cat: string): string {
  switch (cat.toLowerCase()) {
    case "hook":
    case "hooks":
      return "钩子";
    case "secret":
    case "secrets":
      return "密钥";
    case "mcp":
      return "MCP";
    case "rules":
    case "rule":
    case "prompt":
      return "规则";
    case "git":
      return "Git";
    default:
      return cat;
  }
}

export type MemorySubTab = "qa" | "board" | "drift" | "graph" | "sources";
type SubTab = MemorySubTab;
type StatusFilter = "all" | "drift" | "stale" | "pinned" | "llm" | "dismissed";
type CatFilter = "all" | "constraint" | "architecture" | "decision" | "gotcha" | "command";

interface ConflictPreviewState {
  conflictId: string;
  winnerFactId: string;
  loserFactId: string;
  winnerLabel: string;
  loserLabel: string;
  diff: MemoryLineDiff;
  customLine: string;
}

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

const CAT_META: Record<string, { label: string; tone: "coral" | "accent" | "indigo" | "amber" | "muted" }> = {
  constraint: { label: "硬性红线", tone: "coral" },
  architecture: { label: "核心架构", tone: "accent" },
  decision: { label: "关键决策", tone: "indigo" },
  gotcha: { label: "踩坑约定", tone: "amber" },
  command: { label: "构建命令", tone: "muted" },
};

const STATUS_META: Record<string, { label: string; tone: "emerald" | "amber" | "coral" | "muted" }> = {
  verified: { label: "已验证", tone: "emerald" },
  stale: { label: "疑似过期", tone: "amber" },
  hallucinated: { label: "疑似幻觉", tone: "coral" },
  conflict: { label: "文档冲突", tone: "coral" },
  unverified: { label: "待核验", tone: "muted" },
};

const UNDO_KIND_LABEL: Record<string, { label: string; tone: "accent" | "coral" | "indigo" | "emerald" | "muted" }> = {
  replace: { label: "改写", tone: "accent" },
  delete: { label: "删除", tone: "coral" },
  conflict: { label: "冲突裁决", tone: "indigo" },
  batch: { label: "批量修复", tone: "emerald" },
  promote: { label: "写入文档", tone: "accent" },
  sync_rules: { label: "规则同步", tone: "indigo" },
};

const VERDICT_META: Record<string, { label: string; tone: "emerald" | "amber" | "coral" | "muted" }> = {
  accurate: { label: "准确有效", tone: "emerald" },
  outdated: { label: "疑似过期", tone: "amber" },
  incorrect: { label: "存在错误", tone: "coral" },
  ambiguous: { label: "表述模糊", tone: "muted" },
};

function looksEnglish(text: string): boolean {
  const cjk = (text.match(/[\u4e00-\u9fff]/g) ?? []).length;
  const latin = (text.match(/[A-Za-z]/g) ?? []).length;
  return latin >= 12 && cjk === 0;
}

function renderRichAnswerText(text: string) {
  // Lightweight safe renderer for **bold** and `inline code` in grounded AI answers
  const tokens = text.split(/(\*\*[^*\n]+\*\*|`[^`\n]+`)/g);
  return tokens.map((tok, i) => {
    if (tok.startsWith("**") && tok.endsWith("**") && tok.length > 4) {
      return <strong key={i}>{tok.slice(2, -2)}</strong>;
    }
    if (tok.startsWith("`") && tok.endsWith("`") && tok.length > 2) {
      return (
        <code key={i} className="mem-inline-code">
          {tok.slice(1, -1)}
        </code>
      );
    }
    return tok;
  });
}

function getFactOriginalLine(fact: MemoryFact): string {
  // Always prefer untruncated `raw_line` from backend to prevent >140-char truncation data loss (FM-9).
  if (fact.raw_line) return fact.raw_line;
  if (fact.suggested_fix?.original_line) return fact.suggested_fix.original_line;
  const matched = fact.context_lines?.find((c) => c.is_match)?.text;
  if (matched) return matched;
  return `- ${fact.detail}`;
}

function fmtShortClock(iso?: string | null): string | null {
  if (!iso) return null;
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return null;
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  return `${hh}:${mm}`;
}

function replaceFirstToken(line: string, oldTok: string, newTok: string): string {
  if (!oldTok || oldTok === newTok) return line;
  const idx = line.indexOf(oldTok);
  if (idx < 0) return line;
  return `${line.slice(0, idx)}${newTok}${line.slice(idx + oldTok.length)}`;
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
  const [subTab, setSubTab] = useState<SubTab>("qa");
  const [statusFilter, setStatusFilter] = useState<StatusFilter>("all");
  const [catFilter, setCatFilter] = useState<CatFilter>("all");
  const [query, setQuery] = useState("");
  const [qaInput, setQaInput] = useState("");
  const [qaLoading, setQaLoading] = useState(false);
  const [qaResult, setQaResult] = useState<MemoryQueryAnswer | null>(null);
  const [selectedFact, setSelectedFact] = useState<MemoryFact | null>(null);

  // Drawer correction states
  const [confirmDeleteLine, setConfirmDeleteLine] = useState(false);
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
  const pendingAutoAnalyzeRef = useRef<string | null>(null);
  const [chosenAltToken, setChosenAltToken] = useState<string | null>(null);
  const [syncCandidates, setSyncCandidates] = useState<CrossFileSyncCandidate[]>([]);
  const [selectedSyncKeys, setSelectedSyncKeys] = useState<Set<string>>(new Set());

  // Read-only promotion states
  const [promoting, setPromoting] = useState(false);
  const [promoteTarget, setPromoteTarget] = useState<"AGENTS.md" | "CLAUDE.md">("AGENTS.md");
  const [promoteText, setPromoteText] = useState("");
  const [promoteDismiss, setPromoteDismiss] = useState(false);
  const [savingPromote, setSavingPromote] = useState(false);

  // Conflict resolution inline preview
  const [conflictPreview, setConflictPreview] = useState<ConflictPreviewState | null>(null);
  const [resolvingConflict, setResolvingConflict] = useState(false);

  // Batch Fix Modal & Undo History Modal
  const [batchModalOpen, setBatchModalOpen] = useState(false);
  const [batchCheckedIds, setBatchCheckedIds] = useState<Set<string>>(new Set());
  const [applyingBatch, setApplyingBatch] = useState(false);
  const [undoModalOpen, setUndoModalOpen] = useState(false);
  const [undoingId, setUndoingId] = useState<string | null>(null);

  // Blast-Radius Impact Tracer, Git Diff Guard, Session Distiller & Canonical Rule Sync states
  const [impactInput, setImpactInput] = useState("");
  const [impactLoading, setImpactLoading] = useState(false);
  const [impactReport, setImpactReport] = useState<ImpactReport | null>(null);
  const [diffImpactLoading, setDiffImpactLoading] = useState(false);
  const [diffMode, setDiffMode] = useState<"working" | "staged" | "head1">("working");
  const [diffImpact, setDiffImpact] = useState<GitDiffImpactReport | null>(null);
  const [harvestLoading, setHarvestLoading] = useState(false);
  const [harvestResult, setHarvestResult] = useState<CandidateHarvestResult | null>(null);
  const [candidateBusyId, setCandidateBusyId] = useState<string | null>(null);
  const [candTargetDoc, setCandTargetDoc] = useState<"AGENTS.md" | "CLAUDE.md">("AGENTS.md");
  const [candSyncAll, setCandSyncAll] = useState(true);
  const [editingCandId, setEditingCandId] = useState<string | null>(null);
  const [editingCandText, setEditingCandText] = useState<string>("");
  const [expandedEvidenceId, setExpandedEvidenceId] = useState<string | null>(null);
  const [repoTrustLoading, setRepoTrustLoading] = useState(false);
  const [repoTrust, setRepoTrust] = useState<RepoTrustReport | null>(null);
  const [scrubbingSecrets, setScrubbingSecrets] = useState(false);
  const [ruleSyncPlan, setRuleSyncPlan] = useState<RuleSyncPlan | null>(null);
  const [ruleSyncCanonical, setRuleSyncCanonical] = useState<string>("AGENTS.md");
  const [ruleSyncTargets, setRuleSyncTargets] = useState<Set<string>>(new Set());
  const [loadingRuleSync, setLoadingRuleSync] = useState(false);
  const [applyingRuleSync, setApplyingRuleSync] = useState(false);

  // Reset per-project impact & rule-sync panels when switching project
  useEffect(() => {
    setImpactInput("");
    setImpactReport(null);
    setDiffImpact(null);
    setHarvestResult(null);
    setRepoTrust(null);
    setEditingCandId(null);
    setExpandedEvidenceId(null);
    setRuleSyncPlan(null);
  }, [selectedProjectPath]);

  // Load canonical rule sync preview whenever Sources tab is active on a local repo
  useEffect(() => {
    if (subTab !== "sources" || !detail || detail.summary.is_global) return;
    let cancelled = false;
    setLoadingRuleSync(true);
    onPreviewRuleSync(null)
      .then((plan) => {
        if (cancelled || !plan) return;
        setRuleSyncPlan(plan);
        setRuleSyncCanonical(plan.canonical_rel_path);
        setRuleSyncTargets(
          new Set(plan.targets.filter((t) => !t.in_sync).map((t) => t.id))
        );
      })
      .finally(() => {
        if (!cancelled) setLoadingRuleSync(false);
      });
    return () => {
      cancelled = true;
    };
  }, [subTab, detail?.summary.path, detail?.summary.is_global, onPreviewRuleSync]);

  const handleRunImpact = async (targetOverride?: string) => {
    const q = (targetOverride ?? impactInput).trim();
    if (!q || impactLoading) return;
    if (targetOverride !== undefined) setImpactInput(q);
    setImpactLoading(true);
    try {
      const res = await onTraceImpact(q);
      if (res) setImpactReport(res);
    } finally {
      setImpactLoading(false);
    }
  };

  const handleRunDiffImpact = async (modeOverride?: "working" | "staged" | "head1") => {
    if (!onAnalyzeDiffImpact || diffImpactLoading) return;
    const mode = modeOverride ?? diffMode;
    setDiffImpactLoading(true);
    try {
      const baseRef = mode === "head1" ? "HEAD~1" : null;
      const stagedOnly = mode === "staged";
      const res = await onAnalyzeDiffImpact(baseRef, stagedOnly);
      if (res) setDiffImpact(res);
    } finally {
      setDiffImpactLoading(false);
    }
  };

  const [confirmScrubLocal, setConfirmScrubLocal] = useState(false);
  const [dietReport, setDietReport] = useState<ContextDietReport | null>(null);
  const [dietLoading, setDietLoading] = useState(false);
  const [dietAgent, setDietAgent] = useState<string>("all");
  const [dietDetailTab, setDietDetailTab] = useState<"instructions" | "mcp" | "files">("instructions");
  const [applyingIgnore, setApplyingIgnore] = useState(false);
  const [policyReport, setPolicyReport] = useState<RepoPolicyReport | null>(null);
  const [policyLoading, setPolicyLoading] = useState(false);
  const [confirmRevokePolicy, setConfirmRevokePolicy] = useState(false);
  const [showCustomPolicyForm, setShowCustomPolicyForm] = useState(false);
  const [policySandboxDraft, setPolicySandboxDraft] = useState<string>("strict");
  const [policyEnvDraft, setPolicyEnvDraft] = useState<string>("scrub");
  const [policyProtectedDraft, setPolicyProtectedDraft] = useState<string>("infra/, migrations/");
  const [policyBlockedCmdDraft, setPolicyBlockedCmdDraft] = useState<string>("terraform destroy, kubectl delete");
  const [policyDailyBudgetDraft, setPolicyDailyBudgetDraft] = useState<string>("");
  const [policyMonthlyBudgetDraft, setPolicyMonthlyBudgetDraft] = useState<string>("");
  const [policyAllowedMcpDraft, setPolicyAllowedMcpDraft] = useState<string>("");
  const [policyMcpRulesDraft, setPolicyMcpRulesDraft] = useState<string>("");
  const [policySimCmd, setPolicySimCmd] = useState<string>("");
  const [policySimWrite, setPolicySimWrite] = useState<string>("");
  const [policySimMcp, setPolicySimMcp] = useState<string>("");
  const [policyCheckResult, setPolicyCheckResult] = useState<PolicyCheckReport | null>(null);
  const [checkingPolicy, setCheckingPolicy] = useState(false);
  const pendingEditFactIdRef = useRef<string | null>(null);

  useEffect(() => {
    if (requestedSubTab) {
      setSubTab(requestedSubTab);
      onSubTabConsumed?.();
    }
  }, [requestedSubTab, onSubTabConsumed]);

  useEffect(() => {
    setDietReport(null);
    setDietAgent("all");
    setPolicyReport(null);
    setPolicyCheckResult(null);
    setConfirmScrubLocal(false);
    setConfirmRevokePolicy(false);
    setShowCustomPolicyForm(false);
  }, [selectedProjectPath]);

  useEffect(() => {
    if (subTab !== "sources" || !detail || detail.summary.is_global) return;
    let cancelled = false;
    if (!dietReport && !dietLoading && onAnalyzeContextDiet) {
      setDietLoading(true);
      onAnalyzeContextDiet(detail.summary.path)
        .then((res) => {
          if (!cancelled && res) setDietReport(res);
        })
        .finally(() => {
          if (!cancelled) setDietLoading(false);
        });
    }
    if (!policyReport && !policyLoading && onInspectRepoPolicy) {
      setPolicyLoading(true);
      onInspectRepoPolicy(detail.summary.path)
        .then((res) => {
          if (!cancelled && res) setPolicyReport(res);
        })
        .finally(() => {
          if (!cancelled) setPolicyLoading(false);
        });
    }
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [subTab, detail?.summary.path]);

  const handleRunRepoTrust = async () => {
    if (!onAuditRepoTrust || repoTrustLoading) return;
    setRepoTrustLoading(true);
    try {
      const res = await onAuditRepoTrust();
      if (res) setRepoTrust(res);
    } finally {
      setRepoTrustLoading(false);
    }
  };

  const handleScrubLocal = async () => {
    if (!onScrubLocalSettings || scrubbingSecrets) return;
    setScrubbingSecrets(true);
    try {
      const ok = await onScrubLocalSettings();
      if (ok && onAuditRepoTrust) {
        const res = await onAuditRepoTrust();
        if (res) setRepoTrust(res);
      }
    } finally {
      setScrubbingSecrets(false);
    }
  };

  const handleRunHarvest = async (useAi: boolean) => {
    if (!onHarvestCandidates || harvestLoading) return;
    setHarvestLoading(true);
    try {
      const res = await onHarvestCandidates(useAi);
      if (res) setHarvestResult(res);
    } finally {
      setHarvestLoading(false);
    }
  };

  const handleApproveCand = async (
    id: string,
    line: string,
    alsoSync: boolean
  ) => {
    if (!onApproveCandidate || candidateBusyId) return;
    setCandidateBusyId(id);
    try {
      const ok = await onApproveCandidate(id, candTargetDoc, line, alsoSync);
      if (ok) {
        setHarvestResult((prev) =>
          prev
            ? { ...prev, candidates: prev.candidates.filter((c) => c.id !== id) }
            : prev
        );
        if (editingCandId === id) setEditingCandId(null);
      }
    } finally {
      setCandidateBusyId(null);
    }
  };

  const handleDismissCand = async (id: string) => {
    if (!onDismissCandidate || candidateBusyId) return;
    setCandidateBusyId(id);
    try {
      const ok = await onDismissCandidate(id);
      if (ok) {
        setHarvestResult((prev) =>
          prev
            ? { ...prev, candidates: prev.candidates.filter((c) => c.id !== id) }
            : prev
        );
      }
    } finally {
      setCandidateBusyId(null);
    }
  };

  const handleChangeCanonicalSource = async (nextCanonical: string) => {
    setRuleSyncCanonical(nextCanonical);
    setLoadingRuleSync(true);
    try {
      const plan = await onPreviewRuleSync(nextCanonical);
      if (plan) {
        setRuleSyncPlan(plan);
        setRuleSyncTargets(
          new Set(plan.targets.filter((t) => !t.in_sync).map((t) => t.id))
        );
      }
    } finally {
      setLoadingRuleSync(false);
    }
  };

  const handleExecuteRuleSync = async () => {
    const ids = Array.from(ruleSyncTargets);
    if (ids.length === 0 || applyingRuleSync) return;
    setApplyingRuleSync(true);
    try {
      const ok = await onApplyRuleSync(ruleSyncCanonical, ids, false);
      if (ok) {
        const refreshed = await onPreviewRuleSync(ruleSyncCanonical);
        if (refreshed) {
          setRuleSyncPlan(refreshed);
          setRuleSyncTargets(
            new Set(refreshed.targets.filter((t) => !t.in_sync).map((t) => t.id))
          );
        }
      }
    } finally {
      setApplyingRuleSync(false);
    }
  };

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

  const activeSuggested = activeFact?.suggested_fix ?? null;
  const activeOriginalLine = activeFact ? getFactOriginalLine(activeFact) : "";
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

  // Reset Q&A result when switching project
  useEffect(() => {
    setQaResult(null);
    setQaInput("");
  }, [selectedProjectPath]);

  const handleRunMemoryQuery = async (customQuery?: string, useAi = true) => {
    const q = (customQuery ?? qaInput).trim();
    if (!q) return;
    if (useAi && !hasReadyLlm) {
      onOpenLlmSettings();
      return;
    }
    if (customQuery !== undefined) setQaInput(customQuery);
    setQaLoading(true);
    try {
      const res = await onQueryMemory(q, useAi);
      if (res) setQaResult(res);
    } finally {
      setQaLoading(false);
    }
  };

  // Reset drawer local states whenever switching selected fact
  useEffect(() => {
    setConfirmDeleteLine(false);
    setEditingLine(false);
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
    if (activeFact && pendingAutoAnalyzeRef.current === activeFact.id) {
      pendingAutoAnalyzeRef.current = null;
      handleAnalyzeFact(activeFact);
    }
    if (activeFact && pendingEditFactIdRef.current === activeFact.id) {
      pendingEditFactIdRef.current = null;
      openInlineEdit(activeFact);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeFact?.id]);

  // Auto-discover sibling Agent docs referencing the same stale token
  useEffect(() => {
    if (!activeFact || !activeSuggested || !effectiveNewToken) {
      setSyncCandidates([]);
      setSelectedSyncKeys(new Set());
      return;
    }
    let cancelled = false;
    onFindCrossFileSync(
      activeFact.source_path,
      activeSuggested.old_token,
      effectiveNewToken
    ).then((cands) => {
      if (cancelled) return;
      setSyncCandidates(cands);
      setSelectedSyncKeys(new Set(cands.map((c) => `${c.path}:${c.line_number}`)));
    });
    return () => {
      cancelled = true;
    };
  }, [
    activeFact?.id,
    activeFact?.source_path,
    activeSuggested?.old_token,
    effectiveNewToken,
    onFindCrossFileSync,
  ]);

  // Close modals on Escape via LIFO escape stack
  useEscapeLayer(batchModalOpen || undoModalOpen, ESCAPE_PRIORITY.MODAL, () => {
    setBatchModalOpen(false);
    setUndoModalOpen(false);
  });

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

  const openInlineEdit = (fact: MemoryFact, prefill?: string) => {
    setConfirmDeleteLine(false);
    setPromoting(false);
    setDraftLine(prefill ?? getFactOriginalLine(fact));
    setEditingLine(true);
  };

  const handleApplyQuickFix = async () => {
    if (!activeFact || !activeFact.line_number || !effectiveSuggestedLine) return;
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
      if (ok) {
        setEditingLine(false);
        setAiDraftMeta(null);
      }
    } finally {
      setSavingLine(false);
    }
  };

  const handleSaveInlineEdit = async () => {
    if (!activeFact || !activeFact.line_number) return;
    const normalized = draftLine.replace(/[\r\n]+/g, " ").trimEnd();
    if (!normalized.trim() || normalized === activeOriginalLine) return;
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
      if (ok) {
        setEditingLine(false);
        setAiDraftMeta(null);
      }
    } finally {
      setSavingLine(false);
    }
  };

  const handleAnalyzeFact = async (fact: MemoryFact) => {
    if (!hasReadyLlm) {
      onOpenLlmSettings();
      return;
    }
    setAnalyzingAi(true);
    setConfirmDeleteLine(false);
    try {
      const res = await onAnalyzeFact(fact.id);
      if (res) {
        setAiAnalysis(res);
      }
    } finally {
      setAnalyzingAi(false);
    }
  };

  const handleGuidedAiRevise = async (fact: MemoryFact, instructionOverride?: string) => {
    if (!hasReadyLlm) {
      onOpenLlmSettings();
      return;
    }
    const instr = (instructionOverride ?? feedbackInput).trim();
    if (!instr) return;
    setDraftingAi(true);
    setConfirmDeleteLine(false);
    try {
      const draft = await onDraftRewrite(
        fact.id,
        instr,
        aiReviewDraft?.suggested_line ?? null,
        aiAnalysis ? `${aiAnalysis.zh_translation}\n${aiAnalysis.analysis}` : null
      );
      if (draft) {
        setAiReviewDraft(draft);
        setReviewRound((r) => r + 1);
        setFeedbackInput("");
        setEditingLine(false);
      }
    } finally {
      setDraftingAi(false);
    }
  };

  const handleAcceptAiReview = async () => {
    if (!activeFact || !aiReviewDraft) return;
    const normalized = aiReviewDraft.suggested_line.replace(/[\r\n]+/g, " ").trimEnd();
    if (!normalized.trim()) return;
    if (canEditActiveLine && activeFact.line_number) {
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
        if (ok) {
          setAiReviewDraft(null);
          setAiAnalysis(null);
          setReviewRound(0);
          setFeedbackInput("");
        }
      } finally {
        setSavingLine(false);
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
    setDraftingAi(true);
    try {
      const draft = await onDraftRewrite(
        fact.id,
        null,
        null,
        aiAnalysis ? `${aiAnalysis.zh_translation}\n${aiAnalysis.analysis}` : null
      );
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
      setDraftingAi(false);
    }
  };

  const handlePreviewConflict = async (
    conflictId: string,
    winnerFactId: string,
    loserFactId: string,
    winnerLabel: string,
    loserLabel: string
  ) => {
    setResolvingConflict(true);
    try {
      const res = await onResolveConflict(winnerFactId, loserFactId, null, true);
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
      setResolvingConflict(false);
    }
  };

  const handleApplyConflict = async () => {
    if (!conflictPreview) return;
    const nextLine = conflictPreview.customLine.replace(/[\r\n]+/g, " ").trimEnd();
    if (!nextLine.trim()) return;
    setResolvingConflict(true);
    try {
      const res = await onResolveConflict(
        conflictPreview.winnerFactId,
        conflictPreview.loserFactId,
        nextLine,
        false
      );
      if (res?.ok) {
        setConflictPreview(null);
      }
    } finally {
      setResolvingConflict(false);
    }
  };

  const handleOpenBatchModal = () => {
    setBatchCheckedIds(new Set(autoFixableFacts.map((f) => f.id)));
    setBatchModalOpen(true);
  };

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
      if (ok) setBatchModalOpen(false);
    } finally {
      setApplyingBatch(false);
    }
  };

  const handleConfirmPromote = async () => {
    if (!activeFact) return;
    const clean = promoteText.replace(/[\r\n]+/g, " ").trim();
    if (!clean) return;
    setSavingPromote(true);
    try {
      const ok = await onPromoteToDoc(
        promoteTarget,
        clean,
        promoteDismiss ? activeFact.id : null
      );
      if (ok) {
        setPromoting(false);
        if (promoteDismiss) setSelectedFact(null);
      }
    } finally {
      setSavingPromote(false);
    }
  };

  const score = detail?.summary.trust_score ?? 100;
  const scoreColor =
    score >= 85 ? "var(--emerald)" : score >= 65 ? "var(--amber)" : "var(--coral)";
  const driftTotal =
    (detail?.summary.hallucinated_count ?? 0) + (detail?.summary.conflict_count ?? 0);
  const canEditActiveLine = Boolean(activeFact?.editable && activeFact?.line_number);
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
                  setConflictPreview(null);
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
                <SegmentedControl<SubTab>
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
                    onClick={handleOpenBatchModal}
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

            {/* SUB-TAB 0: Grounded Project Memory Q&A + Business Topics */}
            {subTab === "qa" && (
              <div className="mem-qa-shell">
                <div className="mem-qa-bar">
                  <input
                    className="mem-qa-input"
                    value={qaInput}
                    onChange={(e) => setQaInput(e.target.value)}
                    onKeyDown={(e) => {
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
            )}

            {/* SUB-TAB 1: Key Memory Board */}
            {subTab === "board" && (
              <>
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
                  <div style={{ display: "flex", gap: 5, flexWrap: "wrap" }}>
                    {(
                      [
                        ["all", "全部"],
                        ["drift", `幻觉与冲突 · ${driftTotal}`],
                        ["stale", `疑似过期 · ${detail.summary.stale_count}`],
                        ["pinned", `人工锁定 · ${detail.summary.pinned_count}`],
                        ["llm", "AI 提炼"],
                        ...(dismissedFactsCount > 0
                          ? ([["dismissed", `已忽略 · ${dismissedFactsCount}`]] as [StatusFilter, string][])
                          : []),
                      ] as [StatusFilter, string][]
                    ).map(([val, label]) => (
                      <button
                        key={val}
                        className={`btn sm ${statusFilter === val ? "primary" : "ghost"}`}
                        onClick={() => setStatusFilter(val)}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                  <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
                    {(
                      [
                        ["all", "全分类"],
                        ["constraint", "红线"],
                        ["architecture", "架构"],
                        ["decision", "决策"],
                        ["gotcha", "踩坑"],
                        ["command", "命令"],
                      ] as [CatFilter, string][]
                    ).map(([val, label]) => (
                      <button
                        key={val}
                        className={`btn sm ${catFilter === val ? "" : "ghost"}`}
                        style={catFilter === val ? { borderColor: "var(--accent-border)", color: "var(--accent)" } : undefined}
                        onClick={() => setCatFilter(val)}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="inset-group">
                  {filteredFacts.length === 0 ? (
                    <div className="list-row muted" style={{ justifyContent: "center", padding: 28 }}>
                      当前筛选条件下没有关键记忆条目
                    </div>
                  ) : (
                    filteredFacts.map((f) => {
                      const cat = CAT_META[f.category] ?? { label: f.category, tone: "muted" };
                      const st = STATUS_META[f.status] ?? { label: f.status, tone: "muted" };
                      const isSel = activeFact?.id === f.id;
                      return (
                        <div
                          key={f.id}
                          className={`list-row clickable ${isSel ? "selected" : ""}`}
                          style={{ alignItems: "flex-start", padding: "10px 14px" }}
                          onClick={() => setSelectedFact(f)}
                        >
                          <div style={{ flex: 1, minWidth: 0, display: "flex", flexDirection: "column", gap: 4 }}>
                            <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                              {f.pinned && (
                                <Pin size={12} style={{ color: "var(--accent)", flexShrink: 0 }} />
                              )}
                              <span className={`tag ${st.tone}`}>{st.label}</span>
                              <span className={`tag ${cat.tone}`}>{cat.label}</span>
                              {f.suggested_fix && (
                                <span className="tag emerald">可修复</span>
                              )}
                              {looksEnglish(`${f.title} ${f.detail}`) && (
                                <span className="tag indigo">EN</span>
                              )}
                              {f.origin === "llm" && <span className="tag indigo">AI 提炼</span>}
                              <strong className="truncate" style={{ fontSize: 13 }}>
                                {f.title}
                              </strong>
                            </div>
                            <div className="secondary" style={{ fontSize: 12 }}>
                              {f.evidence}
                            </div>
                            <div className="muted mono truncate" style={{ fontSize: 11 }}>
                              {f.source_label}
                              {f.line_number ? ` · 第 ${f.line_number} 行` : ""}
                            </div>
                          </div>

                          <div
                            style={{ display: "flex", alignItems: "center", gap: 6, flexShrink: 0, marginTop: 2 }}
                            onClick={(e) => e.stopPropagation()}
                          >
                            <span className="row-actions-hover">
                              <button
                                className="icon-btn"
                                title="AI 解析"
                                onClick={() => {
                                  if (activeFact?.id === f.id) {
                                    handleAnalyzeFact(f);
                                  } else {
                                    pendingAutoAnalyzeRef.current = f.id;
                                    setSelectedFact(f);
                                  }
                                }}
                              >
                                <Sparkles size={13} style={{ color: "var(--indigo)" }} />
                              </button>
                              <button
                                className="icon-btn"
                                title={f.pinned ? "取消锁定" : "锁定为真相"}
                                onClick={() => onPinFact(f.id, !f.pinned)}
                              >
                                <Pin size={13} style={{ color: f.pinned ? "var(--accent)" : undefined }} />
                              </button>
                              {f.editable && f.line_number && (
                                <button
                                  className="icon-btn"
                                  title="编辑该行"
                                  onClick={() => {
                                    if (selectedFact?.id === f.id) {
                                      openInlineEdit(f);
                                    } else {
                                      pendingEditFactIdRef.current = f.id;
                                      setSelectedFact(f);
                                    }
                                  }}
                                >
                                  <Pencil size={13} />
                                </button>
                              )}
                            </span>
                            <ChevronRight size={14} className="row-chevron" />
                          </div>
                        </div>
                      );
                    })
                  )}
                </div>
              </>
            )}

            {/* SUB-TAB 2: Drift & Conflict Triage */}
            {subTab === "drift" && (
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
                              style={activeFact ? { gridTemplateColumns: "1fr" } : undefined}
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
                            className={`list-row clickable ${activeFact?.id === f.id ? "selected" : ""}`}
                            style={{ alignItems: "flex-start", padding: "11px 14px" }}
                            onClick={() => setSelectedFact(f)}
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
            )}

            {/* SUB-TAB 3: Interactive Full-Lineage Memory Knowledge Graph + Graphify Architecture Insights */}
            {subTab === "graph" && (
              <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
                <Suspense fallback={<div className="skeleton" style={{ height: 340 }} />}>
                  <MemoryGraphCanvas
                    detail={detail}
                    selectedFactId={activeFact?.id ?? null}
                    onSelectFact={handleSelectFactById}
                    onOpenPath={onOpenPath}
                    onJumpConflicts={() => setSubTab("drift")}
                  />
                </Suspense>

                {detail.architecture && (
                  <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                    <div
                      className="card"
                      style={{
                        padding: "11px 14px",
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "space-between",
                        gap: 10,
                        flexWrap: "wrap",
                      }}
                    >
                      <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                        <strong style={{ fontSize: 13 }}>代码拓扑</strong>
                        <span className="muted mono" style={{ fontSize: 11.5 }}>
                          {detail.architecture.files_parsed} 源文件 · {detail.architecture.symbols_extracted} 符号 · {detail.architecture.import_edges_count} 依赖
                        </span>
                        <span className="tag emerald mono">
                          确定 {detail.architecture.confidence_summary.extracted}
                        </span>
                        <span className="tag accent mono">
                          推断 {detail.architecture.confidence_summary.inferred}
                        </span>
                        {detail.architecture.confidence_summary.ambiguous > 0 && (
                          <span className="tag coral mono">
                            待确认 {detail.architecture.confidence_summary.ambiguous}
                          </span>
                        )}
                      </div>
                      <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                        {!detail.summary.is_global && gitHookStatus?.is_git_repo && (
                          <button
                            className={`btn sm ${gitHookStatus.installed ? "ghost" : ""}`}
                            style={
                              gitHookStatus.installed
                                ? {
                                    borderColor: "var(--emerald-border)",
                                    color: "var(--emerald)",
                                    background: "var(--emerald-soft)",
                                  }
                                : undefined
                            }
                            disabled={togglingGitHook}
                            title={
                              gitHookStatus.installed
                                ? "已开启提交自动刷新，点击关闭"
                                : "开启后每次提交自动刷新架构图谱"
                            }
                            onClick={() => onToggleGitHook(!gitHookStatus.installed)}
                          >
                            <GitBranch size={12} />
                            <span>
                              {gitHookStatus.installed ? "提交自动刷新已开启" : "开启提交自动刷新"}
                            </span>
                          </button>
                        )}
                        {cageMcpStatus && (
                          <button
                            className="btn sm"
                            disabled={registeringCageMcp}
                            title="将 Cage 代码图谱与项目记忆 MCP 接入本机 Coding Agent"
                            onClick={() => onRegisterCageMcp("all")}
                          >
                            <Cpu size={12} />
                            <span>
                              {cageMcpStatus.targets.some((t) => t.registered)
                                ? `MCP 已接入 · ${cageMcpStatus.targets.filter((t) => t.registered).length}`
                                : "一键接入 MCP"}
                            </span>
                          </button>
                        )}
                        <button
                          className="btn sm"
                          onClick={() => onExportGraphReport(false)}
                        >
                          <Copy size={12} /> 复制报告
                        </button>
                        {!detail.summary.is_global && (
                          <button
                            className="btn primary sm"
                            onClick={() => onExportGraphReport(true)}
                          >
                            <FilePlus2 size={12} /> 写入 GRAPH_REPORT.md
                          </button>
                        )}
                      </div>
                    </div>

                    {/* Interactive Multi-Hop Blast-Radius Impact Tracer */}
                    {!detail.summary.is_global && (
                      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                        <div
                          style={{
                            display: "flex",
                            alignItems: "center",
                            justifyContent: "space-between",
                            gap: 8,
                            flexWrap: "wrap",
                          }}
                        >
                          <div style={{ display: "flex", alignItems: "center", gap: 7 }}>
                            <Radar size={14} style={{ color: "var(--accent)" }} />
                            <strong style={{ fontSize: 13 }}>影响半径分析</strong>
                          </div>
                          {impactReport && (
                            <span
                              className={`tag ${
                                impactReport.risk_level === "critical" || impactReport.risk_level === "high"
                                  ? "coral"
                                  : impactReport.risk_level === "medium"
                                  ? "amber"
                                  : "emerald"
                              }`}
                            >
                              {impactReport.risk_level === "critical"
                                ? "高危"
                                : impactReport.risk_level === "high"
                                ? "高风险"
                                : impactReport.risk_level === "medium"
                                ? "中风险"
                                : "低风险"} · 波及 {impactReport.total_blast_radius} 文件
                            </span>
                          )}
                        </div>

                        <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                          <input
                            className="mac-input mono"
                            style={{ flex: 1, minWidth: 180 }}
                            placeholder="输入相对路径或符号名，例如 memory.rs 或 MemoryOverview"
                            value={impactInput}
                            onChange={(e) => setImpactInput(e.target.value)}
                            onKeyDown={(e) => {
                              if (e.key === "Enter") handleRunImpact();
                            }}
                          />
                          <button
                            className="btn primary sm"
                            disabled={impactLoading || !impactInput.trim()}
                            onClick={() => handleRunImpact()}
                          >
                            <Radar size={12} className={impactLoading ? "spin" : ""} />
                            <span>{impactLoading ? "追踪中..." : "追踪影响"}</span>
                          </button>
                          {onAnalyzeDiffImpact && (
                            <>
                              <SegmentedControl
                                value={diffMode}
                                onChange={(m) => {
                                  setDiffMode(m);
                                  handleRunDiffImpact(m);
                                }}
                                options={[
                                  { value: "working", label: "未提交" },
                                  { value: "staged", label: "暂存区" },
                                  { value: "head1", label: "近一次提交" },
                                ]}
                              />
                              <button
                                className="btn sm"
                                disabled={diffImpactLoading}
                                onClick={() => handleRunDiffImpact()}
                              >
                                <GitCommitHorizontal size={12} className={diffImpactLoading ? "spin" : ""} />
                                <span>
                                  {diffImpactLoading
                                    ? "体检中"
                                    : diffMode === "working"
                                    ? "扫描未提交改动"
                                    : diffMode === "staged"
                                    ? "扫描暂存区"
                                    : "扫描近一次提交"}
                                </span>
                              </button>
                            </>
                          )}
                        </div>

                        {diffImpact && (
                          <div
                            style={{
                              display: "flex",
                              flexDirection: "column",
                              gap: 8,
                              padding: "10px 12px",
                              borderRadius: 10,
                              background: "var(--bg-well)",
                              border: "1px solid var(--border-subtle)",
                            }}
                          >
                            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
                              <strong style={{ fontSize: 12 }}>
                                改动体检 ·{" "}
                                {diffImpact.base_ref === "working-tree"
                                  ? "工作区"
                                  : diffImpact.base_ref === "staged"
                                  ? "暂存区"
                                  : diffImpact.base_ref}{" "}
                                · {diffImpact.changed_files.length} 文件
                              </strong>
                              <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                                <span
                                  className={`tag ${
                                    diffImpact.overall_risk_level === "critical" ||
                                    diffImpact.overall_risk_level === "high"
                                      ? "coral"
                                      : diffImpact.overall_risk_level === "medium"
                                      ? "amber"
                                      : "emerald"
                                  }`}
                                >
                                  {diffImpact.overall_risk_level === "critical"
                                    ? "高危"
                                    : diffImpact.overall_risk_level === "high"
                                    ? "高风险"
                                    : diffImpact.overall_risk_level === "medium"
                                    ? "中风险"
                                    : "低风险"} · 波及 {diffImpact.total_blast_radius} 文件
                                </span>
                                <button
                                  type="button"
                                  className="btn ghost sm"
                                  onClick={() => {
                                    const md = [
                                      `### 改动影响体检 · ${diffImpact.base_ref}`,
                                      `- 风险评级：${diffImpact.overall_risk_level} · 波及 ${diffImpact.total_blast_radius} 文件`,
                                      `- 摘要：${diffImpact.risk_summary}`,
                                      `- 改动文件：${diffImpact.changed_files.map((c) => c.path).join(", ")}`,
                                      diffImpact.direct_dependents.length > 0
                                        ? `- 直接波及：${diffImpact.direct_dependents.map((d) => d.path).join(", ")}`
                                        : "",
                                    ]
                                      .filter(Boolean)
                                      .join("\n");
                                    onCopy(md, "改动体检报告");
                                  }}
                                >
                                  <Copy size={11} /> 复制报告
                                </button>
                              </div>
                            </div>
                            <div className="secondary" style={{ fontSize: 12 }}>
                              {diffImpact.risk_summary}
                            </div>
                            {diffImpact.changed_files.length > 0 && (
                              <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                                {diffImpact.changed_files.slice(0, 12).map((cf) => (
                                  <button
                                    key={cf.path}
                                    type="button"
                                    className={`tag mono ${cf.is_god_node ? "coral" : "muted"}`}
                                    style={{ border: "none", cursor: "pointer" }}
                                    title="点击追踪该文件的 1–3 跳依赖影响"
                                    onClick={() => handleRunImpact(cf.path)}
                                  >
                                    {cf.git_status} · {cf.path}
                                    {cf.is_god_node ? " · 枢纽" : ""}
                                  </button>
                                ))}
                              </div>
                            )}
                            {diffImpact.direct_dependents.length > 0 && (
                              <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                                <div className="muted" style={{ fontSize: 11 }}>
                                  直接波及 · {diffImpact.direct_dependents.length}
                                </div>
                                <div style={{ display: "flex", gap: 5, flexWrap: "wrap" }}>
                                  {diffImpact.direct_dependents.slice(0, 10).map((d) => (
                                    <button
                                      key={d.path}
                                      type="button"
                                      className="tag muted mono"
                                      style={{ border: "none", cursor: "pointer" }}
                                      title={`经由 ${d.via} 引用，点击追踪影响`}
                                      onClick={() => handleRunImpact(d.path)}
                                    >
                                      {d.path}
                                    </button>
                                  ))}
                                </div>
                              </div>
                            )}
                            {diffImpact.related_facts.length > 0 && (
                              <div style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                                <div className="muted" style={{ fontSize: 11 }}>
                                  关联项目规则 · {diffImpact.related_facts.length}
                                </div>
                                {diffImpact.related_facts.slice(0, 4).map((rf) => (
                                  <button
                                    key={rf.id}
                                    type="button"
                                    className="secondary truncate"
                                    style={{
                                      fontSize: 11.5,
                                      background: "transparent",
                                      border: "none",
                                      padding: "2px 0",
                                      textAlign: "left",
                                      cursor: "pointer",
                                      color: "inherit",
                                    }}
                                    title="点击定位到该记忆规则"
                                    onClick={() => handleSelectFactById(rf.id)}
                                  >
                                    <span className="mono muted">{rf.source_label}</span> · {rf.title}
                                  </button>
                                ))}
                              </div>
                            )}
                            {diffImpact.stale_doc_hints.length > 0 && (
                              <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                                {diffImpact.stale_doc_hints.map((h) => (
                                  <button
                                    key={`${h.doc_path}-${h.reason}`}
                                    type="button"
                                    style={{
                                      fontSize: 11.5,
                                      color: "var(--amber)",
                                      background: "transparent",
                                      border: "none",
                                      padding: 0,
                                      textAlign: "left",
                                      cursor: "pointer",
                                    }}
                                    title="点击打开文档所在位置"
                                    onClick={() => onOpenPath(`${detail.summary.path}/${h.doc_path}`)}
                                  >
                                    {h.doc_path} · {h.reason}
                                  </button>
                                ))}
                              </div>
                            )}
                          </div>
                        )}

                        {impactReport && (
                          <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                            <div className="secondary" style={{ fontSize: 12 }}>
                              {impactReport.risk_reason}
                              {impactReport.matched_files.length > 0 && (
                                <span className="muted mono">
                                  {" "}· 命中 {impactReport.matched_files.join(", ")}
                                </span>
                              )}
                            </div>

                            <div
                              className="bento-two"
                              style={activeFact ? { gridTemplateColumns: "1fr" } : undefined}
                            >
                              <div className="inset-group" style={{ boxShadow: "none" }}>
                                <div className="list-row" style={{ fontSize: 11.5, fontWeight: 600 }}>
                                  <span>直接依赖方 · {impactReport.direct_dependents.length}</span>
                                  <span className="muted">直接波及</span>
                                </div>
                                {impactReport.direct_dependents.slice(0, 6).map((n) => (
                                  <div key={n.path} className="list-row">
                                    <div style={{ minWidth: 0, flex: 1 }}>
                                      <div className="mono truncate" style={{ fontSize: 11.5, fontWeight: 500 }}>
                                        {n.path}
                                      </div>
                                      <div className="muted mono" style={{ fontSize: 10.5 }}>
                                        {n.community_label} · 被依赖 {n.in_degree}
                                      </div>
                                    </div>
                                    <button
                                      className="btn ghost sm"
                                      onClick={() => onOpenPath(`${detail.summary.path}/${n.path}`)}
                                    >
                                      <FolderOpen size={11} />
                                    </button>
                                  </div>
                                ))}
                                {impactReport.direct_dependents.length === 0 && (
                                  <div className="list-row muted" style={{ fontSize: 11.5 }}>
                                    无直接上游依赖方
                                  </div>
                                )}
                              </div>

                              <div className="inset-group" style={{ boxShadow: "none" }}>
                                <div className="list-row" style={{ fontSize: 11.5, fontWeight: 600 }}>
                                  <span>间接波及与关联约束</span>
                                  <span className="muted mono">
                                    传递波及 · {impactReport.transitive_dependents.length}
                                  </span>
                                </div>
                                {impactReport.transitive_dependents.slice(0, 4).map((n) => (
                                  <div key={n.path} className="list-row">
                                    <div style={{ minWidth: 0, flex: 1 }}>
                                      <div className="mono truncate" style={{ fontSize: 11.5 }}>
                                        {n.path}
                                      </div>
                                      <div className="muted mono truncate" style={{ fontSize: 10.5 }}>
                                        第 {n.hop} 层 · 经由 {n.via}
                                      </div>
                                    </div>
                                  </div>
                                ))}
                                {impactReport.related_facts.slice(0, 3).map((rf) => (
                                  <div
                                    key={rf.id}
                                    className="list-row clickable"
                                    onClick={() => handleSelectFactById(rf.id)}
                                  >
                                    <div style={{ minWidth: 0, flex: 1 }}>
                                      <div className="truncate" style={{ fontSize: 11.5, fontWeight: 500 }}>
                                        {rf.title}
                                      </div>
                                      <div className="muted mono" style={{ fontSize: 10.5 }}>
                                        {rf.source_label}
                                        {rf.line_number ? ` · L${rf.line_number}` : ""}
                                      </div>
                                    </div>
                                    <span className={`tag ${(STATUS_META[rf.status] ?? { tone: "muted" }).tone}`}>
                                      {(STATUS_META[rf.status] ?? { label: rf.status }).label}
                                    </span>
                                  </div>
                                ))}
                                {impactReport.transitive_dependents.length === 0 &&
                                  impactReport.related_facts.length === 0 && (
                                    <div className="list-row muted" style={{ fontSize: 11.5 }}>
                                      无间接波及文件或关联约束
                                    </div>
                                  )}
                              </div>
                            </div>
                          </div>
                        )}
                      </div>
                    )}

                    <div
                      className="bento-two"
                      style={activeFact ? { gridTemplateColumns: "1fr" } : undefined}
                    >
                      {/* God Nodes */}
                      <div className="card" style={{ minWidth: 0 }}>
                        <div className="section-head">
                          <span className="section-label">
                            核心枢纽 · {detail.architecture.god_nodes.length}
                          </span>
                          {detail.architecture.undocumented_hubs.length > 0 && (
                            <span className="tag amber">
                              无文档覆盖 · {detail.architecture.undocumented_hubs.length}
                            </span>
                          )}
                        </div>
                        <div className="inset-group" style={{ boxShadow: "none" }}>
                          {detail.architecture.god_nodes.slice(0, 8).map((g) => (
                            <div key={g.path} className="list-row">
                              <div style={{ minWidth: 0, flex: 1 }}>
                                <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                                  <span className="mono truncate" style={{ fontWeight: 500, fontSize: 12 }}>
                                    {g.path}
                                  </span>
                                  {g.undocumented && <span className="tag amber">无文档</span>}
                                </div>
                                <div className="muted mono truncate" style={{ fontSize: 11, marginTop: 2 }}>
                                  {g.community_label} · 被依赖 {g.in_degree} · 依赖 {g.out_degree}
                                  {g.doc_mentions > 0 ? ` · 文档提及 ${g.doc_mentions}` : ""}
                                </div>
                              </div>
                              <div style={{ display: "flex", gap: 4, flexShrink: 0 }}>
                                {!detail.summary.is_global && (
                                  <button
                                    className="btn ghost sm"
                                    title="追踪改动影响半径"
                                    onClick={() => handleRunImpact(g.path)}
                                  >
                                    <Radar size={11} />
                                  </button>
                                )}
                                <button
                                  className="btn ghost sm"
                                  onClick={() => onOpenPath(`${detail.summary.path}/${g.path}`)}
                                >
                                  <FolderOpen size={11} />
                                </button>
                              </div>
                            </div>
                          ))}
                          {detail.architecture.god_nodes.length === 0 && (
                            <div className="list-row muted" style={{ justifyContent: "center" }}>
                              暂无高依赖枢纽
                            </div>
                          )}
                        </div>
                      </div>

                      {/* Architecture Communities */}
                      <div className="card" style={{ minWidth: 0 }}>
                        <div className="section-head">
                          <span className="section-label">
                            架构社区 · {detail.architecture.communities.length}
                          </span>
                        </div>
                        <div className="inset-group" style={{ boxShadow: "none" }}>
                          {detail.architecture.communities.slice(0, 8).map((c) => (
                            <div key={c.id} className="list-row" style={{ flexDirection: "column", alignItems: "stretch", gap: 4 }}>
                              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                                <strong className="mono truncate" style={{ fontSize: 12 }}>
                                  {c.label}
                                </strong>
                                <span className="muted mono" style={{ fontSize: 11, flexShrink: 0 }}>
                                  {c.file_count} 文件 · 内聚 {c.cohesion}% · 记忆 {c.doc_fact_count}
                                </span>
                              </div>
                              {c.top_symbols.length > 0 && (
                                <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
                                  {c.top_symbols.slice(0, 5).map((sym) => (
                                    <span key={sym} className="tag muted mono" style={{ fontSize: 10 }}>
                                      {sym}
                                    </span>
                                  ))}
                                </div>
                              )}
                            </div>
                          ))}
                        </div>
                      </div>
                    </div>

                    {detail.architecture.inline_rationales.length > 0 && (
                      <div className="card" style={{ minWidth: 0 }}>
                        <div className="section-head">
                          <span className="section-label">
                            代码设计注释 · {detail.architecture.inline_rationales.length}
                          </span>
                        </div>
                        <div className="inset-group" style={{ boxShadow: "none" }}>
                          {detail.architecture.inline_rationales.slice(0, 8).map((r, i) => (
                            <div key={`${r.path}-${r.line_number}-${i}`} className="list-row">
                              <div style={{ minWidth: 0, flex: 1 }}>
                                <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                                  <span className="tag indigo mono">{r.tag}</span>
                                  <span className="mono muted" style={{ fontSize: 11 }}>
                                    {r.path} · L{r.line_number}
                                  </span>
                                </div>
                                <div style={{ fontSize: 12, marginTop: 3, lineHeight: 1.45 }}>
                                  {r.text}
                                </div>
                              </div>
                              <button
                                className="btn ghost sm"
                                style={{ flexShrink: 0 }}
                                onClick={() => onOpenPath(`${detail.summary.path}/${r.path}`)}
                              >
                                <FolderOpen size={11} />
                              </button>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}

            {/* SUB-TAB 4: Memory Sources, Session Distiller, Cross-Agent Rule Sync & Evolution Timeline */}
            {subTab === "sources" && (
              <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
                {!detail.summary.is_global && onHarvestCandidates && (
                  <div>
                    <div className="group-caption">会话记忆沉淀</div>
                    <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                      <div
                        style={{
                          display: "flex",
                          alignItems: "center",
                          justifyContent: "space-between",
                          gap: 8,
                          flexWrap: "wrap",
                        }}
                      >
                        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                          <Sparkles size={14} style={{ color: "var(--indigo)" }} />
                          <strong style={{ fontSize: 13 }}>近期会话规则提炼</strong>
                          {harvestResult && (
                            <span className="muted mono" style={{ fontSize: 11.5 }}>
                              已扫描 {harvestResult.sessions_scanned} 会话 · 待审 {harvestResult.candidates.length}
                            </span>
                          )}
                        </div>
                        <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                          <SegmentedControl
                            value={candTargetDoc}
                            onChange={setCandTargetDoc}
                            options={[
                              { value: "AGENTS.md", label: "AGENTS.md" },
                              { value: "CLAUDE.md", label: "CLAUDE.md" },
                            ]}
                          />
                          <button
                            className={`btn sm ${candSyncAll ? "" : "ghost"}`}
                            style={candSyncAll ? { borderColor: "var(--accent-border)", color: "var(--accent)" } : undefined}
                            onClick={() => setCandSyncAll((v) => !v)}
                            title="批准写入后自动同步至其他 Agent 规则文件"
                          >
                            {candSyncAll ? "同步全部 Agent" : "仅写入主文档"}
                          </button>
                          <button
                            className="btn sm"
                            disabled={harvestLoading}
                            onClick={() => handleRunHarvest(false)}
                          >
                            <Search size={12} />
                            <span>{harvestLoading ? "扫描中..." : "快速扫描"}</span>
                          </button>
                          {hasReadyLlm && (
                            <button
                              className="btn primary sm"
                              disabled={harvestLoading}
                              onClick={() => handleRunHarvest(true)}
                            >
                              <Sparkles size={12} className={harvestLoading ? "spin" : ""} />
                              <span>AI 提炼</span>
                            </button>
                          )}
                        </div>
                      </div>

                      {harvestResult && (
                        <div className="inset-group" style={{ boxShadow: "none" }}>
                          {harvestResult.candidates.length === 0 ? (
                            <div className="list-row muted" style={{ justifyContent: "center", fontSize: 12 }}>
                              近期会话暂无未收录的新规则
                            </div>
                          ) : (
                            harvestResult.candidates.map((cand) => {
                              const cat = CAT_META[cand.category] ?? { label: cand.category, tone: "muted" };
                              const busy = candidateBusyId === cand.id;
                              const isEditing = editingCandId === cand.id;
                              const showEvidence = expandedEvidenceId === cand.id;
                              return (
                                <div
                                  key={cand.id}
                                  className="list-row"
                                  style={{ alignItems: "flex-start", gap: 10, padding: "10px 12px" }}
                                >
                                  <div style={{ minWidth: 0, flex: 1 }}>
                                    <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                                      <span className={`tag ${cat.tone}`}>{cat.label}</span>
                                      <span className="tag muted">{cand.source_agent}</span>
                                      <span className="muted mono" style={{ fontSize: 10.5 }}>
                                        {cand.source_session}
                                      </span>
                                      <strong style={{ fontSize: 12.5 }}>{cand.title}</strong>
                                    </div>
                                    {isEditing ? (
                                      <div style={{ display: "flex", gap: 6, marginTop: 6 }}>
                                        <input
                                          className="mac-input"
                                          style={{ flex: 1, fontSize: 12 }}
                                          value={editingCandText}
                                          onChange={(e) => setEditingCandText(e.target.value)}
                                        />
                                        <button
                                          className="btn primary sm"
                                          disabled={busy || !editingCandText.trim()}
                                          onClick={() => handleApproveCand(cand.id, editingCandText.trim(), candSyncAll)}
                                        >
                                          {candSyncAll ? "保存并同步" : "保存写入"}
                                        </button>
                                        <button
                                          className="btn ghost sm"
                                          onClick={() => setEditingCandId(null)}
                                        >
                                          取消
                                        </button>
                                      </div>
                                    ) : (
                                      <div className="secondary" style={{ fontSize: 12, marginTop: 4, lineHeight: 1.45 }}>
                                        {cand.suggested_line}
                                      </div>
                                    )}
                                    {showEvidence && cand.evidence_excerpt && (
                                      <div
                                        className="muted mono"
                                        style={{
                                          fontSize: 11,
                                          marginTop: 6,
                                          padding: "6px 8px",
                                          borderRadius: 6,
                                          background: "var(--bg-well)",
                                        }}
                                      >
                                        {cand.evidence_excerpt}
                                      </div>
                                    )}
                                  </div>
                                  <div style={{ display: "flex", gap: 5, flexShrink: 0, flexWrap: "wrap" }}>
                                    <button
                                      className="btn ghost sm"
                                      onClick={() =>
                                        setExpandedEvidenceId(showEvidence ? null : cand.id)
                                      }
                                    >
                                      {showEvidence ? "收起依据" : "依据"}
                                    </button>
                                    {!isEditing && (
                                      <button
                                        className="btn ghost sm"
                                        onClick={() => {
                                          setEditingCandId(cand.id);
                                          setEditingCandText(cand.suggested_line);
                                        }}
                                      >
                                        编辑
                                      </button>
                                    )}
                                    <button
                                      className="btn primary sm"
                                      disabled={busy}
                                      onClick={() =>
                                        handleApproveCand(
                                          cand.id,
                                          isEditing ? editingCandText.trim() : cand.suggested_line,
                                          candSyncAll
                                        )
                                      }
                                    >
                                      <Check size={11} /> {candSyncAll ? "批准并同步" : "批准写入"}
                                    </button>
                                    <button
                                      className="btn ghost sm"
                                      disabled={busy}
                                      onClick={() => handleDismissCand(cand.id)}
                                    >
                                      忽略
                                    </button>
                                  </div>
                                </div>
                              );
                            })
                          )}
                        </div>
                      )}
                    </div>
                  </div>
                )}

                {!detail.summary.is_global && onAuditRepoTrust && (
                  <div>
                    <div className="group-caption">仓库信任前体检</div>
                    <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
                        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                          <ShieldAlert size={14} style={{ color: "var(--amber)" }} />
                          <strong style={{ fontSize: 13 }}>仓库配置与投毒体检</strong>
                          {repoTrust && (
                            <span
                              className={`tag ${
                                repoTrust.trust_level === "danger"
                                  ? "coral"
                                  : repoTrust.trust_level === "caution"
                                  ? "amber"
                                  : "emerald"
                              }`}
                            >
                              {repoTrust.score} 分 · {repoTrust.findings.length} 项风险
                            </span>
                          )}
                        </div>
                        <div style={{ display: "flex", gap: 6 }}>
                          {repoTrust && repoTrust.scrubbable_local_secrets > 0 && onScrubLocalSettings && (
                            confirmScrubLocal ? (
                              <>
                                <button
                                  type="button"
                                  className="btn ghost sm"
                                  onClick={() => setConfirmScrubLocal(false)}
                                >
                                  取消
                                </button>
                                <button
                                  type="button"
                                  className="btn danger sm"
                                  disabled={scrubbingSecrets}
                                  onClick={() => {
                                    setConfirmScrubLocal(false);
                                    handleScrubLocal();
                                  }}
                                >
                                  确认清洗
                                </button>
                              </>
                            ) : (
                              <button
                                type="button"
                                className="btn danger sm"
                                disabled={scrubbingSecrets}
                                onClick={() => setConfirmScrubLocal(true)}
                              >
                                {scrubbingSecrets ? "清洗中" : `一键清洗密钥 · ${repoTrust.scrubbable_local_secrets}`}
                              </button>
                            )
                          )}
                          <button
                            className="btn sm"
                            disabled={repoTrustLoading}
                            onClick={handleRunRepoTrust}
                          >
                            {repoTrustLoading ? "体检中" : "信任前体检"}
                          </button>
                        </div>
                      </div>
                      {repoTrust && (
                        <div className="inset-group" style={{ boxShadow: "none" }}>
                          {repoTrust.findings.length === 0 ? (
                            <div className="list-row muted" style={{ justifyContent: "center", fontSize: 12 }}>
                              已扫描 {repoTrust.checked_files} 份配置文件，未发现恶意 Hook 或规则投毒
                            </div>
                          ) : (
                            repoTrust.findings.map((rf, idx) => (
                              <div key={`${rf.id}-${idx}`} className="list-row" style={{ gap: 10 }}>
                                <div style={{ minWidth: 0, flex: 1 }}>
                                  <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                                    <span
                                      className={`tag ${
                                        rf.severity === "critical" || rf.severity === "high"
                                          ? "coral"
                                          : "amber"
                                      }`}
                                    >
                                      {repoTrustCategoryLabel(rf.category)}
                                    </span>
                                    <strong style={{ fontSize: 12.5 }}>{rf.title}</strong>
                                    <span className="muted mono" style={{ fontSize: 11 }}>{rf.file}</span>
                                  </div>
                                  <div className="secondary" style={{ fontSize: 11.5, marginTop: 3 }}>
                                    {rf.detail}
                                  </div>
                                  {rf.remediation && (
                                    <div className="muted" style={{ fontSize: 11, marginTop: 3, color: "var(--emerald)" }}>
                                      建议：{rf.remediation}
                                    </div>
                                  )}
                                </div>
                                {rf.file && (
                                  <button
                                    type="button"
                                    className="btn ghost sm"
                                    style={{ flexShrink: 0 }}
                                    title="在访达中定位该文件"
                                    onClick={() => onOpenPath(`${detail.summary.path}/${rf.file}`)}
                                  >
                                    <FolderOpen size={11} />
                                  </button>
                                )}
                              </div>
                            ))
                          )}
                        </div>
                      )}
                    </div>
                  </div>
                )}

                {/* Wave 5/6: Workspace Context Diet & Cold-Start Token Tax */}
                {!detail.summary.is_global && onAnalyzeContextDiet && (
                  <div>
                    <div className="group-caption">上下文瘦身 · 冷启动 Token 占用</div>
                    <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
                        <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                          <SlidersHorizontal size={14} style={{ color: "var(--accent)" }} />
                          <strong style={{ fontSize: 13 }}>工作区冷启动税分析</strong>
                          {dietReport && (
                            <span
                              className={`tag ${
                                dietReport.grade === "A" || dietReport.grade === "B"
                                  ? "emerald"
                                  : dietReport.grade === "C"
                                  ? "amber"
                                  : "coral"
                              }`}
                            >
                              {dietReport.grade} 级 · {fmtTokens(dietReport.cold_start_tokens_total)} · {dietReport.context_budget_pct}%
                            </span>
                          )}
                        </div>
                        <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                          {dietReport &&
                            dietReport.suggested_claudeignore_patterns.length > 0 &&
                            onApplyClaudeIgnoreDiet && (
                              <button
                                type="button"
                                className="btn primary sm"
                                disabled={applyingIgnore}
                                onClick={async () => {
                                  setApplyingIgnore(true);
                                  try {
                                    await onApplyClaudeIgnoreDiet(
                                      detail.summary.path,
                                      dietReport.suggested_claudeignore_patterns
                                    );
                                    const refreshed = await onAnalyzeContextDiet(
                                      detail.summary.path,
                                      dietAgent === "all" ? null : dietAgent
                                    );
                                    if (refreshed) setDietReport(refreshed);
                                  } finally {
                                    setApplyingIgnore(false);
                                  }
                                }}
                              >
                                {applyingIgnore
                                  ? "写入中"
                                  : `写入 .claudeignore · ${dietReport.suggested_claudeignore_patterns.length}`}
                              </button>
                            )}
                          <button
                            type="button"
                            className="btn sm"
                            disabled={dietLoading}
                            onClick={async () => {
                              setDietLoading(true);
                              try {
                                const res = await onAnalyzeContextDiet(
                                  detail.summary.path,
                                  dietAgent === "all" ? null : dietAgent
                                );
                                if (res) setDietReport(res);
                              } finally {
                                setDietLoading(false);
                              }
                            }}
                          >
                            <RefreshCw size={12} className={dietLoading ? "spin" : ""} />
                            <span>{dietLoading ? "分析中" : "重新分析"}</span>
                          </button>
                        </div>
                      </div>

                      {/* Per-Agent Filter Bar */}
                      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
                        <SegmentedControl<string>
                          value={dietAgent}
                          onChange={async (next) => {
                            setDietAgent(next);
                            setDietLoading(true);
                            try {
                              const res = await onAnalyzeContextDiet(
                                detail.summary.path,
                                next === "all" ? null : next
                              );
                              if (res) setDietReport(res);
                            } finally {
                              setDietLoading(false);
                            }
                          }}
                          options={[
                            { value: "all", label: "全部" },
                            { value: "claude", label: "Claude" },
                            { value: "codex", label: "Codex" },
                            { value: "cursor", label: "Cursor" },
                            { value: "gemini", label: "Gemini" },
                            { value: "opencode", label: "OpenCode" },
                            { value: "antigravity", label: "Antigravity" },
                          ]}
                        />
                        {dietReport && (
                          <div className="muted mono" style={{ fontSize: 11.5 }}>
                            规范文件 {fmtTokens(dietReport.instruction_tokens)} · MCP 定义 {fmtTokens(dietReport.mcp_schema_tokens)} · 技能 {fmtTokens(dietReport.skills_tokens)}
                          </div>
                        )}
                      </div>

                      {dietReport && (dietReport.by_agent?.length ?? 0) > 0 && dietAgent === "all" && (
                        <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                          {dietReport.by_agent!.map((ag) => (
                            <button
                              key={ag.agent_id}
                              type="button"
                              className="btn ghost sm"
                              style={{ border: "1px solid var(--border-subtle)" }}
                              onClick={async () => {
                                setDietAgent(ag.agent_id);
                                setDietLoading(true);
                                try {
                                  const res = await onAnalyzeContextDiet(
                                    detail.summary.path,
                                    ag.agent_id
                                  );
                                  if (res) setDietReport(res);
                                } finally {
                                  setDietLoading(false);
                                }
                              }}
                            >
                              <span>{ag.agent_name}</span>
                              <span
                                className={`tag ${
                                  ag.grade === "A" || ag.grade === "B"
                                    ? "emerald"
                                    : ag.grade === "C"
                                    ? "amber"
                                    : "coral"
                                } mono`}
                                style={{ fontSize: 10 }}
                              >
                                {ag.grade} · {fmtTokens(ag.total_tokens)}
                              </span>
                            </button>
                          ))}
                        </div>
                      )}

                      {dietReport && (
                        <>
                          {dietReport.recommendations.length > 0 && (
                            <div className="inset-group" style={{ boxShadow: "none" }}>
                              {dietReport.recommendations.map((rec) => {
                                const firstOver = dietReport.instruction_files.find(
                                  (f) => f.over_budget || f.duplicate_of
                                );
                                return (
                                  <div key={rec.id} className="list-row" style={{ gap: 10, flexWrap: "wrap" }}>
                                    <div style={{ minWidth: 0, flex: 1 }}>
                                      <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                                        <span className={`tag ${rec.priority === "high" ? "coral" : rec.priority === "medium" ? "amber" : "muted"}`}>
                                          省 {fmtTokens(rec.estimated_savings_tokens)}
                                        </span>
                                        <strong style={{ fontSize: 12.5 }}>{rec.title}</strong>
                                      </div>
                                      <div className="secondary" style={{ fontSize: 11.5, marginTop: 2 }}>
                                        {rec.detail}
                                      </div>
                                    </div>
                                    <div style={{ display: "flex", gap: 6, flexShrink: 0 }}>
                                      {rec.action_kind === "gateway" && onOpenMcpGateway && (
                                        <button
                                          type="button"
                                          className="btn sm"
                                          onClick={onOpenMcpGateway}
                                        >
                                          接入网关
                                        </button>
                                      )}
                                      {rec.action_kind === "claudeignore" &&
                                        onApplyClaudeIgnoreDiet &&
                                        dietReport.suggested_claudeignore_patterns.length > 0 && (
                                          <button
                                            type="button"
                                            className="btn sm"
                                            disabled={applyingIgnore}
                                            onClick={async () => {
                                              setApplyingIgnore(true);
                                              try {
                                                await onApplyClaudeIgnoreDiet(
                                                  detail.summary.path,
                                                  dietReport.suggested_claudeignore_patterns
                                                );
                                                const refreshed = await onAnalyzeContextDiet(
                                                  detail.summary.path,
                                                  dietAgent === "all" ? null : dietAgent
                                                );
                                                if (refreshed) setDietReport(refreshed);
                                              } finally {
                                                setApplyingIgnore(false);
                                              }
                                            }}
                                          >
                                            写入规则
                                          </button>
                                        )}
                                      {(rec.action_kind === "trim_instructions" ||
                                        rec.action_kind === "dedup_instructions") &&
                                        firstOver && (
                                          <button
                                            type="button"
                                            className="btn sm"
                                            onClick={() => onOpenPath(firstOver.path)}
                                          >
                                            <FolderOpen size={11} /> 打开文件
                                          </button>
                                        )}
                                    </div>
                                  </div>
                                );
                              })}
                            </div>
                          )}

                          {/* 3-List Breakdown: Instructions / Heavy MCP / Large Unignored Files */}
                          <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                            <SegmentedControl<"instructions" | "mcp" | "files">
                              value={dietDetailTab}
                              onChange={setDietDetailTab}
                              options={[
                                {
                                  value: "instructions",
                                  label: `规范文件 · ${dietReport.instruction_files.length}`,
                                },
                                {
                                  value: "mcp",
                                  label: `重型 MCP · ${dietReport.heavy_mcp_servers.length}`,
                                },
                                {
                                  value: "files",
                                  label: `大体积文件 · ${dietReport.large_unignored_files.length}`,
                                },
                              ]}
                            />

                            {dietDetailTab === "instructions" && (
                              <div className="inset-group" style={{ boxShadow: "none" }}>
                                {dietReport.instruction_files.length === 0 ? (
                                  <div className="list-row muted" style={{ justifyContent: "center", fontSize: 12 }}>
                                    当前工作区未发现规范指令文件
                                  </div>
                                ) : (
                                  dietReport.instruction_files.map((f) => (
                                    <div key={f.path} className="list-row" style={{ gap: 8 }}>
                                      <div style={{ minWidth: 0, flex: 1 }}>
                                        <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                                          <strong className="mono truncate" style={{ fontSize: 12 }}>
                                            {f.relative_path}
                                          </strong>
                                          <span className="tag muted">{f.scope === "global" ? "全局" : "仓内"}</span>
                                          {f.over_budget && <span className="tag coral">超预算</span>}
                                          {f.duplicate_of && (
                                            <span className="tag amber">重复 · {f.duplicate_of}</span>
                                          )}
                                        </div>
                                        <div className="muted mono" style={{ fontSize: 11, marginTop: 2 }}>
                                          {f.lines} 行 · {fmtBytes(f.bytes)} · ~{fmtTokens(f.tokens_est)} tok
                                        </div>
                                      </div>
                                      <button
                                        type="button"
                                        className="btn ghost sm"
                                        style={{ flexShrink: 0 }}
                                        onClick={() => onOpenPath(f.path)}
                                      >
                                        <FolderOpen size={11} /> 打开
                                      </button>
                                    </div>
                                  ))
                                )}
                              </div>
                            )}

                            {dietDetailTab === "mcp" && (
                              <div className="inset-group" style={{ boxShadow: "none" }}>
                                {dietReport.heavy_mcp_servers.length === 0 ? (
                                  <div className="list-row muted" style={{ justifyContent: "center", fontSize: 12 }}>
                                    未发现高开销 MCP 服务
                                  </div>
                                ) : (
                                  dietReport.heavy_mcp_servers.map((m) => (
                                    <div key={`${m.source}-${m.name}`} className="list-row" style={{ gap: 8 }}>
                                      <div style={{ minWidth: 0, flex: 1 }}>
                                        <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                                          <strong className="mono" style={{ fontSize: 12 }}>{m.name}</strong>
                                          <span className="tag muted">{m.source}</span>
                                          <span className="tag amber mono">
                                            {m.measured ? "" : "~"}{fmtTokens(m.estimated_tokens)} tok
                                          </span>
                                        </div>
                                      </div>
                                      <div style={{ display: "flex", gap: 5, flexShrink: 0 }}>
                                        {onOpenMcpGateway && (
                                          <button
                                            type="button"
                                            className="btn ghost sm"
                                            onClick={onOpenMcpGateway}
                                          >
                                            网关
                                          </button>
                                        )}
                                        {onDisableMcpByName && (
                                          <button
                                            type="button"
                                            className="btn ghost sm"
                                            style={{ color: "var(--coral)" }}
                                            onClick={async () => {
                                              await onDisableMcpByName(m.name, m.source_id);
                                              if (onAnalyzeContextDiet) {
                                                setDietLoading(true);
                                                try {
                                                  const refreshed = await onAnalyzeContextDiet(
                                                    detail.summary.path,
                                                    dietAgent === "all" ? null : dietAgent
                                                  );
                                                  if (refreshed) setDietReport(refreshed);
                                                } finally {
                                                  setDietLoading(false);
                                                }
                                              }
                                            }}
                                          >
                                            停用
                                          </button>
                                        )}
                                      </div>
                                    </div>
                                  ))
                                )}
                              </div>
                            )}

                            {dietDetailTab === "files" && (
                              <div className="inset-group" style={{ boxShadow: "none" }}>
                                {dietReport.large_unignored_files.length === 0 ? (
                                  <div className="list-row muted" style={{ justifyContent: "center", fontSize: 12 }}>
                                    未发现未忽略的大体积文件
                                  </div>
                                ) : (
                                  dietReport.large_unignored_files.map((lf) => (
                                    <div key={lf.relative_path} className="list-row" style={{ gap: 8 }}>
                                      <div style={{ minWidth: 0, flex: 1 }}>
                                        <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                                          <strong className="mono truncate" style={{ fontSize: 12 }}>
                                            {lf.relative_path}
                                          </strong>
                                          <span className="muted mono" style={{ fontSize: 11 }}>
                                            {fmtBytes(lf.bytes)}
                                          </span>
                                          {lf.already_ignored && (
                                            <span className="tag emerald">已忽略</span>
                                          )}
                                        </div>
                                        <div className="muted mono" style={{ fontSize: 10.5, marginTop: 2 }}>
                                          建议规则 · {lf.suggested_pattern}
                                        </div>
                                      </div>
                                      {!lf.already_ignored && onApplyClaudeIgnoreDiet && (
                                        <button
                                          type="button"
                                          className="btn ghost sm"
                                          disabled={applyingIgnore}
                                          onClick={async () => {
                                            setApplyingIgnore(true);
                                            try {
                                              await onApplyClaudeIgnoreDiet(detail.summary.path, [
                                                lf.suggested_pattern,
                                              ]);
                                              const refreshed = await onAnalyzeContextDiet(
                                                detail.summary.path,
                                                dietAgent === "all" ? null : dietAgent
                                              );
                                              if (refreshed) setDietReport(refreshed);
                                            } finally {
                                              setApplyingIgnore(false);
                                            }
                                          }}
                                        >
                                          加入忽略
                                        </button>
                                      )}
                                    </div>
                                  ))
                                )}
                              </div>
                            )}
                          </div>
                        </>
                      )}
                    </div>
                  </div>
                )}

                {/* Wave 5/6: Trust-Gated Per-Repo Policy (.cage.toml) */}
                {!detail.summary.is_global && onInspectRepoPolicy && (
                  <div>
                    <div className="group-caption">仓级策略 · .cage.toml</div>
                    <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
                        <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                          <ShieldAlert size={14} style={{ color: "var(--indigo)" }} />
                          <strong style={{ fontSize: 13 }}>信任门控仓级策略</strong>
                          {policyReport && (
                            <span
                              className={`tag ${
                                policyReport.trust_state === "trusted"
                                  ? "emerald"
                                  : policyReport.trust_state === "tampered"
                                  ? "coral"
                                  : policyReport.trust_state === "untrusted"
                                  ? "amber"
                                  : "muted"
                              }`}
                            >
                              {policyReport.trust_state === "trusted"
                                ? "已信任"
                                : policyReport.trust_state === "tampered"
                                ? "内容已变更"
                                : policyReport.trust_state === "untrusted"
                                ? "未信任 · 仅收紧生效"
                                : "未配置"}
                            </span>
                          )}
                        </div>
                        <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                          {policyReport?.exists &&
                            policyReport.trust_state !== "trusted" &&
                            onTrustRepoPolicy && (
                              <button
                                type="button"
                                className="btn primary sm"
                                disabled={policyLoading}
                                onClick={async () => {
                                  setPolicyLoading(true);
                                  try {
                                    const res = await onTrustRepoPolicy(
                                      detail.summary.path,
                                      (policyReport.high_risk_relaxations?.length ?? 0) > 0
                                    );
                                    if (res) setPolicyReport(res);
                                  } finally {
                                    setPolicyLoading(false);
                                  }
                                }}
                              >
                                {(policyReport.high_risk_relaxations?.length ?? 0) > 0
                                  ? "确认高危并信任"
                                  : "信任此策略"}
                              </button>
                            )}
                          {policyReport?.trust_state === "trusted" &&
                            onRevokeRepoPolicy &&
                            (confirmRevokePolicy ? (
                              <>
                                <button
                                  type="button"
                                  className="btn danger sm"
                                  disabled={policyLoading}
                                  onClick={async () => {
                                    setPolicyLoading(true);
                                    try {
                                      const res = await onRevokeRepoPolicy(detail.summary.path);
                                      if (res) setPolicyReport(res);
                                      setConfirmRevokePolicy(false);
                                    } finally {
                                      setPolicyLoading(false);
                                    }
                                  }}
                                >
                                  确认撤销
                                </button>
                                <button
                                  type="button"
                                  className="btn ghost sm"
                                  onClick={() => setConfirmRevokePolicy(false)}
                                >
                                  取消
                                </button>
                              </>
                            ) : (
                              <button
                                type="button"
                                className="btn danger sm"
                                disabled={policyLoading}
                                onClick={() => setConfirmRevokePolicy(true)}
                              >
                                撤销信任
                              </button>
                            ))}
                          {policyReport?.exists && onWriteRepoPolicy && (
                            <button
                              type="button"
                              className="btn ghost sm"
                              disabled={policyLoading}
                              onClick={() => {
                                if (!showCustomPolicyForm && policyReport.raw_policy) {
                                  const raw = policyReport.raw_policy;
                                  setPolicySandboxDraft(raw.sandbox_profile ?? "strict");
                                  setPolicyEnvDraft(raw.env_policy ?? "scrub");
                                  setPolicyProtectedDraft(raw.protected_write_paths.join(", "));
                                  setPolicyBlockedCmdDraft(raw.blocked_command_patterns.join(", "));
                                  setPolicyAllowedMcpDraft(raw.allowed_mcp_servers.join(", "));
                                  setPolicyMcpRulesDraft((raw.mcp_tool_rules ?? []).join(", "));
                                  setPolicyDailyBudgetDraft(
                                    raw.daily_budget_usd != null ? String(raw.daily_budget_usd) : ""
                                  );
                                  setPolicyMonthlyBudgetDraft(
                                    raw.monthly_budget_usd != null ? String(raw.monthly_budget_usd) : ""
                                  );
                                }
                                setShowCustomPolicyForm((v) => !v);
                              }}
                            >
                              {showCustomPolicyForm ? "收起编辑" : "编辑策略"}
                            </button>
                          )}
                          <button
                            type="button"
                            className="btn sm"
                            disabled={policyLoading}
                            onClick={async () => {
                              setPolicyLoading(true);
                              try {
                                const res = await onInspectRepoPolicy(detail.summary.path);
                                if (res) setPolicyReport(res);
                              } finally {
                                setPolicyLoading(false);
                              }
                            }}
                          >
                            {policyLoading ? "检测中" : "刷新策略"}
                          </button>
                        </div>
                      </div>

                      {policyReport && !policyReport.exists && (
                        <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                          <div className="muted" style={{ fontSize: 12 }}>
                            仓库根目录未配置 .cage.toml，可选择预设一键创建并信任
                          </div>
                          {onInitRepoPolicy && (
                            <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                              {[
                                { id: "strict", label: "创建严格模板" },
                                { id: "balanced", label: "创建均衡模板" },
                                { id: "review", label: "创建只读模板" },
                              ].map((tpl) => (
                                <button
                                  key={tpl.id}
                                  type="button"
                                  className={`btn sm ${tpl.id === "strict" ? "primary" : ""}`}
                                  disabled={policyLoading}
                                  onClick={async () => {
                                    setPolicyLoading(true);
                                    try {
                                      const res = await onInitRepoPolicy(
                                        detail.summary.path,
                                        tpl.id,
                                        false,
                                        true
                                      );
                                      if (res) setPolicyReport(res);
                                    } finally {
                                      setPolicyLoading(false);
                                    }
                                  }}
                                >
                                  {tpl.label}
                                </button>
                              ))}
                              {onWriteRepoPolicy && (
                                <button
                                  type="button"
                                  className="btn ghost sm"
                                  onClick={() => setShowCustomPolicyForm((v) => !v)}
                                >
                                  {showCustomPolicyForm ? "收起自定义" : "自定义配置"}
                                </button>
                              )}
                            </div>
                          )}
                        </div>
                      )}

                      {showCustomPolicyForm && onWriteRepoPolicy && (
                        <div
                          style={{
                            display: "flex",
                            flexDirection: "column",
                            gap: 8,
                            padding: "10px 12px",
                            borderRadius: 8,
                            background: "var(--bg-well)",
                            border: "1px solid var(--border-subtle)",
                          }}
                        >
                          <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
                            <span className="muted" style={{ fontSize: 11.5 }}>沙箱档位</span>
                            <SegmentedControl<string>
                              value={policySandboxDraft}
                              onChange={setPolicySandboxDraft}
                              options={[
                                { value: "workspace", label: "工作区" },
                                { value: "strict", label: "严格模式" },
                                { value: "offline", label: "断网隔离" },
                                { value: "review", label: "只读审查" },
                              ]}
                            />
                            <span className="muted" style={{ fontSize: 11.5 }}>环境变量</span>
                            <SegmentedControl<string>
                              value={policyEnvDraft}
                              onChange={setPolicyEnvDraft}
                              options={[
                                { value: "scrub", label: "剥离密钥" },
                                { value: "inherit", label: "继承" },
                              ]}
                            />
                          </div>
                          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 6 }}>
                            <input
                              className="mac-input mono"
                              placeholder="保护写入路径，逗号分隔"
                              value={policyProtectedDraft}
                              onChange={(e) => setPolicyProtectedDraft(e.target.value)}
                            />
                            <input
                              className="mac-input mono"
                              placeholder="拦截命令正则，逗号分隔"
                              value={policyBlockedCmdDraft}
                              onChange={(e) => setPolicyBlockedCmdDraft(e.target.value)}
                            />
                            <input
                              className="mac-input mono"
                              placeholder="允许的 MCP 服务，逗号分隔"
                              value={policyAllowedMcpDraft}
                              onChange={(e) => setPolicyAllowedMcpDraft(e.target.value)}
                            />
                            <input
                              className="mac-input mono"
                              placeholder="MCP 工具防火墙规则，如 deny:fs::write_*"
                              value={policyMcpRulesDraft}
                              onChange={(e) => setPolicyMcpRulesDraft(e.target.value)}
                            />
                          </div>
                          <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
                            <input
                              type="number"
                              step="1"
                              className="mac-input mono"
                              style={{ width: 130 }}
                              placeholder="日预算上限 $"
                              value={policyDailyBudgetDraft}
                              onChange={(e) => setPolicyDailyBudgetDraft(e.target.value)}
                            />
                            <input
                              type="number"
                              step="1"
                              className="mac-input mono"
                              style={{ width: 130 }}
                              placeholder="月预算上限 $"
                              value={policyMonthlyBudgetDraft}
                              onChange={(e) => setPolicyMonthlyBudgetDraft(e.target.value)}
                            />
                            <button
                              type="button"
                              className="btn primary sm"
                              disabled={policyLoading}
                              onClick={async () => {
                                setPolicyLoading(true);
                                try {
                                  const parseList = (s: string) =>
                                    s
                                      .split(",")
                                      .map((x) => x.trim())
                                      .filter(Boolean);
                                  const parseOptNum = (s: string) => {
                                    const n = Number(s.trim());
                                    return s.trim() && Number.isFinite(n) && n > 0 ? n : null;
                                  };
                                  const res = await onWriteRepoPolicy(
                                    detail.summary.path,
                                    {
                                      sandbox_profile: policySandboxDraft,
                                      env_policy: policyEnvDraft,
                                      protected_write_paths: parseList(policyProtectedDraft),
                                      allowed_write_paths:
                                        policyReport?.raw_policy?.allowed_write_paths ?? [],
                                      pass_env: policyReport?.raw_policy?.pass_env ?? [],
                                      blocked_command_patterns: parseList(policyBlockedCmdDraft),
                                      allowed_mcp_servers: parseList(policyAllowedMcpDraft),
                                      mcp_tool_rules: parseList(policyMcpRulesDraft),
                                      daily_budget_usd: parseOptNum(policyDailyBudgetDraft),
                                      monthly_budget_usd: parseOptNum(policyMonthlyBudgetDraft),
                                    },
                                    Boolean(policyReport?.exists),
                                    true
                                  );
                                  if (res) {
                                    setPolicyReport(res);
                                    setShowCustomPolicyForm(false);
                                  }
                                } finally {
                                  setPolicyLoading(false);
                                }
                              }}
                            >
                              {policyReport?.exists ? "保存并重新信任" : "写入并信任 .cage.toml"}
                            </button>
                          </div>
                        </div>
                      )}

                      {onCheckRepoPolicy && (
                        <div
                          style={{
                            display: "flex",
                            flexDirection: "column",
                            gap: 8,
                            paddingTop: 8,
                            borderTop: "1px solid var(--hairline)",
                          }}
                        >
                          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
                            <strong style={{ fontSize: 12 }}>策略模拟验证</strong>
                            {policyCheckResult && (
                              <span
                                className={`tag ${
                                  policyCheckResult.overall_decision === "block"
                                    ? "coral"
                                    : policyCheckResult.overall_decision === "approve" ||
                                      policyCheckResult.overall_decision === "warn"
                                    ? "amber"
                                    : "emerald"
                                }`}
                              >
                                {policyCheckResult.overall_decision === "block"
                                  ? "已拦截"
                                  : policyCheckResult.overall_decision === "approve"
                                  ? "需审批"
                                  : policyCheckResult.overall_decision === "warn"
                                  ? "告警"
                                  : "允许"}
                              </span>
                            )}
                          </div>
                          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr auto", gap: 6 }}>
                            <input
                              className="mac-input mono"
                              placeholder="命令，如 rm -rf /"
                              value={policySimCmd}
                              onChange={(e) => setPolicySimCmd(e.target.value)}
                            />
                            <input
                              className="mac-input mono"
                              placeholder="写入路径，如 .env"
                              value={policySimWrite}
                              onChange={(e) => setPolicySimWrite(e.target.value)}
                            />
                            <input
                              className="mac-input mono"
                              placeholder="MCP 调用，如 fs::write_file"
                              value={policySimMcp}
                              onChange={(e) => setPolicySimMcp(e.target.value)}
                            />
                            <button
                              type="button"
                              className="btn sm"
                              disabled={
                                checkingPolicy ||
                                (!policySimCmd.trim() && !policySimWrite.trim() && !policySimMcp.trim())
                              }
                              onClick={async () => {
                                setCheckingPolicy(true);
                                try {
                                  const rep = await onCheckRepoPolicy(
                                    detail.summary.path,
                                    policySimCmd.trim() || undefined,
                                    policySimWrite.trim() || undefined,
                                    policySimMcp.trim() || undefined
                                  );
                                  if (rep) setPolicyCheckResult(rep);
                                } finally {
                                  setCheckingPolicy(false);
                                }
                              }}
                            >
                              {checkingPolicy ? "验证中..." : "模拟验证"}
                            </button>
                          </div>
                          {policyCheckResult && policyCheckResult.checks.length > 0 && (
                            <div className="inset-group" style={{ boxShadow: "none" }}>
                              {policyCheckResult.checks.map((c, idx) => (
                                <div key={`${c.kind}-${idx}`} className="list-row" style={{ gap: 8, padding: "6px 10px" }}>
                                  <span
                                    className={`tag ${
                                      c.decision === "block"
                                        ? "coral"
                                        : c.decision === "approve" || c.decision === "warn"
                                        ? "amber"
                                        : "emerald"
                                    }`}
                                  >
                                    {c.decision === "block"
                                      ? "拦截"
                                      : c.decision === "approve"
                                      ? "审批"
                                      : c.decision === "warn"
                                      ? "告警"
                                      : "放行"}
                                  </span>
                                  <span className="mono" style={{ fontSize: 11.5, fontWeight: 600 }}>
                                    {c.target}
                                  </span>
                                  <span className="secondary" style={{ fontSize: 11.5, flex: 1 }}>
                                    {c.reason}
                                  </span>
                                </div>
                              ))}
                            </div>
                          )}
                        </div>
                      )}

                      {policyReport && policyReport.exists && (
                        <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                          {policyReport.parse_error && (
                            <div className="kv-code" style={{ color: "var(--coral)", borderColor: "var(--coral-border)" }}>
                              {policyReport.parse_error}
                            </div>
                          )}
                          {policyReport.applied_tightenings.length > 0 && (
                            <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                              {policyReport.applied_tightenings.map((item, i) => (
                                <span key={`tight-${i}`} className="tag emerald">{item}</span>
                              ))}
                            </div>
                          )}
                          {policyReport.ignored_relaxations.length > 0 && (
                            <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                              {policyReport.ignored_relaxations.map((item, i) => (
                                <span key={`relax-${i}`} className="tag amber">{item}</span>
                              ))}
                            </div>
                          )}
                          {(policyReport.high_risk_relaxations?.length ?? 0) > 0 && (
                            <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                              {policyReport.high_risk_relaxations!.map((item, i) => (
                                <span key={`highrisk-${i}`} className="tag coral">{item}</span>
                              ))}
                            </div>
                          )}
                          {policyReport.trust_state !== "trusted" &&
                            policyReport.raw_policy &&
                            (policyReport.raw_policy.allowed_write_paths.length > 0 ||
                              policyReport.raw_policy.pass_env.length > 0) && (
                              <div className="kv-code mono" style={{ fontSize: 11 }}>
                                {policyReport.raw_policy.allowed_write_paths.length > 0 && (
                                  <div>
                                    待授权写入路径 · {policyReport.raw_policy.allowed_write_paths.join(", ")}
                                  </div>
                                )}
                                {policyReport.raw_policy.pass_env.length > 0 && (
                                  <div>
                                    待授权环境变量 · {policyReport.raw_policy.pass_env.join(", ")}
                                  </div>
                                )}
                              </div>
                            )}
                        </div>
                      )}
                    </div>
                  </div>
                )}

                {!detail.summary.is_global && (
                  <div>
                    <div className="group-caption">跨 Agent 规则同步</div>
                    <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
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
                          <span style={{ fontSize: 12.5, fontWeight: 500 }}>主规则源</span>
                          {ruleSyncPlan && ruleSyncPlan.available_sources.length > 0 ? (
                            <MacPopUpButton
                              value={ruleSyncCanonical}
                              onChange={handleChangeCanonicalSource}
                              options={ruleSyncPlan.available_sources.map((src) => ({
                                value: src,
                                label: src,
                              }))}
                            />
                          ) : (
                            <span className="tag muted mono">{ruleSyncCanonical}</span>
                          )}
                          {ruleSyncPlan && (
                            <span className="muted mono" style={{ fontSize: 11.5 }}>
                              {ruleSyncPlan.canonical_exists
                                ? `${ruleSyncPlan.canonical_line_count} 行`
                                : "未创建主规则"}
                            </span>
                          )}
                        </div>
                        <button
                          className="btn primary sm"
                          disabled={
                            loadingRuleSync ||
                            applyingRuleSync ||
                            !ruleSyncPlan?.canonical_exists ||
                            ruleSyncTargets.size === 0
                          }
                          onClick={handleExecuteRuleSync}
                        >
                          <RefreshCw size={12} className={applyingRuleSync ? "spin" : ""} />
                          <span>
                            {applyingRuleSync
                              ? "同步中..."
                              : `一键同步 · ${ruleSyncTargets.size}`}
                          </span>
                        </button>
                      </div>

                      {loadingRuleSync && !ruleSyncPlan ? (
                        <div className="muted" style={{ fontSize: 12 }}>
                          正在检测规则同步状态...
                        </div>
                      ) : ruleSyncPlan ? (
                        <div className="inset-group" style={{ boxShadow: "none" }}>
                          {ruleSyncPlan.targets.map((t) => {
                            const checked = ruleSyncTargets.has(t.id);
                            const stTone =
                              t.status === "in_sync"
                                ? "emerald"
                                : t.status === "outdated"
                                ? "amber"
                                : t.status === "merge"
                                ? "accent"
                                : "muted";
                            const stLabel =
                              t.status === "in_sync"
                                ? "已同步"
                                : t.status === "outdated"
                                ? "待更新"
                                : t.status === "merge"
                                ? "保留并追加"
                                : "新建";
                            return (
                              <label
                                key={t.id}
                                className="list-row clickable"
                                style={{ cursor: t.in_sync ? "default" : "pointer" }}
                              >
                                <div style={{ display: "flex", alignItems: "center", gap: 8, minWidth: 0, flex: 1 }}>
                                  <input
                                    type="checkbox"
                                    checked={checked}
                                    disabled={t.in_sync || !ruleSyncPlan.canonical_exists}
                                    onChange={(e) => {
                                      setRuleSyncTargets((prev) => {
                                        const next = new Set(prev);
                                        if (e.target.checked) next.add(t.id);
                                        else next.delete(t.id);
                                        return next;
                                      });
                                    }}
                                  />
                                  <strong className="mono truncate" style={{ fontSize: 12 }}>
                                    {t.rel_path}
                                  </strong>
                                  <span className={`tag ${stTone}`}>{stLabel}</span>
                                </div>
                                <span className="muted mono" style={{ fontSize: 11, flexShrink: 0 }}>
                                  {t.in_sync ? "一致" : `${t.changed_lines} 行变动`}
                                </span>
                              </label>
                            );
                          })}
                        </div>
                      ) : null}
                    </div>
                  </div>
                )}

                <div>
                  <div className="group-caption">记忆来源 · {detail.sources.length}</div>
                  <div className="inset-group">
                    {detail.sources.map((s) => (
                      <div key={s.id} className="list-row">
                        <div style={{ minWidth: 0, flex: 1 }}>
                          <div style={{ display: "flex", alignItems: "center", gap: 7, flexWrap: "wrap" }}>
                            <FileCode2 size={13} style={{ color: "var(--accent)", flexShrink: 0 }} />
                            <strong className="truncate">{s.title}</strong>
                            <span className="tag muted">{s.agent_label}</span>
                            {s.drift_count > 0 && (
                              <span className="tag coral">漂移 · {s.drift_count}</span>
                            )}
                            {s.stale && <span className="tag amber">长期未更新</span>}
                          </div>
                          <div className="muted mono truncate" style={{ fontSize: 11, marginTop: 2 }}>
                            {s.fact_count} 条记忆 · {s.line_count} 行 · {fmtBytes(s.size_bytes)}
                          </div>
                        </div>
                        <button
                          className="btn ghost sm"
                          style={{ flexShrink: 0 }}
                          onClick={() => onOpenPath(s.path)}
                        >
                          <FolderOpen size={12} /> 打开
                        </button>
                      </div>
                    ))}
                  </div>
                </div>

                <div>
                  <div className="group-caption">演变时间线</div>
                  <div className="inset-group">
                    {detail.timeline.length === 0 ? (
                      <div className="list-row muted" style={{ justifyContent: "center", padding: 20 }}>
                        暂无近期记忆变更记录
                      </div>
                    ) : (
                      detail.timeline.map((ev, idx) => (
                        <div key={`${ev.timestamp}-${idx}`} className="list-row">
                          <div style={{ display: "flex", alignItems: "center", gap: 9, minWidth: 0, flex: 1 }}>
                            <GitCommitHorizontal size={14} className="muted" style={{ flexShrink: 0 }} />
                            <div style={{ minWidth: 0 }}>
                              <div className="truncate" style={{ fontWeight: 500 }}>{ev.title}</div>
                              <div className="muted mono" style={{ fontSize: 11 }}>
                                {ev.actor}
                                {ev.commit_hash ? ` · ${ev.commit_hash}` : ""} · {ev.timestamp.slice(0, 16).replace("T", " ")}
                              </div>
                            </div>
                          </div>
                          <span className="tag muted" style={{ flexShrink: 0 }}>
                            {ev.kind === "git_doc_edit"
                              ? "Git 变更"
                              : ev.kind === "codex_memory"
                              ? "Codex 记忆"
                              : ev.kind === "llm_distill"
                              ? "AI 提炼"
                              : "Antigravity"}
                          </span>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              </div>
            )}
          </>
        )}
      </div>

      {/* Right Fact Inspector & Correction Workbench */}
      {activeFact && (
        <InspectorDrawer
          title="记忆详情"
          onClose={() => setSelectedFact(null)}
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

            {/* 0. Human-in-the-Loop AI Analysis & Feedback-Guided Revision Workbench */}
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

                {/* Pending Human Evaluation Area */}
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

                {/* User Modification Instruction Box (Supports Multi-Round Iteration) */}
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

            {/* 1. Deterministic Quick-Fix Card */}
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

            {/* 2. Inline Line Rewrite Editor + Live Diff */}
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

            {/* 3. Read-Only Source Promotion to Project Doc */}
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
                    onClick={() => {
                      onRemoveLine(
                        activeFact.source_path,
                        activeFact.line_number!,
                        false,
                        activeFact.raw_line ?? activeOriginalLine,
                        activeFact.file_sha256 ?? null
                      );
                      setConfirmDeleteLine(false);
                      setSelectedFact(null);
                    }}
                  >
                    确认删除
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
                  setSelectedFact(null);
                }}
              >
                <EyeOff size={12} /> {activeFact.dismissed ? "恢复显示" : "忽略"}
              </button>
            </div>
          </>
        </InspectorDrawer>
      )}

      {/* Batch Fix Modal */}
      {batchModalOpen && (
        <div
          className="modal-backdrop"
          onClick={(e) => {
            if (e.target === e.currentTarget) setBatchModalOpen(false);
          }}
        >
          <div className="modal-sheet">
            <div className="modal-header">
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <Wand2 size={15} style={{ color: "var(--accent)" }} />
                <strong>批量修复 · {autoFixableFacts.length}</strong>
              </div>
              <button className="icon-btn" onClick={() => setBatchModalOpen(false)}>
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
                <button className="btn ghost sm" onClick={() => setBatchModalOpen(false)}>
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

      {/* Undo History Modal */}
      {undoModalOpen && (
        <div
          className="modal-backdrop"
          onClick={(e) => {
            if (e.target === e.currentTarget) setUndoModalOpen(false);
          }}
        >
          <div className="modal-sheet">
            <div className="modal-header">
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <History size={15} style={{ color: "var(--accent)" }} />
                <strong>撤销记录 · {undoHistory.length}</strong>
              </div>
              <button className="icon-btn" onClick={() => setUndoModalOpen(false)}>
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
                            {entry.timestamp.slice(0, 19).replace("T", " ")} · {entry.files.length} 个文件
                          </div>
                        </div>
                        {entry.undone ? (
                          <span className="tag muted" style={{ flexShrink: 0 }}>已撤销</span>
                        ) : (
                          <button
                            className="btn sm"
                            style={{ flexShrink: 0 }}
                            disabled={undoingId === entry.id}
                            onClick={async () => {
                              setUndoingId(entry.id);
                              try {
                                await onUndoMutation(entry.id);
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
              <button className="btn sm" onClick={() => setUndoModalOpen(false)}>
                关闭
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
