import { useEffect, useRef, useState } from "react";
import {
  Check,
  FileCode2,
  FolderOpen,
  GitCommitHorizontal,
  RefreshCw,
  Search,
  ShieldAlert,
  Sparkles,
} from "lucide-react";
import { MacPopUpButton } from "../../components/ui/MacPopUpButton";
import { SegmentedControl } from "../../components/ui/SegmentedControl";
import type {
  CandidateHarvestResult,
  ClaudeIgnoreApplyResult,
  ContextDietReport,
  PolicyCheckReport,
  ProjectMemoryDetail,
  RepoPolicyReport,
  RepoPolicySpec,
  RepoTrustReport,
  RuleSyncPlan,
} from "../../types";
import { fmtBytes, fmtLocalDateTime } from "../../utils";
import { CAT_META, repoTrustCategoryLabel } from "./shared";
import { WorkspaceDietCard } from "./WorkspaceDietCard";
import { RepoPolicyCard } from "./RepoPolicyCard";

interface Props {
  selectedProjectPath: string;
  detail: ProjectMemoryDetail;
  hasReadyLlm: boolean;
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
  onPreviewRuleSync: (
    canonicalRelPath: string | null,
    projectPathOverride?: string
  ) => Promise<RuleSyncPlan | null>;
  onApplyRuleSync: (
    canonicalRelPath: string | null,
    targetIds: string[],
    dryRun: boolean
  ) => Promise<boolean>;
  onOpenPath: (path: string) => void;
}

export function MemorySourcesTab({
  selectedProjectPath,
  detail,
  hasReadyLlm,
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
  onPreviewRuleSync,
  onApplyRuleSync,
  onOpenPath,
}: Props) {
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
  const [confirmScrubLocal, setConfirmScrubLocal] = useState(false);
  const [ruleSyncPlan, setRuleSyncPlan] = useState<RuleSyncPlan | null>(null);
  const [ruleSyncCanonical, setRuleSyncCanonical] = useState<string>("AGENTS.md");
  const [ruleSyncTargets, setRuleSyncTargets] = useState<Set<string>>(new Set());
  const [loadingRuleSync, setLoadingRuleSync] = useState(false);
  const [applyingRuleSync, setApplyingRuleSync] = useState(false);

  const projectRef = useRef(detail.summary.path);
  projectRef.current = detail.summary.path;
  const harvestSeqRef = useRef(0);
  const candidateSeqRef = useRef(0);
  const trustSeqRef = useRef(0);
  const trustLoadSeqRef = useRef(0);
  const scrubSeqRef = useRef(0);
  const ruleSyncSeqRef = useRef(0);
  const ruleSyncLoadSeqRef = useRef(0);
  const ruleSyncApplySeqRef = useRef(0);

  useEffect(() => {
    harvestSeqRef.current += 1;
    candidateSeqRef.current += 1;
    trustSeqRef.current += 1;
    trustLoadSeqRef.current += 1;
    scrubSeqRef.current += 1;
    ruleSyncSeqRef.current += 1;
    ruleSyncLoadSeqRef.current += 1;
    ruleSyncApplySeqRef.current += 1;
    setHarvestLoading(false);
    setCandidateBusyId(null);
    setRepoTrustLoading(false);
    setScrubbingSecrets(false);
    setLoadingRuleSync(false);
    setApplyingRuleSync(false);
    setHarvestResult(null);
    setRepoTrust(null);
    setEditingCandId(null);
    setExpandedEvidenceId(null);
    setRuleSyncPlan(null);
    setConfirmScrubLocal(false);
  }, [selectedProjectPath]);

  useEffect(() => {
    if (detail.summary.is_global) return;
    let cancelled = false;
    const targetPath = detail.summary.path;
    const seq = ++ruleSyncSeqRef.current;
    const loadSeq = ++ruleSyncLoadSeqRef.current;
    setLoadingRuleSync(true);
    onPreviewRuleSync(null, targetPath)
      .then((plan) => {
        if (cancelled || ruleSyncSeqRef.current !== seq || projectRef.current !== targetPath || !plan) {
          return;
        }
        setRuleSyncPlan(plan);
        setRuleSyncCanonical(plan.canonical_rel_path);
        setRuleSyncTargets(
          new Set(plan.targets.filter((t) => !t.in_sync).map((t) => t.id))
        );
      })
      .catch(() => {})
      .finally(() => {
        if (!cancelled && ruleSyncLoadSeqRef.current === loadSeq) setLoadingRuleSync(false);
      });
    return () => {
      cancelled = true;
    };
  }, [detail.summary.path, detail.summary.is_global, onPreviewRuleSync]);

  const handleRunRepoTrust = async () => {
    if (!onAuditRepoTrust || repoTrustLoading) return;
    const seq = ++trustSeqRef.current;
    const loadSeq = ++trustLoadSeqRef.current;
    const targetPath = detail.summary.path;
    setRepoTrustLoading(true);
    try {
      const res = await onAuditRepoTrust();
      if (trustSeqRef.current === seq && projectRef.current === targetPath && res) {
        setRepoTrust(res);
      }
    } finally {
      if (trustLoadSeqRef.current === loadSeq) setRepoTrustLoading(false);
    }
  };

  const handleScrubLocal = async () => {
    if (!onScrubLocalSettings || scrubbingSecrets) return;
    const seq = ++trustSeqRef.current;
    const scrubSeq = ++scrubSeqRef.current;
    const targetPath = detail.summary.path;
    setScrubbingSecrets(true);
    try {
      const ok = await onScrubLocalSettings();
      if (ok && onAuditRepoTrust && projectRef.current === targetPath) {
        const res = await onAuditRepoTrust();
        if (trustSeqRef.current === seq && projectRef.current === targetPath && res) {
          setRepoTrust(res);
        }
      }
    } finally {
      if (scrubSeqRef.current === scrubSeq) setScrubbingSecrets(false);
    }
  };

  const handleRunHarvest = async (useAi: boolean) => {
    if (!onHarvestCandidates || harvestLoading) return;
    const seq = ++harvestSeqRef.current;
    const targetPath = detail.summary.path;
    setHarvestLoading(true);
    try {
      const res = await onHarvestCandidates(useAi);
      if (harvestSeqRef.current === seq && projectRef.current === targetPath && res) {
        setHarvestResult(res);
      }
    } finally {
      if (harvestSeqRef.current === seq) setHarvestLoading(false);
    }
  };

  const handleApproveCand = async (
    id: string,
    line: string,
    alsoSync: boolean
  ) => {
    if (!onApproveCandidate || candidateBusyId || !line.trim()) return;
    const seq = ++candidateSeqRef.current;
    const targetPath = detail.summary.path;
    setCandidateBusyId(id);
    try {
      const ok = await onApproveCandidate(id, candTargetDoc, line, alsoSync);
      if (ok && candidateSeqRef.current === seq && projectRef.current === targetPath) {
        setHarvestResult((prev) =>
          prev
            ? { ...prev, candidates: prev.candidates.filter((c) => c.id !== id) }
            : prev
        );
        if (editingCandId === id) setEditingCandId(null);
      }
    } finally {
      if (candidateSeqRef.current === seq) setCandidateBusyId(null);
    }
  };

  const handleDismissCand = async (id: string) => {
    if (!onDismissCandidate || candidateBusyId) return;
    const seq = ++candidateSeqRef.current;
    const targetPath = detail.summary.path;
    setCandidateBusyId(id);
    try {
      const ok = await onDismissCandidate(id);
      if (ok && candidateSeqRef.current === seq && projectRef.current === targetPath) {
        setHarvestResult((prev) =>
          prev
            ? { ...prev, candidates: prev.candidates.filter((c) => c.id !== id) }
            : prev
        );
      }
    } finally {
      if (candidateSeqRef.current === seq) setCandidateBusyId(null);
    }
  };

  const handleChangeCanonicalSource = async (nextCanonical: string) => {
    const seq = ++ruleSyncSeqRef.current;
    const loadSeq = ++ruleSyncLoadSeqRef.current;
    const targetPath = detail.summary.path;
    setRuleSyncCanonical(nextCanonical);
    setLoadingRuleSync(true);
    try {
      const plan = await onPreviewRuleSync(nextCanonical, targetPath);
      if (ruleSyncSeqRef.current === seq && projectRef.current === targetPath && plan) {
        setRuleSyncPlan(plan);
        setRuleSyncTargets(
          new Set(plan.targets.filter((t) => !t.in_sync).map((t) => t.id))
        );
      }
    } finally {
      if (ruleSyncLoadSeqRef.current === loadSeq) setLoadingRuleSync(false);
    }
  };

  const handleExecuteRuleSync = async () => {
    const ids = Array.from(ruleSyncTargets);
    if (ids.length === 0 || applyingRuleSync) return;
    const seq = ++ruleSyncSeqRef.current;
    const applySeq = ++ruleSyncApplySeqRef.current;
    const targetPath = detail.summary.path;
    setApplyingRuleSync(true);
    try {
      const ok = await onApplyRuleSync(ruleSyncCanonical, ids, false);
      if (ok && projectRef.current === targetPath) {
        const refreshed = await onPreviewRuleSync(ruleSyncCanonical, targetPath);
        if (ruleSyncSeqRef.current === seq && projectRef.current === targetPath && refreshed) {
          setRuleSyncPlan(refreshed);
          setRuleSyncTargets(
            new Set(refreshed.targets.filter((t) => !t.in_sync).map((t) => t.id))
          );
        }
      }
    } finally {
      if (ruleSyncApplySeqRef.current === applySeq) setApplyingRuleSync(false);
    }
  };

  return (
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
                            disabled={busy || (isEditing && !editingCandText.trim())}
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

      {!detail.summary.is_global && onAnalyzeContextDiet && (
        <WorkspaceDietCard
          selectedProjectPath={selectedProjectPath}
          detail={detail}
          onAnalyzeContextDiet={onAnalyzeContextDiet}
          onApplyClaudeIgnoreDiet={onApplyClaudeIgnoreDiet}
          onOpenMcpGateway={onOpenMcpGateway}
          onDisableMcpByName={onDisableMcpByName}
          onOpenPath={onOpenPath}
        />
      )}

      {!detail.summary.is_global && onInspectRepoPolicy && (
        <RepoPolicyCard
          selectedProjectPath={selectedProjectPath}
          detail={detail}
          onInspectRepoPolicy={onInspectRepoPolicy}
          onInitRepoPolicy={onInitRepoPolicy}
          onWriteRepoPolicy={onWriteRepoPolicy}
          onTrustRepoPolicy={onTrustRepoPolicy}
          onRevokeRepoPolicy={onRevokeRepoPolicy}
          onCheckRepoPolicy={onCheckRepoPolicy}
        />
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
                      {ev.commit_hash ? ` · ${ev.commit_hash}` : ""} · {fmtLocalDateTime(ev.timestamp)}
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
  );
}
