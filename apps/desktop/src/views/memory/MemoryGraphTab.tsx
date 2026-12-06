import { lazy, Suspense, useEffect, useRef, useState } from "react";
import {
  Copy,
  Cpu,
  FilePlus2,
  FolderOpen,
  GitBranch,
  GitCommitHorizontal,
  Radar,
} from "lucide-react";
import { SegmentedControl } from "../../components/ui/SegmentedControl";
import { clickableRowProps } from "../../lib/a11y";
import type {
  CageMcpStatusOverview,
  GitDiffImpactReport,
  GraphReportExportResult,
  ImpactReport,
  MemoryGitHookStatus,
  ProjectMemoryDetail,
} from "../../types";
import { STATUS_META } from "./shared";

const MemoryGraphCanvas = lazy(() =>
  import("../../components/charts/MemoryGraphCanvas").then((m) => ({
    default: m.MemoryGraphCanvas,
  }))
);

interface Props {
  selectedProjectPath: string;
  detail: ProjectMemoryDetail;
  activeFactId: string | null;
  cageMcpStatus: CageMcpStatusOverview | null;
  registeringCageMcp: boolean;
  gitHookStatus: MemoryGitHookStatus | null;
  togglingGitHook: boolean;
  onSelectFactById: (factId: string) => void;
  onOpenPath: (path: string) => void;
  onJumpConflicts: () => void;
  onExportGraphReport: (writeToRepo: boolean) => Promise<GraphReportExportResult | null>;
  onRegisterCageMcp: (agentId: string) => Promise<void>;
  onToggleGitHook: (install: boolean) => Promise<void>;
  onTraceImpact: (target: string) => Promise<ImpactReport | null>;
  onAnalyzeDiffImpact?: (baseRef?: string | null, stagedOnly?: boolean) => Promise<GitDiffImpactReport | null>;
  onCopy: (text: string, label: string) => void;
}

export function MemoryGraphTab({
  selectedProjectPath,
  detail,
  activeFactId,
  cageMcpStatus,
  registeringCageMcp,
  gitHookStatus,
  togglingGitHook,
  onSelectFactById: handleSelectFactById,
  onOpenPath,
  onJumpConflicts,
  onExportGraphReport,
  onRegisterCageMcp,
  onToggleGitHook,
  onTraceImpact,
  onAnalyzeDiffImpact,
  onCopy,
}: Props) {
  const [impactInput, setImpactInput] = useState("");
  const [impactLoading, setImpactLoading] = useState(false);
  const [impactReport, setImpactReport] = useState<ImpactReport | null>(null);
  const [diffImpactLoading, setDiffImpactLoading] = useState(false);
  const [diffMode, setDiffMode] = useState<"working" | "staged" | "head1">("working");
  const [diffImpact, setDiffImpact] = useState<GitDiffImpactReport | null>(null);
  const projectRef = useRef(selectedProjectPath);
  projectRef.current = selectedProjectPath;
  const impactSeqRef = useRef(0);
  const diffSeqRef = useRef(0);

  useEffect(() => {
    impactSeqRef.current += 1;
    diffSeqRef.current += 1;
    setImpactLoading(false);
    setDiffImpactLoading(false);
    setImpactInput("");
    setImpactReport(null);
    setDiffImpact(null);
  }, [selectedProjectPath]);

  const handleRunImpact = async (targetOverride?: string) => {
    const q = (targetOverride ?? impactInput).trim();
    if (!q) return;
    if (targetOverride !== undefined) setImpactInput(q);
    const seq = ++impactSeqRef.current;
    const targetProject = selectedProjectPath;
    setImpactLoading(true);
    try {
      const res = await onTraceImpact(q);
      if (impactSeqRef.current === seq && projectRef.current === targetProject && res) {
        setImpactReport(res);
      }
    } finally {
      if (impactSeqRef.current === seq) setImpactLoading(false);
    }
  };

  const handleRunDiffImpact = async (modeOverride?: "working" | "staged" | "head1") => {
    if (!onAnalyzeDiffImpact) return;
    const mode = modeOverride ?? diffMode;
    const seq = ++diffSeqRef.current;
    const targetProject = selectedProjectPath;
    setDiffImpactLoading(true);
    try {
      const baseRef = mode === "head1" ? "HEAD~1" : null;
      const stagedOnly = mode === "staged";
      const res = await onAnalyzeDiffImpact(baseRef, stagedOnly);
      if (diffSeqRef.current === seq && projectRef.current === targetProject && res) {
        setDiffImpact(res);
      }
    } finally {
      if (diffSeqRef.current === seq) setDiffImpactLoading(false);
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
      <Suspense fallback={<div className="skeleton" style={{ height: 340 }} />}>
        <MemoryGraphCanvas
          detail={detail}
          selectedFactId={activeFactId}
          onSelectFact={handleSelectFactById}
          onOpenPath={onOpenPath}
          onJumpConflicts={onJumpConflicts}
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
                    if (e.nativeEvent.isComposing || e.keyCode === 229) return;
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
                    style={activeFactId ? { gridTemplateColumns: "1fr" } : undefined}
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
                            type="button"
                            className="btn ghost sm"
                            aria-label="打开文件"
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
                          {...clickableRowProps(() => handleSelectFactById(rf.id))}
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
            style={activeFactId ? { gridTemplateColumns: "1fr" } : undefined}
          >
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
                          type="button"
                          className="btn ghost sm"
                          title="追踪改动影响半径"
                          aria-label="追踪改动影响半径"
                          onClick={() => handleRunImpact(g.path)}
                        >
                          <Radar size={11} />
                        </button>
                      )}
                      <button
                        type="button"
                        className="btn ghost sm"
                        aria-label="打开文件"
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
                      type="button"
                      className="btn ghost sm"
                      style={{ flexShrink: 0 }}
                      aria-label="打开文件"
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
  );
}
