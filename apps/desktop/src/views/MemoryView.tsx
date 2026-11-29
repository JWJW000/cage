import { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  Check,
  ChevronRight,
  Copy,
  EyeOff,
  FileCode2,
  FolderOpen,
  GitCommitHorizontal,
  Pin,
  RefreshCw,
  SlidersHorizontal,
  Sparkles,
  Trash2,
  X,
  Zap,
} from "lucide-react";
import { MemoryGraphCanvas } from "../components/charts/MemoryGraphCanvas";
import { RingGauge } from "../components/charts/RingGauge";
import { SegmentedBar } from "../components/charts/SegmentedBar";
import { InspectorDrawer } from "../components/ui/InspectorDrawer";
import { MacPopUpButton } from "../components/ui/MacPopUpButton";
import { MacToggle } from "../components/ui/MacToggle";
import { SegmentedControl } from "../components/ui/SegmentedControl";
import type {
  CageConfig,
  GraphNode,
  LlmConfig,
  MemoryFact,
  ProjectMemoryDetail,
  StatusSnapshot,
} from "../types";
import { fmtBytes } from "../utils";

type SubTab = "board" | "drift" | "graph" | "sources";
type StatusFilter = "all" | "drift" | "stale" | "pinned" | "llm";
type CatFilter = "all" | "constraint" | "architecture" | "decision" | "gotcha" | "command";

interface Props {
  status: StatusSnapshot;
  selectedProjectPath: string;
  detail: ProjectMemoryDetail | null;
  loading: boolean;
  distilling: boolean;
  onSelectProject: (path: string) => void;
  onReloadProject: () => void;
  onDistillWithLlm: () => void;
  onTestLlm: () => void;
  onRemoveLine: (sourcePath: string, lineNumber: number, dryRun: boolean) => void;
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

const LLM_PRESETS: { label: string; provider: string; base_url: string; model: string }[] = [
  { label: "Ollama 本地", provider: "openai_compatible", base_url: "http://127.0.0.1:11434/v1", model: "qwen2.5:14b" },
  { label: "DeepSeek", provider: "openai_compatible", base_url: "https://api.deepseek.com/v1", model: "deepseek-chat" },
  { label: "智谱 GLM", provider: "openai_compatible", base_url: "https://open.bigmodel.cn/api/paas/v4", model: "glm-4.5-air" },
  { label: "Anthropic", provider: "anthropic", base_url: "https://api.anthropic.com", model: "claude-sonnet-4-5" },
];

export function MemoryView({
  status,
  selectedProjectPath,
  detail,
  loading,
  distilling,
  onSelectProject,
  onReloadProject,
  onDistillWithLlm,
  onTestLlm,
  onRemoveLine,
  onPinFact,
  onDismissFact,
  onSaveConfig,
  onOpenPath,
  onCopy,
}: Props) {
  const [subTab, setSubTab] = useState<SubTab>("board");
  const [statusFilter, setStatusFilter] = useState<StatusFilter>("all");
  const [catFilter, setCatFilter] = useState<CatFilter>("all");
  const [query, setQuery] = useState("");
  const [selectedFact, setSelectedFact] = useState<MemoryFact | null>(null);
  const [showLlmPanel, setShowLlmPanel] = useState(false);
  const [confirmDeleteLine, setConfirmDeleteLine] = useState(false);

  useEffect(() => {
    setConfirmDeleteLine(false);
  }, [selectedFact?.id]);

  const projects = status.memory_overview.projects;
  const llm = status.config.llm;

  const projectOptions = useMemo(
    () =>
      projects.map((p) => {
        const drift = p.hallucinated_count + p.conflict_count;
        const badge = drift > 0 ? ` · ⚠${drift}` : ` · ${p.trust_score}分`;
        return {
          value: p.path,
          label: `${p.name} (${p.total_sources}份${badge})`,
        };
      }),
    [projects]
  );

  const activeFact = useMemo(() => {
    if (!selectedFact || !detail) return null;
    return detail.facts.find((f) => f.id === selectedFact.id) ?? selectedFact;
  }, [detail, selectedFact]);

  const filteredFacts = useMemo(() => {
    if (!detail) return [];
    const q = query.trim().toLowerCase();
    return detail.facts.filter((f) => {
      if (f.dismissed) return false;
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

  const updateLlm = (patch: Partial<LlmConfig>) => {
    onSaveConfig({
      ...status.config,
      llm: { ...llm, ...patch },
    });
  };

  const handleGraphSelect = (node: GraphNode) => {
    if (!detail) return;
    if (node.kind === "fact") {
      const found = detail.facts.find((f) => f.id === node.id || f.id === node.ref_id);
      if (found) setSelectedFact(found);
    } else if (node.kind === "source") {
      const firstFromSource = detail.facts.find((f) => f.source_id === node.id && !f.dismissed);
      if (firstFromSource) setSelectedFact(firstFromSource);
    }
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
          </div>

          <div style={{ display: "flex", alignItems: "center", gap: 7 }}>
            <button
              className="btn sm"
              onClick={() => setShowLlmPanel((v) => !v)}
            >
              <SlidersHorizontal size={12} /> LLM 设置
            </button>
            <button
              className="btn primary sm"
              disabled={distilling || !detail}
              onClick={() => {
                const isLocal = llm.base_url.includes("127.0.0.1") || llm.base_url.includes("localhost");
                if (!llm.base_url.trim() || !llm.model.trim() || (!isLocal && !llm.api_key.trim())) {
                  setShowLlmPanel(true);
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

        {/* Optional Collapsible LLM Quick Configuration */}
        {showLlmPanel && (
          <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
              <div style={{ fontWeight: 600, fontSize: 13 }}>
                AI 深度提炼与语义冲突审计模型（可选 · 默认零 Token 离线验真）
              </div>
              <button className="icon-btn" onClick={() => setShowLlmPanel(false)}>
                <X size={13} />
              </button>
            </div>
            <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
              {LLM_PRESETS.map((p) => (
                <button
                  key={p.label}
                  className={`btn sm ${llm.base_url === p.base_url ? "primary" : ""}`}
                  onClick={() =>
                    updateLlm({
                      enabled: true,
                      provider: p.provider,
                      base_url: p.base_url,
                      model: p.model,
                    })
                  }
                >
                  {p.label}
                </button>
              ))}
            </div>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(175px, 1fr))", gap: 8 }}>
              <input
                className="mac-input mono"
                style={{ minWidth: 0 }}
                placeholder="接口地址（如 https://api.deepseek.com/v1）"
                value={llm.base_url}
                onChange={(e) => updateLlm({ base_url: e.target.value, enabled: true })}
              />
              <input
                className="mac-input mono"
                style={{ minWidth: 0 }}
                placeholder="模型名（如 deepseek-chat）"
                value={llm.model}
                onChange={(e) => updateLlm({ model: e.target.value, enabled: true })}
              />
              <input
                className="mac-input mono"
                style={{ minWidth: 0 }}
                type="password"
                placeholder="API Key（本地 Ollama 可留空）"
                value={llm.api_key}
                onChange={(e) => updateLlm({ api_key: e.target.value, enabled: true })}
              />
            </div>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", fontSize: 11.5, gap: 8, flexWrap: "wrap" }}>
              <span className="muted">
                密钥仅保存在本机 0600 权限配置文件中，默认直连请求不经过代理
              </span>
              <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                <label style={{ display: "inline-flex", alignItems: "center", gap: 7, cursor: "pointer" }}>
                  <span className="secondary">允许走代理</span>
                  <MacToggle
                    checked={llm.use_proxy}
                    onChange={(v) => updateLlm({ use_proxy: v })}
                  />
                </label>
                <button className="btn sm" onClick={onTestLlm}>
                  <Zap size={12} /> 测试连通
                </button>
              </div>
            </div>
          </div>
        )}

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
            <div style={{ fontWeight: 600, marginBottom: 6 }}>暂无可展示的项目记忆</div>
            <div className="muted" style={{ fontSize: 12 }}>
              可在「设置与授权」中添加额外的工作区根目录，Cage 将自动扫描其中的 AGENTS.md、CLAUDE.md、docs/ 与 Agent 记忆库。
            </div>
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
                      共 {detail.summary.total_sources} 份记忆源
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
                    真实代码锚点：
                    {detail.truth_anchor.tech_stack.length > 0
                      ? detail.truth_anchor.tech_stack.join(" · ")
                      : "通用项目"}
                    {detail.truth_anchor.package_manager && ` · ${detail.truth_anchor.package_manager}`}
                  </div>
                  <div className="muted mono truncate">
                    {detail.truth_anchor.real_files_count > 0
                      ? `已索引 ${detail.truth_anchor.real_files_count} 个真实文件 · ${detail.truth_anchor.declared_deps_count} 项依赖`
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
                  <strong style={{ color: "var(--indigo)" }}>AI 关键记忆摘要：</strong>
                  {detail.llm_summary}
                </div>
              </div>
            )}

            {/* Sub-View Switcher + Search */}
            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 10,
                flexWrap: "wrap",
              }}
            >
              <SegmentedControl<SubTab>
                value={subTab}
                onChange={setSubTab}
                options={[
                  { value: "board", label: `关键记忆 (${detail.summary.total_facts})` },
                  { value: "drift", label: `幻觉与漂移 (${driftFacts.length + detail.conflicts.length})` },
                  { value: "graph", label: "记忆图谱" },
                  { value: "sources", label: `记忆源与演变 (${detail.sources.length})` },
                ]}
              />
              {subTab === "board" && (
                <input
                  className="mac-input"
                  style={{ width: 205 }}
                  placeholder="搜索关键记忆或来源..."
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                />
              )}
            </div>

            {/* SUB-TAB 1: Key Memory Board */}
            {subTab === "board" && (
              <>
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
                  <div style={{ display: "flex", gap: 5, flexWrap: "wrap" }}>
                    {(
                      [
                        ["all", "全部"],
                        ["drift", `仅看幻觉/冲突 (${driftTotal})`],
                        ["stale", `疑似过期 (${detail.summary.stale_count})`],
                        ["pinned", `人工锁定 (${detail.summary.pinned_count})`],
                        ["llm", "AI 提炼"],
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
                              {f.origin === "llm" && <span className="tag indigo">AI 提炼</span>}
                              <strong className="truncate" style={{ fontSize: 13 }}>
                                {f.title}
                              </strong>
                            </div>
                            <div className="secondary" style={{ fontSize: 12 }}>
                              {f.evidence}
                            </div>
                            <div className="muted mono truncate" style={{ fontSize: 11 }}>
                              来源：{f.source_label}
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
                                title={f.pinned ? "取消锁定" : "锁定为人工确认真相"}
                                onClick={() => onPinFact(f.id, !f.pinned)}
                              >
                                <Pin size={13} style={{ color: f.pinned ? "var(--accent)" : undefined }} />
                              </button>
                              {f.fix_prompt && (
                                <button
                                  className="icon-btn"
                                  title="复制 AI 纠偏提示词"
                                  onClick={() => onCopy(f.fix_prompt!, "纠偏提示词")}
                                >
                                  <Copy size={13} />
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

            {/* SUB-TAB 2: Drift & Hallucination Triage */}
            {subTab === "drift" && (
              <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
                {detail.conflicts.length > 0 && (
                  <div>
                    <div className="group-caption">跨文档语义冲突（{detail.conflicts.length} 组）</div>
                    <div className="inset-group">
                      {detail.conflicts.map((c) => (
                        <div
                          key={c.id}
                          className="list-row"
                          style={{ flexDirection: "column", alignItems: "stretch", gap: 8, padding: "12px 14px" }}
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
                                  `项目存在记忆文档冲突（${c.topic}）：「${c.left_label}」写的是“${c.left_claim}”，而「${c.right_label}」写的是“${c.right_claim}”。请核对当前仓库实际代码并统一修正过时文档。`,
                                  "冲突纠偏提示词"
                                )
                              }
                            >
                              <Copy size={11} /> 复制纠偏指令
                            </button>
                          </div>
                          <div
                            className="conflict-compare-grid"
                            style={activeFact ? { gridTemplateColumns: "1fr" } : undefined}
                          >
                            <div className="kv-code">
                              <div className="muted" style={{ fontSize: 10.5, marginBottom: 3 }}>{c.left_label}</div>
                              {c.left_claim}
                            </div>
                            <div className="kv-code">
                              <div className="muted" style={{ fontSize: 10.5, marginBottom: 3 }}>{c.right_label}</div>
                              {c.right_claim}
                            </div>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                <div>
                  <div className="group-caption">路径失效 / 命令漂移 / 疑似过期记忆（{driftFacts.length} 项）</div>
                  <div className="inset-group">
                    {driftFacts.length === 0 ? (
                      <div className="list-row" style={{ justifyContent: "center", padding: 28, color: "var(--emerald)" }}>
                        未检测到路径幻觉或明显过期的关键记忆，文档与代码保持一致。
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
                              {f.fix_prompt && (
                                <button
                                  className="btn sm"
                                  onClick={() => onCopy(f.fix_prompt!, "纠偏提示词")}
                                >
                                  <Copy size={11} /> 复制纠偏
                                </button>
                              )}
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

            {/* SUB-TAB 3: Interactive Visual SVG Memory Graph */}
            {subTab === "graph" && (
              <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
                  <span className="section-label">项目记忆关系图谱（仓库锚点 → 记忆源 → 关键事实）</span>
                  <div style={{ display: "flex", gap: 12, fontSize: 11.5 }}>
                    <span className="secondary"><span className="dot emerald" /> 已验证</span>
                    <span className="secondary"><span className="dot amber" /> 过期/冲突</span>
                    <span className="secondary"><span className="dot coral" /> 疑似幻觉</span>
                  </div>
                </div>
                <MemoryGraphCanvas
                  graph={detail.graph}
                  selectedId={activeFact?.id ?? null}
                  onSelectNode={handleGraphSelect}
                />
              </div>
            )}

            {/* SUB-TAB 4: Memory Sources & Evolution Timeline */}
            {subTab === "sources" && (
              <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
                <div>
                  <div className="group-caption">已扫描的记忆与文档来源（{detail.sources.length} 份）</div>
                  <div className="inset-group">
                    {detail.sources.map((s) => (
                      <div key={s.id} className="list-row">
                        <div style={{ minWidth: 0, flex: 1 }}>
                          <div style={{ display: "flex", alignItems: "center", gap: 7, flexWrap: "wrap" }}>
                            <FileCode2 size={13} style={{ color: "var(--accent)", flexShrink: 0 }} />
                            <strong className="truncate">{s.title}</strong>
                            <span className="tag muted">{s.agent_label}</span>
                            {s.drift_count > 0 && (
                              <span className="tag coral">漂移 {s.drift_count}</span>
                            )}
                            {s.stale && <span className="tag amber">长期未更新</span>}
                          </div>
                          <div className="muted mono truncate" style={{ fontSize: 11, marginTop: 2 }}>
                            {s.fact_count} 条关键记忆 · {s.line_count} 行 · {fmtBytes(s.size_bytes)}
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
                  <div className="group-caption">记忆演变时间线（Git 文档变更 · Codex 记忆 · Antigravity 会话）</div>
                  <div className="inset-group">
                    {detail.timeline.length === 0 ? (
                      <div className="list-row muted" style={{ justifyContent: "center", padding: 20 }}>
                        暂无可追踪的近期记忆演变记录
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

      {/* Proxyman-Style Right Fact Inspector Drawer */}
      {activeFact && (
        <InspectorDrawer
          title="关键记忆核验详情"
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
              {activeFact.pinned && <span className="tag accent">人工已锁定</span>}
            </div>

            <div style={{ fontWeight: 600, fontSize: 14, lineHeight: 1.45 }}>
              {activeFact.title}
            </div>

            <div className="kv-block">
              <span className="kv-label">防幻觉验真依据</span>
              <div className="kv-code" style={{ fontFamily: "var(--font-sans)", lineHeight: 1.5 }}>
                {activeFact.evidence}
              </div>
            </div>

            {activeFact.referenced_paths.length > 0 && (
              <div className="kv-block">
                <span className="kv-label">引用的代码路径核验</span>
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
                <span className="kv-label">原文档上下文（±2 行）</span>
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
                <span className="kv-label">记忆原文节选</span>
                <div className="kv-code" style={{ fontFamily: "var(--font-sans)", lineHeight: 1.55 }}>
                  {activeFact.detail}
                </div>
              </div>
            )}

            <div className="kv-block">
              <span className="kv-label">来源文件</span>
              <div className="kv-code">
                {activeFact.source_label}
                {activeFact.line_number ? ` : 第 ${activeFact.line_number} 行` : ""}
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
                  确认删除第 {activeFact.line_number} 行？（会自动备份原文档到 ~/.config/cage/backups/memory/）
                </div>
                <div style={{ display: "flex", gap: 6 }}>
                  <button
                    className="btn sm"
                    onClick={() => onRemoveLine(activeFact.source_path, activeFact.line_number!, true)}
                  >
                    演练预览
                  </button>
                  <button
                    className="btn danger sm"
                    onClick={() => {
                      onRemoveLine(activeFact.source_path, activeFact.line_number!, false);
                      setConfirmDeleteLine(false);
                      setSelectedFact(null);
                    }}
                  >
                    确认删除并备份
                  </button>
                  <button className="btn ghost sm" onClick={() => setConfirmDeleteLine(false)}>
                    取消
                  </button>
                </div>
              </div>
            )}

            <div style={{ display: "flex", gap: 6, flexWrap: "wrap", paddingTop: 4 }}>
              <button
                className={`btn sm ${activeFact.pinned ? "primary" : ""}`}
                onClick={() => onPinFact(activeFact.id, !activeFact.pinned)}
              >
                <Pin size={12} /> {activeFact.pinned ? "已锁定真相" : "锁定为真相"}
              </button>
              <button
                className="btn sm"
                onClick={() => onOpenPath(activeFact.source_path)}
              >
                <FolderOpen size={12} /> 打开原文件
              </button>
              {activeFact.fix_prompt && (
                <button
                  className="btn primary sm"
                  onClick={() => onCopy(activeFact.fix_prompt!, "AI 纠偏提示词")}
                >
                  <Copy size={12} /> 复制纠偏提示词
                </button>
              )}
              {activeFact.line_number &&
                (activeFact.source_kind === "instruction" || activeFact.source_kind === "doc") &&
                (activeFact.status === "hallucinated" || activeFact.status === "stale") && (
                  <button
                    className="btn danger sm"
                    onClick={() => setConfirmDeleteLine((v) => !v)}
                  >
                    <Trash2 size={12} /> 删除该行
                  </button>
                )}
              <button
                className="btn ghost sm"
                onClick={() => {
                  onDismissFact(activeFact.id, true);
                  setConfirmDeleteLine(false);
                  setSelectedFact(null);
                }}
              >
                <EyeOff size={12} /> 忽略告警
              </button>
            </div>
          </>
        </InspectorDrawer>
      )}
    </div>
  );
}
