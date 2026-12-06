import { useEffect, useRef, useState } from "react";
import { FolderOpen, RefreshCw, SlidersHorizontal } from "lucide-react";
import { SegmentedControl } from "../../components/ui/SegmentedControl";
import type {
  ClaudeIgnoreApplyResult,
  ContextDietReport,
  ProjectMemoryDetail,
} from "../../types";
import { fmtBytes, fmtTokens } from "../../utils";

interface Props {
  selectedProjectPath: string;
  detail: ProjectMemoryDetail;
  onAnalyzeContextDiet: (
    projectPath: string,
    agent?: string | null
  ) => Promise<ContextDietReport | null>;
  onApplyClaudeIgnoreDiet?: (
    projectPath: string,
    patterns: string[]
  ) => Promise<ClaudeIgnoreApplyResult | null>;
  onOpenMcpGateway?: () => void;
  onDisableMcpByName?: (serverName: string, sourceId?: string) => void;
  onOpenPath: (path: string) => void;
}

export function WorkspaceDietCard({
  selectedProjectPath,
  detail,
  onAnalyzeContextDiet,
  onApplyClaudeIgnoreDiet,
  onOpenMcpGateway,
  onDisableMcpByName,
  onOpenPath,
}: Props) {
  const [dietReport, setDietReport] = useState<ContextDietReport | null>(null);
  const [dietLoading, setDietLoading] = useState(false);
  const [dietAgent, setDietAgent] = useState<string>("all");
  const [dietDetailTab, setDietDetailTab] = useState<"instructions" | "mcp" | "files">("instructions");
  const [applyingIgnore, setApplyingIgnore] = useState(false);
  const projectRef = useRef(detail.summary.path);
  projectRef.current = detail.summary.path;
  const dietSeqRef = useRef(0);
  const dietLoadSeqRef = useRef(0);
  const ignoreApplySeqRef = useRef(0);

  useEffect(() => {
    dietSeqRef.current += 1;
    dietLoadSeqRef.current += 1;
    ignoreApplySeqRef.current += 1;
    setDietLoading(false);
    setApplyingIgnore(false);
    setDietReport(null);
    setDietAgent("all");
  }, [selectedProjectPath]);

  useEffect(() => {
    if (detail.summary.is_global) return;
    const targetPath = detail.summary.path;
    const seq = ++dietSeqRef.current;
    const loadSeq = ++dietLoadSeqRef.current;
    let cancelled = false;
    setDietLoading(true);
    onAnalyzeContextDiet(targetPath)
      .then((res) => {
        if (!cancelled && dietSeqRef.current === seq && projectRef.current === targetPath && res) {
          setDietReport(res);
        }
      })
      .finally(() => {
        if (!cancelled && dietLoadSeqRef.current === loadSeq) setDietLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [detail.summary.path, detail.summary.is_global, onAnalyzeContextDiet]);

  return (
    <div>
      <div className="group-caption">上下文瘦身</div>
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
                    const targetPath = detail.summary.path;
                    const seq = ++dietSeqRef.current;
                    const applySeq = ++ignoreApplySeqRef.current;
                    setApplyingIgnore(true);
                    try {
                      await onApplyClaudeIgnoreDiet(
                        targetPath,
                        dietReport.suggested_claudeignore_patterns
                      );
                      const refreshed = await onAnalyzeContextDiet(
                        targetPath,
                        dietAgent === "all" ? null : dietAgent
                      );
                      if (
                        dietSeqRef.current === seq &&
                        projectRef.current === targetPath &&
                        refreshed
                      ) {
                        setDietReport(refreshed);
                      }
                    } finally {
                      if (ignoreApplySeqRef.current === applySeq) setApplyingIgnore(false);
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
                const targetPath = detail.summary.path;
                const seq = ++dietSeqRef.current;
                const loadSeq = ++dietLoadSeqRef.current;
                setDietLoading(true);
                try {
                  const res = await onAnalyzeContextDiet(
                    targetPath,
                    dietAgent === "all" ? null : dietAgent
                  );
                  if (dietSeqRef.current === seq && projectRef.current === targetPath && res) {
                    setDietReport(res);
                  }
                } finally {
                  if (dietLoadSeqRef.current === loadSeq) setDietLoading(false);
                }
              }}
            >
              <RefreshCw size={12} className={dietLoading ? "spin" : ""} />
              <span>{dietLoading ? "分析中" : "重新分析"}</span>
            </button>
          </div>
        </div>

        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
          <SegmentedControl<string>
            value={dietAgent}
            onChange={async (next) => {
              const targetPath = detail.summary.path;
              const seq = ++dietSeqRef.current;
              const loadSeq = ++dietLoadSeqRef.current;
              setDietAgent(next);
              setDietLoading(true);
              try {
                const res = await onAnalyzeContextDiet(
                  targetPath,
                  next === "all" ? null : next
                );
                if (dietSeqRef.current === seq && projectRef.current === targetPath && res) {
                  setDietReport(res);
                }
              } finally {
                if (dietLoadSeqRef.current === loadSeq) setDietLoading(false);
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
                  const targetPath = detail.summary.path;
                  const seq = ++dietSeqRef.current;
                  const loadSeq = ++dietLoadSeqRef.current;
                  setDietAgent(ag.agent_id);
                  setDietLoading(true);
                  try {
                    const res = await onAnalyzeContextDiet(
                      targetPath,
                      ag.agent_id
                    );
                    if (dietSeqRef.current === seq && projectRef.current === targetPath && res) {
                      setDietReport(res);
                    }
                  } finally {
                    if (dietLoadSeqRef.current === loadSeq) setDietLoading(false);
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
                                const targetPath = detail.summary.path;
                                const seq = ++dietSeqRef.current;
                                const applySeq = ++ignoreApplySeqRef.current;
                                setApplyingIgnore(true);
                                try {
                                  await onApplyClaudeIgnoreDiet(
                                    targetPath,
                                    dietReport.suggested_claudeignore_patterns
                                  );
                                  const refreshed = await onAnalyzeContextDiet(
                                    targetPath,
                                    dietAgent === "all" ? null : dietAgent
                                  );
                                  if (
                                    dietSeqRef.current === seq &&
                                    projectRef.current === targetPath &&
                                    refreshed
                                  ) {
                                    setDietReport(refreshed);
                                  }
                                } finally {
                                  if (ignoreApplySeqRef.current === applySeq) setApplyingIgnore(false);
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
                                const targetPath = detail.summary.path;
                                const seq = ++dietSeqRef.current;
                                await onDisableMcpByName(m.name, m.source_id);
                                if (dietSeqRef.current !== seq || projectRef.current !== targetPath) {
                                  return;
                                }
                                const loadSeq = ++dietLoadSeqRef.current;
                                setDietLoading(true);
                                try {
                                  const refreshed = await onAnalyzeContextDiet(
                                    targetPath,
                                    dietAgent === "all" ? null : dietAgent
                                  );
                                  if (
                                    dietSeqRef.current === seq &&
                                    projectRef.current === targetPath &&
                                    refreshed
                                  ) {
                                    setDietReport(refreshed);
                                  }
                                } finally {
                                  if (dietLoadSeqRef.current === loadSeq) setDietLoading(false);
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
                              const targetPath = detail.summary.path;
                              const seq = ++dietSeqRef.current;
                              const applySeq = ++ignoreApplySeqRef.current;
                              setApplyingIgnore(true);
                              try {
                                await onApplyClaudeIgnoreDiet(targetPath, [
                                  lf.suggested_pattern,
                                ]);
                                const refreshed = await onAnalyzeContextDiet(
                                  targetPath,
                                  dietAgent === "all" ? null : dietAgent
                                );
                                if (
                                  dietSeqRef.current === seq &&
                                  projectRef.current === targetPath &&
                                  refreshed
                                ) {
                                  setDietReport(refreshed);
                                }
                              } finally {
                                if (ignoreApplySeqRef.current === applySeq) setApplyingIgnore(false);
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
  );
}
