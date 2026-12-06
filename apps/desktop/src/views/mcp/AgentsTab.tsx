import { useMemo, useState } from "react";
import { FolderOpen, Trash2 } from "lucide-react";
import { clickableRowProps } from "../../lib/a11y";
import type { DetectedAgent } from "../../types";
import { AGENT_CAT_LABELS } from "./types";

interface Props {
  visible: boolean;
  agents: DetectedAgent[];
  runningAgentCount: number;
  activeAgentId: string | null;
  onSelectAgent: (agentId: string) => void;
  onOpenPath: (path: string) => void;
}

export function AgentsTab({
  visible,
  agents,
  runningAgentCount,
  activeAgentId,
  onSelectAgent,
  onOpenPath,
}: Props) {
  const [agentFilter, setAgentFilter] = useState<string>("all");

  const visibleAgents = useMemo(() => {
    if (agentFilter === "all") return agents;
    if (agentFilter === "running") return agents.filter((a) => a.running);
    return agents.filter((a) => a.category === agentFilter);
  }, [agents, agentFilter]);

  if (!visible) return null;

  return (
    <>
      <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
        {[
          ["all", `全部 · ${agents.length}`],
          ["running", `运行中 · ${runningAgentCount}`],
          ["ide", "AI IDE"],
          ["cli", "终端 CLI"],
          ["desktop", "桌面端"],
          ["orchestrator", "编排中枢"],
        ].map(([val, label]) => (
          <button
            key={val}
            className={`btn sm ${agentFilter === val ? "primary" : "ghost"}`}
            onClick={() => setAgentFilter(val)}
          >
            {label}
          </button>
        ))}
      </div>

      {visibleAgents.length === 0 ? (
        <div className="card muted" style={{ textAlign: "center", padding: 28, fontSize: 12.5 }}>
          当前筛选下暂未发现本地 Agent 工具
        </div>
      ) : (
        <div className="skills-grid">
          {visibleAgents.map((ag) => {
            const isSel = activeAgentId === ag.id;
            const openTarget = ag.config_dir ?? ag.app_or_bin_path;
            return (
              <div
                key={ag.id}
                className={`skill-card ${isSel ? "selected" : ""}`}
                onClick={() => onSelectAgent(ag.id)}
                {...clickableRowProps(() => onSelectAgent(ag.id))}
              >
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                  <span style={{ display: "inline-flex", alignItems: "center", gap: 7, minWidth: 0 }}>
                    <span className={`dot ${ag.running ? "emerald pulse" : "hollow"}`} />
                    <strong className="truncate">{ag.name}</strong>
                  </span>
                  <span className={`tag ${ag.running ? "emerald" : "muted"}`} style={{ flexShrink: 0 }}>
                    {ag.running ? "运行中" : AGENT_CAT_LABELS[ag.category] ?? ag.category}
                  </span>
                </div>

                <div className="secondary" style={{ fontSize: 12, lineHeight: 1.45 }}>
                  {ag.summary}
                </div>

                <div style={{ display: "flex", gap: 5, flexWrap: "wrap", marginTop: 2 }}>
                  {ag.mcp_count > 0 && <span className="tag accent">MCP {ag.mcp_count}</span>}
                  {ag.skills_count > 0 && <span className="tag indigo">技能 {ag.skills_count}</span>}
                  {ag.rules_count > 0 && <span className="tag muted">规则 {ag.rules_count}</span>}
                  {ag.memory_sources_count > 0 && (
                    <span className="tag muted">记忆源 {ag.memory_sources_count}</span>
                  )}
                  {ag.hook_supported && (
                    <span className={`tag ${ag.hook_installed ? "emerald" : "amber"}`}>
                      {ag.hook_installed ? "护栏已布防" : "支持护栏"}
                    </span>
                  )}
                </div>

                <div
                  className="muted mono"
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 6,
                    fontSize: 11,
                    marginTop: "auto",
                    paddingTop: 6,
                    borderTop: "1px solid var(--hairline)",
                  }}
                >
                  <span className="truncate">{openTarget ?? "已安装"}</span>
                  <span
                    style={{ display: "inline-flex", alignItems: "center", gap: 2, flexShrink: 0 }}
                    onClick={(e) => e.stopPropagation()}
                  >
                    {openTarget && (
                      <button
                        type="button"
                        className="icon-btn"
                        style={{ width: 22, height: 22 }}
                        title={`在访达中打开 ${openTarget}`}
                        onClick={() => onOpenPath(openTarget)}
                      >
                        <FolderOpen size={11} />
                      </button>
                    )}
                    <button
                      type="button"
                      className="icon-btn"
                      style={{ width: 22, height: 22, color: "var(--coral)" }}
                      title={`管理与卸载 ${ag.name}`}
                      onClick={() => onSelectAgent(ag.id)}
                    >
                      <Trash2 size={11} />
                    </button>
                  </span>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </>
  );
}
