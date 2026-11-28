import { useMemo, useState } from "react";
import { ArrowRight, FileCode2, FolderOpen, Sparkles, Zap } from "lucide-react";
import { SegmentedBar } from "../components/charts/SegmentedBar";
import { MacPopUpButton } from "../components/ui/MacPopUpButton";
import { MacToggle } from "../components/ui/MacToggle";
import { SegmentedControl } from "../components/ui/SegmentedControl";
import type { ManagedMcpServer, StatusSnapshot } from "../types";
import { fmtBytes, fmtTokens } from "../utils";

const SYNC_OPTIONS = [
  { value: "claude", label: "Claude Code" },
  { value: "codex", label: "Codex CLI" },
  { value: "antigravity", label: "Antigravity" },
  { value: "opencode", label: "OpenCode" },
  { value: "pi", label: "Pi / Oh-My-Pi" },
  { value: "copilot", label: "GitHub Copilot" },
  { value: "cursor", label: "Cursor" },
  { value: "gemini", label: "Gemini CLI" },
  { value: "claude-desktop", label: "Claude Desktop" },
  { value: "windsurf", label: "Windsurf" },
  { value: "trae", label: "Trae" },
];

const AGENT_CAT_LABELS: Record<string, string> = {
  cli: "终端 CLI",
  ide: "AI IDE",
  desktop: "桌面端",
  orchestrator: "编排中枢",
  extension: "扩展插件",
};

const SEG_COLORS = [
  "var(--accent)",
  "var(--indigo)",
  "var(--teal)",
  "var(--emerald)",
  "var(--amber)",
];

interface Props {
  status: StatusSnapshot;
  onToggleMcp: (srv: ManagedMcpServer, dryRun: boolean) => void;
  onSyncMcp: (fromId: string, toId: string, dryRun: boolean) => void;
  onOptimizeToolSearch: (dryRun: boolean) => void;
  onOpenPath: (path: string) => void;
}

export function McpSkillsView({
  status,
  onToggleMcp,
  onSyncMcp,
  onOptimizeToolSearch,
  onOpenPath,
}: Props) {
  const [subTab, setSubTab] = useState<"agents" | "mcp" | "skills">("agents");
  const [agentFilter, setAgentFilter] = useState<string>("all");
  const [syncFrom, setSyncFrom] = useState("claude");
  const [syncTo, setSyncTo] = useState("antigravity");
  const [hoverMcp, setHoverMcp] = useState<string | null>(null);

  const hub = status.mcp_overview;
  const agents = status.detected_agents;
  const runningAgentCount = agents.filter((a) => a.running).length;
  const visibleAgents = useMemo(() => {
    if (agentFilter === "all") return agents;
    if (agentFilter === "running") return agents.filter((a) => a.running);
    return agents.filter((a) => a.category === agentFilter);
  }, [agents, agentFilter]);
  const ctxPct = Math.min(100, (hub.effective_tokens / 200_000) * 100);

  // Unique enabled servers for segmented context bar
  const barSegments = (() => {
    const seen = new Set<string>();
    const list: { id: string; label: string; value: number; color: string }[] = [];
    hub.servers.forEach((s) => {
      if (!s.enabled) return;
      const key = s.name.toLowerCase();
      if (seen.has(key)) return;
      seen.add(key);
      list.push({
        id: key,
        label: `${s.name} · 约 ${fmtTokens(s.estimated_tokens)} Tokens`,
        value: s.estimated_tokens,
        color: SEG_COLORS[list.length % SEG_COLORS.length],
      });
    });
    return list;
  })();

  return (
    <>
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
        <SegmentedControl
          value={subTab}
          onChange={setSubTab}
          options={[
            { value: "agents", label: `本机 Agent (${agents.length})` },
            { value: "mcp", label: `MCP 服务 (${hub.servers.length})` },
            { value: "skills", label: `规则与技能 (${hub.skills.length})` },
          ]}
        />
        <span className="muted" style={{ fontSize: 12 }}>
          {subTab === "agents"
            ? `已自动发现本机全部 ${agents.length} 个 AI Agent（${runningAgentCount} 个运行中）`
            : "关闭低频 MCP 可立即降低每轮对话的 Context Token 消耗"}
        </span>
      </div>

      {subTab === "agents" && (
        <>
          <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
            {[
              ["all", `全部 (${agents.length})`],
              ["running", `运行中 (${runningAgentCount})`],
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

          <div className="skills-grid">
            {visibleAgents.map((ag) => (
              <div
                key={ag.id}
                className="skill-card"
                onClick={() => {
                  const target = ag.config_dir ?? ag.app_or_bin_path;
                  if (target) onOpenPath(target);
                }}
              >
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                  <span style={{ display: "inline-flex", alignItems: "center", gap: 7, minWidth: 0 }}>
                    <span className={`dot ${ag.running ? "emerald pulse" : "hollow"}`} />
                    <strong className="truncate">{ag.name}</strong>
                  </span>
                  <span className={`tag ${ag.running ? "emerald" : "muted"}`}>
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
                    gap: 8,
                    fontSize: 11,
                    marginTop: "auto",
                    paddingTop: 6,
                    borderTop: "1px solid var(--hairline)",
                  }}
                >
                  <span className="truncate">{ag.config_dir ?? ag.app_or_bin_path ?? "已安装"}</span>
                  {(ag.config_dir || ag.app_or_bin_path) && <FolderOpen size={11} style={{ flexShrink: 0 }} />}
                </div>
              </div>
            ))}
          </div>
        </>
      )}

      {subTab === "mcp" && (
        <>
          {/* Hero Context Token Tax Card */}
          <div className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
              <div>
                <div style={{ fontWeight: 600, fontSize: 13.5 }}>
                  MCP 上下文 Token 占用估算
                </div>
                <div className="muted" style={{ fontSize: 12, marginTop: 2 }}>
                  已启用 <strong className="mono">{hub.enabled_count}</strong> 项 · 实际每轮预占约{" "}
                  <strong className="mono" style={{ color: ctxPct > 12 ? "var(--amber)" : "var(--ink-primary)" }}>
                    {fmtTokens(hub.effective_tokens)}
                  </strong>{" "}
                  / 200K 上下文（{ctxPct.toFixed(1)}%）
                  {hub.tool_search_enabled && (
                    <span className="tag emerald" style={{ marginLeft: 8 }}>
                      已开启按需加载 · 省约 85%
                    </span>
                  )}
                </div>
              </div>

              {!hub.tool_search_enabled && hub.total_raw_tokens >= 6000 && (
                <button
                  className="btn primary sm"
                  onClick={() => onOptimizeToolSearch(false)}
                >
                  <Zap size={12} /> 一键开启按需加载（省约 85% Token）
                </button>
              )}
            </div>

            <SegmentedBar
              segments={barSegments}
              totalCapacity={Math.max(hub.total_raw_tokens, 60_000)}
              height={14}
              highlightId={hoverMcp}
              onHover={setHoverMcp}
            />

            {barSegments.length > 0 && (
              <div style={{ display: "flex", flexWrap: "wrap", gap: 12, fontSize: 11.5 }}>
                {barSegments.map((seg) => (
                  <span
                    key={seg.id}
                    className="secondary"
                    style={{
                      display: "inline-flex",
                      alignItems: "center",
                      gap: 5,
                      opacity: hoverMcp && hoverMcp !== seg.id ? 0.4 : 1,
                      cursor: "pointer",
                    }}
                    onMouseEnter={() => setHoverMcp(seg.id)}
                    onMouseLeave={() => setHoverMcp(null)}
                  >
                    <span className="dot" style={{ background: seg.color }} />
                    <span className="mono">{seg.label}</span>
                  </span>
                ))}
              </div>
            )}

            {hub.duplicate_browser_warning && (
              <div style={{ fontSize: 12, color: "var(--amber)" }}>
                检测到同时启用了 Playwright 与 Chrome DevTools 两个浏览器 MCP，建议关闭其中一个以节省约 4K–7K 上下文。
              </div>
            )}
          </div>

          {/* Custom MacPopUpButton Sync Strip (Zero native <select>) */}
          <div
            className="card"
            style={{
              padding: "11px 16px",
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 12,
              flexWrap: "wrap",
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
              <span style={{ fontWeight: 600, fontSize: 12.5 }}>跨工具增量同步</span>
              <MacPopUpButton value={syncFrom} options={SYNC_OPTIONS} onChange={setSyncFrom} />
              <ArrowRight size={14} className="muted" />
              <MacPopUpButton value={syncTo} options={SYNC_OPTIONS} onChange={setSyncTo} />
            </div>
            <div style={{ display: "flex", gap: 6 }}>
              <button
                className="btn sm"
                disabled={syncFrom === syncTo}
                onClick={() => onSyncMcp(syncFrom, syncTo, true)}
              >
                演练预览
              </button>
              <button
                className="btn primary sm"
                disabled={syncFrom === syncTo}
                onClick={() => onSyncMcp(syncFrom, syncTo, false)}
              >
                一键同步
              </button>
            </div>
          </div>

          {/* MCP Grouped List */}
          <div>
            <div className="group-caption">已发现的本地 MCP 服务</div>
            <div className="inset-group">
              {hub.servers.length === 0 ? (
                <div className="list-row muted" style={{ justifyContent: "center", padding: 26 }}>
                  暂未在 Claude Code、Codex、Cursor 或 Gemini 配置中发现 MCP 服务
                </div>
              ) : (
                hub.servers.map((srv) => {
                  const key = srv.name.toLowerCase();
                  const highlighted = hoverMcp === key;
                  const dotClass = !srv.enabled
                    ? "hollow"
                    : srv.risk_flags.length > 0
                    ? "amber"
                    : srv.health === "online"
                    ? "emerald pulse"
                    : srv.health === "offline"
                    ? "coral"
                    : "muted";
                  const healthText = !srv.enabled
                    ? "已停用"
                    : srv.health === "online"
                    ? "就绪"
                    : srv.health === "offline"
                    ? "未响应"
                    : "未知";

                  return (
                    <div
                      key={`${srv.source_id}-${srv.name}`}
                      className={`list-row ${highlighted ? "selected" : ""}`}
                      onMouseEnter={() => setHoverMcp(key)}
                      onMouseLeave={() => setHoverMcp(null)}
                    >
                      <div style={{ display: "flex", alignItems: "center", gap: 11, minWidth: 0, flex: 1 }}>
                        <span className={`dot ${dotClass}`} title={`健康状态：${healthText}`} />
                        <div style={{ minWidth: 0 }}>
                          <div style={{ display: "flex", alignItems: "center", gap: 7, flexWrap: "wrap" }}>
                            <strong style={{ opacity: srv.enabled ? 1 : 0.6 }}>{srv.name}</strong>
                            <span className="tag muted">{srv.source}</span>
                            <span className="muted mono" style={{ fontSize: 11 }}>
                              {srv.transport} · {healthText}
                            </span>
                            {srv.risk_flags.map((rf) => (
                              <span key={rf} className="tag amber">
                                {rf}
                              </span>
                            ))}
                          </div>
                          <div className="muted mono truncate" style={{ fontSize: 11, marginTop: 2 }}>
                            {srv.command_or_url}
                          </div>
                        </div>
                      </div>

                      <div style={{ display: "flex", alignItems: "center", gap: 10, flexShrink: 0 }}>
                        <span className="muted mono" style={{ fontSize: 11.5 }}>
                          ~{fmtTokens(srv.estimated_tokens)} tok
                        </span>
                        <span className="row-actions-hover">
                          <button
                            className="btn ghost sm"
                            onClick={() => onToggleMcp(srv, true)}
                          >
                            演练
                          </button>
                        </span>
                        <MacToggle
                          checked={srv.enabled}
                          onChange={() => onToggleMcp(srv, false)}
                          title={srv.enabled ? "停用该 MCP" : "启用该 MCP"}
                        />
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </div>
        </>
      )}

      {subTab === "skills" && (
        <div>
          <div className="group-caption">
            全局规则与 Agent 技能库（点击直接打开文件查看或编辑）
          </div>
          {hub.skills.length === 0 ? (
            <div className="card muted" style={{ textAlign: "center", padding: 28 }}>
              暂未发现本地 CLAUDE.md、AGENTS.md 或 Skills 技能文件
            </div>
          ) : (
            <div className="skills-grid">
              {hub.skills.map((item) => (
                <div
                  key={item.path}
                  className="skill-card"
                  onClick={() => onOpenPath(item.path)}
                >
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                    <span style={{ display: "inline-flex", alignItems: "center", gap: 6, fontWeight: 600 }}>
                      {item.kind === "skill" ? (
                        <Sparkles size={13} style={{ color: "var(--indigo)" }} />
                      ) : (
                        <FileCode2 size={13} style={{ color: "var(--accent)" }} />
                      )}
                      <span className="truncate">{item.name}</span>
                    </span>
                    <span className={`tag ${item.kind === "skill" ? "indigo" : "accent"}`}>
                      {item.kind === "skill" ? "技能" : "规则"}
                    </span>
                  </div>
                  <div className="secondary" style={{ fontSize: 12, lineHeight: 1.45 }}>
                    {item.summary}
                  </div>
                  <div className="muted mono" style={{ fontSize: 11, marginTop: "auto", paddingTop: 4 }}>
                    {item.source} · {fmtBytes(item.size_bytes)} · 约 {fmtTokens(item.estimated_tokens)} tok
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </>
  );
}
