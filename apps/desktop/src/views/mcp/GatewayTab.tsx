import { useState } from "react";
import { Copy, Layers, RefreshCw, Zap } from "lucide-react";
import type { GatewayMigrateResult, McpGatewayStatus } from "../../types";
import { fmtLocalDateTime, fmtTokens } from "../../utils";

interface Props {
  visible: boolean;
  mcpGateway: McpGatewayStatus | null;
  gatewayError: string | null;
  refreshingGateway: boolean;
  registeringGateway: boolean;
  onRefreshGateway?: () => Promise<void>;
  onRegisterMcpGateway?: (agentId: string) => Promise<void>;
  onMigrateGateway?: (
    agentId: string,
    dryRun?: boolean,
    rollback?: boolean
  ) => Promise<GatewayMigrateResult | null>;
  onCopy?: (text: string, label: string) => void;
}

export function GatewayTab({
  visible,
  mcpGateway,
  gatewayError,
  refreshingGateway,
  registeringGateway,
  onRefreshGateway,
  onRegisterMcpGateway,
  onMigrateGateway,
  onCopy,
}: Props) {
  const [migratingAgent, setMigratingAgent] = useState<string | null>(null);

  if (!visible) return null;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <Layers size={14} style={{ color: "var(--accent)" }} />
            <strong style={{ fontSize: 13 }}>MCP 按需代理网关</strong>
            {mcpGateway && (
              <>
                <span className="tag emerald mono">
                  节省 {mcpGateway.token_savings_pct}% Token
                </span>
                <span className="tag muted mono">
                  {mcpGateway.upstream_server_count} 上游 · {mcpGateway.total_upstream_tools} 工具
                </span>
              </>
            )}
          </div>
          {onRefreshGateway && (
            <button
              type="button"
              className="btn primary sm"
              disabled={refreshingGateway}
              onClick={onRefreshGateway}
            >
              <RefreshCw size={12} className={refreshingGateway ? "spin" : ""} />
              <span>{refreshingGateway ? "刷新中..." : "刷新工具目录"}</span>
            </button>
          )}
        </div>

        {mcpGateway ? (
          <>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(3, minmax(0, 1fr))", gap: 10 }}>
              <div style={{ padding: "10px 12px", borderRadius: 9, background: "var(--bg-well)", border: "1px solid var(--border-subtle)" }}>
                <div className="muted" style={{ fontSize: 11 }}>直连预载上下文</div>
                <div className="mono" style={{ fontSize: 16, fontWeight: 700, marginTop: 3 }}>
                  {fmtTokens(mcpGateway.raw_upfront_tokens)}
                </div>
              </div>
              <div style={{ padding: "10px 12px", borderRadius: 9, background: "var(--bg-well)", border: "1px solid var(--border-subtle)" }}>
                <div className="muted" style={{ fontSize: 11 }}>网关元工具占用</div>
                <div className="mono" style={{ fontSize: 16, fontWeight: 700, marginTop: 3, color: "var(--emerald)" }}>
                  {fmtTokens(mcpGateway.gateway_meta_tokens)}
                </div>
              </div>
              <div style={{ padding: "10px 12px", borderRadius: 9, background: "var(--bg-well)", border: "1px solid var(--border-subtle)" }}>
                <div className="muted" style={{ fontSize: 11 }}>上下文压缩率</div>
                <div className="mono" style={{ fontSize: 16, fontWeight: 700, marginTop: 3, color: "var(--accent)" }}>
                  -{mcpGateway.token_savings_pct}%
                </div>
              </div>
            </div>

            <div className="muted mono truncate" style={{ fontSize: 11 }}>
              {mcpGateway.cli_command}
              {mcpGateway.catalog_updated_at ? ` · 目录更新于 ${fmtLocalDateTime(mcpGateway.catalog_updated_at)}` : ""}
            </div>
          </>
        ) : gatewayError ? (
          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 10,
              padding: "8px 10px",
              borderRadius: 8,
              background: "var(--coral-soft)",
              border: "1px solid var(--coral-border)",
              flexWrap: "wrap",
            }}
          >
            <span style={{ fontSize: 12, color: "var(--coral)" }}>
              加载网关状态失败 · {gatewayError}
            </span>
            {onRefreshGateway && (
              <button
                type="button"
                className="btn sm"
                disabled={refreshingGateway}
                onClick={onRefreshGateway}
              >
                重试加载
              </button>
            )}
          </div>
        ) : (
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
            <span className="muted" style={{ fontSize: 12 }}>
              {refreshingGateway ? "正在加载 MCP 网关目录..." : "暂未加载 MCP 网关目录"}
            </span>
            {onRefreshGateway && !refreshingGateway && (
              <button type="button" className="btn sm" onClick={onRefreshGateway}>
                立即加载
              </button>
            )}
          </div>
        )}
      </div>

      {mcpGateway && (
        <>
          {onRegisterMcpGateway && (
            <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
                <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                  <Zap size={14} style={{ color: "var(--accent)" }} />
                  <strong style={{ fontSize: 13 }}>一键接入网关</strong>
                  {mcpGateway.targets && (
                    <span className="tag muted mono">
                      {mcpGateway.targets.filter((t) => t.registered).length} / {mcpGateway.targets.length} 已接入
                    </span>
                  )}
                </div>
                <button
                  type="button"
                  className="btn primary sm"
                  disabled={registeringGateway}
                  onClick={() => onRegisterMcpGateway("all")}
                >
                  {registeringGateway ? "接入中..." : "一键接入全部"}
                </button>
              </div>
              {mcpGateway.targets && mcpGateway.targets.length > 0 && (
                <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                  {mcpGateway.targets.map((t) => (
                    <button
                      key={t.agent_id}
                      type="button"
                      className={`btn sm ${t.registered ? "" : "ghost"}`}
                      style={{ border: "1px solid var(--border-subtle)" }}
                      disabled={registeringGateway}
                      title={t.config_path}
                      onClick={() => onRegisterMcpGateway(t.agent_id)}
                    >
                      <span className={`dot ${t.registered ? "emerald" : "hollow"}`} />
                      <span>{t.label}</span>
                      <span className={`tag ${t.registered ? "emerald" : "muted"}`} style={{ fontSize: 10 }}>
                        {t.registered ? "已接入" : "未接入"}
                      </span>
                    </button>
                  ))}
                </div>
              )}
            </div>
          )}

          {onMigrateGateway &&
            ((mcpGateway.duplicate_direct_servers?.length ?? 0) > 0 ||
              (mcpGateway.vault_server_count ?? 0) > 0) && (
              <div
                className="card"
                style={{
                  display: "flex",
                  flexDirection: "column",
                  gap: 10,
                  borderColor:
                    (mcpGateway.duplicate_direct_servers?.length ?? 0) > 0
                      ? "var(--amber-border)"
                      : undefined,
                }}
              >
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <strong style={{ fontSize: 13 }}>迁移直连至网关</strong>
                    {(mcpGateway.duplicate_direct_servers?.length ?? 0) > 0 && (
                      <span className="tag amber mono">
                        双倍直连 · {mcpGateway.duplicate_direct_servers?.length}
                      </span>
                    )}
                    <span className="tag muted mono">
                      已托管 · {mcpGateway.vault_server_count ?? 0}
                    </span>
                  </div>
                  <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                    {(["claude", "cursor", "codex", "opencode", "gemini"] as const).map((ag) => (
                      <button
                        key={ag}
                        type="button"
                        className="btn sm"
                        disabled={registeringGateway || migratingAgent !== null}
                        onClick={async () => {
                          setMigratingAgent(ag);
                          try {
                            await onMigrateGateway(ag, false, false);
                          } finally {
                            setMigratingAgent(null);
                          }
                        }}
                      >
                        {migratingAgent === ag ? "迁移中..." : `迁移 ${ag}`}
                      </button>
                    ))}
                    {(mcpGateway.vault_server_count ?? 0) > 0 && (
                      <button
                        type="button"
                        className="btn ghost sm"
                        disabled={registeringGateway || migratingAgent !== null}
                        onClick={async () => {
                          setMigratingAgent("rollback");
                          try {
                            await onMigrateGateway("all", false, true);
                          } finally {
                            setMigratingAgent(null);
                          }
                        }}
                      >
                        {migratingAgent === "rollback" ? "回滚中..." : "回滚直连"}
                      </button>
                    )}
                  </div>
                </div>
                {(mcpGateway.duplicate_direct_servers?.length ?? 0) > 0 && (
                  <div className="muted mono" style={{ fontSize: 11.5 }}>
                    重复加载：{mcpGateway.duplicate_direct_servers?.join(" · ")}
                  </div>
                )}
              </div>
            )}

          <div>
            <div className="group-caption">上游 MCP 目录 · {mcpGateway.servers.length}</div>
            <div className="inset-group">
              {mcpGateway.servers.length === 0 ? (
                <div className="list-row muted" style={{ justifyContent: "center", padding: 20, fontSize: 12 }}>
                  当前暂未缓存上游 MCP 工具目录，点击右上角「刷新工具目录」构建索引
                </div>
              ) : (
                mcpGateway.servers.map((srv) => (
                  <div key={`${srv.source_id}-${srv.server_name}`} className="list-row">
                    <div style={{ display: "flex", alignItems: "center", gap: 8, minWidth: 0, flex: 1, flexWrap: "wrap" }}>
                      <span className={`dot ${srv.builtin ? "accent" : srv.cached ? "emerald" : "hollow"}`} />
                      <strong>{srv.server_name}</strong>
                      <span className="tag muted">{srv.source_id}</span>
                      <span className="tag muted mono">{srv.transport}</span>
                      {srv.builtin && <span className="tag indigo">内置</span>}
                      {!srv.builtin && srv.cached && <span className="tag emerald">已缓存</span>}
                    </div>
                    <span className="muted mono" style={{ fontSize: 11.5, flexShrink: 0 }}>
                      {srv.tool_count} 工具 · {fmtTokens(srv.estimated_tokens)} tok
                    </span>
                  </div>
                ))
              )}
            </div>
          </div>

          <div className="bento-two">
            <div className="card" style={{ display: "flex", flexDirection: "column", gap: 8, minWidth: 0 }}>
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                <strong style={{ fontSize: 12.5 }}>Claude Code 接入片段</strong>
                {onCopy && (
                  <button
                    type="button"
                    className="btn sm"
                    onClick={() => onCopy(mcpGateway.claude_mcp_snippet, "Claude 网关配置")}
                  >
                    <Copy size={11} /> 复制
                  </button>
                )}
              </div>
              <pre className="kv-code" style={{ margin: 0, maxHeight: 150, overflow: "auto" }}>
                {mcpGateway.claude_mcp_snippet}
              </pre>
            </div>

            <div className="card" style={{ display: "flex", flexDirection: "column", gap: 8, minWidth: 0 }}>
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                <strong style={{ fontSize: 12.5 }}>Codex CLI 接入片段</strong>
                {onCopy && (
                  <button
                    type="button"
                    className="btn sm"
                    onClick={() => onCopy(mcpGateway.codex_toml_snippet, "Codex 网关配置")}
                  >
                    <Copy size={11} /> 复制
                  </button>
                )}
              </div>
              <pre className="kv-code" style={{ margin: 0, maxHeight: 150, overflow: "auto" }}>
                {mcpGateway.codex_toml_snippet}
              </pre>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
