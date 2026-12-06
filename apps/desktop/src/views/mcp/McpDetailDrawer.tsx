import { useEffect, useRef, useState } from "react";
import { Lock, Trash2, Unlock } from "lucide-react";
import { InspectorDrawer } from "../../components/ui/InspectorDrawer";
import type {
  ManagedMcpServer,
  McpPinDiffReport,
  McpProbeResult,
  StatusSnapshot,
} from "../../types";
import { fmtMoney, fmtTokens } from "../../utils";

interface McpDetailDrawerProps {
  activeMcp: ManagedMcpServer | null;
  activeMcpProbe: McpProbeResult | undefined;
  config: StatusSnapshot["config"];
  pinningKeys: Set<string>;
  onClose: () => void;
  onToggleMcp: (srv: ManagedMcpServer, dryRun: boolean) => void;
  onUninstallMcp: (srv: ManagedMcpServer, dryRun: boolean) => Promise<boolean>;
  onPinMcpServer: (srv: ManagedMcpServer) => Promise<void>;
  onUnpinMcpServer: (srv: ManagedMcpServer) => Promise<void>;
}

export function McpDetailDrawer({
  activeMcp,
  activeMcpProbe,
  config,
  pinningKeys,
  onClose,
  onToggleMcp,
  onUninstallMcp,
  onPinMcpServer,
  onUnpinMcpServer,
}: McpDetailDrawerProps) {
  const [confirmDrawerUninstall, setConfirmDrawerUninstall] = useState(false);
  const [uninstalling, setUninstalling] = useState(false);

  const activeMcpKey = activeMcp ? `${activeMcp.source_id}::${activeMcp.name}` : null;
  const activeMcpKeyRef = useRef<string | null>(activeMcpKey);
  activeMcpKeyRef.current = activeMcpKey;

  useEffect(() => {
    setConfirmDrawerUninstall(false);
  }, [activeMcpKey]);

  if (!activeMcp) return null;

  return (
    <InspectorDrawer title={`MCP 详情 · ${activeMcp.name}`} onClose={onClose}>
      <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
        <span className={`tag ${activeMcp.enabled ? "emerald" : "muted"}`}>
          {activeMcp.enabled ? "已启用" : "已停用"}
        </span>
        <span className="tag accent">{activeMcp.source}</span>
        <span className="tag muted">{activeMcp.transport}</span>
      </div>

      <div className="kv-block">
        <span className="kv-label">启动命令 / 服务端点</span>
        <div className="kv-code">{activeMcp.command_or_url}</div>
      </div>

      <div className="kv-block">
        <span className="kv-label">所属配置文件</span>
        <div className="kv-code">{activeMcp.config_path}</div>
      </div>

      <div className="kv-block">
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
          <span className="kv-label">
            {activeMcp.tokens_measured ? "实测上下文开销" : "估算上下文开销"}
          </span>
          {activeMcp.idle_bloat && <span className="tag amber">闲置高耗</span>}
        </div>
        <div className="kv-code">
          {activeMcp.tokens_measured ? "" : "约 "}
          {fmtTokens(activeMcp.estimated_tokens)} Tokens · {activeMcp.tool_count_est} 个工具
          {(activeMcp.monthly_usd_est ?? 0) >= 0.01
            ? `\n预估月开销：${fmtMoney(activeMcp.monthly_usd_est ?? 0, config)}`
            : ""}
          {activeMcp.recent_calls_14d !== undefined
            ? `\n近 14 天调用：${activeMcp.recent_calls_14d} 次`
            : ""}
        </div>
      </div>

      {activeMcpProbe && (activeMcpProbe.instructions_risk_findings?.length ?? 0) > 0 && (
        <div className="kv-block">
          <span className="kv-label">服务端说明指令风险 · {activeMcpProbe.instructions_risk_findings!.length}</span>
          <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
            {activeMcpProbe.instructions_risk_findings!.map((rf, idx) => (
              <div
                key={`${rf.rule_id}-${idx}`}
                className="kv-code"
                style={{
                  fontFamily: "var(--font-sans)",
                  color: "var(--coral)",
                  borderColor: "var(--coral-border)",
                  background: "var(--coral-soft)",
                }}
              >
                <span className="mono">{rf.rule_id}</span> · {rf.detail}
                {rf.matched_snippet && (
                  <div className="mono muted" style={{ fontSize: 10.5, marginTop: 2 }}>
                    {rf.matched_snippet}
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {activeMcp.risk_flags.length > 0 && (
        <div className="kv-block">
          <span className="kv-label">安全风险提示</span>
          <div className="kv-code" style={{ color: "var(--amber)", borderColor: "var(--amber-border)" }}>
            {activeMcp.risk_flags.join(" · ")}
          </div>
        </div>
      )}

      <div className="kv-block">
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
          <span className="kv-label">工具定义锁定</span>
          {activeMcpProbe && (
            <span
              className={`tag ${
                activeMcpProbe.pin_status.status === "pinned"
                  ? "emerald"
                  : activeMcpProbe.pin_status.status === "tampered" ||
                    activeMcpProbe.pin_status.status === "pin_store_corrupted"
                  ? "coral"
                  : "muted"
              }`}
            >
              {activeMcpProbe.pin_status.status === "pinned"
                ? "已锁定"
                : activeMcpProbe.pin_status.status === "tampered"
                ? "定义已变更"
                : activeMcpProbe.pin_status.status === "pin_store_corrupted"
                ? "锁定文件异常"
                : "未锁定"}
            </span>
          )}
        </div>
        {activeMcpProbe?.pin_status.status === "tampered" && (
          <div className="kv-code" style={{ color: "var(--coral)", borderColor: "var(--coral-border)" }}>
            已锁定指纹：{activeMcpProbe.pin_status.pinned_sha256.slice(0, 12)}
            {"\n"}当前指纹：{activeMcpProbe.pin_status.current_sha256.slice(0, 12)}
          </div>
        )}
        {activeMcpProbe?.pin_status.status === "pin_store_corrupted" && (
          <div className="kv-code" style={{ color: "var(--coral)", borderColor: "var(--coral-border)" }}>
            {activeMcpProbe.pin_status.error}
          </div>
        )}
        {activeMcpProbe?.error && (
          <div className="kv-code" style={{ color: "var(--amber)", borderColor: "var(--amber-border)" }}>
            {activeMcpProbe.error}
          </div>
        )}
        <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginTop: 4 }}>
          <button
            className="btn primary sm"
            disabled={activeMcpKey !== null && pinningKeys.has(activeMcpKey)}
            onClick={() => onPinMcpServer(activeMcp)}
          >
            <Lock size={11} />
            <span>
              {activeMcpProbe?.pin_status.status === "tampered"
                ? "重新锁定"
                : activeMcpProbe?.pin_status.status === "pinned"
                ? "刷新锁定"
                : "锁定定义"}
            </span>
          </button>
          {(activeMcpProbe?.pin_status.status === "pinned" ||
            activeMcpProbe?.pin_status.status === "tampered") && (
            <button
              className="btn ghost sm"
              disabled={activeMcpKey !== null && pinningKeys.has(activeMcpKey)}
              onClick={() => onUnpinMcpServer(activeMcp)}
            >
              <Unlock size={11} /> 解除锁定
            </button>
          )}
        </div>
      </div>

      {activeMcpProbe && activeMcpProbe.tools.length > 0 && (
        <div className="kv-block">
          <span className="kv-label">探测工具清单 · {activeMcpProbe.tools.length}</span>
          <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            {activeMcpProbe.tools.map((tool) => (
              <div key={tool.name} className="kv-code" style={{ fontFamily: "var(--font-sans)", display: "flex", flexDirection: "column", gap: 4 }}>
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
                  <strong className="mono" style={{ fontSize: 11.5 }}>{tool.name}</strong>
                  {tool.risk_findings.length > 0 ? (
                    <span className="tag coral">风险 · {tool.risk_findings.length}</span>
                  ) : (
                    <span className="tag emerald">正常</span>
                  )}
                </div>
                {tool.description && (
                  <div className="muted" style={{ fontSize: 11, lineHeight: 1.4 }}>
                    {tool.description}
                  </div>
                )}
                {tool.risk_findings.map((rf, idx) => (
                  <div
                    key={`${rf.rule_id}-${idx}`}
                    style={{
                      fontSize: 11,
                      color: "var(--coral)",
                      borderTop: "1px solid var(--hairline)",
                      paddingTop: 4,
                    }}
                  >
                    <span className="mono">{rf.rule_id}</span> · {rf.detail}
                    {rf.matched_snippet && (
                      <div className="mono muted" style={{ fontSize: 10.5, marginTop: 2 }}>
                        {rf.matched_snippet}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            ))}
          </div>
        </div>
      )}

      {confirmDrawerUninstall && (
        <div
          className="kv-code"
          style={{
            fontFamily: "var(--font-sans)",
            borderColor: "var(--coral-border)",
            background: "var(--coral-soft)",
            display: "flex",
            flexDirection: "column",
            gap: 8,
          }}
        >
          <div style={{ fontSize: 12, color: "var(--coral)" }}>
            确认从「{activeMcp.source}」移除 MCP「{activeMcp.name}」？
          </div>
          <div style={{ display: "flex", gap: 6 }}>
            <button
              className="btn danger sm"
              disabled={uninstalling}
              onClick={async () => {
                const targetKey = activeMcpKey;
                setUninstalling(true);
                try {
                  const ok = await onUninstallMcp(activeMcp, false);
                  if (ok && activeMcpKeyRef.current === targetKey) {
                    setConfirmDrawerUninstall(false);
                    onClose();
                  }
                } finally {
                  setUninstalling(false);
                }
              }}
            >
              确认卸载
            </button>
            <button className="btn ghost sm" onClick={() => setConfirmDrawerUninstall(false)}>
              取消
            </button>
          </div>
        </div>
      )}

      <div style={{ display: "flex", gap: 6, flexWrap: "wrap", paddingTop: 4 }}>
        <button className="btn sm" onClick={() => onToggleMcp(activeMcp, false)}>
          {activeMcp.enabled ? "暂时停用" : "重新启用"}
        </button>
        <button className="btn sm" onClick={() => onUninstallMcp(activeMcp, true)}>
          演练卸载
        </button>
        <button
          className="btn danger sm"
          onClick={() => setConfirmDrawerUninstall((v) => !v)}
        >
          <Trash2 size={12} /> 卸载此 MCP
        </button>
      </div>
    </InspectorDrawer>
  );
}

interface PinDiffDrawerProps {
  activePinDiff: McpPinDiffReport | null;
  onClose: () => void;
}

export function PinDiffDrawer({ activePinDiff, onClose }: PinDiffDrawerProps) {
  if (!activePinDiff) return null;

  return (
    <InspectorDrawer title={`指纹变更 · ${activePinDiff.server_name}`} onClose={onClose}>
      <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
          <span className="tag coral">定义已变更</span>
          <span className="tag muted">{activePinDiff.source_id}</span>
          {activePinDiff.pinned_sha256 && (
            <span className="muted mono" style={{ fontSize: 11 }}>
              {activePinDiff.pinned_sha256.slice(0, 10)} → {activePinDiff.current_sha256.slice(0, 10)}
            </span>
          )}
        </div>

        {activePinDiff.added_tools.length > 0 && (
          <div className="card" style={{ padding: 10, display: "flex", flexDirection: "column", gap: 4 }}>
            <div style={{ fontWeight: 600, fontSize: 12, color: "var(--emerald)" }}>
              新增工具 · {activePinDiff.added_tools.length}
            </div>
            <div className="mono" style={{ fontSize: 11.5 }}>
              {activePinDiff.added_tools.join(", ")}
            </div>
          </div>
        )}

        {activePinDiff.removed_tools.length > 0 && (
          <div className="card" style={{ padding: 10, display: "flex", flexDirection: "column", gap: 4 }}>
            <div style={{ fontWeight: 600, fontSize: 12, color: "var(--coral)" }}>
              移除工具 · {activePinDiff.removed_tools.length}
            </div>
            <div className="mono" style={{ fontSize: 11.5 }}>
              {activePinDiff.removed_tools.join(", ")}
            </div>
          </div>
        )}

        {activePinDiff.instructions_changed && (
          <div className="card" style={{ padding: 10, display: "flex", flexDirection: "column", gap: 6, borderColor: "var(--coral-border)" }}>
            <div style={{ fontWeight: 600, fontSize: 12 }}>服务指令变更</div>
            {activePinDiff.pinned_instructions && (
              <pre className="mono" style={{ fontSize: 11, margin: 0, whiteSpace: "pre-wrap", color: "var(--ink-tertiary)" }}>
                - {activePinDiff.pinned_instructions}
              </pre>
            )}
            {activePinDiff.current_instructions && (
              <pre className="mono" style={{ fontSize: 11, margin: 0, whiteSpace: "pre-wrap", color: "var(--coral)" }}>
                + {activePinDiff.current_instructions}
              </pre>
            )}
            {activePinDiff.new_instructions_risk_findings.map((rf, i) => (
              <span key={`${rf.rule_id}-${i}`} className="tag coral">
                {rf.rule_id} · {rf.detail}
              </span>
            ))}
          </div>
        )}

        {activePinDiff.changed_tools.length > 0 && (
          <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            <div style={{ fontWeight: 600, fontSize: 12 }}>
              变更工具 · {activePinDiff.changed_tools.length}
            </div>
            {activePinDiff.changed_tools.map((ct) => (
              <div
                key={ct.tool_name}
                className="card"
                style={{ padding: 10, display: "flex", flexDirection: "column", gap: 5 }}
              >
                <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                  <strong className="mono" style={{ fontSize: 12 }}>{ct.tool_name}</strong>
                  {ct.schema_changed && <span className="tag amber">参数变更</span>}
                  {ct.new_risk_findings.length > 0 && (
                    <span className="tag coral">新增风险 · {ct.new_risk_findings.length}</span>
                  )}
                </div>
                {ct.pinned_description && (
                  <div className="muted mono" style={{ fontSize: 11 }}>
                    - {ct.pinned_description}
                  </div>
                )}
                <div className="mono" style={{ fontSize: 11, color: "var(--amber)" }}>
                  + {ct.current_description}
                </div>
                {ct.new_risk_findings.map((rf, idx) => (
                  <div key={`${rf.rule_id}-${idx}`} className="tag coral" style={{ alignSelf: "flex-start" }}>
                    {rf.rule_id} · {rf.detail}
                  </div>
                ))}
              </div>
            ))}
          </div>
        )}
      </div>
    </InspectorDrawer>
  );
}
